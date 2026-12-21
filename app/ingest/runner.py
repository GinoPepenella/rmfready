"""Working the job queue: uploads, undo and redo, one at a time.

Jobs live in the database, so nothing is lost when a process restarts. Exactly one runner works
the queue at any moment, which is what keeps an import from interleaving with an undo of the same
data; a lease row with a heartbeat makes that hold across processes.

Two ways to run it, same code:

  * `manage.py runworker`: a dedicated process (the rmfready-worker service). It holds the lease
    for as long as it lives.
  * embedded: when a job is queued and no runner is alive, the web process works the queue on a
    background thread. That is what happens under `runserver` and in the demo, and it is the
    fallback when the worker service is down, so an upload is never left waiting forever.
"""
from __future__ import annotations

import logging
import os
import signal
import socket
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import timedelta

from django.conf import settings
from django.db import close_old_connections, connection
from django.db.models import Q
from django.utils import timezone

from core import undo
from core.audit import audit
from core.models import Action

from . import pipeline
from .models import Job, RunnerLease

log = logging.getLogger("rmfready.runner")

LEASE_SECONDS = 20
BEAT_SECONDS = 5
IDLE_SLEEP = 1.0
MAX_STOPS = 3                   # a job the worker stopped in the middle of this often is given up


def _evidence(step: str, job: Job) -> None:
    """Tell the evidence repository that the import of its artifacts has begun, or has ended. Whatever goes wrong in the
    telling, the queue goes on: the artifacts then say that they were not settled, not that they were read."""
    try:
        from artifacts import services

        getattr(services, step)(job)
    except Exception:
        log.exception("job %s: the evidence repository could not be told (%s)", job.pk, step)


class Runner:
    def __init__(self):
        self.owner = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"[:120]
        self.stopping = threading.Event()  # set to finish the current job and stop

    # ---- lease -----------------------------------------------------------------
    def acquire(self) -> bool:
        now = timezone.now()
        RunnerLease.objects.get_or_create(pk=1)
        free = Q(owner="") | Q(owner=self.owner) | Q(heartbeat__isnull=True) | Q(heartbeat__lt=now - timedelta(seconds=LEASE_SECONDS))
        return bool(RunnerLease.objects.filter(free, pk=1).update(owner=self.owner, heartbeat=now))

    def release(self) -> None:
        RunnerLease.objects.filter(pk=1, owner=self.owner).update(owner="", heartbeat=None)

    @contextmanager
    def holding(self):
        """Keep the lease alive from a side thread while the caller works (a long import must not look dead)."""
        done = threading.Event()

        def beat() -> None:
            try:
                while not done.wait(BEAT_SECONDS):
                    try:
                        RunnerLease.objects.filter(pk=1, owner=self.owner).update(heartbeat=timezone.now())
                    except Exception:
                        log.exception("heartbeat failed")
                        close_old_connections()
            finally:
                connection.close()

        thread = threading.Thread(target=beat, name="rmfready-heartbeat", daemon=True)
        thread.start()
        try:
            yield
        finally:
            done.set()
            thread.join(timeout=BEAT_SECONDS + 2)
            self.release()

    # ---- jobs --------------------------------------------------------------------
    def next_job(self) -> Job | None:
        """The oldest job that is queued, or was left running by a runner that died (we hold the lease, so nobody runs it)."""
        return Job.objects.filter(status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).order_by("id").select_related("system", "action").first()

    def process(self, job: Job) -> Job:
        if job.status == Job.Status.RUNNING:
            # Left running by a runner that stopped in the middle of it: perhaps this job is what stopped it. Counted
            # before it is tried again, so that a file that takes the worker down does not do so for ever.
            stops = int((job.options or {}).get("stops", 0)) + 1
            Job.objects.filter(pk=job.pk).update(options={**(job.options or {}), "stops": stops})
            if stops >= MAX_STOPS:
                Job.objects.filter(pk=job.pk).update(status=Job.Status.FAILED, finished_at=timezone.now(),
                                                     message=f"The worker stopped {stops} times while it worked on this; it is not tried again. "
                                                             "Upload the files again in smaller parts, or without the one that is too much.")
                log.error("job %s: the worker stopped %s times on it; given up", job.pk, stops)
                job.refresh_from_db()
                return job
        Job.objects.filter(pk=job.pk).update(status=Job.Status.RUNNING, started_at=job.started_at or timezone.now())
        job.refresh_from_db()
        started = time.monotonic()
        log.info("job %s: %s %s", job.pk, job.kind, job.label)
        if job.kind == Job.Kind.IMPORT:
            evidence = bool((job.options or {}).get("evidence"))
            if evidence:
                _evidence("started", job)
            job = pipeline.run_import(job)
            if evidence:
                _evidence("after_job", job)          # what became of each artifact the import read (artifacts/services.py)
        else:
            job = run_history_job(job)
        log.info("job %s: %s in %.1fs%s", job.pk, job.status, time.monotonic() - started, f" ({job.message})" if job.message else "")
        return job

    def drain(self) -> int:
        """Work until the queue is empty. Returns how many jobs ran."""
        ran = 0
        while not self.stopping.is_set():
            close_old_connections()
            job = self.next_job()
            if job is None:
                return ran
            self.process(job)
            ran += 1
        return ran


def run_history_job(job: Job) -> Job:
    """An undo or a redo of one history entry."""
    action = job.action
    try:
        if action is None:
            raise undo.UndoError("The history entry no longer exists.")
        if job.kind == Job.Kind.UNDO:
            if action.state == Action.State.APPLIED:  # (a resumed job may find it already done)
                undo.undo(action, job.username)
            verb = "Undid"
        else:
            if action.state == Action.State.UNDONE:
                undo.redo(action, job.username)
            verb = "Redid"
        job.status = Job.Status.DONE
        job.message = f"{verb}: {action.label}"
        audit(None, f"history.{job.kind}", action.label, username=job.username, action_id=action.pk,
              system=action.system_label)
    except undo.UndoError as exc:
        job.status = Job.Status.FAILED
        job.message = str(exc)
    except Exception as exc:
        log.exception("job %s (%s) failed", job.pk, job.kind)
        job.status = Job.Status.FAILED
        job.message = f"Unexpected error ({exc.__class__.__name__}): {exc}"
    job.finished_at = timezone.now()
    job.save(update_fields=["status", "message", "finished_at"])
    return job


# --------------------------------------------------------------------------- #
# Embedded runner
# --------------------------------------------------------------------------- #
_thread: threading.Thread | None = None
_lock = threading.Lock()


def lease_is_live() -> bool:
    row = RunnerLease.objects.filter(pk=1).first()
    return bool(row and row.owner and row.heartbeat and row.heartbeat >= timezone.now() - timedelta(seconds=LEASE_SECONDS))


def _embedded() -> None:
    runner = Runner()
    try:
        while runner.acquire():  # (when another runner is alive it will take the job, and we leave)
            with runner.holding():
                runner.drain()
                housekeeping()
            # A job queued while we were letting go would otherwise wait for the next kick.
            if not Job.objects.filter(status=Job.Status.QUEUED).exists():
                return
    except Exception:
        log.exception("embedded runner stopped")
    finally:
        connection.close()


def kick() -> None:
    """Make sure someone is working the queue. Cheap to call on every upload and status poll."""
    global _thread
    if getattr(settings, "RUNNER_INLINE", False):
        runner = Runner()
        if runner.acquire():
            try:
                runner.drain()
            finally:
                runner.release()
        return
    with _lock:
        if _thread is not None and _thread.is_alive():
            return
        if lease_is_live():
            return
        _thread = threading.Thread(target=_embedded, name="rmfready-runner", daemon=True)
        _thread.start()


def wait(job: Job, seconds: float = 8.0) -> Job:
    """Give a job a moment to finish, so a quick one answers in the same request."""
    deadline = time.monotonic() + seconds
    while True:
        job.refresh_from_db()
        if job.is_finished or time.monotonic() >= deadline:
            return job
        time.sleep(0.15)


def submit_history(action: Action, kind: str, username: str) -> Job:
    """Queue an undo or redo of `action` and start working on it."""
    label = f"{'Undo' if kind == Job.Kind.UNDO else 'Redo'}: {action.label}"[:300]
    job = Job.objects.create(kind=kind, system=action.system, label=label, username=username[:150], action=action, total=1)
    kick()
    return job


HOUSEKEEPING_EVERY = 900.0
STALE_UPLOAD = timedelta(hours=24)
_last_housekeeping = 0.0


def housekeeping(force: bool = False) -> None:
    """Small recurring chores, at most every quarter of an hour: today's posture snapshot for every ATO
    (a score changes as findings age, even when nothing is uploaded), uploads that were never started,
    and the undo history's disk budget."""
    global _last_housekeeping
    if not force and time.monotonic() - _last_housekeeping < HOUSEKEEPING_EVERY:
        return
    _last_housekeeping = time.monotonic()
    try:
        from posture.models import Snapshot
        from posture.services import refresh_snapshots

        from risk.services import ensure_current

        today = timezone.localdate()
        ensure_current()  # an acceptance that ran out yesterday stops covering its findings today
        if not Snapshot.objects.filter(day=today).exists() or force:
            refresh_snapshots()
        for job in Job.objects.filter(status=Job.Status.STAGING, created_at__lt=timezone.now() - STALE_UPLOAD):
            pipeline.cleanup(job)
            job.delete()
        undo.prune()
        from core import retention

        removed = retention.run_daily()   # the retention policy, once a day (Administration, Storage and retention)
        if removed:
            log.info("retention: removed %s", removed)
    except Exception:
        log.exception("housekeeping failed; it will be tried again")
    # On a server the runner is what does things by itself: the watched folders that are due and the monitoring
    # feeds that are due.
    try:
        from conmon import sync as monitoring

        from . import schedule

        schedule.tick()
        monitoring.tick()
    except Exception:
        log.exception("the watched folders or the monitoring feeds could not be read; they will be tried again")
    try:
        from collect import engine as pulls

        pulls.tick()                 # a scope whose pull is due (collect/engine.py): one at a time
    except Exception:
        log.exception("a scheduled pull from the hosts could not be started; it will be tried again")
    try:
        from vulns import tenable

        tenable.tick()               # a Tenable.sc that is due to be asked for new results (vulns/tenable.py)
    except Exception:
        log.exception("Tenable.sc could not be asked for new results; it will be tried again")
    try:
        from epo import sync as epo

        epo.tick()                   # an ePO server that is due to be read again (epo/sync.py)
    except Exception:
        log.exception("Trellix ePO could not be read; it will be tried again")
    try:
        from directory import sync as directory

        directory.tick()             # (5.7) a directory that is due to be read again (directory/sync.py)
    except Exception:
        log.exception("the directory could not be read; it will be tried again")
    try:
        from foreman import sync as foreman

        foreman.tick()               # (5.7) a Foreman server that is due to be read again (foreman/sync.py)
    except Exception:
        log.exception("Foreman could not be read; it will be tried again")


def serve_forever() -> None:
    """The dedicated worker: hold the lease and work the queue until told to stop."""
    runner = Runner()

    def handler(signum, _frame):
        log.info("received signal %s; finishing the current job and stopping", signum)
        runner.stopping.set()

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)
    log.info("worker %s started", runner.owner)
    while not runner.stopping.is_set():
        close_old_connections()
        try:
            if not runner.acquire():
                runner.stopping.wait(IDLE_SLEEP * 3)  # an embedded runner is finishing its work
                continue
            with runner.holding():
                while not runner.stopping.is_set():
                    if not runner.drain():
                        housekeeping()
                        runner.stopping.wait(IDLE_SLEEP)
        except Exception:
            log.exception("worker loop error; retrying shortly")
            runner.stopping.wait(5)
    log.info("worker stopped")
