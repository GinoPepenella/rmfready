"""Importing again from the folders that are watched.

`tick` is called by the job runner's housekeeping. It queues an import for every watched folder that is due, and nothing for a folder whose
import is still waiting or running: a slow share never has imports pile up behind it.

A folder set to *each time the program starts* is due once per run of the engine; one set to an interval is due when
its time has come, and the interval counts from when an import was queued, not from when it finished.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from django.utils import timezone

from .models import Job, Source

log = logging.getLogger("rmfready.schedule")
USERNAME = "schedule"
_started: set[int] = set()      # the folders already imported for this start of the engine


def due(now=None) -> list[Source]:
    now = now or timezone.now()
    found = []
    for source in Source.objects.filter(enabled=True, system__is_active=True).exclude(schedule=Source.Schedule.MANUAL).select_related("system"):
        if source.schedule == Source.Schedule.START:
            if source.pk not in _started:
                found.append(source)
        elif source.next_run_at is None or source.next_run_at <= now:
            found.append(source)
    return found


def tick(now=None) -> int:
    """Queue an import for every watched folder that is due. Returns how many were queued."""
    from core.paths import PathProblem

    from .views import submit_path

    now = now or timezone.now()
    queued = 0
    for source in due(now):
        if Job.objects.filter(source=source, status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).exists():
            continue
        _started.add(source.pk)
        if source.schedule == Source.Schedule.INTERVAL:
            Source.objects.filter(pk=source.pk).update(next_run_at=now + timedelta(minutes=max(5, source.every_minutes)))
        try:
            submit_path(source.system, source.path, USERNAME, recursive=source.recursive, source=source, scheduled=True)
            queued += 1
        except PathProblem as exc:
            Source.objects.filter(pk=source.pk).update(last_run_at=now, last_status=Job.Status.FAILED, last_message=str(exc)[:2000])
        except Exception:  # noqa: BLE001 - one folder's trouble does not keep the others from being read
            log.exception("could not queue the import of the watched folder %s", source.name)
    return queued
