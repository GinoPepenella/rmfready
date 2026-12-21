from __future__ import annotations

import threading
import uuid

from django.conf import settings
from django.contrib import messages
from django.db import connection, transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from core import undo
from core.audit import audit
from core.permissions import require_role
from core.scope import require_system
from core.util import paginate

from . import pipeline, runner
from .forms import SourceForm
from .models import ImportFile, Job, Source

MAX_FILES = 5000


def _too_large(upload) -> bool:
    return upload.size > settings.MAX_UPLOAD_MB * 1024 * 1024


def start_job(job: Job, wait_seconds: float = 8.0) -> Job:
    """Queue a staged job, make sure someone is working the queue, and give it a moment to finish."""
    job.status = Job.Status.QUEUED
    job.total = job.files.count()
    job.save(update_fields=["status", "total"])
    audit(None, "import.queued", job.label, username=job.username, job=job.pk, files=job.total,
          system=job.system.acronym if job.system_id else "")
    runner.kick()
    return runner.wait(job, wait_seconds) if wait_seconds else job


def submit_files(request, system, uploads, what: str = "") -> Job | None:
    """Create and start an import job from a plain form post. Returns None (with a message) when nothing usable was sent."""
    uploads = [u for u in uploads if u]
    if not uploads:
        messages.error(request, "Choose at least one file.")
        return None
    if len(uploads) > MAX_FILES:
        messages.error(request, f"That is {len(uploads)} files; put them in a .zip (the limit per upload is {MAX_FILES}).")
        return None
    big = [u.name for u in uploads if _too_large(u)]
    if big:
        messages.error(request, f"Larger than the {settings.MAX_UPLOAD_MB} MB limit: {', '.join(big[:3])}.")
        return None
    label = f"Upload to {system.acronym}: " + (uploads[0].name if len(uploads) == 1 else f"{len(uploads)} files") + (f" ({what})" if what else "")
    job = Job.objects.create(kind=Job.Kind.IMPORT, status=Job.Status.STAGING, system=system, label=label[:300],
                             username=request.user.get_username())
    for upload in uploads:
        pipeline.store(job, upload, upload.name)
    return start_job(job)


def submit_path(system, path: str, username: str, *, recursive: bool = True, reimport: bool = False, source: Source | None = None,
                scheduled: bool = False, loose_only: bool = False) -> Job:
    """Queue an import of everything under a folder (or of one file) this computer can reach. Raises PathProblem when
    what was typed names no place at all; whether the place can be opened is found out by the job, which may take a
    while for a share that does not answer."""
    from core import paths

    from .folders import permitted

    location = paths.normalize(path)
    permitted(location)
    job = Job.objects.create(
        kind=Job.Kind.IMPORT, status=Job.Status.QUEUED, system=system, username=username[:150], source=source, source_path=location.shown,
        label=f"Import into {system.acronym} from {location.shown}"[:300], phase="scanning",
        options={"recursive": bool(recursive), "reimport": bool(reimport), "scheduled": bool(scheduled), **({"loose_only": True} if loose_only else {})},
    )
    audit(None, "import.queued", job.label, username=job.username, job=job.pk, path=location.shown, system=system.acronym,
          scheduled=bool(scheduled))
    runner.kick()
    return job


def after_job(request, job: Job, back: str):
    """Where to send the browser after a form upload: the job page while it runs or when it needs reading, else back with a note."""
    if not job.is_finished:
        messages.info(request, "The upload is being imported. This page updates when it has finished.")
        return redirect("import_job", pk=job.pk)
    files = (job.summary or {}).get("files", {})
    if job.status == Job.Status.FAILED or files.get("failed"):
        return redirect("import_job", pk=job.pk)
    if not files.get("done"):
        messages.info(request, job.message or "Nothing new was imported.")
        return redirect(back)
    messages.success(request, f"{job.label}." + (" It can be undone from the history." if job.action_id else ""))
    return redirect("import_job", pk=job.pk)


def on_file(system) -> dict:
    """What an ATO has on file of each kind of evidence, for the page it is uploaded from: how much, and where it is shown."""
    from controls.models import AppliedCapability
    from poam.models import PoamItem
    from software.models import SoftwareReport
    from stigs.models import Checklist
    from vulns.models import Scan

    checklists = Checklist.objects.filter(system=system)
    return {
        "checklists": checklists.count(), "stigs": checklists.values("benchmark_id").distinct().count(),
        "hosts": checklists.values("asset_id").distinct().count(),
        "scans": Scan.objects.filter(system=system).count(), "poam": PoamItem.objects.filter(system=system).count(),
        "software": SoftwareReport.objects.filter(system=system).count(),
        "capabilities": AppliedCapability.objects.filter(system=system).count(),
    }


@require_system
def imports(request):
    system = request.scope.system
    if request.method == "POST":
        if getattr(request.user, "role", "") not in ("analyst", "admin"):
            messages.error(request, "Importing needs the analyst role.")
            return redirect("imports")
        job = submit_files(request, system, request.FILES.getlist("files"))
        if job is None:
            return redirect("imports")
        return after_job(request, job, "imports")
    jobs = Job.objects.filter(kind=Job.Kind.IMPORT).exclude(status=Job.Status.STAGING).select_related("system", "action")
    if request.GET.get("all") != "1":
        jobs = jobs.filter(system=system)
    return render(request, "ingest/imports.html", {
        "system": system, "page": paginate(request, jobs, 25), "all": request.GET.get("all") == "1", "on_file": on_file(system),
        "token": uuid.uuid4().hex, "max_upload": settings.MAX_UPLOAD_MB, "supported": pipeline.SUPPORTED,
        "extensions": sorted(pipeline.IMPORTABLE_EXTENSIONS),
        "active": Job.objects.filter(status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).first(),
        "sources": Source.objects.filter(system=system), "last_path": (request.user.preferences or {}).get("import_path", ""),
        "schedules": Source.Schedule.choices,
        # on a server: the folders an administrator allows importing from (none: the folder box is not offered)
        "folder_import": bool(settings.IMPORT_ROOTS), "import_roots": settings.IMPORT_ROOTS,
    })


@require_POST
@require_role("analyst")
@require_system
def import_path(request):
    """Import everything under a folder: a drive, a share, a mounted export."""
    from core.paths import PathProblem

    system = request.scope.system
    path = request.POST.get("path", "")
    recursive = request.POST.get("shallow") != "on"
    try:
        job = submit_path(system, path, request.user.get_username(), recursive=recursive, reimport=request.POST.get("reimport") == "on")
    except PathProblem as exc:
        messages.error(request, str(exc))
        return redirect("imports")
    _remember_path(request.user, job.source_path)
    if request.POST.get("watch") == "on":
        _watch(request, system, job.source_path, recursive, request.POST.get("schedule", ""), request.POST.get("every_minutes", ""))
    return redirect("import_job", pk=job.pk)


def _remember_path(user, path: str) -> None:
    """The folder a person imported from last is offered again the next time (one column of one row is written)."""
    from django.contrib.auth import get_user_model

    preferences = dict(getattr(user, "preferences", None) or {})
    if preferences.get("import_path") != path:
        preferences["import_path"] = path
        user.preferences = preferences
        get_user_model().objects.filter(pk=user.pk).update(preferences=preferences)


def _watch(request, system, path: str, recursive: bool, schedule: str, every: str) -> None:
    """Keep a folder that was just imported from as a watched folder of the ATO (unless it already is one)."""
    import os

    if any(os.path.normcase(source.path) == os.path.normcase(path) for source in Source.objects.filter(system=system)):
        return
    if schedule not in Source.Schedule.values:
        schedule = Source.Schedule.INTERVAL
    name = base = (os.path.basename(path.rstrip("\\/")) or path)[:100]
    number = 2
    while Source.objects.filter(system=system, name=name).exists():
        name, number = f"{base} ({number})", number + 1
    source = Source.objects.create(system=system, name=name, path=path, recursive=recursive, schedule=schedule,
                                   every_minutes=int(every) if str(every).isdigit() and int(every) >= 5 else 60,
                                   created_by=request.user.get_username())
    audit(request, "source.created", source.name, path=path, schedule=source.schedule, system=system.acronym)
    messages.success(request, f"{path} is now a watched folder of {system.acronym} ({source.schedule_label.lower()}).")


@require_POST
@require_role("analyst")
def import_check(request):
    """Whether a folder a person typed can be opened, before they start an import from it (answers the page's script)."""
    from core import paths

    from .folders import permitted

    try:
        location = paths.normalize(request.POST.get("path", ""))
        permitted(location)             # before anything is looked at: a server says nothing about a folder it may not read from
        what = paths.check(location)
    except paths.PathProblem as exc:
        return JsonResponse({"ok": False, "error": str(exc)})
    return JsonResponse({"ok": True, "path": location.shown, "kind": what})


# --------------------------------------------------------------------------- #
# Watched folders
# --------------------------------------------------------------------------- #
@require_system
def sources(request):
    """The folders of an ATO that are imported from again and again."""
    system = request.scope.system
    form = SourceForm(system=system)
    if request.method == "POST":
        if getattr(request.user, "role", "") not in ("analyst", "admin"):
            messages.error(request, "Watching a folder needs the analyst role.")
            return redirect("sources")
        form = SourceForm(request.POST, system=system)
        if form.is_valid():
            source = form.save(commit=False)
            source.system, source.created_by = system, request.user.get_username()
            source.save()
            audit(request, "source.created", source.name, path=source.path, schedule=source.schedule, system=system.acronym)
            messages.success(request, f"{source.name} is watched for {system.acronym}. Import from it now, or leave it to its schedule.")
            return redirect("sources")
    rows = list(Source.objects.filter(system=system))
    for source in rows:
        source.active = Job.objects.filter(source=source, status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).first()
        source.last_job = Job.objects.filter(source=source).exclude(status=Job.Status.STAGING).first()
    return render(request, "ingest/sources.html", {"system": system, "sources": rows, "form": form,
                                                   "elsewhere": Source.objects.exclude(system=system).count()})


@require_role("analyst")
def source_edit(request, pk: int):
    from core.scope import owned_or_404

    source = owned_or_404(request, Source.objects.select_related("system"), pk=pk)
    form = SourceForm(request.POST or None, instance=source, system=source.system)
    if request.method == "POST" and form.is_valid():
        form.save()
        audit(request, "source.updated", source.name, changed=sorted(form.changed_data), system=source.system.acronym)
        messages.success(request, f"{source.name} saved.")
        return redirect("sources")
    return render(request, "ingest/source_form.html", {"form": form, "source": source, "system": source.system})


@require_POST
@require_role("analyst")
def source_delete(request, pk: int):
    from core.scope import owned_or_404

    source = owned_or_404(request, Source.objects.select_related("system"), pk=pk)
    name = source.name
    source.delete()
    audit(request, "source.deleted", name, system=source.system.acronym)
    messages.success(request, f"{name} is no longer watched. What was imported from it stays on file.")
    return redirect("sources")


@require_POST
@require_role("analyst")
def source_run(request, pk: int):
    """Import from a watched folder now."""
    from core.scope import owned_or_404
    from core.paths import PathProblem

    source = owned_or_404(request, Source.objects.select_related("system"), pk=pk)
    active = Job.objects.filter(source=source, status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).first()
    if active is not None:
        return redirect("import_job", pk=active.pk)
    try:
        job = submit_path(source.system, source.path, request.user.get_username(), recursive=source.recursive, source=source,
                          reimport=request.POST.get("reimport") == "on")
    except PathProblem as exc:
        messages.error(request, str(exc))
        return redirect("sources")
    return redirect("import_job", pk=job.pk)


_staging = threading.Lock()


def _staging_job(system, token: str, username: str) -> Job:
    """The one job the files of an upload are gathered in. The page sends several files at a time, so the first few arrive
    together: the lookup and the creation are one step for a token, or each would begin a job of its own and the files of
    all but one be left behind."""
    with _staging, transaction.atomic():                # (the lock: for the threads of one process; the database's: for the others)
        if connection.vendor == "postgresql":
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", [f"rmfready.upload:{system.pk}:{token}"])
        job = Job.objects.filter(token=token, status=Job.Status.STAGING, kind=Job.Kind.IMPORT, system=system).order_by("id").first()
        return job or Job.objects.create(token=token, status=Job.Status.STAGING, kind=Job.Kind.IMPORT, system=system,
                                         username=username, label=f"Upload to {system.acronym}")


@require_POST
@require_role("analyst")
@require_system
def upload_file(request):
    """One file of a browser upload (the page sends them one at a time, so each has its own progress bar)."""
    system = request.scope.system
    token = (request.POST.get("token") or "")[:40]
    upload = request.FILES.get("file")
    if not token or upload is None:
        return JsonResponse({"ok": False, "error": "No file was sent."}, status=400)
    if _too_large(upload):
        return JsonResponse({"ok": False, "error": f"Larger than the {settings.MAX_UPLOAD_MB} MB limit."}, status=413)
    job = _staging_job(system, token, request.user.get_username())
    if job.files.count() >= MAX_FILES:
        return JsonResponse({"ok": False, "error": f"The limit is {MAX_FILES} files per upload; put them in a .zip."}, status=400)
    # where the file lay in the folder it was picked from, and when it was last changed there: which of two scans or
    # checklists without a date of their own is the older one is told by that
    origin = "/".join(part for part in (request.POST.get("origin") or "")[:1000].replace("\\", "/").split("/") if part not in ("", ".", ".."))
    try:
        modified = float(request.POST.get("modified") or 0) / 1000 or None
    except (TypeError, ValueError, OverflowError):
        modified = None
    if modified is not None and not 0 < modified < 1e11:       # (also what is not a number)
        modified = None
    row = pipeline.store(job, upload, upload.name, origin=origin, modified=modified)
    return JsonResponse({"ok": True, "job": job.pk, "file": row.pk, "name": row.name, "size": row.size})


@require_POST
@require_role("analyst")
@require_system
def import_start(request):
    """Every file of the upload has arrived: queue it."""
    token = (request.POST.get("token") or "")[:40]
    job = Job.objects.filter(token=token, status=Job.Status.STAGING, system=request.scope.system).first()
    if job is None or not job.files.exists():
        return JsonResponse({"ok": False, "error": "Nothing was uploaded."}, status=400)
    count = job.files.count()
    first = job.files.first()
    job.label = (f"Upload to {job.system.acronym}: " + (first.name if count == 1 else f"{count} files"))[:300]
    job.save(update_fields=["label"])
    start_job(job, wait_seconds=0)
    return JsonResponse({"ok": True, "job": job.pk, "url": f"/import/jobs/{job.pk}/"})


def progress_text(job: Job) -> str:
    """What a running job is doing, in a few words (the job's page and the pill in the top bar)."""
    if job.status == Job.Status.QUEUED:
        return "Waiting to start"
    if job.phase == "scanning":
        return f"Looking through the folder: {job.found:,} file{'s' if job.found != 1 else ''} so far"
    if job.phase == "copying":
        return f"Reading the files: {job.total:,} to import, {job.found:,} looked at"
    return f"{job.done:,} of {job.total:,} file{'s' if job.total != 1 else ''}"


def _job_state(job: Job) -> dict:
    return {
        "id": job.pk, "status": job.status, "label": job.label, "done": job.done, "total": job.total, "percent": job.percent,
        "finished": job.is_finished, "message": job.message, "seconds": round(job.seconds or 0, 1),
        "phase": job.phase, "found": job.found, "text": progress_text(job),
    }


def import_status(request):
    """Progress of one job, or of whatever is running (for the top bar)."""
    job_id = request.GET.get("job", "")
    if job_id.isdigit():
        job = get_object_or_404(Job, pk=int(job_id))
    else:
        job = Job.objects.filter(status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).order_by("id").first()
        if job is None:
            return JsonResponse({"job": None})
    if not job.is_finished:
        runner.kick()  # self-healing: if nobody is working the queue, start
    return JsonResponse({"job": _job_state(job)})


def import_job(request, pk: int):
    job = get_object_or_404(Job.objects.select_related("system", "action"), pk=pk)
    files = job.files.exclude(kind=pipeline.ZIP)
    show = request.GET.get("show", "")
    listed = files
    if show in (ImportFile.Status.FAILED, ImportFile.Status.SKIPPED, ImportFile.Status.DONE):
        listed = files.filter(status=show)
    counts = {status: files.filter(status=status).count() for status in (ImportFile.Status.DONE, ImportFile.Status.SKIPPED, ImportFile.Status.FAILED)}
    summary = job.summary or {}
    before, after = summary.get("before"), summary.get("after")
    changes = []
    if before and after:
        for key, label, good in (("score", "Posture score", "up"), ("cat1_stig", "Open CAT I STIG findings", "down"),
                                 ("critical", "Critical vulnerabilities", "down"), ("high", "High vulnerabilities", "down"),
                                 ("controls_satisfied", "Controls satisfied", "up"), ("controls_open", "Controls not satisfied", "down"),
                                 ("poam_open", "Ongoing POA&M items", "down"), ("assets", "Assets", "up"),
                                 ("accepted_vuln", "Scan findings risk accepted or on the POA&M", "up"),
                                 ("accepted_stig", "STIG findings risk accepted or on the POA&M", "up")):
            old, new = before.get(key), after.get(key)
            if old is None and new is None:
                continue
            if key.startswith("accepted_") and not old and not new:
                continue
            changes.append({"label": label, "before": old, "after": new, "good": good,
                            "delta": None if old is None or new is None else round(new - old, 1), "score": key == "score"})
    undoable = bool(job.action_id) and undo.can_undo(job.action)[0]
    return render(request, "ingest/job.html", {
        "job": job, "page": paginate(request, listed, 100), "counts": counts, "show": show, "summary": summary, "changes": changes,
        "undoable": undoable, "archives": job.files.filter(kind=pipeline.ZIP), "kind_label": pipeline.KIND_LABEL,
        "group_label": pipeline.GROUP_LABEL, "now": timezone.now(), "scan": summary.get("scan") or {}, "progress": progress_text(job),
    })
