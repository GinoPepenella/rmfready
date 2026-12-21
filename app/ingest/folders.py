"""Importing from a folder: a drive, a share, a mounted export. Everything under it, as deep as it goes.

A person names the place once (`core/paths.py` reads what they typed) and the job does the rest:

  1. walk the folder, and the folders inside it;
  2. leave out what cannot be evidence by its name (`pipeline.IMPORTABLE_EXTENSIONS`) or is plainly something else by
     its first bytes, without copying it;
  3. leave alone what was read before and has not changed since (`SeenFile`: same size, same time of change), so that
     importing the same folder every hour costs a listing and nothing more;
  4. copy the rest into the job's own folder and hand it to the pipeline, which treats it like an upload from there on.

The files are copied before they are read because a share can go away in the middle of an import, and because the
pipeline reads some of them more than once. Nothing in the folder is ever changed, moved or deleted.

When the job has finished, what became of each file is noted (`remember`), with the history entry of the import: a
file whose import is undone later is read again the next time.
"""
from __future__ import annotations

import hashlib
import logging
import os
import time
from collections import Counter
from pathlib import Path

from django.conf import settings
from django.utils import timezone

from core.models import Action

from .models import ImportFile, Job, SeenFile

log = logging.getLogger(__name__)

MAX_QUEUED = 20_000          # evidence files one import reads; a folder with more is imported in parts
MAX_WALKED = 750_000         # entries looked at before the folder is called too big to be meant
# Folders nobody keeps evidence in, and whose contents are numerous or not ours to read.
SKIP_DIRS = {"$recycle.bin", "system volume information", "__macosx", "node_modules", ".git", ".svn", ".hg", "lost+found", "bad_ckl",
             "program files", "program files (x86)", "programdata", "appdata"}
SKIP_FILES = {"thumbs.db", "desktop.ini", ".ds_store"}
NOTE_EVERY = 1.0             # seconds between progress notes


def permitted(location) -> None:
    """Whether this installation may import from `location`: only from under the folders its administrator named
    (settings.IMPORT_ROOTS), links resolved, and not at all while none is named. Raises PathProblem with the reason."""
    from core.paths import PathProblem

    roots = [os.path.realpath(root) for root in getattr(settings, "IMPORT_ROOTS", [])]
    if not roots:
        raise PathProblem("Importing from a folder of the server is switched off. An administrator names the folders it may be done from "
                          "(RMFREADY_IMPORT_ROOTS in the server's configuration); until then, upload the files.")
    real = os.path.realpath(location.fs)
    if not any(real == root or real.startswith(root.rstrip(os.sep) + os.sep) for root in roots):
        raise PathProblem(f"{location.shown} is not under a folder this server imports from ({', '.join(roots)}).")


def path_key(path: str) -> str:
    """What identifies a file between two imports: its full path, in the case the file system compares in."""
    return hashlib.sha256(os.path.normcase(path).encode("utf-8", "surrogatepass")).hexdigest()


def _join(root: str, relative: str) -> str:
    return os.path.join(root, *relative.split("/")) if relative else root


def _is_windows_itself(name: str, path: str) -> bool:
    """The folder Windows is installed in, and not one somebody keeps the checklists of Windows hosts in."""
    return name.lower() == "windows" and any(os.path.isdir(os.path.join(path, part)) for part in ("System32", "system32"))


def walk(root: str, recursive: bool = True, problems: list | None = None):
    """Yield (path, relative path with forward slashes, DirEntry) for every file under `root`, folder by folder in name
    order. A folder that cannot be listed is noted in `problems` and passed over; links to folders are not followed."""
    own = os.path.normcase(os.path.abspath(str(settings.DATA_DIR)))
    # A link to a file is not followed: a link under a folder the server may import from could otherwise lead to a file
    # anywhere.
    follow_links = False
    stack = [("", root)]
    while stack:
        relative, folder = stack.pop()
        try:
            with os.scandir(folder) as listing:
                entries = sorted(listing, key=lambda e: e.name.lower())
        except OSError as exc:
            if problems is not None:
                problems.append(f"{relative or '.'}: {exc.strerror or exc}")
            continue
        later = []
        for entry in entries:
            name = entry.name
            inner = f"{relative}/{name}" if relative else name
            try:
                if entry.is_dir(follow_symlinks=False):
                    if (recursive and name.lower() not in SKIP_DIRS and not name.startswith((".", "$")) and not _is_windows_itself(name, entry.path)
                            and os.path.normcase(os.path.abspath(entry.path)) != own):
                        later.append((inner, entry.path))
                elif entry.is_file(follow_symlinks=follow_links):
                    yield entry.path, inner, entry
            except OSError as exc:
                if problems is not None:
                    problems.append(f"{inner}: {exc.strerror or exc}")
        stack.extend(reversed(later))


def _note(job: Job, phase: str, found: int, total: int | None = None) -> None:
    fields = {"phase": phase, "found": found}
    if total is not None:
        fields["total"] = total
    Job.objects.filter(pk=job.pk).update(**fields)
    job.phase, job.found = phase, found


def _fail_row(job: Job, name: str, origin: str, size: int, message: str) -> None:
    ImportFile.objects.create(job=job, name=name[:255] or "file", origin=origin, size=size, status=ImportFile.Status.FAILED, message=message)


def collect(job: Job) -> dict:
    """Bring the evidence files of the job's folder into the job. Returns what the folder held, for the job's summary.

    Raises `pipeline.ImportProblem` when the place cannot be opened at all.
    """
    from core import paths

    from . import pipeline

    options = job.options or {}
    try:
        location = paths.normalize(job.source_path)
        permitted(location)
        what = paths.check(location)
    except paths.PathProblem as exc:
        raise pipeline.ImportProblem(str(exc)) from exc

    system = job.system
    recursive = bool(options.get("recursive", True))
    scheduled = bool(options.get("scheduled"))
    loose_only = bool(options.get("loose_only"))        # the files that lie in a program folder itself (ingest/program.py)
    prior = {} if options.get("reimport") else {row.path_key: row for row in SeenFile.objects.filter(system=system).exclude(outcome="")}
    undone = set(Action.objects.filter(state=Action.State.UNDONE).values_list("pk", flat=True)) if prior else set()
    limit = settings.MAX_UPLOAD_MB * 1024 * 1024
    stats: Counter = Counter()
    other: Counter = Counter()      # what the folder holds besides evidence, by extension
    problems: list[str] = []
    marks: list[SeenFile] = []
    queued = 0
    last_note = time.monotonic()
    now = timezone.now()
    _note(job, "scanning", 0)

    if what == "file":
        root = os.path.dirname(location.shown)
        entries = [(location.fs, os.path.basename(location.shown), None)]
    else:
        root = location.shown
        entries = walk(location.fs, recursive, problems)

    for fs_path, relative, entry in entries:
        stats["walked"] += 1
        if stats["walked"] > MAX_WALKED:
            raise pipeline.ImportProblem(f"{location.shown} holds more than {MAX_WALKED:,} files. Choose the folder the evidence is in, not the whole drive.")
        name = relative.rsplit("/", 1)[-1]
        lower = name.lower()
        if lower in SKIP_FILES or lower.startswith((".", "~$")):
            continue
        extension = os.path.splitext(lower)[1]
        if loose_only and extension in pipeline.ARCHIVE_EXTENSIONS:
            continue                    # an archive there is an ATO's own, offered on a line of its own: not one of the loose files
        if extension not in pipeline.IMPORTABLE_EXTENSIONS:
            other[extension or "(no extension)"] += 1
            continue
        try:
            info = entry.stat() if entry is not None else os.stat(fs_path)
        except OSError as exc:
            problems.append(f"{relative}: {exc.strerror or exc}")
            continue
        if info.st_size == 0:
            continue
        stats["evidence_named"] += 1
        shown = _join(root, relative)
        key = path_key(shown)
        before = prior.get(key)
        if (before is not None and before.size == info.st_size and before.mtime_ns == info.st_mtime_ns
                and (before.action_id is None or before.action_id not in undone)):
            settled = before.outcome in (SeenFile.Outcome.DONE, SeenFile.Outcome.SKIPPED)
            # What was not recognised, or failed, is looked at again by a newer version; a failure also whenever a
            # person asks (a scheduled run does not repeat it every hour).
            if settled or (before.version == settings.VERSION and (before.outcome == SeenFile.Outcome.IGNORED or scheduled)):
                stats["unchanged"] += 1
                if before.outcome == SeenFile.Outcome.FAILED:
                    stats["failed_before"] += 1
                continue
        mark = SeenFile(system=system, path_key=key, path=shown, size=info.st_size, mtime_ns=info.st_mtime_ns, outcome="",
                        version=settings.VERSION, seen_at=now)
        if info.st_size > limit:
            _fail_row(job, name, relative, info.st_size, f"Larger than the {settings.MAX_UPLOAD_MB:,} MB limit for one file.")
            mark.outcome = SeenFile.Outcome.FAILED
            marks.append(mark)
            continue
        try:
            with open(fs_path, "rb") as fh:
                head = fh.read(pipeline.SNIFF_BYTES)
                if pipeline.sniff(head, name) is None:
                    stats["not_evidence"] += 1
                    other[extension] += 1
                    mark.outcome = SeenFile.Outcome.IGNORED
                    marks.append(mark)
                    continue
                if queued >= MAX_QUEUED:
                    stats["over_limit"] += 1
                    continue
                fh.seek(0)
                row = pipeline.store(job, fh, name, origin=relative, modified=info.st_mtime)
        except OSError as exc:
            _fail_row(job, name, relative, info.st_size, f"Could not be read: {exc.strerror or exc}.")
            mark.outcome = SeenFile.Outcome.FAILED
            marks.append(mark)
            continue
        mark.sha256 = row.sha256
        marks.append(mark)
        queued += 1
        if time.monotonic() - last_note >= NOTE_EVERY:
            last_note = time.monotonic()
            _note(job, "copying", stats["walked"], queued)

    if marks:
        SeenFile.objects.bulk_create(marks, batch_size=500, update_conflicts=True, unique_fields=["system", "path_key"],
                                     update_fields=["path", "size", "mtime_ns", "sha256", "outcome", "kind", "action_id", "version", "seen_at"])
    _note(job, "importing", stats["walked"], queued)
    if problems:
        log.info("import job %s: %d place(s) under %s could not be read", job.pk, len(problems), location.shown)
    return {
        "path": location.shown, "kind": what, "recursive": recursive, "walked": stats["walked"], "evidence_named": stats["evidence_named"],
        "queued": queued, "unchanged": stats["unchanged"], "failed_before": stats["failed_before"], "not_evidence": stats["not_evidence"],
        "over_limit": stats["over_limit"], "other": dict(other.most_common(12)), "other_count": sum(other.values()),
        "unreadable": problems[:20], "unreadable_count": len(problems),
    }


def remember(job: Job) -> int:
    """Note what became of every file the job took from its folder, so that the next import leaves alone what is settled."""
    if not job.source_path or job.system_id is None:
        return 0
    scan = (job.summary or {}).get("scan") or {}
    root = scan.get("path") or job.source_path
    if scan.get("kind") == "file":
        root = os.path.dirname(root)
    outcome_for = {ImportFile.Status.DONE: SeenFile.Outcome.DONE, ImportFile.Status.SKIPPED: SeenFile.Outcome.SKIPPED,
                   ImportFile.Status.FAILED: SeenFile.Outcome.FAILED}
    results = {}
    for row in job.files.filter(archive="").exclude(origin=""):
        outcome = outcome_for.get(row.status)
        if outcome is None:
            continue
        if row.status == ImportFile.Status.SKIPPED and (row.message or "").startswith("Not evidence"):
            outcome = SeenFile.Outcome.IGNORED
        results[path_key(_join(root, row.origin))] = (outcome, row.kind, row.sha256)
    if not results:
        return 0
    keys, changed = list(results), 0
    for start in range(0, len(keys), 5000):     # in parts: SQLite takes a limited number of values in one statement
        marks = list(SeenFile.objects.filter(system_id=job.system_id, path_key__in=keys[start:start + 5000]))
        for mark in marks:
            mark.outcome, mark.kind, sha = results[mark.path_key]
            mark.sha256 = sha or mark.sha256
            mark.action_id = job.action_id
        SeenFile.objects.bulk_update(marks, ["outcome", "kind", "sha256", "action_id"], batch_size=500)
        changed += len(marks)
    return changed


def forget(system, path: str = "") -> int:
    """Read everything again next time: drop what is noted for an ATO (or for one folder of it)."""
    marks = SeenFile.objects.filter(system=system)
    if path:
        prefix = os.path.normcase(path.rstrip("\\/"))
        keys = [mark.pk for mark in marks.only("pk", "path") if os.path.normcase(mark.path).startswith(prefix)]
        for start in range(0, len(keys), 5000):
            SeenFile.objects.filter(pk__in=keys[start:start + 5000]).delete()
        return len(keys)
    count = marks.count()
    marks.delete()
    return count
