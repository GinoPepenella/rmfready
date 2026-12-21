"""What is kept, and for how long.

Everything the application stores that grows with use has a keep-period of its own here, set under
Administration → Storage and retention, so that the history worth keeping longest (the record of
changes and decisions) is not tied to what merely piles up (sign-ins, upload records, old scans).

Nothing is removed until an administrator sets a period: as shipped, every kind is kept exactly as
long as it was before this page existed. A period of 0 means "keep". The policy is applied by the
worker once a day and at once with *Clean up now*; either way what was removed is written to the
audit log. Removal is final: it is not part of the undo history.

What lives outside the application's reach (the containers' logs, copies of the database volume) is
kept by the host that runs the containers.
"""
from __future__ import annotations

import logging
import shutil
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.db import connection
from django.db.models import Min, Q
from django.utils import timezone

from .models import Action, AuditEvent, Setting

log = logging.getLogger(__name__)

SETTING_KEY = "retention"
LAST_RUN_KEY = "retention_last_run"
BATCH = 2000
DAYS, ENTRIES, MEGABYTES = "days", "entries", "MB"

# Audit events by what they record. Everything that is neither a sign-in nor an export is a change or a decision.
SIGNIN_PREFIXES = ("auth.", "history.unlock", "ldap.tested")
EXPORT_PREFIXES = ("export.",)


@dataclass(frozen=True)
class Kind:
    key: str
    group: str
    label: str
    what: str
    unit: str = DAYS
    default: int = 0        # 0: keep (nothing of this kind is removed)
    floor: int = 0          # the shortest period that can be set (protects the records a program has to keep)
    required: bool = False  # a value is always in force (0 is not allowed)


def _kinds() -> list[Kind]:
    return [
        Kind("audit_change", "Audit log", "Changes and decisions",
             "Who changed what: uploads, capabilities, risk acceptances, ATOs, users, and every clean-up made here. "
             "The audit record AU-11 asks for: keep it at least a year, longer where your program says so.", floor=365),
        Kind("audit_signin", "Audit log", "Sign-ins",
             "Sign-ins, sign-outs, failed attempts, lockouts, and sessions that ran out.", floor=90),
        Kind("audit_export", "Audit log", "Exports",
             "Who downloaded which list or report.", floor=90),
        Kind("imports", "Uploads", "Upload records",
             "One entry per upload with the result of every file in it (the uploaded files themselves are removed as soon as they are "
             "imported). The evidence that was imported is not touched.", floor=30),
        Kind("history", "Undo history", "Entries that can no longer be undone",
             "Entries of the undo history whose saved state has been cleared. The audit log keeps the record of each change either way.", floor=30),
        Kind("undo_keep", "Undo history", "Changes that can still be undone",
             "How many of the newest changes keep the saved state that Undo puts back. This is what uses the most disk.",
             unit=ENTRIES, default=25, floor=1, required=True),
        Kind("undo_max_mb", "Undo history", "Disk for saved states",
             "The saved states together never use more than this; the oldest are cleared first.",
             unit=MEGABYTES, default=4096, floor=50, required=True),
        Kind("snapshots", "Posture history", "Daily posture snapshots",
             "One line per ATO per day: the score and the counts behind it. They are what the trend charts are drawn from, and what the "
             "ISSM review compares months, quarters and years by: five years unless you say otherwise.", default=1830, floor=90),
        Kind("fixed_findings", "Scan history", "Fixed scan findings",
             "Vulnerabilities a later scan no longer reported, counted from the day they were fixed. Open findings are never removed.", floor=30),
        Kind("scans", "Scan history", "Superseded scan records",
             "The record of a scan (file, date, host list) once a newer scan covers every host it had. The findings stay.", floor=30),
        Kind("checklist_files", "Checklists", "Uploaded files of replaced checklists",
             "The file of every checklist is kept so that the checklist can be exported whole (STIG posture, Checklists). Once a newer "
             "checklist has replaced the one it was for, the file is only needed to undo that upload. Files of the checklists on file are "
             "never removed.", floor=7),
    ]


KINDS: list[Kind] = _kinds()
KIND = {kind.key: kind for kind in KINDS}


class RetentionError(ValueError):
    """A policy value that cannot be used, with a reason a person can act on."""


# --------------------------------------------------------------------------- #
# The policy
# --------------------------------------------------------------------------- #
def defaults() -> dict[str, int]:
    """The periods as shipped. The limits of the undo history start from the configuration (RMFREADY_UNDO_KEEP,
    RMFREADY_UNDO_MAX_MB)."""
    out = {kind.key: kind.default for kind in KINDS}
    out["undo_keep"] = max(1, int(getattr(settings, "UNDO_KEEP", out["undo_keep"])))
    out["undo_max_mb"] = max(50, int(getattr(settings, "UNDO_MAX_MB", out["undo_max_mb"])))
    return out


def get_policy() -> dict[str, int]:
    """The periods in force: what was saved, over the shipped defaults."""
    out = defaults()
    try:
        stored = Setting.get(SETTING_KEY, {}) or {}
    except Exception:  # the database is not there yet (first start, a management command before migrate)
        stored = {}
    for key, value in stored.items():
        if key in KIND and isinstance(value, int) and not isinstance(value, bool):
            out[key] = value
    return out


def value(key: str) -> int:
    return get_policy()[key]


def clean(values: dict) -> tuple[dict[str, int], dict[str, str]]:
    """Read a policy from a form: ({key: value}, {key: what is wrong with it})."""
    out, errors = get_policy(), {}
    for kind in KINDS:
        if kind.key not in values:
            continue
        raw = str(values.get(kind.key) or "").strip()
        if raw == "":
            raw = "0"
        try:
            number = int(raw)
        except ValueError:
            errors[kind.key] = "Enter a whole number."
            continue
        if number < 0 or number > 36500:
            errors[kind.key] = "Enter a number between 0 and 36500."
        elif number == 0 and kind.required:
            errors[kind.key] = f"This one always needs a value: at least {kind.floor}."
        elif number and number < kind.floor:
            errors[kind.key] = f"The shortest that can be set is {kind.floor} {kind.unit}" + ("" if kind.required else " (0 keeps everything)") + "."
        else:
            out[kind.key] = number
    return out, errors


def save_policy(values: dict[str, int]) -> list[str]:
    """Store the policy. Returns the keys that changed."""
    current = get_policy()
    cleaned = {kind.key: int(values.get(kind.key, current[kind.key])) for kind in KINDS}
    changed = [key for key in cleaned if cleaned[key] != current[key]]
    shipped = defaults()
    Setting.put(SETTING_KEY, {key: number for key, number in cleaned.items() if number != shipped[key]})
    return changed


def undo_limits() -> tuple[int, int]:
    """(how many entries keep their saved state, bytes they may use together): what core/undo.py prunes to."""
    policy = get_policy()
    return max(1, policy["undo_keep"]), max(50, policy["undo_max_mb"]) * 1024 * 1024


# --------------------------------------------------------------------------- #
# What each kind is, as rows
# --------------------------------------------------------------------------- #
def _prefix_q(prefixes) -> Q:
    q = Q()
    for prefix in prefixes:
        q |= Q(action__startswith=prefix)
    return q


def _audit(kind: str):
    signin, export = _prefix_q(SIGNIN_PREFIXES), _prefix_q(EXPORT_PREFIXES)
    events = AuditEvent.objects.all()
    if kind == "audit_signin":
        return events.filter(signin)
    if kind == "audit_export":
        return events.filter(export)
    return events.exclude(signin).exclude(export)


def _rows(key: str):
    """(queryset of everything of this kind, the field its age is counted from), or None for a kind that is not rows."""
    from ingest.models import Job
    from posture.models import Snapshot
    from vulns.models import Scan, VulnFinding

    if key.startswith("audit_"):
        return _audit(key), "ts"
    if key == "imports":
        return Job.objects.filter(status__in=[Job.Status.DONE, Job.Status.FAILED]), "created_at"
    if key == "history":
        return Action.objects.filter(snapshot="", redo_snapshot=""), "ts"
    if key == "snapshots":
        return Snapshot.objects.all(), "day"
    if key == "fixed_findings":
        return VulnFinding.objects.filter(state=VulnFinding.State.FIXED), "fixed_at"
    if key == "scans":
        return Scan.objects.exclude(hosts__is_latest=True), "imported_at"
    if key == "checklist_files":
        from stigs.export import unused_sources

        return unused_sources(), "stored_at"
    return None


def _stale(key: str, days: int, now=None):
    """What a period of `days` would remove of a kind right now (a queryset), or None when it removes nothing."""
    found = _rows(key)
    if found is None or not days:
        return None
    rows, field = found
    now = now or timezone.now()
    cutoff = now - timedelta(days=days)
    if key == "snapshots":
        return rows.filter(day__lt=timezone.localdate(now) - timedelta(days=days))
    if key == "fixed_findings":
        # counted from the day it was fixed; where that day was not recorded, from the last scan that reported it
        return rows.filter(Q(fixed_at__lt=cutoff) | Q(fixed_at__isnull=True, last_seen__lt=cutoff))
    return rows.filter(**{f"{field}__lt": cutoff})


def _delete(rows) -> int:
    """Delete in batches, so that a large clean-up never holds one long lock."""
    removed = 0
    while True:
        ids = list(rows.order_by("pk").values_list("pk", flat=True)[:BATCH])
        if not ids:
            return removed
        rows.model._base_manager.filter(pk__in=ids).delete()
        removed += len(ids)


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def _dir_size(path: Path) -> int:
    total = 0
    try:
        for item in path.rglob("*"):
            try:
                if item.is_file() and not item.is_symlink():
                    total += item.stat().st_size
            except OSError:
                continue
    except OSError:
        return 0
    return total


def database_size() -> int | None:
    try:
        if connection.vendor == "postgresql":
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_database_size(current_database())")
                return int(cursor.fetchone()[0])
        name = connection.settings_dict.get("NAME")
        return sum(p.stat().st_size for p in (Path(str(name)), Path(str(name) + "-wal")) if p.is_file())
    except Exception:
        return None


def storage() -> dict:
    """Where the disk goes, as far as the web service can see it."""
    data = Path(settings.DATA_DIR)
    out = {"database": database_size(), "undo": _dir_size(Path(settings.UNDO_DIR)), "uploads": _dir_size(Path(settings.UPLOAD_DIR)),
           "evidence": _dir_size(Path(settings.EVIDENCE_DIR)), "tmp": _dir_size(data / "tmp"), "volume": None}
    try:
        usage = shutil.disk_usage(data)
        out["volume"] = {"total": usage.total, "used": usage.used, "free": usage.free, "pct": round(100.0 * usage.used / usage.total, 1)}
    except OSError:
        pass
    return out


def report(policy: dict[str, int] | None = None, now=None) -> list[dict]:
    """One line per kind: what is on file, since when, and what the policy would remove right now."""
    policy = policy or get_policy()
    out = []
    for kind in KINDS:
        line = {"kind": kind, "value": policy[kind.key], "count": None, "oldest": None, "stale": 0, "note": ""}
        found = _rows(kind.key)
        if found is not None:
            rows, field = found
            line["count"] = rows.count()
            line["oldest"] = rows.aggregate(oldest=Min(field))["oldest"] if line["count"] else None
            stale = _stale(kind.key, policy[kind.key], now)
            line["stale"] = stale.count() if stale is not None else 0
        elif kind.key == "undo_keep":
            kept = Action.objects.exclude(snapshot="")
            line["count"] = kept.count()
            line["oldest"] = kept.aggregate(oldest=Min("ts"))["oldest"]
            line["stale"] = max(0, line["count"] - policy["undo_keep"])
        elif kind.key == "undo_max_mb":
            used = sum(Action.objects.exclude(snapshot="").values_list("snapshot_bytes", flat=True))
            line["note"] = f"{used / 1048576:,.1f} MB in use"
        out.append(line)
    return out


def last_runs(limit: int = 5) -> list[AuditEvent]:
    return list(AuditEvent.objects.filter(action="retention.cleaned")[:limit])


# --------------------------------------------------------------------------- #
# Applying
# --------------------------------------------------------------------------- #
def apply(*, username: str = "", request=None, now=None) -> dict:
    """Remove what the policy no longer keeps, and what is never worth keeping (expired sessions, uploads that were never
    started). Returns what was removed, per kind; writes it to the audit log when anything was."""
    from ingest import pipeline
    from ingest.models import Job

    from . import undo
    from .audit import audit

    now = now or timezone.now()
    policy = get_policy()
    removed: dict[str, int] = {}

    # jobs first: their uploaded files go with them
    stale_jobs = _stale("imports", policy["imports"], now)
    if stale_jobs is not None:
        count = 0
        for job in stale_jobs.order_by("pk").iterator(chunk_size=500):
            pipeline.cleanup(job)
            job.delete()
            count += 1
        removed["imports"] = count
    for key in ("audit_change", "audit_signin", "audit_export", "history", "snapshots", "fixed_findings", "scans", "checklist_files"):
        stale = _stale(key, policy[key], now)
        if stale is not None:
            removed[key] = _delete(stale)

    before = Action.objects.exclude(snapshot="").count()
    undo.prune()
    removed["undo_keep"] = before - Action.objects.exclude(snapshot="").count()

    # never worth keeping
    for job in Job.objects.filter(status=Job.Status.STAGING, created_at__lt=now - timedelta(hours=24)):
        pipeline.cleanup(job)
        job.delete()
        removed["uploads_never_started"] = removed.get("uploads_never_started", 0) + 1
    removed["sessions"] = _clear_sessions()
    removed["temporary_files"] = _clear_tmp(now)

    removed = {key: count for key, count in removed.items() if count}
    Setting.put(LAST_RUN_KEY, {"at": now.isoformat(timespec="seconds"), "day": timezone.localdate(now).isoformat(),
                               "by": username or "worker", "removed": removed})
    if removed:
        if removed.get("fixed_findings") or removed.get("snapshots") or removed.get("scans"):
            from .models import DataVersion

            DataVersion.bump()
        audit(request, "retention.cleaned", "storage", username=username or "worker", **removed)
    return removed


def _clear_sessions() -> int:
    """Sessions past their expiry: of no use to anyone. Returns how many went (0 where the session store cannot say)."""
    from importlib import import_module

    try:
        engine = import_module(settings.SESSION_ENGINE)
        if settings.SESSION_ENGINE.endswith(".db") or settings.SESSION_ENGINE.endswith(".cached_db"):
            from django.contrib.sessions.models import Session

            expired = Session.objects.filter(expire_date__lt=timezone.now())
            count = expired.count()
            expired.delete()
            return count
        if settings.SESSION_ENGINE.endswith(".file"):
            folder = Path(getattr(settings, "SESSION_FILE_PATH", "") or "")
            before = sum(1 for _ in folder.glob(settings.SESSION_COOKIE_NAME + "*")) if folder.is_dir() else 0
            engine.SessionStore.clear_expired()
            return max(0, before - (sum(1 for _ in folder.glob(settings.SESSION_COOKIE_NAME + "*")) if folder.is_dir() else 0))
        engine.SessionStore.clear_expired()
    except Exception:
        log.exception("could not clear expired sessions")
    return 0


def _clear_tmp(now) -> int:
    """Files left in the upload scratch folder by a request that was cut off: gone after two days."""
    folder = Path(settings.DATA_DIR) / "tmp"
    cutoff = time.time() - 2 * 86400
    removed = 0
    try:
        for item in folder.iterdir():
            try:
                if item.is_file() and not item.is_symlink() and item.stat().st_mtime < cutoff:
                    item.unlink()
                    removed += 1
            except OSError:
                continue
    except OSError:
        pass
    return removed


def run_daily(now=None) -> dict | None:
    """Apply the policy once a day (called by the worker's housekeeping). Returns what was removed, or None when today's run is done."""
    now = now or timezone.now()
    today = timezone.localdate(now).isoformat()
    last = Setting.get(LAST_RUN_KEY, {}) or {}
    if last.get("day") == today:
        return None
    return apply(now=now)


def last_run() -> dict:
    return Setting.get(LAST_RUN_KEY, {}) or {}
