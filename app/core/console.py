"""Administration › Settings › About: how each part of the set-up stands, and where the data is."""
from __future__ import annotations

import shutil
from pathlib import Path

from django.conf import settings
from django.db import connection
from django.shortcuts import render

from core.permissions import require_role

def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _folder_size(folder: Path) -> int:
    total = 0
    try:
        for entry in folder.rglob("*"):
            if entry.is_file():
                total += _size(entry)
    except OSError:
        pass
    return total


def data_facts() -> dict:
    """Where the data is and how much room it takes."""
    data_dir = Path(settings.DATA_DIR)
    sqlite = connection.vendor == "sqlite"
    database = Path(settings.DATABASES["default"]["NAME"]) if sqlite else None
    try:
        usage = shutil.disk_usage(data_dir)
        free, total = usage.free, usage.total
    except OSError:
        free = total = 0
    return {
        "folder": str(data_dir), "database": str(database) if database else "PostgreSQL", "database_size": _size(database) if database else 0,
        "undo_size": _folder_size(Path(settings.UNDO_DIR)),
        "free": free, "total": total, "sqlite": sqlite, "logs": str(getattr(settings, "LOG_DIR", data_dir / "logs")),
    }


# --------------------------------------------------------------------------- #
# The console
# --------------------------------------------------------------------------- #
@require_role("admin")
def console(request):
    from conmon.models import Connection, Feed
    from controls.models import AppliedCapability, Capability
    from core.models import Action, AuditEvent, Setting, System
    from ingest.models import Source
    from stigs import library

    feeds = Feed.objects.filter(enabled=True)
    try:
        stig_library = library.status()
    except Exception:  # noqa: BLE001 - a label is all this is
        stig_library = {}
    return render(request, "console/console.html", {
        "applied": AppliedCapability.objects.count(), "catalog": Capability.objects.count(),
        "connections": Connection.objects.count(), "connections_failing": Connection.objects.filter(status="failed", enabled=True).count(),
        "feeds": feeds.count(), "feeds_failing": feeds.filter(last_status="failed").count(), "sources": Source.objects.filter(enabled=True).count(),
        "data": data_facts(),
        "changes": Action.objects.count(),
        "systems": System.objects.count(), "audit_events": AuditEvent.objects.count(), "refdata": Setting.get("refdata", {}) or {},
        "stig_library": stig_library, "db_vendor": connection.vendor,
    })
