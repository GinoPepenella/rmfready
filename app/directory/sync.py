"""Keeping what the directory said, and reading it again when it is due (directory/ldapread.py reads it)."""
from __future__ import annotations

import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import Connection, DirAccount, DirGroup, Gpo

log = logging.getLogger("rmfready.directory")


def keep(connection: Connection, data: dict, now=None) -> dict:
    """Replace what is kept of the directory with this reading. Returns the counts."""
    now = now or timezone.now()
    users, groups, gpos = data.get("users") or [], data.get("groups") or [], data.get("gpos") or []
    with transaction.atomic():
        DirAccount.objects.filter(connection=connection).delete()
        DirGroup.objects.filter(connection=connection).delete()
        Gpo.objects.filter(connection=connection).delete()
        DirAccount.objects.bulk_create([DirAccount(connection=connection, **{key: user.get(key) for key in (
            "dn", "sam", "upn", "display", "sid", "enabled", "never_expires", "smartcard", "no_password", "locked", "last_logon", "password_set", "expires",
            "created", "description", "groups", "direct", "privileged")}) for user in users], batch_size=500)
        DirGroup.objects.bulk_create([DirGroup(connection=connection, **{key: group.get(key) for key in (
            "dn", "name", "sid", "kind", "description", "members", "privileged")}) for group in groups], batch_size=500)
        Gpo.objects.bulk_create([Gpo(connection=connection, **{key: gpo.get(key) for key in (
            "guid", "name", "dn", "flags", "version", "changed", "created", "wmi_filter", "path", "links")}) for gpo in gpos], batch_size=500)
        counts = {"users": len(users), "groups": len(groups), "gpos": len(gpos)}
        connection.info = {**counts, "domain": data.get("domain") or connection.domain, "notes": list(data.get("notes") or [])[:20]}
        connection.synced_at = connection.checked_at = now
        connection.status, connection.message = "ok", ""
        if connection.every_hours:
            connection.next_run_at = now + timedelta(hours=connection.every_hours)
        connection.save()
    return counts


def run(connection: Connection, by: str = "", request=None, conn=None) -> dict:
    """Read the directory now and keep what it said. Returns {"ok", "message", counts...}. A stand-in is never read."""
    from core.audit import audit
    from core import secrets

    from . import ldapread

    if connection.stand_in:
        return {"ok": False, "message": f"{connection.name} is a stand-in: what it holds was loaded, and nothing answers at its address."}
    now = timezone.now()
    try:
        missing = [] if conn is not None else ldapread.problems(connection)
        if missing:
            raise ldapread.DirectoryError(" ".join(missing))
        data = ldapread.read(connection, secrets.reveal(connection.secret) if connection.secret else "", conn=conn)
        counts = keep(connection, data, now)
        audit(request, "directory.read", connection.name, by=by, **counts)
        return {"ok": True, "message": "", **counts}
    except (ldapread.DirectoryError, secrets.SecretError) as exc:
        connection.status, connection.message, connection.checked_at = "failed", str(exc)[:1000], now
        if connection.every_hours:
            connection.next_run_at = now + timedelta(hours=connection.every_hours)
        connection.save(update_fields=["status", "message", "checked_at", "next_run_at"])
        audit(request, "directory.read_failed", connection.name, by=by, error=str(exc)[:300])
        return {"ok": False, "message": str(exc)}


def tick() -> int:
    """Read every connection that is due. Returns how many were read."""
    now = timezone.now()
    done = 0
    for connection in Connection.objects.filter(enabled=True, stand_in=False, every_hours__gt=0):
        if connection.next_run_at and connection.next_run_at > now:
            continue
        if connection.next_run_at is None and connection.synced_at and connection.synced_at + timedelta(hours=connection.every_hours) > now:
            continue
        try:
            run(connection, by="schedule")
            done += 1
        except Exception:  # a reading never stops the loop that asked for it
            log.exception("reading the directory %s failed", connection.name)
    return done


def current(system=None) -> Connection | None:
    """The connection the pages read from: (5.7) the one a scan of this program read through a host, where there is
    one; else the first enabled one."""
    enabled = list(Connection.objects.filter(enabled=True).order_by("pk"))
    if system is not None and len(enabled) > 1:
        own = [c for c in enabled if system.pk in ((c.info or {}).get("programs") or [])]
        if own:
            return own[0]
    return enabled[0] if enabled else None
