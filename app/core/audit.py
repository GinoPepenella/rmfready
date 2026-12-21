"""Application audit trail: one call writes the database row and the log line."""
from __future__ import annotations

import json
import logging

from .models import AuditEvent

log = logging.getLogger("rmfready.audit")


def client_ip(request) -> str:
    if request is None:
        return ""
    from django.conf import settings

    if getattr(settings, "TLS_MODE", "") == "proxy":
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if forwarded:
            # the proxy adds the address it was reached from at the end; what comes before it, the browser can write
            return forwarded.split(",")[-1].strip()[:64]
    return (request.META.get("REMOTE_ADDR") or "")[:64]


def audit(request, action: str, target: str = "", *, username: str | None = None, **detail) -> None:
    """Record a security-relevant event.

    `request` may be None for worker / CLI activity. Never pass secrets in
    `detail`; it is stored verbatim.
    """
    user = getattr(request, "user", None) if request is not None else None
    if user is not None and not getattr(user, "is_authenticated", False):
        user = None
    name = username if username is not None else (user.get_username() if user else "")
    ip = client_ip(request)
    try:
        AuditEvent.objects.create(
            user=user, username=(name or "")[:150], ip=ip, action=action[:60], target=str(target)[:255], detail=detail
        )
    except Exception:  # never let auditing break the request
        logging.getLogger(__name__).exception("failed to persist audit event %s", action)
    log.info(
        json.dumps(
            {"action": action, "user": name or "-", "ip": ip or "-", "target": str(target), **detail},
            default=str,
            sort_keys=True,
        )
    )
