"""(5.7) A machine's own page: where it takes its updates from, and whether it reaches them ({% update_source asset %})."""
from __future__ import annotations

from django import template
from django.utils import timezone

register = template.Library()


@register.inclusion_tag("foreman/_update_source.html")
def update_source(asset) -> dict:
    from collect import security
    from collect.models import HostFacts

    from ..models import Host, Server

    record = HostFacts.objects.filter(asset=asset).exclude(security={}).order_by("-security_at", "-pk").first()
    raw = (record.security or {}) if record is not None else {}
    out: dict = {"asset": asset, "record": record, "shown": False}
    if record is not None and record.platform == "linux":
        found = security.update_source(raw)
        if found["read"]:
            out.update(shown=True, linux=found)
    elif record is not None and record.platform == "windows":
        values = raw.get("values") or {}
        server = (values.get("wsus.WUServer") or "").strip()
        reach = raw.get("wsus_reach") if isinstance(raw.get("wsus_reach"), dict) else None
        results = raw.get("wu_results") if isinstance(raw.get("wu_results"), dict) else \
            {"search": values.get("wuresults.detect.LastSuccessTime", ""), "install": values.get("wuresults.install.LastSuccessTime", "")}
        out.update(shown=True, windows={"server": server, "used": (values.get("wsusau.UseWUServer") or "") == "1", "group": values.get("wsus.TargetGroup", ""),
                                        "reach": reach, "search": (results.get("search") or "")[:16].replace("T", " "),
                                        "install": (results.get("install") or "")[:16].replace("T", " ")})
    host = Host.objects.filter(asset=asset, gone=False, server__enabled=True).select_related("server").order_by("-seen_at").first()
    if host is not None:
        out.update(shown=True, host=host, age=host.checkin_age(timezone.now()), stale=(host.checkin_age(timezone.now()) or 0) > (host.server.checkin_days or 7))
    elif out.get("linux") is not None:
        servers = list(Server.objects.filter(enabled=True))
        out["servers"] = servers
        out["read"] = max((server.synced_at for server in servers if server.synced_at), default=None)
    if out["shown"]:
        answer = next((a for a in security.answers(record) if a.key == "repos"), None) if record is not None else None
        out["answer"] = answer
    return out
