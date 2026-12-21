"""What the page of a system and the result of a scan show of containers."""
from __future__ import annotations

from django import template

from containers import inventory

register = template.Library()


@register.filter
def engine_line(engines) -> str:
    """"Docker 26.1.3 · Podman 4.9.4"."""
    return " · ".join(f"{item.get('engine', '').title()} {item.get('version', '')}".strip() for item in engines or [])


@register.inclusion_tag("containers/asset_section.html")
def container_section(asset):
    return {"found": inventory.of_asset(asset), "asset": asset}


@register.inclusion_tag("containers/scan_note.html")
def container_scan_note(pull, hosts):
    """One line on the result of a scan: how many containers were read, on how many hosts."""
    from containers.models import Reading

    linux = [host.facts_id for host in hosts if host.kind == "linux" and host.facts_id]
    if not pull.finished or not linux or not (pull.scope and pull.scope.security):
        return {"show": False}
    readings = [r for r in Reading.objects.filter(facts_id__in=linux, read_at__gte=pull.started_at or pull.created_at)
                if not pull.finished_at or r.read_at <= pull.finished_at]
    return {"show": True, "hosts": len(readings), "containers": sum(len(r.containers) for r in readings), "unread": sum(1 for r in readings if r.unread)}
