"""What a Nessus scan says of container engines on a host.

Nessus reports that an engine is installed or running with informational plugins, which the import otherwise leaves
out (vulns/parsers.py keeps findings of severity Low and above). The parsers hand those plugins here as they read a
host, and the import keeps them as `NessusSighting` rows of the host's asset.

The plugin numbers below were each read on Tenable's own plugin page (www.tenable.com/plugins/nessus/<number>) on
8 December 2026. Nessus also says more of containers than these (a plugin added later, a name in another wording):
an informational plugin whose name says an engine is installed or detected is taken too, by its name.
"""
from __future__ import annotations

import re

# plugin number -> (the engine it says is there, Tenable's name for the plugin)
PLUGINS = {
    93561: ("docker", "Docker Service Detection"),
    159488: ("docker", "Docker Installed (Linux)"),
    117359: ("docker", "Docker for Windows Installed"),
    111529: ("docker", "Docker Container Number of Changed Files"),
    106050: ("docker", "Docker Container File Change Detection"),
    124029: ("docker", "Docker Remote API Detection"),        # severity Critical: also kept as an ordinary finding
    233359: ("podman", "Podman Installed (Linux)"),
}
_BY_NAME = re.compile(r"(?i)\b(docker|podman|containerd|cri-o)\b.*\b(installed|detection|detected|detect)\b")
# A finding of the host about the engine itself, by the plugin's name.
OUTPUT_LIMIT = 4000


def engine_of(plugin_id: int, name: str, severity: int) -> str:
    """The engine a plugin says is on the host, or '' when it says nothing of one."""
    if plugin_id in PLUGINS:
        return PLUGINS[plugin_id][0]
    if severity == 0:
        found = _BY_NAME.search(name or "")
        if found:
            return found.group(1).lower()
    return ""


def sighting(plugin_id: int, name: str, severity: int, output: str) -> dict | None:
    engine = engine_of(plugin_id, name, severity)
    if not engine:
        return None
    output = output or ""
    return {"plugin_id": plugin_id, "name": (name or "")[:400], "engine": engine,
            "output": output if len(output) <= OUTPUT_LIMIT else output[:OUTPUT_LIMIT] + "\n… [truncated]"}


def record(system, asset, sightings: list[dict], when, *, whole: bool) -> int:
    """Keep what the newest scan of `asset` said of container engines. `whole`: the scan is the scan itself and
    logged in to the host, so an engine it no longer reports is gone; an export (a CSV) or a scan without credentials
    only adds."""
    from .models import NessusSighting

    keep = {}
    for item in sightings or []:
        keep[item["plugin_id"]] = item
    if whole:
        NessusSighting.objects.filter(asset=asset).exclude(plugin_id__in=list(keep)).delete()
    for plugin_id, item in keep.items():
        NessusSighting.objects.update_or_create(asset=asset, plugin_id=plugin_id, defaults={
            "system": system, "plugin_name": item["name"], "engine": item["engine"][:12], "output": item["output"], "seen_at": when})
    return len(keep)


def unknown(asset, sightings: list[dict]) -> list[dict]:
    """Those of an older scan's sightings that no newer one has spoken of."""
    from .models import NessusSighting

    known = set(NessusSighting.objects.filter(asset=asset).values_list("plugin_id", flat=True))
    return [item for item in sightings if item["plugin_id"] not in known]
