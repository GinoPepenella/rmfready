"""Hosts and the names of their containers, put together for the pages, the search and the reports."""
from __future__ import annotations

from .models import NessusSighting, Reading


def hosts(system) -> list[dict]:
    """Every host of a program that has a container engine: read by a host scan, or only seen by Nessus."""
    rows = [{"name": reading.facts.shown_name, "address": reading.facts.address, "asset": reading.facts.asset, "reading": reading,
             "engines": reading.engines, "containers": reading.containers, "unread": reading.unread}
            for reading in Reading.objects.filter(system=system).select_related("facts", "facts__asset")]
    read = {row["asset"].pk for row in rows if row["asset"]}
    seen: dict[int, dict] = {}
    for sighting in NessusSighting.objects.filter(system=system).exclude(asset_id__in=read).select_related("asset"):
        row = seen.setdefault(sighting.asset_id, {"name": sighting.asset.hostname, "address": sighting.asset.ip_address or "", "asset": sighting.asset, "reading": None,
                                                  "engines": [], "containers": [], "unread": ["Seen by Nessus. Its containers have not been read: scan the host."]})
        if sighting.engine not in [engine["engine"] for engine in row["engines"]]:
            row["engines"].append({"engine": sighting.engine, "version": ""})
    return sorted([*rows, *seen.values()], key=lambda row: row["name"].lower())


def of_asset(asset) -> dict | None:
    """What is known of the containers of one system, or None."""
    reading = Reading.objects.filter(facts__asset=asset).order_by("-read_at").first()
    sightings = list(NessusSighting.objects.filter(asset=asset))
    return {"reading": reading, "sightings": sightings} if reading or sightings else None
