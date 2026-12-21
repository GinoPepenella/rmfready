"""Advanced search: containers by name, and by the host they are on (core/search/kinds.py, `register`)."""
from __future__ import annotations

from django.urls import reverse

from core.search import kinds
from core.search.kinds import Ctx, Found, Kind


class Containers(Kind):
    key, label, icon = "containers", "Containers", "boxes"
    columns = ["Host", "Engine"]
    fields = frozenset({"host"})
    about = "container name, and the host it is on"

    def find(self, ctx: Ctx) -> Found:
        from .models import Reading

        words = [word.lower() for word in ctx.query.words]
        wanted = [value.lower() for value in ctx.query.values("host")]
        found = []
        for reading in Reading.objects.filter(system_id__in=ctx.ids).select_related("facts", "facts__asset"):
            host = reading.facts.shown_name
            if not all(value in host.lower() for value in wanted):
                continue
            found += [(reading.system_id, container, host) for container in reading.containers
                      if all(word in f"{container['name']} {host} {container['engine']}".lower() for word in words)]
        found.sort(key=lambda row: (row[1]["name"].lower(), row[2]))

        def rows(start: int, stop: int) -> list:
            return [{"title": container["name"], "url": ctx.go(system_id, reverse("containers") + f"?q={container['name']}"), "sub": "", "badge": None,
                     "program": ctx.acronym(system_id), "cells": [host, container["engine"].title()]} for system_id, container, host in found[start:stop]]

        def csv():
            return ["Program", "Container", "Host", "Engine"], ([ctx.acronym(system_id), container["name"], host, container["engine"]] for system_id, container, host in found)

        summary = None
        if found and ctx.summarize:
            hosts = {(system_id, host) for system_id, _, host in found}
            summary = {"count": len(found), "program_ids": {row[0] for row in found},
                       "said": f"{len(found)} container{'s' if len(found) != 1 else ''} on {len(hosts)} host{'s' if len(hosts) != 1 else ''}"}
        return Found(count=len(found), rows=rows, csv=csv, summary=summary, note="")


def register() -> None:
    kinds.register(Containers(), after="hosts", aliases=("container", "docker", "podman"))
