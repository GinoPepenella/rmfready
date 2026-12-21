"""Systems → Containers: the names of the containers on each host. Read by every role; nothing here changes data."""
from __future__ import annotations

from django.shortcuts import render

from core.scope import require_system
from core.util import csv_response, stamp

from . import inventory


@require_system
def containers(request):
    system = request.scope.system
    q = " ".join(request.GET.get("q", "").split()).lower()[:120]
    rows = []
    for row in inventory.hosts(system):
        if q and q not in f"{row['name']} {row['address']}".lower():
            row["containers"] = [c for c in row["containers"] if q in c["name"].lower()]
            if not row["containers"]:
                continue
        rows.append(row)
    if request.GET.get("format") == "csv":
        lines = [[row["name"], row["address"], c["name"], c["engine"], c["owner"], row["reading"].read_at] for row in rows for c in row["containers"]]
        return csv_response(f"{system.acronym}-containers-{stamp()}.csv", ["Host", "Address", "Container", "Engine", "Owner", "Read on"], lines)
    return render(request, "containers/containers.html", {"rows": rows, "q": q, "total": sum(len(row["containers"]) for row in rows)})
