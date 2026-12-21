"""Scans → Ports: what is open on the program's hosts, held against its PPSM; the open ports host by host, with the port
scans that found them; and the PPSM itself, uploaded as the program keeps it."""
from __future__ import annotations

from django.contrib import messages
from django.db.models import Count
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from collect.models import Scope
from core.audit import audit
from core.permissions import require_role
from core.scope import require_system
from core.util import csv_response, stamp

from . import compare as comparing, netscan, ppsm as ppsm_files
from .models import Observation, PortScan, Ppsm

SHOWS = (("unregistered", "Unregistered"), ("stale", "Not seen"), ("registered", "Registered"))


def _scan_state(scan: PortScan | None) -> dict | None:
    if scan is None:
        return None
    return {"id": scan.pk, "status": scan.status, "label": scan.get_status_display(), "done": scan.done, "total": scan.total, "found": scan.found,
            "percent": scan.percent, "message": scan.message, "finished": scan.finished}


@require_system
@require_role("analyst")
def comparison(request):
    """The PPSM held against what is open: tiles, then the list the tile chosen opens."""
    system = request.scope.system
    result = comparing.compare(system)
    show = request.GET.get("show", "unregistered")
    show = show if show in dict(SHOWS) else "unregistered"
    by = request.GET.get("by", "port")
    by = by if by in ("port", "host") else "port"
    if request.GET.get("format") == "csv":
        audit(request, "export.ppsm_comparison", system.acronym, show=show)
        if show == "stale":
            rows = [[entry.ports, entry.protocol_label, entry.service, entry.direction, entry.boundary, "" if entry.approved is None else ("Yes" if entry.approved else "No"), entry.row]
                    for entry in result.stale]
            return csv_response(f"{system.acronym}_ppsm_not_seen_{stamp()}.csv", ["Ports", "Protocol", "Service", "Direction", "Boundary", "Approved", "Row of the PPSM"], rows)
        chosen = result.unregistered if show == "unregistered" else result.registered
        rows = [[seen.name, seen.address, seen.port, seen.protocol.upper(), seen.service, seen.process, seen.bound, seen.source_labels,
                 {"registered": "In the PPSM", "unregistered": "Not in the PPSM", "not_approved": "In the PPSM, not approved"}.get(seen.status, ""),
                 seen.entry.row if seen.entry else "", timezone.localtime(seen.last_seen).strftime("%Y-%m-%d %H:%M") if seen.last_seen else ""] for seen in chosen]
        return csv_response(f"{system.acronym}_ppsm_{show}_{stamp()}.csv",
                            ["Host", "Address", "Port", "Protocol", "Service", "Process", "Listens on", "Seen by", "PPSM", "Row of the PPSM", "Last seen"], rows)
    hosts_by: dict[str, dict] = {}
    for seen in result.unregistered:
        entry = hosts_by.setdefault(seen.host, {"name": seen.name, "address": seen.address, "asset_id": seen.asset_id, "facts_id": seen.facts_id, "ports": []})
        entry["ports"].append(seen)
    return render(request, "ports/comparison.html", {
        "system": system, "result": result, "show": show, "shows": SHOWS, "by": by,
        "by_host": sorted(hosts_by.values(), key=lambda entry: (-len(entry["ports"]), entry["name"].lower())),
        "counts": {"unregistered": len(result.groups), "stale": len(result.stale), "registered": len({(seen.protocol, seen.port) for seen in result.registered})},
        "running": netscan.busy(),
    })


@require_system
@require_role("analyst")
def open_ports(request):
    """Every open port, host by host, with where it was seen; and the port scans."""
    system = request.scope.system
    result = comparing.compare(system)
    q = " ".join(request.GET.get("q", "").split()).lower()[:120]
    source = request.GET.get("source", "")
    source = source if source in comparing.SOURCE_LABEL else ""
    loopback = request.GET.get("loopback") == "1"
    rows = result.ports if loopback else result.exposed
    if source:
        rows = [seen for seen in rows if source in seen.sources]
    if q:
        rows = [seen for seen in rows if q in f"{seen.name} {seen.address} {seen.port} {seen.protocol} {seen.service} {seen.process}".lower()]
    if request.GET.get("format") == "csv":
        audit(request, "export.open_ports", system.acronym, rows=len(rows))
        return csv_response(f"{system.acronym}_open_ports_{stamp()}.csv",
                            ["Host", "Address", "Port", "Protocol", "Service", "Process", "Listens on", "Reachable", "Seen by", "PPSM", "Last seen"],
                            [[seen.name, seen.address, seen.port, seen.protocol.upper(), seen.service, seen.process, seen.bound, "Yes" if seen.exposed else "Loopback only",
                              seen.source_labels, {"registered": "In the PPSM", "unregistered": "Not in the PPSM", "not_approved": "In the PPSM, not approved"}.get(seen.status, "")
                              if result.ppsm else "", timezone.localtime(seen.last_seen).strftime("%Y-%m-%d %H:%M") if seen.last_seen else ""] for seen in rows])
    hosts: dict[str, dict] = {}
    for seen in rows:
        entry = hosts.setdefault(seen.host, {"name": seen.name, "address": seen.address, "asset_id": seen.asset_id, "facts_id": seen.facts_id, "ports": [],
                                             "sources": [], "last_seen": seen.last_seen, "unregistered": 0})
        entry["ports"].append(seen)
        entry["unregistered"] += seen.exposed and seen.status in ("unregistered", "not_approved")
        for seen_by in seen.sources:
            if seen_by not in entry["sources"]:
                entry["sources"].append(seen_by)
        if seen.last_seen and (entry["last_seen"] is None or seen.last_seen > entry["last_seen"]):
            entry["last_seen"] = seen.last_seen
    for entry in hosts.values():
        entry["source_labels"] = ", ".join(label for key, label in comparing.SOURCE_LABEL.items() if key in entry["sources"])
    scans = list(PortScan.objects.filter(system=system)[:8])
    sources = {key: sum(1 for seen in result.ports if key in seen.sources) for key in comparing.SOURCE_LABEL}
    from collect.models import HostFacts

    read = HostFacts.objects.filter(system=system).exclude(security_at=None)
    return render(request, "ports/open.html", {
        "system": system, "result": result, "hosts": sorted(hosts.values(), key=lambda entry: (-entry["unregistered"], entry["name"].lower()))[:1000], "shown": len(rows), "q": request.GET.get("q", "")[:120], "source": source, "loopback": loopback,
        "sources": [(key, label, sources[key]) for key, label in comparing.SOURCE_LABEL.items()], "scans": scans, "running": netscan.busy(),
        "hosts_read": read.count(), "hosts_told": Observation.objects.filter(system=system, source=Observation.Source.HOST).values("host").distinct().count(),
        "smb_only": read.filter(platform="windows", source="smb-registry").count(),
    })


# --------------------------------------------------------------------------- #
# Port scans
# --------------------------------------------------------------------------- #
@require_system
@require_role("analyst")
def scan_new(request):
    system = request.scope.system
    scopes = list(Scope.objects.filter(system=system).order_by("name"))
    assets = netscan.hosts_of_assets(system)
    chosen = request.POST.get("targets") or request.GET.get("targets") or "assets"
    form = {"targets": chosen, "scope": request.POST.get("scope", request.GET.get("scope", "")), "hosts": request.POST.get("hosts", ""),
            "port_set": request.POST.get("port_set", PortScan.PortSet.COMMON), "port_list": request.POST.get("port_list", "")}
    if request.method == "POST":
        problems: list[str] = []
        if chosen == "scope":
            scope = Scope.objects.filter(system=system, pk=form["scope"] if str(form["scope"]).isdigit() else 0).first()
            if scope is None:
                hosts, name = [], ""
                problems.append("Choose the host scan whose targets are asked.")
            else:
                hosts, problems = netscan.hosts_of_scope(scope)
                name = f"Ports of {scope.name}"
        elif chosen == "hosts":
            hosts, problems = netscan.hosts_of_text(form["hosts"])
            name = "Ports of " + ", ".join(address for address, _label in hosts[:3]) + ("…" if len(hosts) > 3 else "")
        else:
            hosts, name = assets, f"Ports of the systems of {system.acronym}"
        if form["port_set"] == PortScan.PortSet.LIST:
            from .services import parse_list

            _ports, more = parse_list(form["port_list"])
            problems += more
        if not problems:
            try:
                scan = netscan.start(system, hosts, name=name, port_set=form["port_set"], port_list=form["port_list"], username=request.user.get_username())
            except netscan.ScanError as exc:
                problems.append(str(exc))
            else:
                audit(request, "ports.scan_started", f"{system.acronym}: {scan.name}", hosts=scan.total, ports=scan.ports)
                return redirect("ports_scan", pk=scan.pk)
        for problem in problems[:5]:
            messages.error(request, problem)
    return render(request, "ports/scan_new.html", {
        "system": system, "form": form, "scopes": scopes, "assets": assets, "port_sets": PortScan.PortSet.choices, "tool": netscan.tool(),
        "running": netscan.busy(),
    })


@require_system
@require_role("analyst")
def scan_detail(request, pk: int):
    scan = get_object_or_404(PortScan, pk=pk, system=request.scope.system)
    netscan.recover()
    found = scan.observations.values("name", "address").annotate(ports=Count("id")).order_by("name")
    return render(request, "ports/scan.html", {"system": scan.system, "scan": scan, "state": _scan_state(scan), "found": found})


@require_system
@require_role("analyst")
def scan_status(request):
    """How a port scan stands, for the bar on its page (the same shape a host scan's answers in)."""
    wanted = request.GET.get("pull", "")
    scan = PortScan.objects.filter(system=request.scope.system, pk=wanted if wanted.isdigit() else 0).first()
    netscan.recover()
    return JsonResponse({"pull": _scan_state(scan)})


@require_POST
@require_system
@require_role("analyst")
def scan_stop(request, pk: int):
    scan = get_object_or_404(PortScan, pk=pk, system=request.scope.system)
    if not scan.finished:
        PortScan.objects.filter(pk=scan.pk).update(stop_requested=True)
        audit(request, "ports.scan_stopped", f"{scan.system.acronym}: {scan.name}")
        messages.info(request, "The scan stops after the host it is on.")
    return redirect("ports_scan", pk=scan.pk)


# --------------------------------------------------------------------------- #
# The PPSM
# --------------------------------------------------------------------------- #
@require_system
@require_role("analyst")
def ppsm_list(request):
    system = request.scope.system
    held = ppsm_files.current(system)
    entries = list(held.entries.all()) if held else []
    if request.GET.get("format") == "csv" and held:
        audit(request, "export.ppsm", system.acronym)
        return csv_response(f"{system.acronym}_ppsm_{stamp()}.csv", ["Ports", "Protocol", "Service", "Direction", "Boundary", "Data service", "Approved", "Note", "Row"],
                            [[entry.ports, entry.protocol_label, entry.service, entry.direction, entry.boundary, entry.data_service,
                              "" if entry.approved is None else ("Yes" if entry.approved else "No"), entry.note, entry.row] for entry in entries])
    if request.method == "POST":
        upload = request.FILES.get("file")
        if upload is None:
            messages.error(request, "Choose the PPSM file: a CSV or a workbook (.xlsx).")
        elif upload.size > 10 * 1024 * 1024:
            messages.error(request, "That file is larger than 10 MB: a PPSM is a list of ports.")
        else:
            try:
                draft = ppsm_files.read(system, upload.read(), upload.name, request.user.get_username())
            except ppsm_files.PpsmError as exc:
                messages.error(request, str(exc))
            else:
                return redirect("ports_ppsm_map", pk=draft.pk)
    versions = list(Ppsm.objects.filter(system=system, draft=False)[:12])
    return render(request, "ports/ppsm.html", {"system": system, "held": held, "entries": entries, "versions": versions,
                                               "fields": ppsm_files.LABELS, "every": [entry for entry in entries if entry.port_low == 1 and entry.port_high == 65535]})


@require_system
@require_role("analyst")
def ppsm_map(request, pk: int):
    """Which column holds which field: the guess, to be changed or confirmed. Nothing is held until it is confirmed."""
    system = request.scope.system
    version = get_object_or_404(Ppsm, pk=pk, system=system)
    if not version.raw:
        messages.error(request, "The rows of that upload are no longer kept: upload the file again.")
        return redirect("ports_ppsm")
    header = version.raw[0]
    width = max(len(row) for row in version.raw)
    columns = dict(version.columns)
    if request.method == "POST":
        columns = {}
        for field in ppsm_files.FIELDS:
            value = request.POST.get(field, "")
            if value.isdigit() and int(value) < width:
                columns[field] = int(value)
        if request.POST.get("action") == "confirm":
            try:
                ppsm_files.build(version, columns)
            except ppsm_files.PpsmError as exc:
                messages.error(request, str(exc))
            else:
                audit(request, "ppsm.uploaded", f"{system.acronym}: {version.filename}", lines=version.entries_count)
                from core.models import DataVersion

                DataVersion.bump()
                messages.success(request, f"{version.entries_count} line{'s' if version.entries_count != 1 else ''} of {version.filename} held"
                                 + (f"; {len(version.skipped)} row{'s' if len(version.skipped) != 1 else ''} named no port" if version.skipped else "") + ".")
                return redirect("ports")
    choices = [(index, (header[index] if index < len(header) and header[index] else f"Column {index + 1}")) for index in range(width)]
    samples = {index: [row[index] for row in version.raw[1:40] if index < len(row) and row[index]][:3] for index in range(width)}
    rows = []
    for field, label in ppsm_files.LABELS.items():
        picked = columns.get(field)
        rows.append({"field": field, "label": label, "picked": picked, "samples": samples.get(picked, []) if picked is not None else [],
                     "required": field == "port", "guessed": field in version.columns})
    lines, skipped = ppsm_files.lines_of(version.raw[1:], columns, start=version.header_row + 2) if "port" in columns else ([], [])
    return render(request, "ports/ppsm_map.html", {
        "system": system, "version": version, "choices": choices, "rows": rows, "preview": lines[:8], "lines": len(lines), "skipped": skipped[:6],
        "skipped_count": len(skipped), "unused": [label for index, label in choices if index not in columns.values()], "data_rows": len(version.raw) - 1,
    })


@require_POST
@require_system
@require_role("analyst")
def ppsm_use(request, pk: int):
    """Hold an earlier version again."""
    system = request.scope.system
    version = get_object_or_404(Ppsm, pk=pk, system=system, draft=False)
    Ppsm.objects.filter(system=system, current=True).exclude(pk=version.pk).update(current=False)
    Ppsm.objects.filter(pk=version.pk).update(current=True)
    audit(request, "ppsm.version_used", f"{system.acronym}: {version.filename}", uploaded=str(version.uploaded_at))
    from core.models import DataVersion

    DataVersion.bump()
    messages.success(request, f"The PPSM of {timezone.localtime(version.uploaded_at):%d %b %Y} ({version.filename}) is held again.")
    return redirect("ports_ppsm")
