"""System health and the picture of the enclave: the pages.

System health (called System validation until 5.6; the addresses, the URL names and the code keep that word) is one
page with two addresses (`validation` in the full interface, `review_validation` in the review workspace), like the
checklist. Who may launch a health scan or keep the subnets is `can(user, "validate")`: the ISSO, the ISSM, the
administrator and the validator.
"""
from __future__ import annotations

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.audit import audit
from core.models import Asset, DataVersion, System
from core.permissions import can, require_ability
from core.scope import require_system
from core.util import csv_response, safe_next, stamp
from readiness import hosts, services as readiness
from readiness.models import Signoff

from . import correlate, discovery, evidence, netparse, placement, services, topology
from .forms import LinkForm, SubnetForm
from .models import Discovery, Evidence, Link, Run, Subnet


def _shell(request) -> dict:
    """The addresses the page links to itself by (one page for every role since 5.9)."""
    return {"checklist_url": reverse("readiness"), "validation_url": reverse("validation")}


@require_system
def page(request):
    system = request.scope.system
    rows = hosts.views(system)
    show, kind, subnet, q = request.GET.get("show", ""), request.GET.get("kind", ""), request.GET.get("subnet", ""), (request.GET.get("q") or "").strip()
    cat1 = request.GET.get("cat1") == "1"
    show = services.SHOW_NAME.get(show, show)   # a link kept from before 5.6 says ready or blocked
    shown = services.filtered(rows, show=show, kind=kind, subnet=subnet, q=q, cat1=cat1)
    summary = hosts.summary(rows)
    readiness.sync(system, request)         # (5.7) the data's answers, applied before anything is shown
    checks = readiness.rows(system, only_validation=True)
    check_stats = readiness.stats(checks)
    for row in checks:
        row.can_answer = readiness.may_answer(request.user, row.item)
    if request.GET.get("format") == "csv":
        audit(request, "export.validation", system.acronym, rows=len(shown))
        standing = {"ready": "Healthy", "blocked": "Needs attention", "unverified": "Not verified"}
        header = ["System", "IP address", "Subnet", "Kind", "Operating system", "Standing", "What is open", "Open CAT I", "Critical", "High"] + \
                 [hosts.LABEL[key] for key in hosts.COLUMNS] + [label for _key, label in hosts.SECURITY_SOFTWARE] + ["Device software", "Device firmware"]
        body = [[view.name, view.asset.ip_address, view.subnet.name if view.subnet else "", view.role, view.asset.os_name, standing.get(view.verdict, view.verdict), "; ".join(view.blockers),
                 view.cat1, view.critical, view.high] + [view.checks[key].value if key in view.checks else "" for key in hosts.COLUMNS]
                + [view.software[key].version if key in view.software else "" for key, _label in hosts.SECURITY_SOFTWARE]
                + [view.device.software_version if view.device else "", view.device.firmware_version if view.device else ""] for view in shown]
        return csv_response(f"{system.acronym}_system_health_{stamp()}.csv", header, body)
    subnets = list(Subnet.objects.filter(system=system))
    systems = list(request.scope.systems)
    filtering = bool(show or kind or subnet or q or cat1)
    # what a host scan logs in to: not a network device, not an appliance, and not what nothing has seen for months
    computers = [view for view in rows if not view.is_network and not view.is_appliance and not view.stale]
    scanned = sum(1 for view in computers if view.facts is not None)
    groups = services.groups(system, shown)
    for group in groups:
        # open where there is something to do; a subnet whose systems are all healthy is one line until it is opened
        group["open"] = bool(filtering or len(groups) <= 2 or group["summary"]["blocked"] or group["summary"]["unverified"])
    return render(request, "validation/page.html", {
        **_shell(request), "system": system, "summary": summary, "groups": groups, "tries": services.last_tries(system, shown),
        "unread": len(computers) - scanned, "stale_days": correlate.STALE_DAYS,
        "outputs": {item.asset_id: item for item in Evidence.objects.filter(system=system, kind=Evidence.Kind.DEVICE, superseded=False).only("asset_id", "captured_at")},
        "shown": len(shown), "total": len(rows), "columns": [(key, hosts.LABEL[key]) for key in hosts.COLUMNS], "software_columns": hosts.SECURITY_SOFTWARE,
        "show": show, "kind": kind, "subnet": subnet, "q": q, "cat1": cat1, "subnets": subnets, "filtering": filtering,
        "tree": services.tree(systems, system) if len(systems) > 1 or system.parent_id else [], "root": services.root_of(system),
        "cat1_items": services.cat1_items(system), "checks": checks, "check_stats": check_stats, "runs": services.runs(system), "running": services.running(system),
        "can_validate": can(request.user, "validate"), "credentials": len(services.credentials_for(system)), "epo": hosts.epo_configured(),
        "signoff": next((s for s in readiness.signoffs(system, readiness.VALIDATION, checks) if s["role"] == "validator"), None),
        "can_sign": can(request.user, "signoff_validator"), "can_answer_any": can(request.user, "answer_validation"),
        "scanned": scanned, "computers": len(computers),
    })


@require_POST
@require_system
@require_ability("validate")
def scan(request):
    """Launch a health scan: of a subnet, of the systems selected, or of the whole ATO."""
    system = request.scope.system
    target = request.POST.get("target", Run.Target.ATO)
    subnet = get_object_or_404(Subnet, pk=request.POST.get("subnet"), system=system) if target == Run.Target.SUBNET else None
    try:
        run = services.start_scan(request, system, target=target, subnet=subnet, names=request.POST.getlist("host"), whole=request.POST.get("whole") == "1")
    except services.ValidationError as exc:
        messages.error(request, str(exc))
        return redirect(safe_next(request, reverse("validation")))
    messages.success(request, f"Health scan started: {run.label} ({run.pull.total} host{'s' if run.pull.total != 1 else ''}). This page shows what it finds as it finishes.")
    return redirect(safe_next(request, reverse("validation")) + "#scans")


@require_POST
@require_system
def sign(request):
    """The validator puts their name to the health checks as they stand."""
    if not can(request.user, "signoff_validator"):
        raise PermissionDenied("Your role does not sign system health off.")
    system = request.scope.system
    try:
        readiness.sign(request, system, readiness.VALIDATION, Signoff.Role.VALIDATOR, request.POST.get("note", ""))
    except ValueError as exc:
        messages.error(request, f"Not signed off: {exc}")
    else:
        messages.success(request, f"System health of {system.acronym} signed off by {request.user.label}.")
    return redirect(safe_next(request, reverse("validation")) + "#signoff")


# --------------------------------------------------------------------------- #
# Subnets
# --------------------------------------------------------------------------- #
@require_system
def subnets(request):
    system = request.scope.system
    rows = hosts.views(system)
    return render(request, "validation/subnets.html", {"system": system, "groups": services.groups(system, rows), "can_validate": can(request.user, "validate"),
                                                       "loose": sum(1 for view in rows if view.subnet is None), "total": len(rows),
                                                       "named": placement.missing(system)})


@require_POST
@require_system
@require_ability("validate")
def subnets_learn(request):
    """Put the subnets the checklists name on file: for this ATO, or (from the picture of the enclave) for every ATO of
    its domain. A subnet that is on file is never changed from here."""
    system = request.scope.system
    whole = request.POST.get("all") == "1"
    systems = topology._tree(services.root_of(system), list(System.objects.filter(is_active=True))) if whole else [system]
    made = []
    for one in systems:
        learned = placement.learn(one, by="checklists")
        made += [(one, subnet) for subnet in learned]
        if learned:
            audit(request, "validation.subnets_learned", f"{one.acronym}: {len(learned)} from the checklists", subnets=", ".join(subnet.cidr for subnet in learned)[:400])
    if made:
        where = ", ".join(sorted({one.acronym for one, _subnet in made}))
        messages.success(request, f"{len(made)} subnet{'s' if len(made) != 1 else ''} put on file from what the checklists say ({where}): "
                                  + ", ".join(f"{subnet.name} {subnet.cidr}" for _one, subnet in made[:6]) + ("…" if len(made) > 6 else "") + ".")
    else:
        messages.info(request, "The checklists name no subnet that is not on file already.")
    return redirect(safe_next(request, reverse("validation_subnets")))


@require_system
@require_ability("validate")
def subnet_edit(request, pk: int | None = None):
    system = request.scope.system
    subnet = get_object_or_404(Subnet, pk=pk, system=system) if pk else None
    form = SubnetForm(request.POST or None, instance=subnet, system=system)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        saved.system = system
        if not saved.pk:
            saved.created_by = request.user.get_username()
        saved.save()
        DataVersion.bump()
        audit(request, "validation.subnet_saved", f"{system.acronym}: {saved.name}", cidr=saved.cidr)
        held = sum(1 for view in hosts.views(system) if view.subnet is not None and view.subnet.pk == saved.pk)
        messages.success(request, f"{saved.name} ({saved.cidr}) saved: {held} system{'s' if held != 1 else ''} of {system.acronym} {'is' if held == 1 else 'are'} on it.")
        return redirect("validation_subnets")
    return render(request, "validation/subnet_form.html", {"form": form, "subnet": subnet, "system": system})


@require_POST
@require_system
@require_ability("validate")
def subnet_delete(request, pk: int):
    subnet = get_object_or_404(Subnet, pk=pk, system=request.scope.system)
    label = str(subnet)
    subnet.delete()
    DataVersion.bump()
    audit(request, "validation.subnet_deleted", f"{request.scope.system.acronym}: {label}")
    messages.success(request, f"{label} removed. Its systems are on no subnet now; nothing else changed.")
    return redirect("validation_subnets")


# --------------------------------------------------------------------------- #
# The picture of the enclave (Beta)
# --------------------------------------------------------------------------- #
def _span(request, system: System) -> tuple[str, System]:
    """What the map is drawn of: this ATO with the ATOs inside it, or (when asked) the whole domain it belongs to."""
    span = "domain" if request.GET.get("scope") == "domain" else "ato"
    return span, (services.root_of(system) if span == "domain" else system)


@require_system
def topology_page(request):
    """The page of the network map. With the map off (as it is until a person switches it on) this is a page of a few
    queries: nothing is worked out for the picture and no script for it is sent. With it on, the page is still only the
    frame: the picture is asked for by the browser afterwards (`topology_data`), so the page is there at once."""
    system = request.scope.system
    enabled = services.map_enabled(request.user)
    span, root = _span(request, system)
    actives = list(System.objects.filter(is_active=True))
    drawn = topology._tree(root, actives)
    domain = topology._tree(services.root_of(system), actives)          # a link may name a device of the domain, whatever is drawn
    form = LinkForm(systems=domain)
    links = Link.objects.filter(system__in=domain).select_related("a_asset", "b_asset", "system")
    count = Asset.operational.filter(system__in=drawn).count()
    # the subnets the checklists name that nobody has put on file: with them the picture has its boxes
    unlearned = [(one, len(named)) for one in drawn for named in [placement.missing(one)] if named] if enabled and count else []
    return render(request, "validation/topology.html", {
        "system": system, "root": root, "span": span, "enabled": enabled, "systems_drawn": count, "boundaries_drawn": len(drawn),
        "has_parent": len(domain) > 1 and (root.pk != domain[0].pk or span == "domain"), "domain_root": domain[0], "domain_size": Asset.operational.filter(system__in=domain).count(),
        "form": form, "links": links, "can_validate": can(request.user, "validate"), "selected": f"s{system.pk}", "empty": not count,
        "unlearned": unlearned, "unlearned_total": sum(found for _one, found in unlearned), "stale_days": correlate.STALE_DAYS,
        "data_url": reverse("topology_data") + (f"?scope={span}" if span == "domain" else ""),
    })


@require_system
def topology_data(request):
    """The picture itself, as data, for the script that draws it: asked for by the page of the map once it is open, and
    answered only to a person who has the map switched on."""
    if request.method not in ("GET", "HEAD"):
        return JsonResponse({"error": "method"}, status=405)
    if not services.map_enabled(request.user):
        return JsonResponse({"error": "off", "message": "The network map is switched off."}, status=409)
    _span_name, root = _span(request, request.scope.system)
    return JsonResponse(topology.build(root))


@require_POST
@require_system
def topology_toggle(request):
    """Switch the network map on or off for the person asking. Off gives back what was kept in memory for it."""
    system = request.scope.system
    on = request.POST.get("on") == "1"
    services.set_map(request.user, on)
    if on:
        messages.info(request, "The network map is on for you. It is drawn when this page is open and at no other time; the switch on this page turns it off again.")
    else:
        topology.forget(system, services.root_of(system))
        messages.info(request, "The network map is off. Nothing is worked out for it until it is switched on again.")
    target = reverse("topology") + ("?scope=domain" if request.POST.get("scope") == "domain" else "")
    return redirect(target)


@require_POST
@require_system
@require_ability("validate")
def link_new(request):
    system = request.scope.system
    systems = topology._tree(services.root_of(system), list(System.objects.filter(is_active=True)))
    form = LinkForm(request.POST, systems=systems)
    if form.is_valid():
        link = form.save(commit=False)
        link.system = link.a_asset.system if link.a_asset_id else system
        link.created_by = request.user.get_username()
        try:
            link.full_clean()
        except Exception as exc:  # noqa: BLE001 - a ValidationError in words
            messages.error(request, "; ".join(getattr(exc, "messages", [str(exc)])))
            return redirect(reverse("topology") + "#links")
        link.save()
        DataVersion.bump()
        audit(request, "validation.link_added", f"{link.a_asset or link.a_label} - {link.b_asset or link.b_label}", kind=link.kind)
        messages.success(request, "Link added to the picture.")
    else:
        messages.error(request, "Not added: " + "; ".join(f"{name}: {' '.join(errors)}" for name, errors in form.errors.items()))
    return redirect(reverse("topology") + "#links")


@require_POST
@require_system
@require_ability("validate")
def link_delete(request, pk: int):
    link = get_object_or_404(Link, pk=pk)
    link.delete()
    DataVersion.bump()
    audit(request, "validation.link_deleted", str(pk))
    messages.success(request, "Link removed.")
    return redirect(reverse("topology") + "#links")


# --------------------------------------------------------------------------- #
# Network evidence: what the network says of itself, and asking it
# --------------------------------------------------------------------------- #
MAX_EVIDENCE_FILES = 200


def _domain(system: System) -> list[System]:
    return evidence.domain_of(system)


def _sources(system: System, picture: correlate.Picture, rows: list) -> list[dict]:
    """What each kind of source has on file for the ATO, in the order of how much it is believed."""
    from collect.models import HostFacts
    from epo.models import Endpoint
    from stigs.models import Checklist

    devices = [view for view in rows if view.gives_output or view.asset.pk in picture.devices]
    with_output = sum(1 for view in devices if view.asset.pk in picture.devices)
    scans = [scan for scan in picture.scans if scan["system"] == system.pk]
    adapters = HostFacts.objects.filter(system=system).exclude(network=[]).count()
    read = HostFacts.objects.filter(system=system).count()
    agents = Endpoint.objects.filter(system=system, gone=False).count()
    scanned = sum(1 for view in rows if view.asset.last_scan_at)
    listed = Checklist.objects.filter(system=system).values("asset").distinct().count()
    said = sum(1 for view in rows if view.place)
    return [
        {"rank": 1, "what": "Device output", "have": f"{with_output} of {len(devices)} network device{'s' if len(devices) != 1 else ''}" if devices else "no network device on file",
         "none": not with_output, "about": "A show tech-support or a configuration: interfaces, VLANs, neighbours, ARP and MAC tables."},
        {"rank": 2, "what": "Discovery", "have": (f"{len(scans)} discover{'ies' if len(scans) != 1 else 'y'}, the newest {max(scan['when'] for scan in scans):%d %b %Y}"
                                                                    if scans else "no discovery yet"), "none": not scans, "about": "What answered on the network: Discovery, or an nmap result made elsewhere."},
        {"rank": 3, "what": "Host scans", "have": f"{read} machine{'s' if read != 1 else ''} read, {adapters} with their adapters", "none": not read,
         "about": "Each machine's own addresses, gateway and MAC address."},
        {"rank": 4, "what": "Trellix ePO", "have": f"{agents} system{'s' if agents != 1 else ''}", "none": not agents, "about": "The address and MAC address each agent last reported."},
        {"rank": 5, "what": "Vulnerability scans", "have": f"{scanned} of {len(rows)} asset{'s' if len(rows) != 1 else ''} scanned", "none": not scanned,
         "about": "The address, the names and when each was last seen."},
        {"rank": 6, "what": "STIG checklists", "have": f"{listed} asset{'s' if listed != 1 else ''} with a checklist, {said} that say where the machine sits", "none": not listed,
         "about": "The asset block and its target comment: paperwork, right when it was written."},
    ]


@require_system
def evidence_page(request):
    """Network evidence: what is on file from the devices and from asking the network, bringing more in, asking the
    network, and what all of it together shows that no list does (machines on no list, machines nothing has seen)."""
    system = request.scope.system
    picture = correlate.for_system(system)
    rows = hosts.views(system)
    outputs = {item.asset_id: item for item in Evidence.objects.filter(system=system, kind=Evidence.Kind.DEVICE, superseded=False)}
    devices = []
    for view in rows:
        if not (view.gives_output or view.asset.pk in outputs):
            continue
        item = outputs.get(view.asset.pk)
        devices.append({"view": view, "evidence": item, "old": item is not None and item.age_days > correlate.STALE_DAYS,
                        "label": netparse.PLATFORM_LABEL.get(item.platform, item.platform) if item is not None else ""})
    devices.sort(key=lambda row: (row["evidence"] is not None, row["view"].name))
    assets = {asset.pk: asset for asset in Asset.objects.filter(system__in=_domain(system))}
    unknown = [{"item": item, "switch": assets.get(item.device), "last": item.last} for item in picture.unknown if item.system == system.pk]
    stale = sorted((view for view in rows if view.stale), key=lambda view: view.last_seen)
    # what does not agree: with the map on, everything the picture finds; with it off, what the correlation finds by
    # itself (no picture is drawn for this page)
    map_on = services.map_enabled(request.user)
    conflicts = topology.conflicts_for(system) if map_on else correlate.conflicts_of(system)
    running = discovery.busy()
    prefill = (request.GET.get("networks") or "").strip()[:2000]
    return render(request, "validation/evidence.html", {
        "system": system, "sources": _sources(system, picture, rows), "devices": devices, "with_output": sum(1 for row in devices if row["evidence"]),
        "scans": Evidence.objects.filter(system=system).exclude(kind=Evidence.Kind.DEVICE).order_by("-captured_at")[:20],
        "older": Evidence.objects.filter(system=system, kind=Evidence.Kind.DEVICE, superseded=True).count(),
        "unknown": unknown[:200], "unknown_total": len(unknown), "stale": stale[:200], "stale_total": len(stale), "stale_days": correlate.STALE_DAYS,
        "conflicts": conflicts, "map_on": map_on, "can_validate": can(request.user, "validate"), "tool": discovery.tool(), "running": running,
        "mine": running is not None and running.system_id == system.pk, "suggested": discovery.suggested(system), "prefill": prefill,
        "runs": Discovery.objects.filter(system=system).select_related("evidence")[:8], "max_addresses": discovery.MAX_ADDRESSES,
        "max_mb": netparse.MAX_BYTES // (1024 * 1024),
    })


@require_POST
@require_system
@require_ability("validate")
def evidence_upload(request):
    """Bring in the output of devices and the results of scans: every file is read by whoever's words it holds."""
    system = request.scope.system
    files = request.FILES.getlist("files")
    if not files:
        messages.error(request, "Choose the files to bring in: a show tech-support, a configuration, or nmap's XML output.")
        return redirect("network_evidence")
    if len(files) > MAX_EVIDENCE_FILES:
        messages.error(request, f"{len(files)} files: bring in at most {MAX_EVIDENCE_FILES} at a time, or put them in a .zip and use Import.")
        return redirect("network_evidence")
    done, same, failed, learned = [], [], [], []
    for upload in files:
        if upload.size > netparse.MAX_BYTES:
            failed.append(f"{upload.name}: larger than {netparse.MAX_BYTES // (1024 * 1024)} MB")
            continue
        try:
            result = evidence.bring_in(system, upload.read(), upload.name, request.user.get_username())
        except evidence.EvidenceProblem as exc:
            failed.append(f"{upload.name}: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001 - one file that cannot be read does not lose the others
            failed.append(f"{upload.name}: could not be read ({exc.__class__.__name__})")
            continue
        (same if result.status == "same" else done).append((upload.name, result))
        learned += result.learned
        audit(request, "network.evidence_added", f"{system.acronym}: {result.evidence.device or upload.name}"[:255], kind=result.evidence.kind, status=result.status,
              file=upload.name[:200])
    for name, result in done[:12]:
        (messages.warning if result.status == "older" or result.warnings else messages.success)(
            request, f"{name}: {result.message}" + (" " + " ".join(result.warnings[:2]) if result.warnings else ""))
    if len(done) > 12:
        messages.success(request, f"And {len(done) - 12} more brought in.")
    if same:
        messages.info(request, f"{len(same)} file{'s' if len(same) != 1 else ''} already on file, left as {'they are' if len(same) != 1 else 'it is'}: " + ", ".join(name for name, _r in same[:6])
                      + ("…" if len(same) > 6 else "") + ".")
    for text in failed[:8]:
        messages.error(request, text)
    if learned:
        names = list(dict.fromkeys(f"{subnet.name} {subnet.cidr}" for subnet in learned))
        messages.info(request, f"{len(names)} subnet{'s' if len(names) != 1 else ''} put on file or put right from the devices' interfaces: " + ", ".join(names[:6]) + ("…" if len(names) > 6 else "") + ".")
    return redirect("network_evidence")


@require_system
def evidence_item(request, pk: int):
    """Everything one reading says: a device's output, or what answered a scan."""
    system = request.scope.system
    item = get_object_or_404(Evidence.objects.select_related("asset", "system"), pk=pk, system__in=_domain(system))
    facts = item.facts or {}
    context = {"system": system, "item": item, "facts": facts, "label": netparse.PLATFORM_LABEL.get(item.platform, item.platform), "can_validate": can(request.user, "validate"),
               "old": item.age_days > correlate.STALE_DAYS, "stale_days": correlate.STALE_DAYS,
               "history": Evidence.objects.filter(kind=item.kind, asset=item.asset).exclude(pk=item.pk).order_by("-captured_at")[:10] if item.asset_id else []}
    if item.kind == Evidence.Kind.DEVICE:
        picture = correlate.for_system(system)
        assets = {asset.pk: asset for asset in Asset.objects.filter(system__in=_domain(system))}
        ports = facts.get("interfaces", [])
        access = [port for port in ports if port.get("mode") == "access" and not port["name"].lower().startswith(("vlan", "lo", "po"))]
        names = {vlan["id"]: vlan["name"] for vlan in facts.get("vlans", [])}
        neighbors = []
        for row in facts.get("neighbors", []):
            other = next((found for found in picture.neighbors if found[0] == item.asset_id and found[1] == row.get("local") and found[3] == (row.get("name") or row.get("chassis"))), None)
            neighbors.append({**row, "asset": assets.get(other[2]) if other and other[2] else None})
        context.update({
            "device": facts.get("device") or {}, "routed": [port for port in ports if port.get("address")], "access": access[:400], "access_total": len(access),
            "trunks": [port for port in ports if port.get("mode") == "trunk"][:100], "vlan_names": names, "neighbors": neighbors,
            "ports": {"up": sum(1 for port in access if port.get("status") == "up"), "shut": sum(1 for port in access if port.get("shutdown")),
                      "secured": sum(1 for port in access if port.get("port_security") or port.get("dot1x")),
                      "open": [port for port in access if not port.get("shutdown") and not (port.get("port_security") or port.get("dot1x"))],
                      "unused": [port for port in access if port.get("status") == "down" and not port.get("shutdown")]},
            "arp": facts.get("arp", [])[:300], "arp_total": len(facts.get("arp", [])), "mac": facts.get("mac", [])[:300], "mac_total": len(facts.get("mac", [])),
            "services": [(label, (facts.get("services") or {}).get(key) or []) for key, label in (("ntp", "Time (NTP)"), ("syslog", "Logs (syslog)"), ("aaa", "Logins (AAA)"),
                                                                                              ("dns", "Names (DNS)"), ("snmp", "SNMP traps"), ("dhcp_relay", "DHCP relay"))],
        })
    else:
        found = sorted((host for host in facts.get("hosts", []) if host.get("state") == "up"), key=lambda host: [int(part) if part.isdigit() else 0 for part in host["address"].split(".")])
        picture = correlate.for_system(system)
        assets = {asset.pk: asset for asset in Asset.objects.filter(system__in=_domain(system))}
        for host in found:
            host["asset"] = assets.get(picture.holder.get(host["address"]))
        context.update({"hosts": found[:1000], "hosts_total": len(found), "unlisted": sum(1 for host in found if host["asset"] is None)})
    return render(request, "validation/evidence_item.html", context)


@require_POST
@require_system
@require_ability("validate")
def evidence_delete(request, pk: int):
    item = get_object_or_404(Evidence, pk=pk, system__in=_domain(request.scope.system))
    label = str(item)
    evidence.remove(item)
    audit(request, "network.evidence_removed", f"{item.system.acronym}: {label}"[:255])
    messages.success(request, f"{label} taken off file. The picture is drawn from what remains; a subnet it put on file stays until it is removed under Subnets.")
    return redirect("network_evidence")


@require_system
def discovery_near(request):
    """From a scan in which hosts did not answer: the networks around those hosts, ready to be asked."""
    from collect.models import Pull, PullHost

    pull = get_object_or_404(Pull, pk=request.GET.get("near") or 0, system=request.scope.system)
    networks = []
    for host in pull.hosts.filter(status=PullHost.Status.UNREACHABLE)[:64]:
        try:
            network = str(ipaddress_network(host.address))
        except ValueError:
            continue
        if network not in networks:
            networks.append(network)
    from django.utils.http import urlencode

    return redirect(reverse("network_evidence") + "?" + urlencode({"networks": " ".join(networks[:16])}) + "#discover")


def ipaddress_network(address: str):
    import ipaddress

    return ipaddress.ip_network(f"{ipaddress.ip_address(address.strip())}/24", strict=False)


@require_POST
@require_system
@require_ability("validate")
def discovery_start(request):
    system = request.scope.system
    typed = " ".join([request.POST.get("networks", "")] + request.POST.getlist("subnet"))
    try:
        run = discovery.start(system, typed, request.POST.get("depth", Discovery.Depth.PORTS), request.user.get_username())
    except discovery.DiscoveryError as exc:
        messages.error(request, str(exc))
        return redirect(reverse("network_evidence") + "#discover")
    audit(request, "network.discovery", f"{system.acronym}: {run.networks.replace(chr(10), ', ')}"[:255], addresses=run.total, tool=run.tool, depth=run.depth)
    messages.success(request, f"Discovery started: {run.total:,} address{'es' if run.total != 1 else ''}. No login is made to anything; this page shows what answers as it finishes.")
    return redirect(reverse("network_evidence") + "#discover")


@require_POST
@require_system
@require_ability("validate")
def discovery_stop(request, pk: int):
    run = get_object_or_404(Discovery, pk=pk, system=request.scope.system)
    Discovery.objects.filter(pk=run.pk).update(stop_requested=True)
    messages.info(request, "The discovery stops after what it is asking now; what has answered is kept.")
    return redirect(reverse("network_evidence") + "#discover")


@require_system
def discovery_status(request):
    run = Discovery.objects.filter(system=request.scope.system, pk=request.GET.get("pull") or request.GET.get("run") or 0).first()
    if run is None:
        raise Http404
    discovery.recover()
    run.refresh_from_db()
    return JsonResponse({"pull": {"id": run.pk, "status": run.status, "label": run.get_status_display(), "finished": run.finished, "done": run.done, "total": run.total,
                                  "collected": run.found, "percent": run.percent, "message": run.message, "scope": "Discovery"}})


@require_POST
@require_system
@require_ability("validate")
def unknown_add(request):
    """Make an asset of something that is on the network and on no list (or of several: every one selected)."""
    system = request.scope.system
    picture = correlate.for_system(system)
    wanted = set(request.POST.getlist("address"))
    made = []
    for item in picture.unknown:
        if item.address not in wanted or item.system != system.pk:
            continue
        name = item.names[0] if item.names else ""
        asset, _created = Asset.resolve(system, hostname=name.split(".")[0] if name else "", fqdn=name if "." in name else "", ip=item.address, mac=item.mac,
                                        os_name=item.os, role={"hypervisor": "esxi", "switch": "switch", "router": "router", "firewall": "firewall"}.get(item.role, ""))
        made.append(asset.hostname)
        audit(request, "network.unknown_added", f"{system.acronym}: {asset.hostname}"[:255], address=item.address, mac=item.mac)
    if made:
        DataVersion.bump()
        messages.success(request, f"{len(made)} asset{'s' if len(made) != 1 else ''} made: {', '.join(made[:8])}{'…' if len(made) > 8 else ''}. "
                                  "A checklist, a scan or a host scan of it now has an asset to be kept under.")
    else:
        messages.info(request, "Select what to make an asset of.")
    return redirect(reverse("network_evidence") + "#unknown")
