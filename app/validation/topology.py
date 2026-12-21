"""The enclave as a picture (Beta): boundaries, subnets, systems, and what connects them.

What is drawn is what is on file, put together across every source:

    a node        an asset: a switch, a firewall, a router, a server, a workstation. What it is comes from what was said
                  of it (System verification), else from its name and operating system. On it: the open CAT I and
                  critical findings (STIG checklists, vulnerability scans), whether its ePO agent reports (Trellix ePO),
                  whether its drive is encrypted and its signatures are current (host scans, ePO), and which of those
                  sources know it at all.
    a boundary    an ATO. An ATO whose parent is another ATO is drawn inside it: the Domain ATO holds the enclaves'.
    a subnet      the subnets entered for an ATO (System validation), each holding the systems whose address is in it.
    an edge       a connection. Three kinds of knowledge, kept apart in the picture and in what a click says:
                    stated     somebody entered it (a link under System validation)
                    recorded   the data shows it: this ePO server manages those systems; this subnet's gateway is that device
                    assumed    drawn from the kinds of device because no cabling is on file: the firewall in front of the
                               router, the router on the core switch, a subnet on a switch. Dashed, and it says so.

A machine that is an asset of several ATOs under one domain (the domain's firewall, its directory, its ePO server: every
enclave's package lists them) is one node, drawn in the boundary that owns it and marked as shared; each ATO that lists
it gets an edge to it.

`build(root)` returns plain data with positions (a layout computed here, so the picture is the same every time and the
tests can hold it); `static/js/topology.js` draws it, and can let the nodes arrange themselves as a mesh instead.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import defaultdict

from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

from core.models import DataVersion, System
from core.util import CACHE_SECONDS
from readiness import hosts

from . import correlate, placement
from .models import Evidence, Link, Subnet
from .netparse import cisco

NODE_W, NODE_H = 84, 78              # the room a node takes: its icon and its name under it
PAD, HEAD = 18, 34                   # inside a box; the height of a box's heading
GAP = 22
PER_ROW = 6                          # nodes in a row of a subnet
INFRA = ("firewall", "router", "switch", "network")
ICON = {"firewall": "brick-wall", "router": "router", "switch": "network", "network": "network", "dc": "users", "epo": "shield", "siem": "scroll-text",
        "scanner": "radar", "storage": "hard-drive", "hypervisor": "boxes", "vmanager": "sliders", "nac": "fingerprint", "server": "server", "workstation": "monitor",
        "other": "package", "unknown": "circle-help", "external": "globe"}
# The order of the infrastructure row, from the outside in.
ORDER = {"firewall": 0, "router": 1, "switch": 2, "network": 3, "nac": 4, "dc": 5, "epo": 6, "siem": 7, "scanner": 8, "vmanager": 9, "hypervisor": 10, "storage": 11}
# In a subnet that holds many machines, the ordinary ones are drawn small and close together (a name under each would
# not fit and would not be read); what the others lean on keeps its full size.
DENSE = 12                           # more nodes than this in a subnet, and its ordinary machines are drawn small
SMALL = ("workstation", "server", "unknown", "other")
SMALL_W, SMALL_H, SMALL_PER_ROW = 58, 50, 10    # (room for a name that can be read under each)
# The lines of a boundary are routed, not drawn straight through whatever stands between their ends (`_route`). A subnet's
# line to a device of the row above runs down from the device, along a level of its own under the row, down a lane of
# its own beside the subnets, and into the subnet from its side: no line passes behind a box, and no two share a path.
# A line between two devices of the row that are not neighbours passes over the row, at a height of its own.
LANE = 9                             # between two lines that run side by side
ARC = 11                             # between two links that pass over the row of devices at different heights
RADIUS = 19                          # of a node, as the page draws it (static/js/topology.js)
SERVICE = {"dc": "Directory", "epo": "Endpoint protection (ePO)", "siem": "Logging (Splunk)", "scanner": "Vulnerability scanning"}


def _tree(root: System, systems: list[System]) -> list[System]:
    """The root and every ATO under it, parents first."""
    by_parent = defaultdict(list)
    for system in systems:
        if system.parent_id and system.parent_id != system.pk:
            by_parent[system.parent_id].append(system)
    out, queue, seen = [], [root], set()
    while queue:
        system = queue.pop(0)
        if system.pk in seen:
            continue
        seen.add(system.pk)
        out.append(system)
        queue.extend(sorted(by_parent.get(system.pk, []), key=lambda s: s.acronym))
    return out


def _sources(view: hosts.HostView) -> list[dict]:
    """Which of the sources on file know this system, and how recently."""
    asset, out = view.asset, []
    if asset.last_checklist_at:
        out.append({"key": "stig", "label": "STIG checklists", "when": asset.last_checklist_at.isoformat()})
    if asset.last_scan_at:
        out.append({"key": "scan", "label": "Vulnerability scan" + ("" if asset.last_scan_credentialed is not False else " (no credentials)"), "when": asset.last_scan_at.isoformat()})
    if view.endpoint is not None:
        out.append({"key": "epo", "label": f"Trellix ePO ({view.endpoint.server.name})", "when": view.endpoint.last_update.isoformat() if view.endpoint.last_update else ""})
    if view.facts is not None:
        out.append({"key": "pull", "label": "Host scan", "when": view.facts.collected_at.isoformat()})
    if view.device is not None:
        out.append({"key": "device", "label": f"Device information ({view.device.get_source_display().lower()})", "when": view.device.updated_at.isoformat()})
    return out


def _node(view: hosts.HostView, system: System) -> dict:
    asset, place = view.asset, view.place
    checks = {key: {"state": check.state, "value": check.value, "detail": check.detail, "source": check.source, "label": check.label if key != "device" else "Software / firmware"}
              for key, check in view.checks.items() if check.state != hosts.NA}
    return {
        "id": f"a{asset.pk}", "asset": asset.pk, "label": asset.hostname, "role": view.role, "role_label": hosts.ROLE_LABEL.get(view.role, view.role.title()),
        "icon": ICON.get(view.role, "server"), "infra": view.role in INFRA, "ato": f"s{system.pk}", "ato_label": system.acronym,
        "subnet": f"n{view.subnet.pk}" if view.subnet is not None else "", "ip": asset.ip_address, "os": asset.os_name, "fqdn": asset.fqdn,
        "cat1": view.cat1, "critical": view.critical, "high": view.high, "verdict": view.verdict, "blockers": view.blockers, "checks": checks,
        "software": [{"label": item.label, "version": item.version, "ok": item.ok, "source": item.source} for item in view.software.values()],
        "device": ({"vendor": view.device.vendor, "model": view.device.model, "software": f"{view.device.software} {view.device.software_version}".strip(),
                    "firmware": view.device.firmware_version} if view.device is not None else None),
        "sources": _sources(view), "shared": False, "also": [], "url": reverse("asset_detail", args=[asset.pk]),
        # what its checklists' asset block says of it (validation/placement.py): shown as it was written, and what the
        # picture's connections are drawn from
        "function": place.function if place else "", "site": place.site if place else "", "placement": [list(pair) for pair in (place.read if place else [])],
        "stated_role": asset.stated_role, "tech_area": asset.tech_area, "stigs": list(view.stigs)[:14], "virtual": bool(place and place.hosted_on),
        "cluster": place.cluster if place else "", "host": "", "guests": 0, "wired": [],
        # when anything last saw it, and by what (validation/correlate.py): one that nothing has seen for months is drawn apart
        "stale": view.stale, "seen": view.last_seen.isoformat() if view.last_seen else "", "seen_by": view.seen_by, "seen_days": view.seen_days,
        "sightings": [{"label": item.label, "tier": item.tier, "when": item.when.isoformat() if item.when else ""} for item in (view.seen.newest() if view.seen else [])],
        "addresses": list(view.addresses), "macs": list(view.macs),
        # how badly it stands, for the colour of the node: 3 CAT I or critical, 2 something else open, 1 not verified, 0 fine
        "level": 3 if view.cat1 or view.critical else 2 if view.blockers else 1 if view.verdict == "unverified" else 0,
    }


def _some(names: list[str], limit: int = 6) -> str:
    names = sorted(names)
    return ", ".join(names[:limit]) + ("…" if len(names) > limit else "")


BASIS_LABEL = {"stated": "Entered by a person", "device": "From the devices' own output", "seen": "From what answered on the network", "host": "From host scans",
               "recorded": "Recorded in the checklists and the data", "assumed": "Assumed"}
INFRA_NEIGHBOR = correlate.INFRA_WORDS


def _when(moment) -> str:
    return f"{moment:%d %b %Y}" if moment is not None else "no date"


def _device_panel(item, names: dict) -> dict:
    """What a device's own output says, for the panel of its node: its routed interfaces, its ports in a few counts."""
    facts = item.facts
    ports = facts.get("interfaces", [])
    routed = [{"name": port["name"], "address": f"{port['address']}/{port['prefix']}" if port.get("prefix") is not None else port["address"], "vlan": port.get("vlan"),
               "zone": port.get("zone") or "", "description": port.get("description") or "", "virtual": port.get("virtual") or []}
              for port in ports if port.get("address") and not port.get("shutdown")][:24]
    access = [port for port in ports if port.get("mode") == "access" and not re.match(r"^(vlan|lo|po|port-channel)", port["name"], re.I)]
    return {"evidence": item.pk, "platform": item.platform, "captured": item.captured_at.isoformat(), "captured_known": item.captured_known, "interfaces": routed,
            "ports": {"access": len(access), "up": sum(1 for port in access if port.get("status") == "up"), "shut": sum(1 for port in access if port.get("shutdown")),
                      "secured": sum(1 for port in access if port.get("port_security") or port.get("dot1x")),
                      "open": sum(1 for port in access if not port.get("shutdown") and not (port.get("port_security") or port.get("dot1x")))},
            "vlans": len(facts.get("vlans", [])), "neighbors": len(facts.get("neighbors", [])), "arp": len(facts.get("arp", [])), "mac": len(facts.get("mac", [])),
            "notes": facts.get("notes", [])[:6], "accounts": len(facts.get("accounts", [])),
            "services": {key: value for key, value in (facts.get("services") or {}).items() if value}}


def graph(root: System) -> dict:
    """Boundaries, subnets, nodes and edges of a domain, without positions."""
    systems = _tree(root, list(System.objects.filter(is_active=True)))
    depth = {root.pk: 0}
    for system in systems[1:]:
        depth[system.pk] = depth.get(system.parent_id, 0) + 1
    views = {system.pk: hosts.views(system) for system in systems}
    subnets = {system.pk: list(Subnet.objects.filter(system=system)) for system in systems}
    by_system = {f"s{system.pk}": system for system in systems}
    picture = correlate.picture(root)
    now = timezone.now()
    outputs = {item.asset_id: item for item in Evidence.objects.filter(pk__in=list(picture.devices.values()))}

    # ---- nodes, with a machine that several ATOs list drawn once ---------------------------------------------------
    nodes: dict[str, dict] = {}
    places: dict[str, object] = {}                       # node id -> what its checklists say of where it sits
    by_name: dict[tuple[str, str], str] = {}             # (host name, address) -> the node that stands for it
    by_short: dict[str, str] = {}                        # a host as a comment names it -> its node
    owner_of: dict[int, str] = {}                        # asset id -> node id
    for system in systems:                               # parents first: the owner of a shared machine is the outermost ATO that lists it
        for view in views[system.pk]:
            key = (view.asset.hostname.lower(), (view.asset.ip_address or "").strip())
            twin = by_name.get(key) or (by_name.get((key[0], "")) if not key[1] else None)
            if twin is not None and nodes[twin]["ato"] != f"s{system.pk}":
                node = nodes[twin]
                node["shared"] = True
                node["also"].append({"ato": f"s{system.pk}", "label": system.acronym, "asset": view.asset.pk, "cat1": view.cat1, "critical": view.critical})
                node["cat1"], node["critical"], node["high"] = max(node["cat1"], view.cat1), max(node["critical"], view.critical), max(node["high"], view.high)
                node["level"] = max(node["level"], 3 if view.cat1 or view.critical else 0)
                owner_of[view.asset.pk] = twin
                if view.place and not places.get(twin):
                    places[twin] = view.place
                if not view.stale:
                    node["stale"] = False                 # seen as another ATO's asset: it is there
                continue
            node = _node(view, system)
            nodes[node["id"]] = node
            by_name[key] = node["id"]
            by_short.setdefault(placement.short(view.asset.hostname), node["id"])
            if view.asset.fqdn:
                by_short.setdefault(placement.short(view.asset.fqdn), node["id"])
            owner_of[view.asset.pk] = node["id"]
            if view.place:
                places[node["id"]] = view.place
            output = outputs.get(view.asset.pk)
            if output is not None:
                node["output"] = _device_panel(output, {})
    for node in nodes.values():
        if node["role"] in hosts.SHARED_ROLES and any(depth[s.pk] > depth[int(node["ato"][1:])] for s in systems):
            node["service"] = SERVICE.get(node["role"], "")
    stale = {ident for ident, node in nodes.items() if node["stale"]}

    # ---- boundaries and subnets ------------------------------------------------------------------------------------
    boundaries = []
    for system in systems:
        mine = [node for node in nodes.values() if node["ato"] == f"s{system.pk}"]
        boundaries.append({
            "id": f"s{system.pk}", "system": system.pk, "label": system.acronym, "name": system.name, "parent": f"s{system.parent_id}" if system.pk != root.pk else "",
            "depth": depth[system.pk], "domain": system.pk == root.pk and len(systems) > 1, "auth": system.get_auth_status_display(),
            "atd": system.atd_date.isoformat() if system.atd_date else "", "type": system.system_type,
            "counts": {"systems": len(mine), "cat1": sum(n["cat1"] for n in mine), "critical": sum(n["critical"] for n in mine),
                       "blocked": sum(1 for n in mine if n["verdict"] == "blocked"), "ready": sum(1 for n in mine if n["verdict"] == "ready"),
                       "stale": sum(1 for n in mine if n["stale"])},
            "subnets": [{"id": f"n{subnet.pk}", "label": subnet.name, "cidr": subnet.cidr, "vlan": subnet.vlan, "zone": subnet.zone, "zone_label": subnet.get_zone_display(),
                         "shared": subnet.shared, "gateway": subnet.gateway, "description": subnet.description,
                         "learned": subnet.origin != Subnet.Origin.PERSON, "origin": subnet.origin, "origin_label": subnet.get_origin_display(),
                         "device": subnet.device} for subnet in subnets[system.pk]],
        })
    subnet_by_cidr = {subnet.cidr: (subnet, system) for system in systems for subnet in subnets[system.pk]}
    subnet_ato = {f"n{subnet.pk}": f"s{system.pk}" for system in systems for subnet in subnets[system.pk]}

    # ---- what is on the network and on no list -----------------------------------------------------------------------
    # Something on no list belongs to the ATO whose subnet its address is on. Drawn with the whole domain, what is on
    # nobody's subnet stands with the domain. Drawn of one enclave, what is on another ATO's network is not this
    # picture's (it is in that ATO's, and in the domain's), unless a device of this picture is what saw it.
    drawn = {system.pk: system for system in systems}
    whole = not root.parent_id or root.parent_id == root.pk or root.parent_id not in {item.pk for item in System.objects.filter(is_active=True).only("pk")}
    for found in picture.unknown:
        if found.system in drawn:
            system = drawn[found.system]
        elif whole or (found.device in owner_of and not found.heard):
            system = root
        else:
            continue
        ident = "u" + found.address.replace(".", "-").replace(":", "-")
        role = found.role or {"hypervisor": "hypervisor", "network": "network"}.get(found.kind, "unknown")
        last = found.last
        nodes[ident] = {
            "id": ident, "asset": None, "label": found.label, "role": role, "role_label": hosts.ROLE_LABEL.get(role, role.title()), "icon": ICON.get(role, "circle-help"),
            "infra": False, "ato": f"s{system.pk}", "ato_label": system.acronym, "ip": found.address,
            "subnet": f"n{found.subnet}" if found.subnet and subnet_ato.get(f"n{found.subnet}") == f"s{system.pk}" else "",
            "os": found.os, "fqdn": found.names[0] if found.names else "", "cat1": 0, "critical": 0, "high": 0, "verdict": "", "blockers": [], "checks": {}, "software": [],
            "device": None, "sources": [{"key": item.tier, "label": item.label, "when": item.when.isoformat() if item.when else ""} for item in found.seen][:6],
            "shared": False, "also": [], "url": "", "function": "", "site": "", "placement": [], "stated_role": "", "tech_area": "", "stigs": [], "virtual": False,
            "cluster": "", "host": "", "guests": 0, "wired": [], "level": 0, "unknown": True, "stale": False, "mac": found.mac, "vendor": found.vendor,
            "why": found.why, "ports": found.ports, "seen": last.isoformat() if last else "", "seen_by": found.seen[-1].label if found.seen else "",
            "addresses": [found.address], "macs": [found.mac] if found.mac else [], "behind": found.behind, "heard": found.heard,
        }
        if found.device in owner_of and not found.heard:
            nodes[ident]["wired"].append({"id": owner_of[found.device], "port": found.port, "basis": "device"})
            nodes[ident]["attached"] = {"switch": owner_of[found.device], "switch_label": nodes[owner_of[found.device]]["label"], "port": found.port, "vlan": found.vlan,
                                        "behind": found.behind}

    # ---- edges -----------------------------------------------------------------------------------------------------
    edges: list[dict] = []
    seen: set[tuple] = set()
    conflicts: list[dict] = [dict(item) for item in picture.conflicts]

    def edge(a: str, b: str, kind: str, basis: str, label: str = "", why: str = "", **extra) -> bool:
        if not a or not b or a == b or a in stale or b in stale:
            return False                                  # (a machine nothing has seen for months shapes nothing in the picture)
        key = (min(a, b), max(a, b), kind if kind not in ("uplink", "trunk", "external") else "link")
        if key in seen:
            return False
        seen.add(key)
        edges.append({"id": f"e{len(edges) + 1}", "a": a, "b": b, "kind": kind, "basis": basis, "label": label, "why": why, **extra})
        return True

    def ato_of(ident: str) -> str:
        return nodes[ident]["ato"] if ident in nodes else ident if ident.startswith("s") else subnet_ato.get(ident, "")

    externals: dict[str, dict] = {}

    def outside(name: str, system: System, said: str = "") -> str:
        ident = "x" + "".join(ch for ch in name.lower() if ch.isalnum())[:40]
        externals.setdefault(ident, {"id": ident, "label": name, "role": "external", "role_label": "Outside every ATO on file", "icon": ICON["external"], "ato": f"s{system.pk}",
                                     "subnet": "", "external": True, "level": 0, "cat1": 0, "critical": 0, "high": 0, "checks": {}, "sources": [], "shared": False, "also": [],
                                     "infra": True, "ato_label": system.acronym, "software": [], "device": None, "blockers": [], "verdict": "", "ip": "", "os": "", "url": "",
                                     "function": said, "site": "", "placement": [], "stigs": [], "virtual": False, "host": "", "guests": 0, "wired": [], "cluster": "",
                                     "stale": False})
        return ident

    def end(asset_id, label: str, system: System) -> str:
        if asset_id and asset_id in owner_of:
            return owner_of[asset_id]
        name = (label or "").strip()
        return outside(name, system) if name else ""

    def named(found: placement.End, system: System, *, may_be_outside: bool = False) -> str:
        """The node a comment names; something outside every ATO when it names no asset and says (or may mean) so."""
        ident = by_short.get(found.key)
        if ident is None and (may_be_outside or found.external):
            return outside(found.name, system, found.note)
        return ident or ""

    def holder(ident: str) -> str:
        """What stands for a machine in a line drawn for several of them: its subnet's box, else the machine itself."""
        return nodes[ident]["subnet"] or ident

    def label_of(ident: str) -> str:
        if ident in nodes:
            return nodes[ident]["label"]
        if ident in externals:
            return externals[ident]["label"]
        return next((subnet["label"] for boundary in boundaries for subnet in boundary["subnets"] if subnet["id"] == ident), ident)

    def system_of(ident: str) -> System:
        return by_system.get(ato_of(ident), root)

    # stated: the links somebody entered
    way_up: set[str] = set()                              # devices, subnets and ATOs whose way up is on file: nothing is assumed for them
    for link in Link.objects.filter(system__in=systems).select_related("system"):
        a, b = end(link.a_asset_id, link.a_label, link.system), end(link.b_asset_id, link.b_label, link.system)
        edge(a, b, link.kind, "stated", link.service or link.get_kind_display(), link.note or f"Entered by {link.created_by or 'somebody'} (Links entered, below the map).", link=link.pk)
        if link.kind in (Link.Kind.UPLINK, Link.Kind.TRUNK, Link.Kind.EXTERNAL):
            way_up.update((a, b))

    # device: what the network's own devices say. Believed before anything written about them.
    heard_on: dict[tuple[str, str], str] = {}             # (a device, its port) -> what it hears there (CDP, LLDP)
    links: dict[tuple[str, str], list] = defaultdict(list)
    unlisted = {node["ip"]: ident for ident, node in nodes.items() if node.get("unknown")}
    strangers: dict[tuple[str, str], str] = {}            # (a device, its port) -> what it hears there that no ATO lists
    for asset_id, local, other, other_name, other_port, platform, when, capabilities, heard_at in picture.neighbors:
        a = owner_of.get(asset_id)
        if a is None:
            continue
        if other is not None and other in owner_of:
            b = owner_of[other]
        elif heard_at and unlisted.get(heard_at) in nodes:
            b = unlisted[heard_at]                        # on a subnet on file and on no list: drawn where it is, as what is not listed
            strangers[(a, cisco.port(local))] = b
        elif INFRA_NEIGHBOR.search(f"{platform} {capabilities}") or re.search(r"\b(Router|Switch)\b|\b[RS]\b", capabilities):
            b = outside(placement.short(other_name) or other_name, system_of(a), f"A device {nodes[a]['label']} hears on {local}" + (f" ({platform})" if platform else "")
                        + ": not an asset of any ATO on file.")
            externals[b]["unlisted"] = True
            strangers[(a, cisco.port(local))] = b
        else:
            continue
        links[(min(a, b), max(a, b))].append((a, local, other_port, when))
        heard_on[(a, cisco.port(local))] = b
    for (a, b), found in links.items():
        ports = sorted({(cisco.port(local), _far_port(far)) if first == a else (_far_port(far), cisco.port(local)) for first, local, far, _when_ in found})
        newest = max(item[3] for item in found)
        speaker = sorted({label_of(first) for first, *_rest in found})
        both = all(ident in nodes and nodes[ident]["role"] in ("switch", "network") for ident in (a, b))
        label = f"{ports[0][0]} ↔ {ports[0][1]}".strip(" ↔") if len(ports) == 1 else f"{len(ports)} links"
        edge(a, b, "external" if b.startswith("x") or a.startswith("x") else "trunk" if both else "uplink", "device", label,
             f"{' and '.join(speaker)} {'name' if len(speaker) > 1 else 'names'} the other as a neighbour (CDP / LLDP, {_when(newest)}): "
             + ", ".join(f"{left} to {right}" if right else left for left, right in ports[:6]) + ("…" if len(ports) > 6 else "") + ".", count=len(ports), ports=[list(pair) for pair in ports[:12]])
        way_up.update((a, b))
    asset_names = {asset_id: nodes[ident]["label"] for asset_id, ident in owner_of.items() if ident in nodes}
    for net in picture.nets:
        routers = [owner_of[asset_id] for asset_id in net.routers if asset_id in owner_of]
        if net.transit:
            ends = list(dict.fromkeys(owner_of[asset_id] for asset_id, _port, _address in net.devices if asset_id in owner_of))
            if len(ends) == 2:
                ports = {owner_of[asset_id]: port for asset_id, port, _address in net.devices if asset_id in owner_of}
                if edge(ends[0], ends[1], "uplink", "device", net.cidr, f"Both have an interface on {net.cidr}: {label_of(ends[0])} {ports[ends[0]]} and "
                        f"{label_of(ends[1])} {ports[ends[1]]} (their configurations, {_when(net.when)})."):
                    way_up.update(ends)
            continue
        found = subnet_by_cidr.get(net.cidr)
        if found is None:
            continue
        box = f"n{found[0].pk}"
        for router in routers:
            port = next((port for asset_id, port, _address in net.devices + net.managed if owner_of.get(asset_id) == router), "")
            if edge(box, router, "uplink", "device", f"gateway · {cisco.port(port)}" if port else "gateway",
                    (f"{port} of {label_of(router)}" if port else label_of(router)) + f" is on {net.cidr}"
                    + (f" and answers {net.gateway}, the address its machines route through" if net.gateway else "") + f" (the devices' configurations, {_when(net.when)})."):
                way_up.add(box)
    # which port of which switch a machine is on, from the switches' own tables
    plugged: dict[tuple[str, str], list] = defaultdict(list)
    attached: dict[str, str] = {}                         # a node -> the switch its MAC address was learned on
    legs: dict[str, set[str]] = defaultdict(set)          # a node -> every switch it is on a port of (a machine on a pair is on two)
    for asset_id, found in picture.attachments.items():
        ident, switch = owner_of.get(asset_id), owner_of.get(found.device)
        if ident is None or switch is None or ident in stale or ident == switch or nodes[ident]["infra"]:
            continue
        node = nodes[ident]
        others = [(owner_of[device], port) for device, port in found.also if device in owner_of and owner_of[device] not in (ident, switch)]
        node["attached"] = {"switch": switch, "switch_label": nodes[switch]["label"], "port": found.port, "vlan": found.vlan, "when": found.when.isoformat(),
                            "shared": found.shared_with, "also": [{"switch": other, "switch_label": nodes[other]["label"], "port": port} for other, port in others]}
        node["wired"].append({"id": switch, "port": cisco.port(found.port), "basis": "device"})
        node["wired"] += [{"id": other, "port": cisco.port(port), "basis": "device"} for other, port in others]
        attached[ident] = switch
        legs[ident] = {switch} | {other for other, _port in others}
        if found.behind is not None and found.behind in owner_of and not node["host"]:
            node["host"], node["host_basis"] = owner_of[found.behind], "device"
            nodes[node["host"]]["guests"] += 1
            node["virtual"] = True
            continue                                       # it is behind the hypervisor on that port: the hypervisor's line is its line
        plugged[(holder(ident), switch)].append((node["label"], cisco.port(found.port)))
        for other, port in others:
            plugged[(holder(ident), other)].append((node["label"], cisco.port(port)))
    for ident, node in nodes.items():
        if node.get("unknown") and node.get("attached") and ident not in attached:
            switch, port = node["attached"]["switch"], cisco.port(node["attached"]["port"])
            attached[ident] = switch
            between = strangers.get((switch, port))
            if between and between != ident:
                # learned on the port that leads to a device nobody listed: it is behind that device, and is drawn so
                node["wired"] = [{"id": between, "port": "", "basis": "device"}] if between in nodes else node["wired"]
                edge(ident, between, "uplink", "device", "", f"{nodes[switch]['label']} learned the address of {node['label']} on {node['attached']['port']}, the port on which it hears "
                     f"{label_of(between)}: {node['label']} is behind {label_of(between)}, which no ATO lists.")
                continue
            plugged[(holder(ident), switch)].append((node["label"], port))
    for (held, switch), found in plugged.items():
        count = len(found)
        single = held in nodes
        listed = ", ".join(f"{name} on {port}" for name, port in sorted(found)[:8]) + ("…" if count > 8 else "")
        why = (f"{listed}. " if single else f"{count} machine{'s' if count != 1 else ''} of {label_of(held)}: {listed}. ") + \
            f"{nodes[switch]['label']} learned {'their addresses' if count != 1 else 'its address'} on {'those ports' if count != 1 else 'that port'} (its MAC address table)."
        if edge(held, switch, "uplink", "device", found[0][1] if single else f"{count} port{'s' if count != 1 else ''}", why, count=count):
            way_up.add(held)
    # the way out: where a device's default route points
    ways_out: list[tuple[str, str, object]] = []           # (the device, the next hop's address, when): a route that leaves every ATO on file
    outer = {net.gateway for net in picture.nets if net.beyond}       # the gateways no device on file has: the far side of a link out
    for asset_id, prefix, via, hop, when in picture.routes:
        a = owner_of.get(asset_id)
        if a is None or prefix not in ("0.0.0.0/0", "::/0"):
            continue
        if hop is not None and hop in owner_of:
            b = owner_of[hop]
            # a switch's own default gateway is how its management reaches out, over links that are drawn already:
            # a line for it is drawn only where nothing else says how the device is linked
            if a not in way_up and edge(a, b, "uplink", "device", "default route",
                                        f"The default route of {label_of(a)} points at {via}, an address of {label_of(b)} (its configuration, {_when(when)})."):
                way_up.add(a)
        elif via in unlisted:
            # it routes through something that is on the network and on no list: said, because it matters
            if edge(a, unlisted[via], "uplink", "device", "default route", f"The default route of {label_of(a)} points at {via} (its configuration, {_when(when)}): "
                    f"an address on the network that no ATO lists as an asset."):
                way_up.add(a)
        else:
            inside = [subnet for group in subnets.values() for subnet in group if correlate.common.is_address(via) and subnet.holds(via)]
            if not inside or any(subnet.zone == Subnet.Zone.DMZ for subnet in inside) or via in outer:
                ways_out.append((a, via, when))            # it leaves the enclave: drawn once what is written of the device's links is (below)
    for a_id, b_id, how in picture.peers:
        if a_id in owner_of and b_id in owner_of:
            edge(owner_of[a_id], owner_of[b_id], "peer", "device", how, f"{label_of(owner_of[a_id])} names {label_of(owner_of[b_id])} as the other half of its pair ({how}, its configuration).")
    leaning: dict[tuple[str, str, str], list] = defaultdict(list)
    for asset_id, kinds in picture.services.items():
        a = owner_of.get(asset_id)
        for kind, servers in kinds.items():
            for server in servers:
                if a is not None and server in owner_of and owner_of[server] != a:
                    leaning[(ato_of(a), owner_of[server], kind)].append(label_of(a))
    words = {"ntp": "time (NTP)", "syslog": "logs (syslog)", "aaa": "logins (AAA)", "dns": "names (DNS)", "snmp": "SNMP traps", "dhcp_relay": "DHCP relay"}
    grouped: dict[tuple[str, str], list] = defaultdict(list)
    for (ato, server, kind), names in leaning.items():
        grouped[(ato, server)].append((kind, sorted(set(names))))
    for (ato, server), found in grouped.items():
        devices = sorted({name for _kind, names in found for name in names})
        kinds = [words.get(kind, kind) for kind, _names in sorted(found)]
        edge(ato, server, "depends", "device", kinds[0] if len(kinds) == 1 else f"{len(kinds)} services",
             f"{len(devices)} device{'s' if len(devices) != 1 else ''} of {by_system[ato].acronym} ({_some(devices)}) {'are' if len(devices) != 1 else 'is'} configured to take "
             f"{', '.join(kinds)} from {label_of(server)} (their configurations).", cross=ato_of(server) != ato, count=len(devices))

    # host and seen: where no device's configuration says who routes a subnet, the machines on it do
    votes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for asset_id, gateway in picture.gateways.items():
        ident, router = owner_of.get(asset_id), picture.holder.get(gateway)
        if ident and router in owner_of and nodes[ident]["subnet"] and ident not in stale:
            votes[nodes[ident]["subnet"]][owner_of[router]] += 1
    for box, counts in votes.items():
        if box in way_up:
            continue
        device, count = max(counts.items(), key=lambda item: item[1])
        if edge(box, device, "uplink", "host", "gateway", f"{count} machine{'s' if count != 1 else ''} of {label_of(box)} give an address of {label_of(device)} as their gateway "
                "(host scans)."):
            way_up.add(box)

    # recorded: what the checklists' asset blocks say (validation/placement.py). A device's uplinks and a pair are a
    # line each; what many machines say alike (the switch they are patched to, their vCenter, their datastore's filer,
    # the service they lean on) is one line for all of them, which says how many it stands for. Where the network's
    # own devices have said something else, their word stands and the difference is listed.
    patched: dict[tuple[str, str], list[str]] = defaultdict(list)       # (what holds them, the switch) -> the machines
    managed: dict[tuple[str, str], list[str]] = defaultdict(list)
    stored: dict[tuple[str, str], list[str]] = defaultdict(list)
    gateways: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    acronyms = {system.acronym: f"s{system.pk}" for system in systems}
    leaned: dict[tuple[str, str], list[str]] = defaultdict(list)        # (the ATO that leans, what holds the service) -> the machines
    for ident, place in places.items():
        node = nodes[ident]
        if ident in stale:
            continue
        system = by_system[node["ato"]]
        said = f"The STIG checklists of {node['label']} say so in their target comment"
        for up in place.uplinks:
            target = named(up, system, may_be_outside=True)
            # Held against the devices' own word where that word is about the very port: somebody else heard on the port
            # the checklist names, at either end. That a device hears other neighbours elsewhere contradicts nothing.
            port = cisco.port(up.port) if up.port else ""
            mine = heard_on.get((ident, port)) if port else None
            theirs = heard_on.get((target, port)) if port and target else None
            other, where = (mine, ident) if mine not in (None, target) else (theirs, target) if theirs not in (None, ident) else (None, "")
            if target and other is not None and not target.startswith("x"):
                conflicts.append({"about": "uplink", "node": ident, "label": node["label"], "says": f"its checklists say “Uplink: {up.name} {up.port}”".replace(" ”", "”"),
                                  "but": f"{label_of(where)} hears {label_of(other)} on {up.port} (CDP / LLDP, its own output)", "tier": "device"})
                continue
            edge(ident, target, "external" if target.startswith("x") else "uplink", "recorded", up.port, f"{said}: “Uplink: {up.name} {up.port}”.".replace(" ”", "”"))
            if target:
                way_up.add(ident)
        if place.peer and placement.short(place.peer) in by_short:
            edge(ident, by_short[placement.short(place.peer)], "peer", "recorded", "pair", f"{said}: its other half is {place.peer}.")
        said_ports = [(found, named(found, system)) for found in place.connected]
        if ident in attached and any(target for _found, target in said_ports):
            # The switches' own tables say where it is: what its checklists say of it is held against them, whole. A
            # machine on a pair of switches is on both; one that shares its port (behind a hypervisor) is not judged.
            on = legs.get(ident) or {attached[ident]}
            if any(target in on for _found, target in said_ports):
                node["attached"]["agrees"] = True
            elif node.get("attached", {}).get("shared", 0) == 0:
                written = ", ".join(f"{found.name} {found.port}".strip() for found, target in said_ports if target)
                conflicts.append({"about": "port", "node": ident, "label": node["label"], "says": f"its checklists say “Connected to: {written}”",
                                  "but": f"{node['attached']['switch_label']} has its address on {node['attached']['port']} (its MAC address table, "
                                         f"{_when(picture.attachments[node['asset']].when) if node.get('asset') in picture.attachments else 'on file'})", "tier": "device"})
        for found, target in said_ports:
            if not target:
                continue
            if ident in attached:
                continue
            if node["host"] and node.get("host_basis") == "device":
                continue
            patched[(holder(ident), target)].append(node["label"])
            node["wired"].append({"id": target, "port": found.port, "basis": "recorded"})
        if place.hosted_on and placement.short(place.hosted_on) in by_short:
            said_host = by_short[placement.short(place.hosted_on)]
            if node["host"] and node["host"] != said_host and node.get("host_basis") == "device":
                nodes[node["host"]]["guests"] -= 1
                node["host"] = ""
            if not node["host"]:
                node["host"], node["host_basis"] = said_host, "recorded"
                nodes[said_host]["guests"] += 1
        for found in place.managed_by:
            target = named(found, system)
            if target:
                managed[(target, holder(ident))].append(node["label"])
        for found in place.storage:
            target = named(found, system)
            if target:
                stored[(holder(ident), target)].append(node["label"])
        if place.gateway_device and node["subnet"] and placement.short(place.gateway_device) in by_short:
            gateways[node["subnet"]][by_short[placement.short(place.gateway_device)]] += 1
        for acronym in placement.served(place.serves, list(acronyms)):
            if acronyms[acronym] != node["ato"] and not node["infra"]:
                leaned[(acronyms[acronym], holder(ident))].append(node["label"])

    # A default route that leaves every ATO on file is the device's own word for a link out. Where its checklists or a
    # person named what is out there, that line is the same link, and the route is said on it; else the next hop is
    # drawn as what it is: an address outside.
    link_names = {net.gateway: net.name for net in picture.nets if net.beyond and net.name and net.name != net.cidr}
    for a, via, when in ways_out:
        route = f"The default route of {label_of(a)} points at {via} (its configuration, {_when(when)}); no asset on file is known by that address."
        out = next((item for item in edges if item["kind"] == "external" and a in (item["a"], item["b"])), None)
        if out is not None:
            if out["basis"] == "recorded":
                out["basis"] = "device"                    # the device itself says it has a way out: the name of what is there is its checklists'
            out["why"] = f"{out['why']} {route}".strip()
            out["route"] = via
            continue
        # One firewall or router it is written to go up to, and no word of its own on who has that address: the route
        # is, as far as anything on file says, that link. It is said on the link; a second thing is not drawn beside it.
        ups = [item for item in edges if item["kind"] == "uplink" and item["basis"] in ("recorded", "stated") and a in (item["a"], item["b"])
               and nodes.get(item["b"] if item["a"] == a else item["a"], {}).get("role") in ("firewall", "router")]
        if len(ups) == 1:
            other = ups[0]["b"] if ups[0]["a"] == a else ups[0]["a"]
            ups[0]["why"] = (f"{ups[0]['why']} {route} It is taken to be {label_of(other)}'s: bring in that device's own output, and the picture says so from its interfaces.").strip()
            ups[0]["route"] = via
            continue
        name = link_names.get(via, "")
        b = outside(f"{name} · {via}" if name else f"Next hop {via}", system_of(a), f"Where the default route of {label_of(a)} points. No asset of any ATO on file is known by that address.")
        if edge(a, b, "external", "device", "default route", route):
            way_up.add(a)

    for (held, switch), names in patched.items():
        count = len(names)
        edge(held, switch, "uplink", "recorded", f"{count} port{'s' if count != 1 else ''}" if held != switch and not held.startswith("a") else "",
             f"{count} machine{'s' if count != 1 else ''} of {label_of(held)} ({_some(names)}) say in their checklists that they are patched to {nodes[switch]['label']}.", count=count)
        way_up.add(held)
    for subnet_id, counts in gateways.items():
        device, count = max(counts.items(), key=lambda item: item[1])
        routed = [item for item in edges if item["a"] == subnet_id and item["basis"] in ("device", "host") and item["label"].startswith("gateway")]
        if routed:
            if all(item["b"] != device for item in routed):
                conflicts.append({"about": "gateway", "node": subnet_id, "label": label_of(subnet_id),
                                  "says": f"the checklists of {count} machine{'s' if count != 1 else ''} name {nodes[device]['label']} as the device their gateway is on",
                                  "but": f"{_some([label_of(item['b']) for item in routed])} routes it ({BASIS_LABEL[routed[0]['basis']].lower()})", "tier": routed[0]["basis"]})
            continue
        edge(subnet_id, device, "uplink", "recorded", "gateway",
             f"The checklists of {count} machine{'s' if count != 1 else ''} of {label_of(subnet_id)} name {nodes[device]['label']} as the device their gateway is on.", count=count)
        way_up.add(subnet_id)
    for (manager, held), names in managed.items():
        count = len(names)
        edge(manager, held, "manages", "recorded", f"manages {count}",
             f"{count} machine{'s' if count != 1 else ''} ({_some(names)}) say in their checklists that they are managed by {nodes[manager]['label']}.", count=count)
    for (held, filer), names in stored.items():
        count = len(names)
        edge(held, filer, "storage", "recorded", "datastores",
             f"{count} machine{'s' if count != 1 else ''} ({_some(names)}) say in their checklists that their storage is on {nodes[filer]['label']}.", count=count)
    for (ato, held), names in leaned.items():
        count = len(names)
        roles = sorted({nodes[by_short[placement.short(name)]]["role_label"] for name in names if placement.short(name) in by_short})
        edge(ato, held, "depends", "recorded", roles[0] if len(roles) == 1 else f"{count} services",
             f"{count} machine{'s' if count != 1 else ''} of {label_of(held)} ({_some(names)}) say in their checklists that they serve {by_system[ato].acronym}: "
             f"{by_system[ato].acronym} inherits what they provide.", cross=True, count=count)

    for system in systems:
        ident = f"s{system.pk}"
        mine = [node for node in nodes.values() if node["ato"] == ident and not node["stale"] and not node.get("unknown")]
        firewalls = [n for n in mine if n["role"] == "firewall"]
        routers = [n for n in mine if n["role"] == "router"]
        switches = sorted((n for n in mine if n["role"] in ("switch", "network")), key=lambda n: ("core" not in n["label"].lower(), n["label"]))
        core = switches[0] if switches else None
        # assumed: the spine, from the kinds of device, for whatever has no way up on file
        assumed = ("No cabling is on file: drawn from the kinds of device. Bring in the device's own output (Network evidence: a show tech-support, a configuration), "
                   "say the real link in its checklists (“Uplink: …” in the target comment), or enter it under Links entered, below the map.")
        for fw in firewalls:
            if fw["id"] in way_up:
                continue
            for target in (routers[:1] or ([core] if core else [])):
                if target["id"] not in way_up:
                    edge(fw["id"], target["id"], "uplink", "assumed", "", assumed)
        for router in routers:
            if core and router["id"] not in way_up and core["id"] not in way_up:
                edge(router["id"], core["id"], "uplink", "assumed", "", assumed)
        for switch in switches[1:]:
            if switch["id"] not in way_up:
                edge(switch["id"], core["id"], "trunk", "assumed", "", assumed)
        # a subnet hangs off its gateway where one is given and is a device on file; else off a switch
        access = switches[1:] or switches
        for index, subnet in enumerate(subnets[system.pk]):
            box = f"n{subnet.pk}"
            gateway = next((n for n in nodes.values() if subnet.gateway and not n.get("unknown") and not n["stale"] and
                            (n["ip"] == subnet.gateway.strip() or subnet.gateway.strip() in n.get("addresses", []))), None) if box not in way_up else None
            if gateway is not None:
                edge(box, gateway["id"], "uplink", "recorded", "gateway", f"{subnet.gateway} is the gateway entered for {subnet.name}, and it is the address of {gateway['label']}.")
            elif box in way_up:
                continue
            elif not any(n["subnet"] == box and not n["infra"] for n in mine):
                continue                              # nothing but the devices themselves is on it (a management subnet): it hangs off nothing
            elif access:
                edge(box, access[index % len(access)]["id"], "uplink", "assumed", "", assumed)
            elif routers or firewalls:
                edge(box, (routers or firewalls)[0]["id"], "uplink", "assumed", "", assumed)
        # a boundary inside another reaches it through the parent's network: its own firewall or router to the parent's core
        if system.pk != root.pk and system.parent_id in views:
            parent_id = f"s{system.parent_id}"
            reaches = any(item["kind"] in ("uplink", "trunk") and {ato_of(item["a"]), ato_of(item["b"])} == {ident, parent_id} for item in edges)
            parent = [n for n in nodes.values() if n["ato"] == parent_id and not n["stale"] and not n.get("unknown")]
            up = next((n for n in sorted(parent, key=lambda n: ("core" not in n["label"].lower(), n["label"])) if n["role"] in ("switch", "network")), None) or \
                next((n for n in parent if n["role"] in ("router", "firewall")), None)
            down = (firewalls or routers or switches or [None])[0]
            if up is not None and not reaches:
                edge(down["id"] if down else ident, up["id"], "uplink", "assumed", "", "An ATO under another reaches it through the parent's network; which port is not on file.", cross=True)

    # recorded: services one boundary takes from a machine of another (or of its own)
    from epo.models import Endpoint

    servers = {node["id"]: node for node in nodes.values() if node["role"] == "epo" and not node.get("unknown")}
    agents = defaultdict(int)
    for system_id, in Endpoint.objects.filter(system__in=systems, gone=False).exclude(agent_version="").values_list("system_id"):
        agents[system_id] += 1
    for system in systems:
        ident = f"s{system.pk}"
        listed = {node["id"] for node in nodes.values() if node["ato"] == ident or any(also["ato"] == ident for also in node["also"])}
        epo = next((node for node in servers.values() if node["id"] in listed), None) or next(iter(servers.values()), None)
        if epo is not None and agents.get(system.pk):
            edge(ident, epo["id"], "manages", "recorded", f"{agents[system.pk]} agents", f"ePO manages {agents[system.pk]} system{'s' if agents[system.pk] != 1 else ''} of {system.acronym} "
                 f"(its agents report to it), and {epo['label']} is the ePO server on file.", cross=epo["ato"] != ident, count=agents[system.pk])
        # Every shared machine an ATO lists is something it depends on. A service (the directory, ePO, Splunk, the scanner)
        # gets a line of its own; the rest of what it shares with an ATO above it (that ATO's firewall, router, switches,
        # hypervisors) is one line to that ATO, which says how many machines it stands for.
        others: dict[str, list[dict]] = defaultdict(list)
        for node in nodes.values():
            if node["ato"] != ident and any(also["ato"] == ident for also in node["also"]):
                if node["role"] in hosts.SHARED_ROLES:
                    if node["role"] == "epo" and epo is not None and node["id"] == epo["id"] and agents.get(system.pk):
                        continue                      # already drawn, as what it does: it manages this ATO's agents
                    edge(ident, node["id"], "depends", "recorded", SERVICE[node["role"]],
                         f"{node['label']} is an asset of {system.acronym} as well as of {node['ato_label']}: {system.acronym} lists it in its own package, "
                         "so it inherits what that machine provides.", cross=True)
                else:
                    others[node["ato"]].append(node)
        for owner, shared in others.items():
            names = ", ".join(n["label"] for n in sorted(shared, key=lambda n: n["label"])[:6]) + ("…" if len(shared) > 6 else "")
            edge(ident, owner, "depends", "recorded", f"{len(shared)} shared", f"{system.acronym} lists {len(shared)} machine{'s' if len(shared) != 1 else ''} of "
                 f"{shared[0]['ato_label']} in its own package ({names}): it inherits what they provide.", cross=True, count=len(shared))

    # how far each device is from the way out, by the links that are on file: the order of the row of devices
    reach: dict[str, int] = {}
    wired: dict[str, set[str]] = defaultdict(set)
    for item in edges:
        if item["kind"] in ("uplink", "trunk", "external") and item["basis"] != "assumed":
            wired[item["a"]].add(item["b"])
            wired[item["b"]].add(item["a"])
    queue = [ident for ident in externals] or [node["id"] for node in nodes.values() if node["role"] == "firewall" and node["ato"] == f"s{root.pk}"]
    for ident in queue:
        reach[ident] = 0
    while queue:
        current = queue.pop(0)
        for other in wired[current]:
            if other not in reach and (other in nodes and nodes[other]["infra"]):
                reach[other] = reach[current] + 1
                queue.append(other)
    for ident, hops in reach.items():
        if ident in nodes:
            nodes[ident]["depth"] = hops

    everything = list(nodes.values()) + list(externals.values())
    for item in edges:
        left, right = ato_of(item["a"]), ato_of(item["b"])
        item["cross"] = bool(item.get("cross") or (left and right and left != right))
    for item in conflicts:
        item["id"] = f"c{conflicts.index(item) + 1}"
    # the devices whose own output says how the network is put together: switches, routers and firewalls (not an appliance kept with them)
    devices = [node for node in nodes.values() if not node.get("unknown") and (node["role"] in ("switch", "router", "firewall", "network") or node.get("output"))]
    return {"root": f"s{root.pk}", "boundaries": boundaries, "nodes": everything, "edges": edges, "conflicts": conflicts[:60],
            "evidence": {"devices": len(devices), "with_output": sum(1 for node in devices if node.get("output")),
                         "scans": [{"networks": scan["networks"], "when": scan["when"].isoformat(), "tool": scan["tool"], "up": scan["up"]} for scan in picture.scans][:20],
                         "stale_days": correlate.STALE_DAYS},
            "counts": {"nodes": len(everything), "edges": len(edges), "boundaries": len(boundaries), "shared": sum(1 for n in everything if n["shared"]),
                       "cross": sum(1 for e in edges if e["cross"]), "assumed": sum(1 for e in edges if e["basis"] == "assumed"),
                       "recorded": sum(1 for e in edges if e["basis"] == "recorded"), "device": sum(1 for e in edges if e["basis"] == "device"),
                       "observed": sum(1 for e in edges if e["basis"] in ("seen", "host")), "stated": sum(1 for e in edges if e["basis"] == "stated"),
                       "virtual": sum(1 for n in everything if n["virtual"]), "stale": len(stale), "unknown": sum(1 for n in everything if n.get("unknown")),
                       "conflicts": len(conflicts),
                       "cat1": sum(n["cat1"] for n in everything), "critical": sum(n["critical"] for n in everything)}}


# --------------------------------------------------------------------------- #
# Layout: boxes inside boxes, sized from the inside out and placed from the outside in
# --------------------------------------------------------------------------- #
def _grid(count: int, per_row: int = PER_ROW) -> tuple[int, int]:
    cols = max(1, min(per_row, count))
    return cols, max(1, math.ceil(count / cols))


def _fit(inside: list[dict], per_row: int = PER_ROW, small: bool = False) -> tuple[float, float, list[tuple[dict, float, float]]]:
    """How a box holds its nodes: the full-size ones in rows, and under them, where the box holds many, the ordinary
    machines small and close together (all of them, with `small`). Returns its width, its height, and where each node
    stands from its corner."""
    dense = len(inside) > DENSE
    every = small
    small = [node for node in inside if every or (dense and node["role"] in SMALL)]
    big = [node for node in inside if not (every or (dense and node["role"] in SMALL))]
    cols, rows = _grid(len(big), per_row) if big else (0, 0)
    scols = min(SMALL_PER_ROW, len(small))
    srows = math.ceil(len(small) / scols) if small else 0
    gap = 6 if (big and small) else 0
    width = max(210, cols * NODE_W + 2 * PAD, scols * SMALL_W + 2 * PAD)
    height = HEAD + rows * NODE_H + gap + srows * SMALL_H + PAD
    spots = []
    offset = (width - cols * NODE_W) / 2
    for index, node in enumerate(big):
        node["small"] = False
        spots.append((node, offset + (index % cols) * NODE_W + NODE_W / 2, HEAD + (index // cols) * NODE_H + NODE_H / 2 - 8))
    # a small node is named by what tells it from its neighbours: "ws07", not "prgm2-ws07", under a box that says PRGM2
    labels = [node["label"] for node in small]
    common = labels[0][:len(labels[0]) - len(labels[0].lstrip("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))] if labels else ""
    if labels:
        first = min(labels), max(labels)
        shared = 0
        while shared < len(first[0]) and shared < len(first[1]) and first[0][shared] == first[1][shared]:
            shared += 1
        common = first[0][:shared]
        common = common[:common.rfind("-") + 1] if "-" in common else ""
    offset = (width - scols * SMALL_W) / 2
    top = HEAD + rows * NODE_H + gap
    for index, node in enumerate(small):
        node["small"], node["tag"] = True, node["label"][len(common):] or node["label"]
        spots.append((node, offset + (index % scols) * SMALL_W + SMALL_W / 2, top + (index // scols) * SMALL_H + SMALL_H / 2 - 7))
    return width, height, spots


def layout(found: dict) -> dict:
    """Give every boundary, subnet and node a place. Adds x, y, w, h (and the size of the whole picture)."""
    nodes = found["nodes"]
    by_ato = defaultdict(list)
    for node in nodes:
        by_ato[node["ato"]].append(node)
    children = defaultdict(list)
    for boundary in found["boundaries"]:
        children[boundary["parent"]].append(boundary)
    by_id = {boundary["id"]: boundary for boundary in found["boundaries"]}

    def tier(node: dict) -> int:
        """Where a device stands in the row, among those of its kind: the core before the distribution before the access."""
        text = f"{node.get('function', '')} {node['label']}".lower()
        return 0 if "core" in text else 1 if ("distribution" in text or "dsw" in text or "dist" in text) else 2 if ("access" in text or "asw" in text) else 1

    def measure(boundary: dict) -> None:
        # What is outside every ATO is no device of this boundary's row and stands in none of its boxes: it has its
        # place above the picture (below). Given a place in the row, it left a gap there when it was moved, and the
        # lines of the row were drawn from where it had stood: to nothing.
        here = [n for n in by_ato[boundary["id"]] if not n.get("external")]
        past = sorted((n for n in here if n.get("stale")), key=lambda n: n["label"])
        mine = [n for n in here if not n.get("stale")]
        infra = sorted((n for n in mine if n["infra"] or (n["shared"] and not n["subnet"])), key=lambda n: (ORDER.get(n["role"], 20), n.get("depth", 50), tier(n), n["label"]))
        boundary["_infra"] = infra
        taken = {n["id"] for n in infra}
        boxes = []
        for subnet in boundary["subnets"]:
            inside = sorted((n for n in mine if n["subnet"] == subnet["id"] and n["id"] not in taken), key=lambda n: (ORDER.get(n["role"], 20), n["role"], n["label"]))
            subnet["w"], subnet["h"], subnet["_spots"] = _fit(inside)
            subnet["_nodes"], subnet["count"] = inside, len(inside)
            subnet["above"] = sum(1 for n in infra if n["subnet"] == subnet["id"])      # its devices stand in the row above, not in the box
            if not inside:
                subnet["w"], subnet["h"] = max(subnet["w"], 520), HEAD + 8
            boxes.append(subnet)
        # (whatever names a subnet that is not one of this boundary's own stands with what is on no subnet: nothing is
        # ever left without a place)
        own = {subnet["id"] for subnet in boundary["subnets"]}
        loose = sorted((n for n in mine if (not n["subnet"] or n["subnet"] not in own) and n["id"] not in taken),
                       key=lambda n: (ORDER.get(n["role"], 20), n["role"], n["label"]))
        if loose:
            width, height, spots = _fit(loose, PER_ROW + 2)
            boxes.append({"id": boundary["id"] + "-loose", "label": "On no subnet", "cidr": "", "zone": "none", "zone_label": "", "loose": True, "shared": False,
                          "_nodes": loose, "_spots": spots, "w": width, "h": height, "count": len(loose), "above": 0})
        if past:
            # what nothing has seen for three months: on file, in every count, and apart from what is there
            for node in past:
                node["small"] = True
            width, height, spots = _fit(past, PER_ROW + 2, small=True)
            boxes.append({"id": boundary["id"] + "-stale", "label": f"Not seen in {correlate.STALE_DAYS} days", "cidr": "", "zone": "none", "zone_label": "", "stale": True,
                          "shared": False, "_nodes": past, "_spots": spots, "w": width, "h": height, "count": len(past), "above": 0})
        # the fuller a subnet, the nearer the devices it hangs off: its lines are the ones most looked at
        # (a subnet whose machines all stand in the row above is a strip under the others; what is on no subnet comes last)
        boxes.sort(key=lambda box: (box.get("stale", False), box.get("loose", False), not box["count"]))
        boundary["_boxes"] = boxes
        own_boxes = {box["id"] for box in boxes}
        boundary["_ups"] = [(edge, box, device) for edge, box, device in ups[boundary["id"]] if device in taken and box in own_boxes]
        boundary["_arcs"] = [(edge, a, b) for edge, a, b in row_links[boundary["id"]] if a in taken and b in taken]
        lanes = len({box for _edge, box, _device in boundary["_ups"]})       # a subnet's lines share one lane and one level
        boundary["_corridor"] = lanes * LANE + 14 if lanes else 0
        boundary["_bus"] = lanes * LANE + 10 if lanes else 0
        for child in children[boundary["id"]]:
            measure(child)
        kids = children[boundary["id"]]
        infra_w = len(infra) * NODE_W
        # An ATO with others inside it keeps its own subnets in a column on the left and the ATOs beside them: every one
        # of them then has the devices of the row above straight over it, and no ATO's way up crosses the owner's subnets.
        # An ATO by itself wraps its subnets into rows no wider than the row of its devices, or a comfortable width.
        target = max(infra_w, 900, 640) if not kids else max((box["w"] for box in boxes), default=0)
        rows_, row, width = [], [], 0
        for box in boxes:
            if row and width + GAP + box["w"] > target:
                rows_.append(row)
                row, width = [], 0
            row.append(box)
            width += box["w"] + (GAP if len(row) > 1 else 0)
        if row:
            rows_.append(row)
        boundary["_rows"] = rows_
        boxes_w = max((sum(b["w"] for b in r) + GAP * (len(r) - 1) for r in rows_), default=0)
        boxes_h = sum(max(b["h"] for b in r) for r in rows_) + GAP * max(0, len(rows_) - 1)
        # the ATOs inside it, in rows of about as many as there are rows: six make three by two, not six in a line
        per_row = max(1, math.ceil(math.sqrt(len(kids)))) if len(kids) > 3 else max(1, len(kids))
        kid_rows = [kids[i:i + per_row] for i in range(0, len(kids), per_row)]
        boundary["_kid_rows"] = kid_rows
        kids_w = max((sum(k["w"] for k in r) + GAP * (len(r) - 1) for r in kid_rows), default=0)
        kids_h = sum(max(k["h"] for k in r) for r in kid_rows) + GAP * max(0, len(kid_rows) - 1)
        beside = bool(kids and boxes)
        boundary["_beside"], boundary["_boxes_w"] = beside, boxes_w
        corridor = boundary["_corridor"]
        if beside:
            # The owner's subnets are on the left and the ATOs inside it on the right: the row runs the same way, from
            # the access switches (over the subnets that hang off them) through the core (over the ATOs that come up to
            # it) to the routers and the firewalls, with whatever is outside beyond them.
            infra = sorted(infra, key=lambda n: (-ORDER.get(n["role"], 20), -n.get("depth", 50), -tier(n), n["label"]))
            boundary["_infra"] = infra
        boundary["_over"] = _over_levels(infra, boundary["_arcs"]) * ARC + 6 if boundary["_arcs"] else 0
        if not boundary["_over"]:
            pass
        elif boundary["_over"] == 6:
            boundary["_over"] = 0                          # (every line of the row joins two neighbours: nothing passes over it)
        if beside:
            boundary["w"] = max(infra_w, corridor + boxes_w + 2 * GAP + kids_w, 320) + 2 * PAD
            body = max(boxes_h, kids_h) + GAP
        else:
            boundary["w"] = max(infra_w, corridor + boxes_w, kids_w, 320) + 2 * PAD
            body = (boxes_h + GAP if boxes else 0) + (kids_h + GAP if kids else 0)
        boundary["h"] = (HEAD + PAD + (boundary["_over"] + NODE_H + GAP + boundary["_bus"] if infra else 0) + body
                         + (PAD - GAP if (boxes or kids or infra) else PAD))
        boundary["h"] = max(boundary["h"], HEAD + 2 * PAD + 20)

    def place(boundary: dict, x: float, y: float) -> None:
        boundary["x"], boundary["y"] = x, y
        inner = boundary["w"] - 2 * PAD
        top = y + HEAD + PAD
        infra = boundary["_infra"]
        beside = boundary["_beside"]
        corridor = boundary["_corridor"]
        if infra:
            top += boundary["_over"]
            start = x + PAD + (inner - len(infra) * NODE_W) / 2
            if beside:
                start = x + PAD                            # (the row was put in its order for this when it was measured)
            for index, node in enumerate(infra):
                node["x"], node["y"] = start + index * NODE_W + NODE_W / 2, top + NODE_H / 2 - 8
            top += NODE_H + GAP + boundary["_bus"]
        routing.append({"boundary": boundary, "infra": list(infra), "ups": boundary["_ups"], "arcs": boundary["_arcs"], "corridor": corridor})
        body = top
        for row in boundary["_rows"]:
            width = sum(b["w"] for b in row) + GAP * (len(row) - 1)
            left = x + PAD + corridor + ((boundary["_boxes_w"] - width) / 2 if beside else (inner - corridor - width) / 2)
            height = max(b["h"] for b in row)
            first_in_row.add(row[0]["id"])
            for box in row:
                box["x"], box["y"] = left, top
                for node, dx, dy in box["_spots"]:
                    node["x"], node["y"] = left + dx, top + dy
                left += box["w"] + GAP
            top += height + GAP
        if beside:
            top = body
        for row in boundary["_kid_rows"]:
            width = sum(k["w"] for k in row) + GAP * (len(row) - 1)
            left = x + PAD + corridor + boundary["_boxes_w"] + 2 * GAP if beside else x + PAD + (inner - width) / 2
            height = max(k["h"] for k in row)
            for kid in row:
                place(kid, left, top)
                left += kid["w"] + GAP
            top += height + GAP

    node_of = {node["id"]: node for node in nodes}
    box_ato = {subnet["id"]: boundary["id"] for boundary in found["boundaries"] for subnet in boundary["subnets"]}
    ups, row_links = defaultdict(list), defaultdict(list)
    for edge in found["edges"]:
        if edge["kind"] in LOGICAL_KINDS:
            continue                                       # (what one machine takes from another is drawn for what is selected: a straight line)
        a, b = edge["a"], edge["b"]
        for box, device in ((a, b), (b, a)):
            if box in box_ato and device in node_of and node_of[device]["ato"] == box_ato[box]:
                ups[box_ato[box]].append((edge, box, device))
        if a in node_of and b in node_of and node_of[a]["ato"] == node_of[b]["ato"]:
            row_links[node_of[a]["ato"]].append((edge, a, b))
    routing: list[dict] = []
    first_in_row: set[str] = set()

    root = by_id[found["root"]]
    measure(root)
    place(root, PAD, PAD)
    boxes = []
    for boundary in found["boundaries"]:
        for box in boundary.pop("_boxes"):
            box.pop("_nodes", None)
            box.pop("_spots", None)
            boxes.append({**{key: value for key, value in box.items() if not key.startswith("_")}, "ato": boundary["id"]})
        for key in ("_infra", "_rows", "_kid_rows", "_beside", "_boxes_w", "_ups", "_arcs", "_corridor", "_bus", "_over"):
            boundary.pop(key, None)
        boundary["subnets"] = [{key: value for key, value in subnet.items() if not key.startswith("_")} for subnet in boundary["subnets"]]
    # anything outside every ATO sits above the picture: over what it is connected to, where that is on file
    outside = [n for n in nodes if n.get("external")]
    start = PAD + root["w"] / 2 - (len(outside) * (NODE_W + GAP) - GAP) / 2
    placed = {n["id"]: n for n in nodes if not n.get("external")}
    taken: list[float] = []
    for index, node in enumerate(outside):
        near = [placed[other]["x"] for edge in found["edges"] for mine, other in ((edge["a"], edge["b"]), (edge["b"], edge["a"]))
                if mine == node["id"] and other in placed and "x" in placed[other]]
        spot = sum(near) / len(near) if near else start + NODE_W / 2 + index * (NODE_W + GAP)
        while any(abs(spot - other) < NODE_W + GAP for other in taken):
            spot += NODE_W + GAP
        taken.append(spot)
        node["x"], node["y"] = spot, PAD + NODE_H / 2 - 8
    if any(n.get("external") for n in nodes):
        shift = NODE_H + GAP
        for item in found["boundaries"] + boxes:
            item["y"] += shift
        for node in nodes:
            if not node.get("external") and "y" in node:
                node["y"] += shift
    found["boxes"] = boxes
    box_of = {box["id"]: box for box in boxes}
    for plan in routing:
        _route(plan, box_of, first_in_row)
    found["width"] = max(b["x"] + b["w"] for b in found["boundaries"]) + PAD
    found["height"] = max(b["y"] + b["h"] for b in found["boundaries"]) + PAD
    for node in nodes:
        node.setdefault("x", PAD)
        node.setdefault("y", PAD)
    return found


LOGICAL_KINDS = ("manages", "storage", "depends")


def _over_plan(infra: list[dict], arcs: list) -> list[tuple]:
    """The lines of a row that join two devices which are not neighbours, each with the height it passes over the row
    at: [(edge, place of the left one, place of the right one, level)], the shortest lowest. Two that pass over the same
    stretch never have the same height."""
    place_of = {node["id"]: index for index, node in enumerate(infra)}
    found: list[tuple] = []
    for edge, a, b in sorted(arcs, key=lambda item: (abs(place_of[item[1]] - place_of[item[2]]), min(place_of[item[1]], place_of[item[2]]))):
        low, high = sorted((place_of[a], place_of[b]))
        if high - low < 2:
            continue
        level = 1
        while any(level == taken and not (high <= start or end <= low) for _edge, start, end, taken in found):
            level += 1
        found.append((edge, low, high, level))
    return found


def _over_levels(infra: list[dict], arcs: list) -> int:
    """How many heights the lines over a row need (0 when every line joins two neighbours)."""
    return max((level for _edge, _low, _high, level in _over_plan(infra, arcs)), default=0)


def _route(plan: dict, box_of: dict, first_in_row: set) -> None:
    """Give the lines of one boundary a path of straight runs (`path`: its corners; `lx`, `ly`, `la`: where its name
    stands and how it is aligned; `dot`: where it joins a line it shares). Called when everything has its final place.

    Over the row: a line between two devices that are not neighbours rises from the first, runs over what stands
    between them at a height no other line over that stretch has, and comes down on the second. Two neighbours keep
    their straight line.

    Under the row: a subnet is drawn the way a network diagram draws a segment. It has one line of its own: along a
    level under the row, down a lane beside the subnets, and into the subnet from its side. Every device the subnet
    hangs off drops onto that line, and a dot marks where. The lanes nearest the subnets belong to the subnets highest
    up, and the lowest levels to the lanes nearest: a subnet's line then turns into it without crossing a lane. A
    subnet that is not the first of its row is reached over the gap above the row, from the top."""
    boundary, infra, corridor = plan["boundary"], plan["infra"], plan["corridor"]
    if not infra:
        return
    place_of = {node["id"]: index for index, node in enumerate(infra)}
    row_y = infra[0]["y"]
    for edge, low, high, level in _over_plan(infra, plan["arcs"]):
        if "path" in edge:
            continue
        left, right = infra[low]["x"] + 7, infra[high]["x"] - 7
        top = row_y - RADIUS - 6 - level * ARC
        edge["path"] = [[left, row_y - 17], [left, top], [right, top], [right, row_y - 17]]
        edge["lx"], edge["ly"], edge["la"] = round((left + right) / 2, 1), top - 4, "middle"

    lines = [(edge, box_of[box], infra[place_of[device]]) for edge, box, device in plan["ups"] if box in box_of and device in place_of and "path" not in edge]
    if not lines:
        return
    # nearest the subnets: the highest subnet first, and in one row the ones that are reached from above before the first
    order: list[str] = []
    for _edge, box, _device in sorted(lines, key=lambda item: (item[1]["y"], item[1]["id"] in first_in_row, item[1]["x"])):
        if box["id"] not in order:
            order.append(box["id"])
    lane_right = boundary["x"] + PAD + corridor - 7
    level_top = row_y - (NODE_H / 2 - 8) + NODE_H + 6                       # under the names of the row
    per_device, per_gap = defaultdict(list), defaultdict(int)
    for index, (_edge, box, device) in enumerate(sorted(lines, key=lambda item: order.index(item[1]["id"]))):
        per_device[device["id"]].append((order.index(box["id"]), index))
    above_of: dict[str, float] = {}
    for edge, box, device in lines:
        index = order.index(box["id"])
        mine = sorted(per_device[device["id"]])
        spot = next(n for n, (slot, _i) in enumerate(mine) if slot == index)
        offset = max(-15.0, min(15.0, (spot - (len(mine) - 1) / 2) * 6))
        down = device["x"] + offset
        start = row_y + math.sqrt(max(RADIUS * RADIUS - offset * offset, 0.0)) - 1
        level = level_top + (len(order) - 1 - index) * LANE
        lane = lane_right - index * LANE
        if box["id"] in first_in_row:
            enter = min(box["y"] + 16, box["y"] + box["h"] - 8)
            path = [[down, start], [down, level], [lane, level], [lane, enter], [box["x"], enter]]
        else:
            if box["id"] not in above_of:
                above_of[box["id"]] = box["y"] - 6 - (per_gap[box["y"]] % 3) * 5
                per_gap[box["y"]] += 1
            above = above_of[box["id"]]
            enter = min(box["x"] + 22, box["x"] + box["w"] - 10)
            path = [[down, start], [down, level], [lane, level], [lane, above], [enter, above], [enter, box["y"]]]
        edge["path"] = [[round(px, 1), round(py, 1)] for px, py in path]
        edge["dot"] = [round(down, 1), round(level, 1)]
        # the name of a line stands beside where it comes down: left of it for the devices on the left of those the
        # subnet hangs off, right of it for the others, and a line higher for each one further in, so that two names
        # of one subnet never stand on each other
        mates = sorted((other for _e, other_box, other in lines if other_box["id"] == box["id"]), key=lambda node: node["x"])
        rank = next(n for n, node in enumerate(mates) if node["id"] == device["id"])
        inward = min(rank, len(mates) - 1 - rank)
        left_side = rank < len(mates) / 2 and len(mates) > 1
        edge["lx"], edge["ly"], edge["la"] = round(down + (-6 if left_side else 6), 1), round(level - 5 - inward * 13, 1), ("end" if left_side else "start")


def build(root: System) -> dict:
    """The picture of a domain: what is on file about it, placed. Kept until any data changes.

    This is the expensive call of the application, and only two things make it: the network map, for a person who has
    switched it on (validation/views.py `topology_data`), and the one checklist item that reads the connections out of a
    boundary off it (readiness/evaluators.py `external_connections`). No other page does, and nothing does in the
    background."""
    key = f"topology:{root.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        found = layout(graph(root))
        # 5.4: the second layout, placed here too, with what the routes and rules on file say of who reaches whom
        from . import meshlayout, reach

        systems = _tree(root, list(System.objects.filter(is_active=True)))
        found["mesh"] = meshlayout.layout(found, reach.analyse(systems))
        cache.set(key, found, CACHE_SECONDS)
    return found


def forget(*roots: System) -> None:
    """Drop the pictures kept in memory for these ATOs (the map was switched off: what it took is given back)."""
    version = DataVersion.current()
    cache.delete_many([f"topology:{root.pk}:{version}" for root in roots])


def _far_port(text: str) -> str:
    """The other end's port as a neighbour gave it; '' where it gave a MAC address in its place (LLDP may), which names no port."""
    return "" if correlate.common.mac(text or "") else cisco.port(text or "")


def conflicts_for(system: System) -> list[dict]:
    """What is written of this ATO's network that the network itself says otherwise: this ATO's part of its domain's
    list (an asset of its own, or a subnet of its own)."""
    from core.models import Asset

    from . import services

    assets = set(Asset.objects.filter(system=system).values_list("pk", flat=True))
    subnets = set(Subnet.objects.filter(system=system).values_list("pk", flat=True))

    def mine(item: dict) -> bool:
        node = str(item.get("node") or "")
        number = int(node[1:]) if node[1:].isdigit() else None
        return (item.get("asset") in assets or item.get("subnet") in subnets or (node[:1] == "a" and number in assets) or (node[:1] == "n" and number in subnets))

    return [item for item in build(services.root_of(system))["conflicts"] if mine(item)]


def in_subnet(address: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
