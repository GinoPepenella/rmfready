"""Which enclave reaches which, read from the devices' own routes and rules (5.4).

The network map used to draw what is cabled to what. That does not say what can talk to what: every program enclave
may be cabled to the domain's core and still be unable to reach the enclave beside it. This reads it from the evidence
on file (validation.models.Evidence), the same for every vendor the readers know:

    a route   from a device of enclave A, the best route towards a subnet of enclave B is followed hop by hop (a
              connected interface, else the longest static prefix, else the default), each next hop found as the
              device that owns that address, until a device stands on B's subnet or the trail ends
    a rule    on every device of that trail that filters (netparse/rules.py), the first rule that matches A's
              addresses towards B's decides; a filtering device with no rule that matches denies

    permitted   a route, and every filter on it lets it through
    blocked     a route, and a filter on it denies it (which device, which rule)
    routed      a route, and no filtering device's rules are on file: nothing says it is stopped
    none        no route

Nothing is asked of the network: this is what the configurations on file say, and a configuration that is not on file
says nothing ("routed" is as far as it goes then).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from core.models import System

from . import evidence as evidence_store
from .models import Evidence, Subnet

MAX_HOPS = 10
STATE_LABEL = {"permitted": "Permitted", "blocked": "Denied", "routed": "Routed, rules not on file", "none": "No route"}
STATE_TONE = {"permitted": "good", "blocked": "critical", "routed": "warning", "none": "muted"}


def _net(text) -> ipaddress.IPv4Network | None:
    try:
        net = ipaddress.ip_network(str(text), strict=False)
    except ValueError:
        return None
    return net if net.version == 4 else None


@dataclass
class Device:
    name: str
    system_id: int
    asset_id: int | None
    platform: str = ""
    connected: list = field(default_factory=list)       # (network, interface name)
    addresses: set = field(default_factory=set)
    routes: list = field(default_factory=list)          # (network, next hop, interface name)
    rules: list = field(default_factory=list)
    zones: dict = field(default_factory=dict)           # zone or interface name -> [interface names]
    captured: str = ""

    def lookup(self, wanted: ipaddress.IPv4Network):
        """The way this device sends traffic for `wanted`: ('here', interface) when it stands on it, ('via', hop,
        interface) by its best route, None when it has none."""
        for network, name in self.connected:
            if wanted.subnet_of(network) or network.subnet_of(wanted):
                return ("here", name)
        best = None
        for network, hop, name in self.routes:
            if wanted.subnet_of(network) and (best is None or network.prefixlen > best[0].prefixlen):
                best = (network, hop, name)
        return ("via", best[1], best[2]) if best else None

    def zone_of(self, wanted: ipaddress.IPv4Network) -> set[str]:
        """The zones (and interface names) this device reaches `wanted` through: by the most specific of its
        connected networks and routes."""
        best_len, names = -1, set()
        for network, name in self.connected:
            if wanted.subnet_of(network) or network.subnet_of(wanted):
                if network.prefixlen > best_len:
                    best_len, names = network.prefixlen, {name}
                elif network.prefixlen == best_len:
                    names.add(name)
        if best_len < 0:
            for network, hop, name in self.routes:
                if wanted.subnet_of(network) and network.prefixlen >= best_len:
                    through = name or next((port for net, port in self.connected if hop and _net(hop) and _net(hop).subnet_of(net)), "")
                    if network.prefixlen > best_len:
                        best_len, names = network.prefixlen, {through} if through else set()
                    elif through:
                        names.add(through)
        zones = set(names)
        for zone, members in self.zones.items():
            if any(member == name or member.split(".")[0] == name.split(".")[0] for member in members for name in names):
                zones.add(zone)
        return {zone.lower() for zone in zones if zone}

    def decide(self, sources: list, destinations: list) -> tuple[str, str] | None:
        """(action, rule name) for traffic from `sources` to `destinations`; None for a device that does not filter."""
        live = [rule for rule in self.rules if not rule.get("disabled")]
        if not live:
            return None
        from_zones = set().union(*(self.zone_of(net) for net in sources)) if sources else set()
        to_zones = set().union(*(self.zone_of(net) for net in destinations)) if destinations else set()

        def covers(listed, wanted) -> bool:
            if "any" in listed:
                return True
            nets = [net for net in (_net(item) for item in listed) if net is not None]
            return any(one.overlaps(other) for one in nets for other in wanted)

        def in_zone(listed, zones) -> bool:
            wanted = {zone.lower() for zone in listed}
            return not wanted or not zones or bool(wanted & zones)

        for rule in live:
            if covers(rule.get("src") or ["any"], sources) and covers(rule.get("dst") or ["any"], destinations) \
                    and in_zone(rule.get("from_zone") or [], from_zones) and in_zone(rule.get("to_zone") or [], to_zones):
                return rule.get("action") or "deny", rule.get("name") or ""
        return "deny", ""


def devices_of(systems: list[System]) -> dict[str, Device]:
    """Every device whose own output is on file, as the route walk needs it."""
    out: dict[str, Device] = {}
    for item in evidence_store.current(systems, Evidence.Kind.DEVICE).select_related("asset"):
        facts = item.facts or {}
        system_id = item.asset.system_id if item.asset_id and item.asset is not None else item.system_id
        device = Device(name=(item.device or "").lower(), system_id=system_id, asset_id=item.asset_id, platform=item.platform,
                        rules=list(facts.get("rules") or []), captured=item.captured_at.date().isoformat() if item.captured_at else "")
        for port in facts.get("interfaces") or []:
            if port.get("shutdown"):
                continue
            listed = ([f"{port['address']}/{port['prefix']}"] if port.get("address") and port.get("prefix") is not None else []) + list(port.get("secondary") or [])
            for text in listed:
                net = _net(text)
                if net is not None and net.prefixlen < 32:
                    device.connected.append((net, port.get("name") or ""))
                    device.addresses.add(text.split("/")[0])
            for address in port.get("virtual") or []:
                device.addresses.add(str(address).split("/")[0])
            if port.get("zone"):
                device.zones.setdefault(port["zone"], []).append(port.get("name") or "")
        for zone in facts.get("zones") or []:
            device.zones.setdefault(zone.get("name") or "", []).extend(zone.get("interfaces") or [])
        for route in facts.get("routes") or []:
            net = _net(route.get("prefix"))
            if net is not None and (route.get("via") or route.get("interface")):
                device.routes.append((net, route.get("via") or "", route.get("interface") or ""))
        if device.name:
            out[device.name] = device
    return out


def analyse(systems: list[System]) -> dict:
    """{'pairs': {(from id, to id): {...}}, 'devices': n, 'filters': n, 'known': bool}: every ordered pair of these ATOs."""
    devices = devices_of(systems)
    owner = {address: device for device in devices.values() for address in device.addresses}
    nets: dict[int, list] = {}
    for subnet in Subnet.objects.filter(system__in=systems):
        net = _net(subnet.cidr)
        if net is not None and net.prefixlen >= 8:
            nets.setdefault(subnet.system_id, []).append(net)
    for device in devices.values():                     # a boundary with no subnet on file is known by what its devices stand on
        if device.system_id not in nets:
            nets.setdefault(device.system_id, [])
    gateways: dict[int, list[Device]] = {}
    for device in devices.values():
        if device.routes or len(device.connected) > 1:
            gateways.setdefault(device.system_id, []).append(device)
    for found in gateways.values():                     # the device that filters first: a boundary's firewall is where its traffic leaves
        found.sort(key=lambda device: (not device.rules, -len(device.routes), device.name))

    def walk(start: Device, wanted: ipaddress.IPv4Network, to_id: int) -> list[Device] | None:
        trail, at = [start], start
        for _ in range(MAX_HOPS):
            step = at.lookup(wanted)
            if step is None:
                return None
            if step[0] == "here":
                return trail
            nxt = owner.get(step[1])
            if nxt is None:
                return None
            if nxt.system_id == to_id and nxt.lookup(wanted) is None and nxt not in trail:
                return trail + [nxt]                    # it reached the boundary's own device: what is behind it is that boundary's
            if nxt in trail:
                return None
            trail.append(nxt)
            at = nxt
        return None

    pairs: dict[tuple[int, int], dict] = {}
    ids = [system.pk for system in systems]
    for a in ids:
        for b in ids:
            if a == b:
                continue
            sources, destinations = nets.get(a) or [], nets.get(b) or []
            # The way traffic really goes is the shortest one: a boundary's hosts hand their traffic to the device that
            # stands on their subnet, which is not always its firewall (a domain's core routes to the enclaves itself).
            trail = None
            for wanted in sorted(destinations, key=lambda net: net.prefixlen)[:6]:
                for start in (gateways.get(a) or [])[:12]:
                    found = walk(start, wanted, b)
                    if found and (trail is None or len(found) < len(trail)):
                        trail = found
                if trail:
                    break
            if not trail:
                pairs[(a, b)] = {"state": "none", "path": [], "by": "", "rule": "", "why": "No device of the one has a route towards a subnet of the other."
                                 if (gateways.get(a) and destinations) else "No routing device of it has its output on file."}
                continue
            state, by, rule, judged = "routed", "", "", 0
            for device in trail:
                verdict = device.decide(sources, destinations)
                if verdict is None:
                    continue
                judged += 1
                if verdict[0] != "permit":
                    state, by, rule = "blocked", device.name, verdict[1]
                    break
                state, by, rule = "permitted", device.name, verdict[1]
            names = [device.name for device in trail]
            if state == "blocked":
                why = f"{by} denies it" + (f" (rule “{rule}”)" if rule else ": no rule permits it") + "."
            elif state == "permitted":
                why = f"Routed through {', '.join(names)}; permitted by {by}" + (f" (rule “{rule}”)" if rule else "") + (f" and {judged - 1} more" if judged > 1 else "") + "."
            else:
                why = f"Routed through {', '.join(names)}. No filtering device on the way has its rules on file."
            pairs[(a, b)] = {"state": state, "path": names, "by": by, "rule": rule, "why": why}
    return {"pairs": pairs, "devices": len(devices), "filters": sum(1 for device in devices.values() if device.rules),
            "routers": sum(1 for device in devices.values() if device.routes), "known": bool(devices)}
