"""Palo Alto's words: a PAN-OS configuration as the firewall exports it (running-config.xml), or in `set` format, with
what a terminal log holds beside it of `show system info` and `show arp all`.

Read: the device's name, its interfaces with their addresses and VLAN tags, the zone each is in, its static routes, and
what it leans on (DNS, NTP, syslog, RADIUS / TACACS+ / LDAP servers). An account's name is read; its password hash, an
API key, a pre-shared key and a certificate's private key are passed over where they stand.
"""
from __future__ import annotations

import re

from defusedxml import ElementTree as ET

from . import common, junos
from .common import Parsed

_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"


def _text(node, path: str) -> str:
    found = node.find(path) if node is not None else None
    return (found.text or "").strip() if found is not None else ""


def _members(node, path: str) -> list[str]:
    return [(item.text or "").strip() for item in node.findall(path) if (item.text or "").strip()] if node is not None else []


def read_xml(text: str, facts: dict) -> None:
    root = ET.fromstring(text.encode("utf-8", "replace"))
    device, services = facts["device"], facts["services"]
    device["version"] = root.get("detail-version") or root.get("version") or ""
    for user in root.findall("./mgt-config/users/entry"):
        common.add_unique(facts["accounts"], user.get("name", ""))
    interfaces: dict[str, dict] = {}

    def item(name: str) -> dict:
        if name not in interfaces:
            interfaces[name] = common.interface(name)
            facts["interfaces"].append(interfaces[name])
        return interfaces[name]

    def addresses(node, entry: dict) -> None:
        for ip in node.findall("./ip/entry"):
            address, length = common.split_address(ip.get("name", ""))
            if not address:
                continue
            if entry["address"]:
                common.add_unique(entry["secondary"], f"{address}/{length if length is not None else 32}")
            else:
                entry["address"], entry["prefix"], entry["mode"] = address, length if length is not None else 32, "routed"
        tag = _text(node, "./tag")
        if tag.isdigit():
            entry["vlan"] = int(tag)
        comment = _text(node, "./comment")
        if comment:
            entry["description"] = comment[:200]

    for system in root.findall("./devices/entry"):
        config = system.find("./deviceconfig/system")
        device["hostname"] = device["hostname"] or _text(config, "./hostname")
        device["domain"] = device["domain"] or _text(config, "./domain")
        for path in ("./dns-setting/servers/primary", "./dns-setting/servers/secondary"):
            common.add_unique(services["dns"], _text(config, path))
        for path in ("./ntp-servers/primary-ntp-server/ntp-server-address", "./ntp-servers/secondary-ntp-server/ntp-server-address"):
            common.add_unique(services["ntp"], _text(config, path))
        management = _text(config, "./ip-address")
        if management:
            entry = item("management")
            entry["address"], entry["prefix"], entry["mode"], entry["zone"] = management, common.prefix_of(_text(config, "./netmask")), "routed", "management"
            gateway = _text(config, "./default-gateway")
            if gateway:
                facts["routes"].append({"prefix": "0.0.0.0/0", "via": gateway, "interface": "management", "kind": "static", "vrf": "management"})
        if config is not None and config.find("./service/disable-telnet") is not None and _text(config, "./service/disable-telnet") == "no":
            common.add_unique(facts["notes"], "Telnet is allowed to the device")
        if config is not None and _text(config, "./service/disable-http") == "no":
            common.add_unique(facts["notes"], "The device's HTTP server is switched on")
        for kind in ("ethernet", "aggregate-ethernet"):
            for port in system.findall(f"./network/interface/{kind}/entry"):
                entry = item(port.get("name", ""))
                comment = _text(port, "./comment")
                if comment:
                    entry["description"] = comment[:200]
                group = _text(port, "./aggregate-group")
                if group:
                    entry["channel"] = group
                if port.find("./ha") is not None:
                    entry["zone"], entry["mode"] = "HA", "routed"
                for mode in ("layer3", "layer2", "virtual-wire", "tap"):
                    node = port.find(f"./{mode}")
                    if node is None:
                        continue
                    entry["mode"] = "routed" if mode == "layer3" else "access"
                    addresses(node, entry)
                    for unit in node.findall("./units/entry"):
                        child = item(unit.get("name", ""))
                        child["mode"] = entry["mode"]
                        addresses(unit, child)
        for kind in ("vlan", "loopback", "tunnel"):
            for unit in system.findall(f"./network/interface/{kind}/units/entry"):
                child = item(unit.get("name", ""))
                addresses(unit, child)
        for router in system.findall("./network/virtual-router/entry"):
            for route in router.findall("./routing-table/ip/static-route/entry"):
                prefix = _text(route, "./destination")
                if prefix:
                    facts["routes"].append({"prefix": prefix, "via": _text(route, "./nexthop/ip-address"), "interface": _text(route, "./interface"), "kind": "static"})
        for vsys in system.findall("./vsys/entry"):
            for zone in vsys.findall("./zone/entry"):
                members = _members(zone, "./network/layer3/member") + _members(zone, "./network/layer2/member") + _members(zone, "./network/virtual-wire/member") + \
                    _members(zone, "./network/tap/member")
                facts["zones"].append({"name": zone.get("name", ""), "interfaces": members})
                for member in members:
                    if member in interfaces:
                        interfaces[member]["zone"] = zone.get("name", "")
        peer = (_text(system, "./deviceconfig/high-availability/group/peer-ip") or _text(system, "./deviceconfig/high-availability/group/entry/peer-ip")
                or _text(system, "./deviceconfig/high-availability/interface/ha1/peer-ip-address"))
        if peer:
            facts["peers"].append({"address": peer, "how": "high availability", "own": ""})
    for scope in [root.find("./shared")] + root.findall("./devices/entry/vsys/entry"):
        if scope is None:
            continue
        for server in scope.findall("./log-settings/syslog/entry/server/entry"):
            common.add_unique(services["syslog"], _text(server, "./server"))
        for kind in ("radius", "tacplus", "ldap", "kerberos"):
            for server in scope.findall(f"./server-profile/{kind}/entry/server/entry"):
                common.add_unique(services["aaa"], _text(server, "./ip-address") or _text(server, "./address") or _text(server, "./host"))
        for server in scope.findall("./log-settings/snmptrap/entry/version/*/server/entry"):
            common.add_unique(services["snmp"], _text(server, "./manager"))


def read_set(found: list[tuple[str, ...]], facts: dict) -> None:
    """The same statements in `set` format: the paths the XML's elements make, written out."""
    device, services = facts["device"], facts["services"]
    interfaces: dict[str, dict] = {}

    def item(name: str) -> dict:
        if name not in interfaces:
            interfaces[name] = common.interface(name)
            facts["interfaces"].append(interfaces[name])
        return interfaces[name]

    for path in found:
        while path[:1] in (("vsys",), ("shared",), ("template",), ("device-group",)) and len(path) > 1:
            path = path[2:] if path[0] != "shared" else path[1:]
        if path[:2] == ("deviceconfig", "system") and len(path) > 3:
            rest = path[2:]
            if rest[0] == "hostname":
                device["hostname"] = device["hostname"] or rest[1]
            elif rest[0] == "domain":
                device["domain"] = rest[1]
            elif rest[:2] in (("dns-setting", "servers"),) and len(rest) > 3:
                common.add_unique(services["dns"], rest[3])
            elif rest[0] == "ntp-servers" and rest[-2] == "ntp-server-address":
                common.add_unique(services["ntp"], rest[-1])
            elif rest[0] == "ip-address":
                entry = item("management")
                entry["address"], entry["mode"], entry["zone"] = rest[1], "routed", "management"
            elif rest[0] == "netmask" and "management" in interfaces:
                interfaces["management"]["prefix"] = common.prefix_of(rest[1])
            elif rest[0] == "default-gateway":
                facts["routes"].append({"prefix": "0.0.0.0/0", "via": rest[1], "interface": "management", "kind": "static", "vrf": "management"})
        elif path[:2] == ("network", "interface") and len(path) > 3:
            name, rest = path[3], path[4:]
            if "units" in rest and len(rest) > rest.index("units") + 1:
                name, rest = rest[rest.index("units") + 1], rest[rest.index("units") + 2:]
            elif path[2] in ("vlan", "loopback", "tunnel") and name == "units" and len(path) > 4:
                name, rest = path[4], path[5:]
            entry = item(name)
            if rest[:1] in (("layer3",), ("layer2",), ("virtual-wire",)):
                entry["mode"] = entry["mode"] or ("routed" if rest[0] == "layer3" else "access")
                rest = rest[1:]
            if rest[:1] == ("ip",) and len(rest) > 1:
                address, length = common.split_address(rest[1])
                if address and not entry["address"]:
                    entry["address"], entry["prefix"], entry["mode"] = address, length if length is not None else 32, "routed"
            elif rest[:1] == ("tag",) and len(rest) > 1 and rest[1].isdigit():
                entry["vlan"] = int(rest[1])
            elif rest[:1] == ("comment",) and len(rest) > 1:
                entry["description"] = rest[1][:200]
            elif rest[:1] == ("aggregate-group",) and len(rest) > 1:
                entry["channel"] = rest[1]
        elif path[:1] == ("zone",) and len(path) > 4 and path[2] == "network":
            members = junos._list(path[4])
            zone = next((entry for entry in facts["zones"] if entry["name"] == path[1]), None)
            if zone is None:
                zone = {"name": path[1], "interfaces": []}
                facts["zones"].append(zone)
            for member in members:
                common.add_unique(zone["interfaces"], member)
        elif path[:2] == ("network", "virtual-router") and "static-route" in path:
            at = path.index("static-route")
            name = path[at + 1] if len(path) > at + 1 else ""
            route = next((entry for entry in facts["routes"] if entry.get("name") == name), None)
            if route is None:
                route = {"prefix": "", "via": "", "interface": "", "kind": "static", "name": name}
                facts["routes"].append(route)
            rest = path[at + 2:]
            if rest[:1] == ("destination",) and len(rest) > 1:
                route["prefix"] = rest[1]
            elif rest[:2] == ("nexthop", "ip-address") and len(rest) > 2:
                route["via"] = rest[2]
            elif rest[:1] == ("interface",) and len(rest) > 1:
                route["interface"] = rest[1]
        elif path[:2] == ("mgt-config", "users") and len(path) > 2:
            common.add_unique(facts["accounts"], path[2])
        elif path[:2] == ("log-settings", "syslog") and path[-2:-1] == ("server",) and common.is_address(path[-1]):
            common.add_unique(services["syslog"], path[-1])
        elif path[:1] == ("server-profile",) and path[-2:-1] in (("ip-address",), ("address",), ("host",)):
            common.add_unique(services["aaa"], path[-1])
    for zone in facts["zones"]:
        for member in zone["interfaces"]:
            if member in interfaces:
                interfaces[member]["zone"] = zone["name"]
    facts["routes"] = [{key: value for key, value in route.items() if key != "name"} for route in facts["routes"] if route["prefix"]]


def looks_like(text: str) -> bool:
    head = text[:200000]
    if re.search(r"<config\b[^>]*>", head) and ("<deviceconfig>" in text or "<devices>" in head):
        return True
    return bool(re.search(r"^\s*set (deviceconfig system hostname|network interface ethernet|vsys \S+ zone|zone \S+ network)", head, re.M)) or \
        bool(re.search(r"^sw-version:\s*\S+", head, re.M) and re.search(r"^(hostname|model):", head, re.M))


def read(text: str) -> Parsed:
    from readiness import netdev

    facts = common.empty()
    start, end = text.find("<config"), text.rfind("</config>")
    warnings = []
    if start >= 0 and end > start:
        try:
            read_xml(text[start:end + len("</config>")], facts)
            common.add_unique(facts["sections"], "configuration (XML)")
        except Exception as exc:  # noqa: BLE001 - a file that is not well-formed is said to be, and the rest of it is still read
            warnings.append(f"The XML configuration could not be read ({exc.__class__.__name__}): only what else the file holds was used.")
    elif re.search(r"^\s*set \S+", text, re.M):
        read_set(junos.paths(text), facts)
        common.add_unique(facts["sections"], "configuration (set)")
    device = facts["device"]
    told = netdev.parse(text[:400000])
    if told.recognised and told.vendor == "Palo Alto":
        device.update(version=told.software_version, model=told.model, serial=told.serial, uptime=told.uptime)
        device["hostname"] = device["hostname"] or told.hostname
        common.add_unique(facts["sections"], "show system info")
    for line in text.split("\n"):
        found = re.match(rf"^(\S+)\s+({_IP})\s+((?:[0-9a-f]{{2}}:){{5}}[0-9a-f]{{2}})\s+(\S+)\s+\w", line, re.I)
        if found:
            facts["arp"].append({"address": found.group(2), "mac": found.group(3), "interface": found.group(1)})
    if facts["arp"]:
        common.add_unique(facts["sections"], "show arp all")
    device.update(vendor="Palo Alto", os="PAN-OS", role="firewall")
    device["family"] = f"Palo Alto {device['model']}".strip()
    moment = re.search(r"^time:\s*(.+)$", text, re.M)
    return Parsed(kind="device", platform="panos", device=device["hostname"], captured_at=common.clock(moment.group(1)) if moment else None, facts=common.finish(facts),
                  warnings=warnings)
