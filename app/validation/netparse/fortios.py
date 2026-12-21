"""Fortinet's words: a FortiGate configuration (a backup, or `show full-configuration`), with what a terminal log holds
beside it of `get system status` and `get system arp`.

A FortiOS configuration is nested `config ... / edit ... / set ... / next / end`. It is read into the path that leads
to each `set` (`system interface > port1 > ip = 10.1.2.1 255.255.255.0`), and those are asked. A password, a
pre-shared key and a private key are `set` lines like any other: they are passed over by name.
"""
from __future__ import annotations

import re

from . import common
from .common import Parsed

_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
_SECRET = re.compile(r"passw|psksecret|secret|private-key|\bkey\b|certificate|comm(unity)?-?string|auth-pwd|priv-pwd", re.I)


def _words(text: str) -> list[str]:
    return [word[1:-1] if word.startswith('"') and word.endswith('"') and len(word) > 1 else word for word in re.findall(r'"(?:[^"\\]|\\.)*"|\S+', text)]


def statements(text: str) -> list[tuple[tuple[str, ...], str, list[str]]]:
    """Every `set` of a configuration as (where it stands, its name, its values). Where: the `config` and `edit` it is
    under, e.g. ("system interface", "port1")."""
    out = []
    stack: list[str] = []
    for raw in text.split("\n"):
        line = raw.strip()
        if line.startswith("config "):
            stack.append(line[7:].strip())
        elif line.startswith("edit "):
            stack.append("=" + " ".join(_words(line[5:])))
        elif line == "next":
            while stack and not stack[-1].startswith("="):
                stack.pop()
            if stack:
                stack.pop()
        elif line == "end":
            while stack and stack[-1].startswith("="):
                stack.pop()
            if stack:
                stack.pop()
        elif line.startswith("set "):
            words = _words(line[4:])
            if words and not _SECRET.search(words[0]):
                out.append((tuple(part[1:] if part.startswith("=") else part for part in stack), words[0], words[1:]))
    return out


def looks_like(text: str) -> bool:
    head = text[:200000]
    return bool(re.search(r"^#config-version=F", head, re.M)) or bool(re.search(r"^config system (global|interface)\s*$", head, re.M) and re.search(r"^\s+set \S+", head, re.M)) \
        or bool(re.search(r"^Version:\s*Forti", head, re.M))


def read(text: str) -> Parsed:
    from readiness import netdev

    facts = common.empty()
    device, services = facts["device"], facts["services"]
    header = re.search(r"^#config-version=(\w+?)-([\d.]+)-", text, re.M)
    if header:
        device["model"], device["version"] = header.group(1), header.group(2)
    interfaces: dict[str, dict] = {}

    def item(name: str) -> dict:
        if name not in interfaces:
            interfaces[name] = common.interface(name)
            facts["interfaces"].append(interfaces[name])
        return interfaces[name]

    routes: dict[tuple, dict] = {}
    found = statements(text)
    if found:
        common.add_unique(facts["sections"], "configuration")
    for where, name, values in found:
        first = values[0] if values else ""
        if where[:1] == ("system global",):
            if name == "hostname":
                device["hostname"] = first
            elif name == "admin-telnet" and first == "enable":
                common.add_unique(facts["notes"], "Telnet is allowed to the device")
        elif where[:1] == ("system interface",) and len(where) > 1:
            entry = item(where[1])
            if name == "ip" and len(values) >= 2 and common.is_address(first):
                entry["address"], entry["prefix"], entry["mode"] = first, common.prefix_of(values[1]), "routed"
            elif name in ("alias", "description") and first:
                entry["description"] = (entry["description"] + " " + first).strip()[:200] if name == "description" and entry["description"] else first[:200]
            elif name == "vlanid" and first.isdigit():
                entry["vlan"] = int(first)
            elif name == "interface":
                entry["channel"] = first                      # a VLAN interface's parent
            elif name == "member":
                for member in values:
                    item(member)["channel"] = where[1]
            elif name == "status" and first == "down":
                entry["shutdown"], entry["status"] = True, "disabled"
            elif name == "vdom":
                entry["vrf"] = first
            elif name == "role" and not entry["zone"]:
                entry["zone"] = first
            elif name == "allowaccess":
                if "telnet" in values:
                    common.add_unique(facts["notes"], "Telnet is allowed to the device")
                if "http" in values:
                    common.add_unique(facts["notes"], "The device's HTTP server is switched on")
            elif name == "macaddr":
                entry["mac"] = common.mac(first)
        elif where[:1] == ("system zone",) and len(where) > 1 and name == "interface":
            facts["zones"].append({"name": where[1], "interfaces": list(values)})
        elif where[:1] == ("router static",) and len(where) > 1:
            route = routes.setdefault(where, {"prefix": "0.0.0.0/0", "via": "", "interface": "", "kind": "static"})
            if name == "dst" and len(values) >= 2:
                route["prefix"] = f"{first}/{common.prefix_of(values[1])}"
            elif name == "gateway":
                route["via"] = first
            elif name == "device":
                route["interface"] = first
        elif where[:1] == ("system ntp",) and name == "server":
            common.add_unique(services["ntp"], first)
        elif where[:1] == ("system dns",) and name in ("primary", "secondary") and first != "0.0.0.0":
            common.add_unique(services["dns"], first)
        elif re.match(r"^log syslogd\d? setting$", where[0] if where else "") and name == "server":
            common.add_unique(services["syslog"], first)
        elif where[:1] in (("user radius",), ("user tacacs+",), ("user ldap",)) and name == "server":
            common.add_unique(services["aaa"], first)
        elif where[:1] == ("system admin",) and len(where) > 1:
            common.add_unique(facts["accounts"], where[1])
        elif where[:1] == ("system snmp community",) and len(where) > 2 and name == "ip" and where[2:3] == ("hosts",):
            common.add_unique(services["snmp"], first)
        elif where[:1] == ("system ha",) and name == "mode" and first != "standalone":
            common.add_unique(facts["notes"], f"High availability ({first})")
    for zone in facts["zones"]:
        for member in zone["interfaces"]:
            if member in interfaces:
                interfaces[member]["zone"] = zone["name"]
    facts["routes"] = [route for route in routes.values() if route["via"] or route["interface"]]
    told = netdev.parse(text[:400000])
    if told.recognised and told.vendor == "Fortinet":
        device.update(version=told.software_version or device["version"], model=told.model or device["model"], serial=told.serial, firmware=told.firmware_version)
        device["hostname"] = device["hostname"] or told.hostname
        common.add_unique(facts["sections"], "get system status")
    for line in text.split("\n"):
        row = re.match(rf"^({_IP})\s+\d+\s+((?:[0-9a-f]{{2}}:){{5}}[0-9a-f]{{2}})\s+(\S+)\s*$", line, re.I)
        if row:
            facts["arp"].append({"address": row.group(1), "mac": row.group(2), "interface": row.group(3)})
    if facts["arp"]:
        common.add_unique(facts["sections"], "get system arp")
    device.update(vendor="Fortinet", os="FortiOS", role="firewall")
    device["family"] = device["model"]
    moment = re.search(r"^System time:\s*(.+)$", text, re.M)
    return Parsed(kind="device", platform="fortios", device=device["hostname"], captured_at=common.clock(moment.group(1)) if moment else None, facts=common.finish(facts))
