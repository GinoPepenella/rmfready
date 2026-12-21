"""Juniper's words: a Junos configuration as `show configuration` prints it (blocks in braces) or as `show configuration
| display set` does (one `set` line for each statement), by itself or inside a log of commands (a "request support
information", a terminal capture), with whatever that log holds of `show version`, `show chassis hardware`,
`show lldp neighbors`, `show arp` and `show ethernet-switching table`.

Both ways of writing a configuration are read into the same thing first: every statement as the path that leads to
it (`interfaces ge-0/0/1 unit 0 family inet address 10.1.2.1/24`). What is then asked of those paths is the same
whichever way the file was written. Palo Alto's `set` format is read by the same means (panos.py).
"""
from __future__ import annotations

import re

from . import common
from .common import Parsed

_PROMPT = re.compile(r"^[\w.\-]+@([\w.\-]+)[>#%]\s*(show\s.+?|request\s.+?)\s*$")
_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
_SECRET = ("secret", "encrypted-password", "authentication-key", "pre-shared-key", "community", "plain-text-password", "password", "key", "ssh-rsa", "ssh-ed25519",
           "ssh-ecdsa", "certificate", "private-key")


def tokens(text: str) -> list[str]:
    """A configuration in braces as its words, with { } ; and quoted strings as words of their own."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    out, at, size = [], 0, len(text)
    while at < size:
        char = text[at]
        if char.isspace():
            at += 1
        elif char == "#":
            end = text.find("\n", at)
            at = size if end < 0 else end
        elif char == '"':
            end = text.find('"', at + 1)
            end = size - 1 if end < 0 else end
            out.append(text[at + 1:end])
            at = end + 1
        elif char in "{};":
            out.append(char)
            at += 1
        elif char == "[":
            end = text.find("]", at)
            end = size - 1 if end < 0 else end
            out.append("[" + " ".join(text[at + 1:end].split()) + "]")
            at = end + 1
        else:
            end = at
            while end < size and not text[end].isspace() and text[end] not in "{};":
                end += 1
            out.append(text[at:end])
            at = end
    return out


def paths_from_braces(text: str) -> list[tuple[str, ...]]:
    """Every statement of a configuration in braces as the path that leads to it."""
    out: list[tuple[str, ...]] = []
    stack: list[list[str]] = []
    words: list[str] = []
    for token in tokens(text):
        if token == "{":
            stack.append(words)
            words = []
        elif token == "}":
            if words:
                out.append(tuple(word for level in stack for word in level) + tuple(words))
            words = []
            if stack:
                stack.pop()
        elif token == ";":
            if words:
                out.append(tuple(word for level in stack for word in level) + tuple(words))
            words = []
        else:
            words.append(token)
    return out


def paths_from_set(text: str) -> list[tuple[str, ...]]:
    out = []
    for line in text.split("\n"):
        line = line.strip()
        if not line.startswith("set "):
            continue
        words = re.findall(r'"[^"]*"|\[[^\]]*\]|\S+', line[4:])
        out.append(tuple(word[1:-1] if word.startswith('"') else word for word in words))
    return out


def paths(text: str) -> list[tuple[str, ...]]:
    """The statements of a configuration, whichever way it is written, without what must not be kept: a statement
    whose value is a secret is cut off before the value."""
    if re.search(r"^\s*set \S+ \S+", text, re.M) and not re.search(r"^\s*(system|interfaces|deviceconfig)\s*\{", text, re.M):
        found = paths_from_set(text)
    else:
        found = paths_from_braces(text)
    out = []
    for path in found:
        cut = next((index for index, word in enumerate(path) if word in _SECRET), None)
        out.append(path[:cut + 1] if cut is not None else path)
    return out


def under(found: list[tuple[str, ...]], *prefix: str) -> list[tuple[str, ...]]:
    """The paths that start with `prefix`, without it. A configuration group (`groups NAME ...`), a logical system and a
    routing instance hold the same statements one level down: those are found too."""
    size = len(prefix)
    out = []
    for path in found:
        start = 0
        if path[:1] == ("groups",) and len(path) > 2:
            start = 2
        if path[start:start + size] == prefix:
            out.append(path[start + size:])
        elif path[start:start + 1] in (("routing-instances",), ("logical-systems",)) and path[start + 2:start + 2 + size] == prefix:
            out.append(path[start + 2 + size:])
    return out


def _list(word: str) -> list[str]:
    return word[1:-1].split() if word.startswith("[") and word.endswith("]") else [word]


def read_config(found: list[tuple[str, ...]], facts: dict) -> None:
    device, services = facts["device"], facts["services"]
    for path in under(found, "system"):
        if path[:1] == ("host-name",) and len(path) > 1:
            device["hostname"] = device["hostname"] or path[1]
        elif path[:1] == ("domain-name",) and len(path) > 1:
            device["domain"] = path[1]
        elif path[:1] == ("name-server",) and len(path) > 1:
            for value in _list(path[1]):
                common.add_unique(services["dns"], value)
        elif path[:2] == ("ntp", "server") and len(path) > 2:
            common.add_unique(services["ntp"], path[2])
        elif path[:2] == ("syslog", "host") and len(path) > 2:
            common.add_unique(services["syslog"], path[2])
        elif path[:1] in (("radius-server",), ("tacplus-server",)) and len(path) > 1:
            common.add_unique(services["aaa"], path[1])
        elif path[:2] == ("login", "user") and len(path) > 2:
            common.add_unique(facts["accounts"], path[2])
        elif path[:2] == ("services", "telnet"):
            common.add_unique(facts["notes"], "Telnet is allowed to the device")
        elif path[:3] == ("services", "web-management", "http"):
            common.add_unique(facts["notes"], "The device's HTTP server is switched on")
    for path in under(found, "snmp"):
        if path[:1] == ("trap-group",) and "targets" in path and len(path) > path.index("targets") + 1:
            common.add_unique(services["snmp"], path[path.index("targets") + 1])
        elif path[:1] == ("community",):
            common.add_unique(facts["notes"], "SNMP community strings (v1 / v2c) are configured")
    interfaces: dict[str, dict] = {}

    def item(name: str) -> dict:
        if name not in interfaces:
            interfaces[name] = common.interface(name)
            facts["interfaces"].append(interfaces[name])
        return interfaces[name]

    for path in under(found, "interfaces"):
        if not path or path[0] in ("interface-range", "apply-groups"):
            continue
        name, rest = path[0], path[1:]
        if rest[:1] == ("unit",) and len(rest) > 1:
            entry = item(f"{name}.{rest[1]}")
            rest = rest[2:]
            parent = interfaces.get(name)
            if parent is not None and parent["shutdown"]:
                entry["shutdown"] = True
        else:
            entry = item(name)
        if rest[:1] == ("description",) and len(rest) > 1:
            entry["description"] = rest[1][:200]
        elif rest[:1] == ("disable",):
            entry["shutdown"], entry["status"] = True, "disabled"
        elif rest[:1] == ("vlan-id",) and len(rest) > 1 and rest[1].isdigit():
            entry["vlan"] = int(rest[1])
        elif rest[:3] == ("family", "inet", "address") and len(rest) > 3:
            address, length = common.split_address(rest[3])
            if "virtual-address" in rest:
                common.add_unique(entry["virtual"], rest[rest.index("virtual-address") + 1])
            if not address:
                continue
            if entry["address"] and entry["address"] != address:
                common.add_unique(entry["secondary"], f"{address}/{length}")
            else:
                entry["address"], entry["prefix"], entry["mode"] = address, length, "routed"
        elif rest[:2] in (("family", "ethernet-switching"), ("family", "bridge")):
            entry["mode"] = entry["mode"] or "access"
            if rest[2:3] in (("interface-mode",), ("port-mode",)) and len(rest) > 3:
                entry["mode"] = "trunk" if rest[3] == "trunk" else "access"
            elif rest[2:4] == ("vlan", "members") and len(rest) > 4:
                members = _list(rest[4])
                if entry["mode"] == "trunk" or len(members) > 1:
                    entry["trunk_vlans"] = ",".join(filter(None, [entry["trunk_vlans"]] + members))
                else:
                    entry["zone_vlan"] = members[0]
        elif rest[:1] in (("gigether-options",), ("ether-options",), ("fastether-options",)) and "802.3ad" in rest and len(rest) > rest.index("802.3ad") + 1:
            entry["channel"] = rest[rest.index("802.3ad") + 1]
        elif rest[:2] == ("redundant-ether-options", "redundancy-group") or rest[:1] == ("redundant-parent",):
            entry["channel"] = rest[-1] if rest[0] == "redundant-parent" else entry["channel"]
    vlans: dict[str, dict] = {}
    for path in under(found, "vlans"):
        if len(path) > 2 and path[1] == "vlan-id" and path[2].isdigit():
            vlans.setdefault(path[0], {})["id"] = int(path[2])
        elif len(path) > 2 and path[1] == "l3-interface":
            vlans.setdefault(path[0], {})["l3"] = path[2]
    by_name = {}
    for name, value in vlans.items():
        if "id" in value:
            facts["vlans"].append({"id": value["id"], "name": name})
            by_name[name] = value["id"]
            if value.get("l3") in interfaces:
                interfaces[value["l3"]]["vlan"] = value["id"]
                if not interfaces[value["l3"]]["description"]:
                    interfaces[value["l3"]]["description"] = name
    for entry in interfaces.values():
        named = entry.pop("zone_vlan", "")
        if named:
            entry["access_vlan"] = by_name.get(named) or (int(named) if named.isdigit() else None)
        if entry["trunk_vlans"]:
            entry["trunk_vlans"] = ",".join(str(by_name.get(name, name)) for name in entry["trunk_vlans"].split(",") if name)
        parent = interfaces.get(entry["name"].rsplit(".", 1)[0]) if "." in entry["name"] else None
        if parent is not None and not entry["description"]:
            entry["description"] = parent["description"]                 # a unit is described by the port it is on, where it says nothing itself
        found_irb = re.match(r"^(?:irb|vlan)\.(\d+)$", entry["name"])
        if found_irb and entry["vlan"] is None:
            entry["vlan"] = int(found_irb.group(1))
    for path in under(found, "routing-options"):
        if path[:2] == ("static", "route") and len(path) > 4 and path[3] in ("next-hop", "qualified-next-hop"):
            for hop in _list(path[4]):
                facts["routes"].append({"prefix": path[2], "via": hop if common.is_address(hop) else "", "interface": "" if common.is_address(hop) else hop, "kind": "static"})
    zones: dict[str, list] = {}
    for path in under(found, "security", "zones"):
        if path[:1] == ("security-zone",) and len(path) > 3 and path[2] == "interfaces":
            zones.setdefault(path[1], [])
            common.add_unique(zones[path[1]], path[3])
    for name, members in zones.items():
        facts["zones"].append({"name": name, "interfaces": members})
        for member in members:
            if member in interfaces:
                interfaces[member]["zone"] = name
            elif "." not in member and f"{member}.0" in interfaces:
                interfaces[f"{member}.0"]["zone"] = name
    if under(found, "chassis", "cluster"):
        common.add_unique(facts["notes"], "A chassis cluster (two nodes working as one)")


def sections(text: str) -> tuple[list[tuple[str, str]], str]:
    out: list[tuple[str, list[str]]] = [("", [])]
    name = ""
    for line in text.split("\n"):
        prompt = _PROMPT.match(line)
        if prompt:
            name = name or prompt.group(1)
            out.append((" ".join(prompt.group(2).split()), []))
            continue
        out[-1][1].append(line)
    return [(command, "\n".join(lines)) for command, lines in out], name


def read_tables(parts: dict[str, str], facts: dict) -> None:
    device = facts["device"]
    version = parts.get("show version", "")
    if version:
        device["hostname"] = device["hostname"] or _first(r"^Hostname:\s*(\S+)", version)
        device["model"] = _first(r"^Model:\s*(\S+)", version)
        device["version"] = _first(r"^Junos:\s*(\S+)", version) or _first(r"JUNOS .*?\[(\S+)\]", version)
    hardware = parts.get("show chassis hardware", "")
    if hardware:
        device["serial"] = _first(r"^Chassis\s+(?:REV \S+\s+\S+\s+)?(\S+)\s+\S", hardware)
    for line in parts.get("show lldp neighbors", "").split("\n"):
        cells = line.split()
        if len(cells) >= 4 and re.match(r"^[a-z]+-\d+/\d+/\d+|^(ae|xe|et|ge|me|em|fxp)\d", cells[0]) and re.search(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", line, re.I):
            chassis = re.search(r"((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", line, re.I)
            after = line[chassis.end():].split()
            facts["neighbors"].append({"local": cells[0], "name": after[-1] if len(after) > 1 else "", "port": " ".join(after[:-1]) if len(after) > 1 else (after[0] if after else ""),
                                       "address": "", "platform": "", "protocol": "lldp", "capabilities": "", "chassis": common.mac(chassis.group(1))})
    for line in (parts.get("show arp no-resolve", "") + "\n" + parts.get("show arp", "")).split("\n"):
        found = re.match(rf"^((?:[0-9a-f]{{2}}:){{5}}[0-9a-f]{{2}})\s+({_IP})\s+(?:\S+\s+)?(\S+)\s+", line, re.I)
        if found:
            facts["arp"].append({"address": found.group(2), "mac": found.group(1), "interface": found.group(3)})
    for line in parts.get("show ethernet-switching table", "").split("\n"):
        found = re.search(r"((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", line, re.I)
        cells = line.split()
        if found and len(cells) >= 4 and re.match(r"^[a-z]+-?\d+/\d+/\d+|^ae\d", cells[-1]):
            facts["mac"].append({"mac": found.group(1), "vlan": None, "port": cells[-1].split(".")[0], "vlan_name": cells[0]})
    numbers = {item["name"]: item["id"] for item in facts["vlans"]}
    for row in facts["mac"]:
        name = row.pop("vlan_name", "")
        if name:
            row["vlan"] = numbers.get(name)
    moment = parts.get("show system uptime", "")
    return common.clock(_first(r"^Current time:\s*(.+)$", moment)) if moment else None


def _first(pattern: str, text: str) -> str:
    found = re.search(pattern, text, re.I | re.M)
    return found.group(1).strip() if found else ""


def looks_like(text: str) -> bool:
    head = text[:300000]
    if re.search(r"^\s*set (system host-name|interfaces \S+ unit|version \S+$|groups \S+ system)", head, re.M):
        return True
    return bool(re.search(r"^\s*(system|interfaces)\s*\{", head, re.M) and re.search(r"host-name|unit \d+\s*\{|family inet", head)) or bool(re.search(r"^Junos:\s*\S+", head, re.M))


def read(text: str) -> Parsed:
    facts = common.empty()
    found, prompt_name = sections(text)
    parts: dict[str, str] = {}
    config_text = ""
    for command, body in found:
        key = command.split(" | ")[0].strip()
        if key.startswith("show configuration"):
            config_text += "\n" + body
            common.add_unique(facts["sections"], "show configuration")
        elif key:
            parts[key] = parts.get(key, "") + "\n" + body
            common.add_unique(facts["sections"], key)
    if not config_text.strip():
        config_text = found[0][1] if found and found[0][0] == "" else text
        if config_text.strip():
            common.add_unique(facts["sections"], "configuration")
    read_config(paths(config_text), facts)
    captured = read_tables(parts, facts)
    device = facts["device"]
    stated = re.search(r"^\s*(?:set )?version ([\w.\-]+);?\s*$", config_text, re.M)
    device["version"] = device["version"] or (stated.group(1) if stated else "")
    device["hostname"] = device["hostname"] or prompt_name
    device.update(vendor="Juniper", os="Junos")
    model = device["model"].lower()
    if not device["role"]:
        device["role"] = ("firewall" if model.startswith(("srx", "vsrx")) or facts["zones"] else "router" if model.startswith(("mx", "acx", "ptx", "vmx")) else
                          "switch" if model.startswith(("ex", "qfx")) or any(item["mode"] in ("access", "trunk") for item in facts["interfaces"]) else "router")
    last = re.search(r"^## Last (?:commit|changed): (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", text, re.M)
    return Parsed(kind="device", platform="junos", device=device["hostname"], captured_at=captured or (common.clock(last.group(1)) if last else None), facts=common.finish(facts))
