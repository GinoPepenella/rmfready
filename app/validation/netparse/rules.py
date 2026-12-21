"""The rules a device filters traffic by, read from its configuration (5.4).

Every reader in this package tells where a device stands: its interfaces, its routes, its zones. This tells what it
lets through, so that the network map can say which enclave reaches which and which does not. Whatever the vendor,
a rule is read into the same few facts:

    {name, action, src, dst, from_zone, to_zone, service, disabled}

    action            permit | deny (drop and reject are deny)
    src, dst          lists of networks as CIDR, ["any"] where the rule says any; a name that cannot be resolved to
                      an address is kept as the name, and matches nothing
    from_zone, to_zone  lists of zone or interface names ([] where the platform has none, or says any)

Rules are kept in the order the device applies them: the first that matches decides. What is read:

    PAN-OS        <rulebase><security><rules> of the exported XML, with <address> and <address-group> objects
    Junos         security policies from-zone ... to-zone ... (brace or "set" style), with the address books
    FortiOS       config firewall policy, with config firewall address / addrgrp
    Cisco ASA     access-list ... extended, with object network / object-group network
    Cisco IOS, NX-OS   ip access-list extended ... and numbered extended lists

Nothing here is a secret, and nothing but these facts is kept.
"""
from __future__ import annotations

import ipaddress
import re

from . import common

MAX_RULES = 2000
_IP = r"\d{1,3}(?:\.\d{1,3}){3}"


def _net(text: str, mask: str = "") -> str:
    """One network as CIDR ('' when it is none): 10.1.0.0/16, 10.1.0.0 255.255.0.0, a single address."""
    text = (text or "").strip()
    try:
        if mask:
            return str(ipaddress.ip_network(f"{text}/{mask}", strict=False))
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        if common.is_address(text):
            return str(ipaddress.ip_network(text))
    except ValueError:
        return ""
    return ""


def _wild(address: str, wildcard: str) -> str:
    """An IOS address with its wildcard mask (0.0.255.255) as CIDR."""
    try:
        mask = ".".join(str(255 - int(part)) for part in wildcard.split("."))
        return str(ipaddress.ip_network(f"{address}/{mask}", strict=False))
    except ValueError:
        return ""


def _resolve(names, objects: dict[str, list[str]], depth: int = 0) -> list[str]:
    """Names of address objects (or addresses written out) as networks; 'any' stays 'any'."""
    out: list[str] = []
    for name in names:
        name = (name or "").strip().strip('"')
        if not name:
            continue
        if name.lower() in ("any", "all", "any4", "any-ipv4", "any6"):
            return ["any"]
        direct = _net(name)
        if direct:
            common.add_unique(out, direct)
        elif name in objects and depth < 6:
            for item in _resolve(objects[name], objects, depth + 1):
                if item == "any":
                    return ["any"]
                common.add_unique(out, item)
        else:
            common.add_unique(out, name)
    return out or ["any"]


def _rule(name, action, src, dst, from_zone=(), to_zone=(), service="", disabled=False) -> dict:
    action = (action or "").lower()
    return {"name": str(name)[:120], "action": "permit" if action in ("allow", "permit", "accept") else "deny",
            "src": list(src)[:40], "dst": list(dst)[:40], "from_zone": [z for z in from_zone if z and z.lower() != "any"][:12],
            "to_zone": [z for z in to_zone if z and z.lower() != "any"][:12], "service": str(service)[:120], "disabled": bool(disabled)}


# ------------------------------------------------------------------------------------------------- PAN-OS
def panos(text: str) -> list[dict]:
    from defusedxml import ElementTree as ET

    start = text.find("<config")
    if start < 0:
        return []
    end = text.rfind("</config>")
    try:
        root = ET.fromstring(text[start:end + len("</config>")] if end > start else text[start:])
    except Exception:  # noqa: BLE001 - a file that is not whole says nothing of its rules
        return []

    def members(node, path):
        return [(item.text or "").strip() for item in node.findall(path) if (item.text or "").strip()]

    objects: dict[str, list[str]] = {}
    scopes = [root.find("./shared")] + root.findall("./devices/entry/vsys/entry")
    for scope in scopes:
        if scope is None:
            continue
        for entry in scope.findall("./address/entry"):
            value = (entry.findtext("./ip-netmask") or entry.findtext("./ip-range") or entry.findtext("./fqdn") or "").strip()
            if value:
                objects[entry.get("name", "")] = [value]
        for entry in scope.findall("./address-group/entry"):
            objects[entry.get("name", "")] = members(entry, "./static/member")
    out = []
    for scope in scopes:
        if scope is None:
            continue
        for entry in scope.findall("./rulebase/security/rules/entry"):
            out.append(_rule(entry.get("name", ""), entry.findtext("./action") or "allow", _resolve(members(entry, "./source/member"), objects),
                             _resolve(members(entry, "./destination/member"), objects), members(entry, "./from/member"), members(entry, "./to/member"),
                             ", ".join(members(entry, "./application/member") + members(entry, "./service/member"))[:120],
                             (entry.findtext("./disabled") or "").strip() == "yes"))
    return out[:MAX_RULES]


# ------------------------------------------------------------------------------------------------- Junos
def _junos_paths(text: str) -> list[tuple[str, ...]]:
    """A Junos configuration, in braces or as "set" lines, as paths of words."""
    paths: list[tuple[str, ...]] = []
    sets = [line.split()[1:] for line in text.splitlines() if line.strip().startswith("set ")]
    if len(sets) > 5:
        return [tuple(words) for words in sets]
    stack: list[list[str]] = []
    for raw in text.splitlines():
        line = raw.split("##")[0].strip()
        if not line or line.startswith(("#", "/*")):
            continue
        if line.endswith("{"):
            stack.append(line[:-1].split())
        elif line == "}":
            if stack:
                stack.pop()
        elif line.endswith(";"):
            words = [word for part in stack for word in part] + line[:-1].replace("[", " ").replace("]", " ").split()
            paths.append(tuple(words))
    return paths


def junos(text: str) -> list[dict]:
    paths = _junos_paths(text)
    objects: dict[str, list[str]] = {}
    for path in paths:
        if path[:1] != ("security",):
            continue
        rest = path[1:]
        if rest[:1] == ("address-book",) and len(rest) >= 5 and rest[2] == "address":
            objects[rest[3]] = [rest[4]]
        elif rest[:1] == ("address-book",) and len(rest) >= 6 and rest[2] == "address-set" and rest[4] == "address":
            objects.setdefault(rest[3], []).append(rest[5])
        elif rest[:2] == ("zones", "security-zone") and len(rest) >= 7 and rest[3] == "address-book" and rest[4] == "address":
            objects[rest[5]] = [rest[6]]
    found: dict[tuple, dict] = {}
    order: list[tuple] = []
    for path in paths:
        if path[:2] != ("security", "policies") or len(path) < 8:
            continue
        rest = path[2:]
        if rest[0] == "from-zone" and rest[2] == "to-zone" and rest[4] == "policy":
            key = (rest[1], rest[3], rest[5])
            tail = rest[6:]
        elif rest[0] == "global" and rest[1] == "policy" and len(rest) > 3:
            key = ("", "", rest[2])
            tail = rest[3:]
        else:
            continue
        if key not in found:
            found[key] = {"src": [], "dst": [], "service": [], "action": "", "off": False}
            order.append(key)
        entry = found[key]
        if tail[:2] == ("match", "source-address"):
            entry["src"] += list(tail[2:])
        elif tail[:2] == ("match", "destination-address"):
            entry["dst"] += list(tail[2:])
        elif tail[:2] == ("match", "application"):
            entry["service"] += list(tail[2:])
        elif tail[:1] == ("then",) and len(tail) > 1 and tail[1] in ("permit", "deny", "reject"):
            entry["action"] = entry["action"] or tail[1]
        elif tail[:1] == ("inactive",):
            entry["off"] = True
    return [_rule(key[2], found[key]["action"] or "deny", _resolve(found[key]["src"], objects), _resolve(found[key]["dst"], objects),
                  [key[0]], [key[1]], ", ".join(found[key]["service"]), found[key]["off"]) for key in order][:MAX_RULES]


# ------------------------------------------------------------------------------------------------- FortiOS
def _forti_blocks(text: str, section: str) -> list[tuple[str, dict[str, list[str]]]]:
    """The entries of one `config ...` section: [(edit name, {setting: [values]})]."""
    out, inside, depth, name, settings = [], False, 0, "", {}
    for raw in text.splitlines():
        line = raw.strip()
        if not inside:
            if line == f"config {section}":
                inside, depth = True, 0
            continue
        if line.startswith("config "):
            depth += 1
        elif line == "end":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and line.startswith("edit "):
            name, settings = line[5:].strip().strip('"'), {}
        elif depth == 0 and line == "next":
            out.append((name, settings))
        elif depth == 0 and line.startswith("set "):
            words = re.findall(r'"[^"]*"|\S+', line[4:])
            if words:
                settings[words[0]] = [word.strip('"') for word in words[1:]]
    return out


def fortios(text: str) -> list[dict]:
    objects: dict[str, list[str]] = {}
    for name, settings in _forti_blocks(text, "firewall address"):
        subnet = settings.get("subnet") or []
        if len(subnet) == 2:
            objects[name] = [_net(subnet[0], subnet[1]) or subnet[0]]
        elif len(subnet) == 1:
            objects[name] = [subnet[0]]
    for name, settings in _forti_blocks(text, "firewall addrgrp"):
        objects[name] = settings.get("member") or []
    out = []
    for name, settings in _forti_blocks(text, "firewall policy"):
        out.append(_rule((settings.get("name") or [name])[0], (settings.get("action") or ["deny"])[0], _resolve(settings.get("srcaddr") or [], objects),
                         _resolve(settings.get("dstaddr") or [], objects), settings.get("srcintf") or [], settings.get("dstintf") or [],
                         ", ".join(settings.get("service") or []), (settings.get("status") or ["enable"])[0] == "disable"))
    return out[:MAX_RULES]


# ------------------------------------------------------------------------------------------------- Cisco
def _cisco_objects(text: str) -> dict[str, list[str]]:
    objects: dict[str, list[str]] = {}
    current = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        head = re.match(r"^object(?:-group)? network (\S+)", line)
        if head:
            current = head.group(1)
            objects.setdefault(current, [])
            continue
        if not line.startswith(" "):
            current = ""
            continue
        if not current:
            continue
        words = line.split()
        if words[:1] == ["subnet"] and len(words) >= 3:
            objects[current].append(_net(words[1], words[2]))
        elif words[:1] == ["host"] and len(words) >= 2:
            objects[current].append(_net(words[1]))
        elif words[:1] == ["network-object"] and len(words) >= 3 and words[1] == "host":
            objects[current].append(_net(words[2]))
        elif words[:1] == ["network-object"] and len(words) >= 3 and words[1] == "object":
            objects[current].append(words[2])
        elif words[:1] == ["network-object"] and len(words) >= 3:
            objects[current].append(_net(words[1], words[2]))
        elif words[:1] == ["group-object"] and len(words) >= 2:
            objects[current].append(words[1])
    return objects


def _cisco_side(words: list[str], objects: dict, wildcard: bool) -> tuple[list[str], list[str]]:
    """One side (source or destination) of an access-list entry: (its networks, the words that follow)."""
    if not words:
        return ["any"], []
    first = words[0].lower()
    if first in ("any", "any4", "any6"):
        return ["any"], words[1:]
    if first == "host" and len(words) > 1:
        return [_net(words[1]) or words[1]], words[2:]
    if first in ("object", "object-group") and len(words) > 1:
        return _resolve([words[1]], objects), words[2:]
    if first == "interface" and len(words) > 1:
        return ["any"], words[2:]
    if re.fullmatch(_IP, words[0]) and len(words) > 1 and re.fullmatch(_IP, words[1]):
        return [(_wild(words[0], words[1]) if wildcard else _net(words[0], words[1])) or words[0]], words[2:]
    if "/" in words[0] and _net(words[0]):
        return [_net(words[0])], words[1:]
    return [words[0]], words[1:]


def _skip_ports(words: list[str]) -> list[str]:
    """What follows a side in an entry and belongs to it: eq 443, range 1 9, lt, gt, neq."""
    while words and words[0].lower() in ("eq", "lt", "gt", "neq", "range"):
        words = words[3:] if words[0].lower() == "range" else words[2:]
    return words


def _cisco_entry(name: str, words: list[str], objects: dict, wildcard: bool) -> dict | None:
    """`permit|deny PROTOCOL SOURCE DESTINATION ...` as a rule."""
    if len(words) < 3 or words[0].lower() not in ("permit", "deny"):
        return None
    action, rest = words[0], words[1:]
    protocol = rest[0]
    rest = rest[2:] if protocol.lower() in ("object", "object-group") and len(rest) > 1 else rest[1:]
    src, rest = _cisco_side(rest, objects, wildcard)
    rest = _skip_ports(rest)
    dst, rest = _cisco_side(rest, objects, wildcard)
    return _rule(name, action, src, dst, service=protocol, disabled="inactive" in [word.lower() for word in rest])


def cisco(text: str, asa: bool = False) -> list[dict]:
    objects = _cisco_objects(text)
    lists: dict[str, list[dict]] = {}
    order: list[str] = []
    bound: dict[str, str] = {}         # list name -> the interface it is applied on (inbound)
    current, interface = "", ""
    for raw in text.splitlines():
        line = raw.rstrip()
        words = line.split()
        if not words:
            continue
        if not line.startswith(" "):
            current = ""
            interface = words[1] if words[0] == "interface" and len(words) > 1 else ""
        if words[0] == "access-list" and len(words) > 3:
            name, rest = words[1], words[2:]
            if rest[0] == "extended":
                rest = rest[1:]
            elif rest[0] in ("remark", "standard", "ethertype", "webtype"):
                continue
            elif not name.isdigit():
                pass
            elif not (100 <= int(name) <= 199 or 2000 <= int(name) <= 2699):
                continue                                   # a numbered standard list names sources only
            entry = _cisco_entry(name, rest, objects, wildcard=not asa)
            if entry:
                if name not in lists:
                    lists[name] = []
                    order.append(name)
                lists[name].append(entry)
        elif words[:3] == ["ip", "access-list", "extended"] and len(words) > 3:
            current = words[3]
        elif words[:2] == ["ip", "access-list"] and len(words) == 3 and not line.startswith(" "):
            current = words[2]                                 # NX-OS: every named list is an extended one
        elif current and line.startswith(" "):
            rest = words[1:] if words[0].isdigit() else words
            entry = _cisco_entry(current, rest, objects, wildcard=True)
            if entry:
                if current not in lists:
                    lists[current] = []
                    order.append(current)
                lists[current].append(entry)
        elif words[0] == "access-group" and len(words) >= 5 and words[2] == "in" and words[3] == "interface":
            bound[words[1]] = words[4]                         # ASA: access-group NAME in interface IF
        elif interface and line.startswith(" ") and words[:2] == ["ip", "access-group"] and len(words) >= 4 and words[3] == "in":
            bound[words[2]] = interface
    out = []
    for name in order:
        if bound and name not in bound:
            continue                                           # a list that is applied nowhere filters nothing
        for entry in lists[name]:
            if name in bound:
                entry["from_zone"] = [bound[name]]
            out.append(entry)
    return out[:MAX_RULES]


READERS = {"panos": panos, "junos": junos, "fortios": fortios, "cisco-asa": lambda text: cisco(text, asa=True), "cisco-ios": cisco, "cisco-nxos": cisco}


def read(platform: str, text: str) -> list[dict]:
    """The rules of a device of this platform ([] for one that filters nothing, or whose rules are not in the text)."""
    reader = READERS.get(platform)
    if reader is None:
        return []
    try:
        return reader(text)
    except Exception:  # noqa: BLE001 - what one device's rules cannot be read from must not cost the rest of its output
        return []
