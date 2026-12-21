"""Check Point's words: the configuration of a Gaia gateway as `show configuration` prints it in clish (one `set` or
`add` line for each statement), with `show version all` where a log holds it."""
from __future__ import annotations

import re

from . import common
from .common import Parsed

_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"


def looks_like(text: str) -> bool:
    head = text[:200000]
    return bool(re.search(rf"^set interface \S+ ipv4-address {_IP} mask-length \d+", head, re.M)) or \
        bool(re.search(r"^set hostname \S+", head, re.M) and re.search(r"^(set|add) (static-route|installer|user|ntp|syslog|aaa) ", head, re.M))


def read(text: str) -> Parsed:
    facts = common.empty()
    device, services = facts["device"], facts["services"]
    interfaces: dict[str, dict] = {}

    def item(name: str) -> dict:
        if name not in interfaces:
            interfaces[name] = common.interface(name)
            facts["interfaces"].append(interfaces[name])
        return interfaces[name]

    for line in text.split("\n"):
        line = line.strip()
        words = line.split()
        if len(words) < 3 or words[0] not in ("set", "add"):
            continue
        if words[1] == "hostname":
            device["hostname"] = words[2]
        elif words[1] == "domainname":
            device["domain"] = words[2]
        elif words[1] == "interface" and len(words) > 3:
            entry = item(words[2])
            found = re.search(rf"ipv4-address ({_IP}) mask-length (\d+)", line)
            if found:
                entry["address"], entry["prefix"], entry["mode"] = found.group(1), int(found.group(2)), "routed"
            elif words[3] == "comments":
                entry["description"] = line.split("comments", 1)[1].strip().strip('"')[:200]
            elif words[3:5] == ["state", "off"]:
                entry["shutdown"], entry["status"] = True, "disabled"
            elif words[0] == "add" and words[3] == "vlan" and len(words) > 4 and words[4].isdigit():
                child = item(f"{words[2]}.{words[4]}")
                child["vlan"], child["channel"] = int(words[4]), words[2]
            if re.fullmatch(r".+\.\d+", words[2]) and entry["vlan"] is None:
                entry["vlan"] = int(words[2].rsplit(".", 1)[1])
        elif words[1] == "bonding" and "interface" in words:
            item(words[words.index("interface") + 1])["channel"] = f"bond{words[3]}" if len(words) > 3 else ""
        elif words[1] == "static-route" and "address" in words:
            prefix = "0.0.0.0/0" if words[2] == "default" else words[2]
            facts["routes"].append({"prefix": prefix, "via": words[words.index("address") + 1], "interface": "", "kind": "static"})
        elif words[1] == "ntp" and "server" in words:
            common.add_unique(services["ntp"], next((word for word in words[3:] if common.is_address(word) or "." in word), ""))
        elif words[1] == "syslog" and "log-remote-address" in words:
            common.add_unique(services["syslog"], words[words.index("log-remote-address") + 1])
        elif words[1] == "dns" and words[2] in ("primary", "secondary", "tertiary") and len(words) > 3:
            common.add_unique(services["dns"], words[3])
        elif words[1] == "aaa" and "host" in words:
            common.add_unique(services["aaa"], words[words.index("host") + 1])
        elif words[0] == "add" and words[1] == "user" and len(words) > 2:
            common.add_unique(facts["accounts"], words[2])
        elif words[1] == "snmp" and "traps" in words and "receiver" in words:
            common.add_unique(services["snmp"], words[words.index("receiver") + 1])
    version = re.search(r"Product version Check Point Gaia (\S+)", text)
    device.update(vendor="Check Point", os="Gaia", role="firewall", version=version.group(1) if version else "")
    device["family"] = "Check Point"
    common.add_unique(facts["sections"], "show configuration")
    exported = re.search(r"^# Exported by \S+ on (.+)$", text, re.M)
    return Parsed(kind="device", platform="gaia", device=device["hostname"], captured_at=common.clock(exported.group(1)) if exported else None, facts=common.finish(facts))
