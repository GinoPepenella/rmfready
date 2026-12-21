"""Cisco's words: IOS, IOS XE, NX-OS and ASA (and what is written like them: Arista EOS, Dell OS10).

What is read is whatever the file holds of

    show tech-support            every section of it that is one of the commands below
    show running-config          the device's name, its interfaces (addresses, VLANs, port security, 802.1X, whether a
                                 port is shut), its VLANs, its static routes, and what it leans on: NTP, syslog, AAA, DNS
    show version / inventory     the model, the software, the boot loader, the serial number
    show cdp / lldp neighbors    which device is on which port (detail, or the table)
    show ip arp / show arp       who it has spoken to
    show mac address-table       which port each address was learned on
    show interfaces status       which ports are connected
    show vlan / show ip route / show etherchannel summary / show standby brief / show clock / show ntp status

A file may be the whole of a `show tech-support`, a terminal log with one prompt and command after another, or a
configuration by itself. Sections are found by their headings, whichever of the three ways they are written.
"""
from __future__ import annotations

import re

from . import common
from .common import Parsed

_DASHED = re.compile(r"^-{4,}\s*((?:show|sh|more)\s.+?)\s*-{4,}\s*$", re.I)
_TICKED = re.compile(r"^`((?:show|sh)\s.+?)`\s*$", re.I)
_PROMPT = re.compile(r"^([A-Za-z0-9][\w.\-]*)(?:/[\w\-/]+)?(?:\([\w\-/. ]+\))?[#>]\s*((?:show|sh|sho|more)\s.+?)\s*$", re.I)
_WORDS = {"sh": "show", "sho": "show", "run": "running-config", "running": "running-config", "start": "startup-config", "startup": "startup-config",
          "int": "interfaces", "interface": "interfaces", "inter": "interfaces", "nei": "neighbors", "neigh": "neighbors", "neighbor": "neighbors",
          "det": "detail", "br": "brief", "bri": "brief", "ver": "version", "inv": "inventory", "stat": "status", "mac-address-table": "mac address-table",
          "etherchannel": "etherchannel", "sum": "summary", "summ": "summary", "add": "address-table"}
# The longest known command a heading starts with decides what its section is read as.
KNOWN = ("show running-config", "show startup-config", "show version", "show inventory", "show cdp neighbors detail", "show cdp neighbors", "show lldp neighbors detail",
         "show lldp neighbors", "show ip arp", "show arp", "show mac address-table", "show interfaces status", "show interfaces description", "show ip interfaces brief",
         "show interfaces brief", "show interfaces", "show vlan", "show ip route", "show route", "show etherchannel summary", "show port-channel summary",
         "show standby brief", "show hsrp brief", "show clock", "show ntp status", "show ntp peer-status", "show ntp associations", "show failover")
_PORT = (("tengigabitethernet", "te"), ("twentyfivegige", "twe"), ("twentyfivegigabitethernet", "twe"), ("fortygigabitethernet", "fo"), ("hundredgige", "hu"),
         ("hundredgigabitethernet", "hu"), ("gigabitethernet", "gi"), ("fastethernet", "fa"), ("ethernet", "eth"), ("port-channel", "po"), ("portchannel", "po"),
         ("vlan", "vl"), ("loopback", "lo"), ("tunnel", "tu"), ("serial", "se"), ("management", "mgmt"), ("mgmt", "mgmt"), ("bundle-ether", "be"), ("bvi", "bvi"))
_STATUS = ("connected", "notconnect", "notconnec", "disabled", "err-disabled", "inactive", "sfpabsent", "xcvrabsent", "noopermem", "nooperme", "suspended", "suspnd",
           "monitoring", "faulty", "linkflape", "down", "up", "channeldo", "vpcpeerln", "notpresent", "admindown")
_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
_MAC = r"(?:[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})"


def port(name: str) -> str:
    """An interface as any table abbreviates it, in one short form: 'GigabitEthernet1/0/12', 'Gig 1/0/12', 'Gi1/0/12' -> 'gi1/0/12'."""
    found = re.match(r"^\s*([A-Za-z][A-Za-z\-]*)\s*([\d/.:]*)", name or "")
    if not found:
        return (name or "").strip().lower()
    letters, rest = found.group(1).lower(), found.group(2)
    for long, brief in _PORT:
        if letters == brief or long.startswith(letters):
            return brief + rest
    return letters + rest


def canon(command: str) -> str:
    """A command as it was typed ('sh ip int br', 'show cdp nei det') as it is written in full."""
    words = [_WORDS.get(word, word) for word in command.lower().replace("|", " | ").split()]
    if "|" in words:
        words = words[:words.index("|")]
    return " ".join(words)


def known(command: str) -> str:
    text = canon(command)
    for key in sorted(KNOWN, key=len, reverse=True):
        if text == key or text.startswith(key + " "):
            return key
    return ""


def sections(text: str) -> tuple[list[tuple[str, str]], str]:
    """The file as [(command, what it printed)], and the device's name where a prompt gives it."""
    out: list[tuple[str, list[str]]] = [("", [])]
    name = ""
    for line in text.split("\n"):
        heading = _DASHED.match(line) or _TICKED.match(line)
        if heading:
            out.append((heading.group(1), []))
            continue
        prompt = _PROMPT.match(line)
        if prompt:
            name = name or prompt.group(1)
            out.append((prompt.group(2), []))
            continue
        out[-1][1].append(line)
    found = [(command, "\n".join(lines)) for command, lines in out]
    if len(found) == 1:
        return [("show running-config", found[0][1])], name
    return found, name


# --------------------------------------------------------------------------- #
# The configuration
# --------------------------------------------------------------------------- #
def read_config(text: str, facts: dict) -> None:
    device, services = facts["device"], facts["services"]
    interfaces = {item["name"]: item for item in facts["interfaces"]}
    vlans = {item["id"]: item for item in facts["vlans"]}
    block, current, sub, sub_depth, names = "", None, "", 0, []
    telnet = False

    def top(line: str) -> None:
        nonlocal block, current, sub, names, telnet
        block, current, sub, names = line, None, "", []
        words = line.split()
        key = words[0].lower()
        if key in ("hostname", "switchname") and len(words) > 1:
            device["hostname"] = device["hostname"] or words[1].strip('"')
        elif re.match(r"^(ip )?domain[- ]name \S+", line, re.I):
            device["domain"] = device["domain"] or words[-1]
        elif key == "interface" and len(words) > 1:
            name = " ".join(words[1:])
            current = interfaces.get(name)
            if current is None:
                current = interfaces[name] = common.interface(name)
                facts["interfaces"].append(current)
            lower = name.lower()
            if lower.startswith("vlan") and lower[4:].strip().isdigit():
                current["vlan"], current["mode"] = int(lower[4:].strip()), "routed"
        elif key == "vlan" and len(words) > 1 and re.fullmatch(r"[\d,\-]+", words[1]):
            names = common.vlan_list(words[1])
            for number in names:
                vlans.setdefault(number, {"id": number, "name": ""})
        elif re.match(rf"^ip route (?:vrf \S+ )?({_IP})(?:/(\d+)| ({_IP})) (\S+)", line):
            found = re.match(rf"^ip route (?:vrf \S+ )?({_IP})(?:/(\d+)| ({_IP})) (\S+)(?: ({_IP}))?", line)
            length = int(found.group(2)) if found.group(2) else common.prefix_of(found.group(3))
            hop = found.group(4) if common.is_address(found.group(4)) else (found.group(5) or "")
            facts["routes"].append({"prefix": f"{found.group(1)}/{length}", "via": hop, "interface": "" if common.is_address(found.group(4)) else found.group(4), "kind": "static"})
        elif re.match(rf"^route (\S+) ({_IP}) ({_IP}) ({_IP})", line):                       # ASA
            found = re.match(rf"^route (\S+) ({_IP}) ({_IP}) ({_IP})", line)
            facts["routes"].append({"prefix": f"{found.group(2)}/{common.prefix_of(found.group(3))}", "via": found.group(4), "interface": found.group(1), "kind": "static"})
        elif re.match(rf"^ip default-gateway ({_IP})", line):
            facts["routes"].append({"prefix": "0.0.0.0/0", "via": words[-1], "interface": "", "kind": "static"})
        elif re.match(r"^ntp (server|peer) ", line):
            common.add_unique(services["ntp"], next((word for word in words[2:] if word not in ("vrf", "use-vrf", "prefer", "key") and (common.is_address(word) or "." in word)), ""))
        elif re.match(r"^logging (host|server) ", line) or re.match(rf"^logging {_IP}", line):
            common.add_unique(services["syslog"], next((word for word in words[1:] if common.is_address(word)), "") or (words[2] if len(words) > 2 and "." in words[2] else ""))
        elif re.match(r"^snmp-server host ", line):
            common.add_unique(services["snmp"], next((word for word in words[2:] if common.is_address(word)), ""))
        elif re.match(r"^snmp-server community ", line):
            common.add_unique(facts["notes"], "SNMP community strings (v1 / v2c) are configured")
        elif re.match(r"^(tacacs-server|radius-server) host ", line):
            common.add_unique(services["aaa"], next((word for word in words[2:] if common.is_address(word) or "." in word), ""))
        elif re.match(rf"^aaa-server \S+ (?:\(\S+\) )?host ({_IP})", line):
            common.add_unique(services["aaa"], re.search(rf"host ({_IP})", line).group(1))
        elif re.match(r"^ip name-server ", line) or re.match(r"^name-server ", line):
            for word in words[1:]:
                if common.is_address(word):
                    common.add_unique(services["dns"], word)
        elif key == "username" and len(words) > 1:
            common.add_unique(facts["accounts"], words[1])
            if len(words) > 3 and words[2] == "password" and "encrypted" not in words and "pbkdf2" not in line and (words[3] in ("0", "7") or not words[3].isdigit()):
                common.add_unique(facts["notes"], "A local account's password is stored reversibly (username … password, not secret)")
        elif re.match(r"^enable password ", line) and "encrypted" not in line and "pbkdf2" not in line:
            common.add_unique(facts["notes"], "The enable password is stored reversibly (enable password, not enable secret)")
        elif line in ("ip http server", "http server enable") or re.match(r"^http server enable", line):
            common.add_unique(facts["notes"], "The device's HTTP server is switched on")
        elif line == "no service password-encryption":
            common.add_unique(facts["notes"], "service password-encryption is off")
        elif re.match(r"^telnet \S+", line) and "timeout" not in line and words[1] != "0.0.0.0" or line == "feature telnet":
            telnet = True
        elif re.match(rf"^failover interface ip \S+ ({_IP}) {_IP} standby ({_IP})", line):
            found = re.match(rf"^failover interface ip \S+ ({_IP}) {_IP} standby ({_IP})", line)
            facts["peers"].append({"address": found.group(2), "how": "failover", "own": found.group(1)})
        elif re.match(r"^version \S+", line) and not device["version"] and not re.match(r"^version \d+\.\d+$", line):
            device["version"] = words[1]                                                       # NX-OS: "version 10.3(4a) Bios:version ..."
        elif re.match(r"^ASA Version (\S+)", line):
            device["version"], device["os"], device["vendor"] = words[2], "ASA", "Cisco"

    def child(line: str, depth: int) -> None:
        nonlocal sub, sub_depth, telnet
        words = line.split()
        if current is not None:
            item = current
            if sub and depth > sub_depth:
                # inside "hsrp 120" / "vrrp 1" (NX-OS, IOS XE): the address the group answers on
                found = re.match(rf"^(?:ip|address) ({_IP})(?! */?\d)", line)
                if found:
                    common.add_unique(item["virtual"], found.group(1))
                return
            sub = ""
            if line.startswith("description "):
                item["description"] = line[12:].strip()[:200]
            elif re.match(rf"^ip address ({_IP})(?:/(\d+)| ({_IP}))", line):
                found = re.match(rf"^ip address ({_IP})(?:/(\d+)| ({_IP}))(.*)$", line)
                length = int(found.group(2)) if found.group(2) else common.prefix_of(found.group(3))
                rest = found.group(4)
                if "secondary" in rest:
                    item["secondary"].append(f"{found.group(1)}/{length}")
                else:
                    item["address"], item["prefix"] = found.group(1), length
                    item["mode"] = item["mode"] or "routed"
                standby = re.search(rf"standby ({_IP})", rest)
                if standby:
                    facts["peers"].append({"address": standby.group(1), "how": "failover", "own": found.group(1)})
            elif line.startswith("nameif "):
                item["zone"] = words[1]
            elif re.match(r"^(vlan|encapsulation dot1q) (\d+)", line, re.I):
                item["vlan"] = int(words[-1]) if words[-1].isdigit() else int(re.search(r"(\d+)", line).group(1))
            elif line == "no switchport":
                item["mode"] = "routed"
            elif re.match(r"^switchport mode (\S+)", line):
                item["mode"] = {"access": "access", "trunk": "trunk"}.get(words[2], item["mode"] or words[2])
            elif re.match(r"^switchport access vlan (\d+)", line):
                item["access_vlan"] = int(words[3])
                item["mode"] = item["mode"] or "access"
            elif re.match(r"^switchport trunk allowed vlan (add )?([\d,\- ]+)", line):
                found = re.match(r"^switchport trunk allowed vlan (add )?([\d,\- ]+)", line)
                item["trunk_vlans"] = (item["trunk_vlans"] + "," if found.group(1) and item["trunk_vlans"] else "") + found.group(2).replace(" ", "")
                item["mode"] = item["mode"] or "trunk"
            elif re.match(r"^switchport port-security\b", line):
                item["port_security"] = True
            elif re.match(r"^(authentication port-control auto|dot1x port-control auto|dot1x pae authenticator|access-session port-control auto|mab\b)", line):
                item["dot1x"] = True
            elif re.match(r"^channel-group (\d+)", line):
                item["channel"] = f"po{words[1]}"
            elif line == "shutdown":
                item["shutdown"] = True
            elif line == "no shutdown":
                item["shutdown"] = False
            elif re.match(r"^(ip )?vrf (forwarding|member) (\S+)", line):
                item["vrf"] = words[-1]
            elif re.match(rf"^ip helper-address ({_IP})", line) or re.match(rf"^ip dhcp relay address ({_IP})", line):
                common.add_unique(item["helpers"], re.search(rf"({_IP})", line).group(1))
                common.add_unique(services["dhcp_relay"], re.search(rf"({_IP})", line).group(1))
            elif re.match(rf"^standby (?:\d+ )?ip ({_IP})", line) or re.match(rf"^vrrp \d+ ip ({_IP})", line):
                common.add_unique(item["virtual"], re.search(rf"ip ({_IP})", line).group(1))
            elif re.match(r"^(hsrp|vrrp)\b", line):
                sub, sub_depth = words[0], depth
            elif re.match(r"^mac-address (\S+)", line):
                item["mac"] = common.mac(words[1])
            return
        head = block.split()[0].lower() if block else ""
        if head == "vlan" and line.startswith("name ") and names:
            for number in names:
                vlans[number]["name"] = line[5:].strip()[:80]
        elif re.match(r"^(tacacs|radius) server ", block) and re.match(rf"^address (?:ipv4 )?(\S+)", line):
            common.add_unique(services["aaa"], re.match(r"^address (?:ipv4 )?(\S+)", line).group(1))
        elif re.match(r"^aaa group server ", block) and re.match(rf"^server ({_IP})", line):
            common.add_unique(services["aaa"], words[1])
        elif head == "line" and re.match(r"^transport input (.+)$", line) and re.search(r"\b(telnet|all)\b", line):
            telnet = True
        elif re.match(r"^vpc domain", block) and re.match(rf"^peer-keepalive destination ({_IP})", line):
            source = re.search(rf"source ({_IP})", line)
            facts["peers"].append({"address": words[2], "how": "vPC", "own": source.group(1) if source else ""})
        elif re.match(r"^dns server-group", block) and line.startswith("name-server "):
            for word in words[1:]:
                if common.is_address(word):
                    common.add_unique(services["dns"], word)
        elif re.match(r"^router bgp", block) and re.match(rf"^neighbor ({_IP}) remote-as", line):
            facts.setdefault("bgp", []).append(words[1])

    for raw in text.split("\n"):
        if not raw.strip() or raw.lstrip().startswith(("!", "#", "Building configuration", "Current configuration", ": ")):
            if raw.startswith(": Serial Number:"):
                device["serial"] = device["serial"] or raw.split(":", 2)[2].strip()
            elif raw.startswith(": Hardware:"):
                device["model"] = device["model"] or raw.split(":", 2)[2].split(",")[0].strip()
            continue
        depth = len(raw) - len(raw.lstrip())
        if depth == 0:
            top(raw.strip())
        else:
            child(raw.strip(), depth)
    facts["vlans"] = [vlans[number] for number in sorted(vlans)]
    if telnet:
        common.add_unique(facts["notes"], "Telnet is allowed to the device")


# --------------------------------------------------------------------------- #
# The tables
# --------------------------------------------------------------------------- #
def read_neighbors(text: str, protocol: str, facts: dict) -> None:
    """`show cdp neighbors detail` and `show lldp neighbors detail`: one block per neighbour."""
    blocks = []
    for chunk in re.split(r"\n-{10,}\s*\n", "\n" + text):
        # one neighbour starts where its first line does: "Device ID" (CDP), "Local Intf" (IOS, LLDP), "Chassis id" (NX-OS, LLDP)
        start = r"Device ID\s*:" if re.search(r"^Device ID\s*:", chunk, re.M) else r"Local Intf\s*:" if re.search(r"^Local Intf\s*:", chunk, re.M) else r"Chassis id\s*:"
        blocks += re.split(rf"\n(?={start})", "\n" + chunk)
    for block in blocks:
        name = _first(r"^(?:Device ID|System Name)\s*:\s*(\S+)", block)
        local = _first(r"^Interface\s*:\s*([^,\n]+)", block) or _first(r"^Local Intf\s*:\s*(\S+)", block) or _first(r"^Local Port id\s*:\s*(\S+)", block)
        if not local or not (name or _first(r"^Chassis id\s*:\s*(\S+)", block)):
            continue
        remote = _first(r"Port ID \(outgoing port\)\s*:\s*(\S+)", block) or _first(r"^Port id\s*:\s*(\S+)", block)
        address = _first(rf"(?:IP(?:v4)? [Aa]ddress|Management Address(?:es)?|IP)\s*:\s*({_IP})", block)
        system = _first(r"^System Name\s*:\s*(\S+)", block)
        platform = _first(r"^Platform\s*:\s*([^,\n]+)", block) or " ".join(_first(r"^System Description\s*:\s*\n?(.+)$", block).split())[:80]
        capabilities = _first(r"Capabilities\s*:\s*(.+)$", block) or _first(r"^(?:System|Enabled) Capabilities\s*:\s*(.+)$", block)
        facts["neighbors"].append({"local": local.strip(), "name": (system or name or "").strip(), "port": remote, "address": address,
                                   "platform": re.sub(r"^cisco\s+", "", platform.strip(), flags=re.I), "protocol": protocol, "capabilities": " ".join(capabilities.split())[:80],
                                   "chassis": common.mac(_first(r"^Chassis id\s*:\s*(\S+)", block))})


def read_neighbor_table(text: str, protocol: str, facts: dict) -> None:
    """The table form (`show cdp neighbors`, `show lldp neighbors`): a name, the local port, and the far port at the end
    of the line. A long name stands on a line of its own with the rest under it."""
    have = {(common.short(item["name"]), port(item["local"])) for item in facts["neighbors"]}
    pending = ""
    for line in text.split("\n"):
        if not line.strip() or re.match(r"^(Capability|Device[ -]ID|\s+[A-Z] - |Total|\(\w\)|\s*S - )", line) or " - " in line[:40] and "," in line:
            continue
        cells = line.split()
        if len(cells) == 1 and not pending:
            pending = cells[0]
            continue
        if pending:
            cells, pending = [pending] + cells, ""
        found = re.match(r"^(\S+)\s+((?:[A-Za-z\-]+ ?[\d/.:]+)|mgmt\d+)\s+(\d+)\s+(.*)$", " ".join(cells))
        if not found:
            continue
        name, local, rest = found.group(1), found.group(2), found.group(4)
        far = re.search(r"((?:[A-Za-z\-]+ ?[\d/.:]+)|mgmt\d+|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s*$", rest)
        key = (common.short(name), port(local))
        if key in have:
            continue
        have.add(key)
        facts["neighbors"].append({"local": local, "name": name, "port": far.group(1) if far else "", "address": "", "platform": "", "protocol": protocol,
                                   "capabilities": "", "chassis": ""})


def read_arp(text: str, facts: dict) -> None:
    for line in text.split("\n"):
        address, hardware = re.search(rf"(?<![\d.])({_IP})(?![\d.])", line), re.search(rf"({_MAC})", line)
        if not address or not hardware:
            continue
        cells = line.split()
        where = ""
        if cells[0].lower() != "internet" and not common.is_address(cells[0]) and re.match(r"^[A-Za-z][\w\-/.]*$", cells[0]):
            where = cells[0]                                    # ASA: the interface's name comes first
        elif re.match(r"^[A-Za-z][A-Za-z\-]*[\d/.:]+$", cells[-1]) or cells[-1].lower().startswith(("vlan", "mgmt", "port-channel", "eth", "bdi", "loopback")):
            where = cells[-1]
        facts["arp"].append({"address": address.group(1), "mac": hardware.group(1), "interface": where})


def read_mac_table(text: str, facts: dict) -> None:
    for line in text.split("\n"):
        hardware = re.search(rf"({_MAC})", line)
        if not hardware:
            continue
        before, after = line[:hardware.start()].split(), line[hardware.end():].split()
        vlan = next((int(cell) for cell in reversed(before) if cell.isdigit()), None)
        if not after:
            continue
        kind = after[0].lower()
        if kind in ("static", "system", "igmp") and after[-1].lower() in ("cpu", "router", "switch"):
            continue
        where = after[-1]
        if not re.match(r"^[A-Za-z]", where) or where.lower() in ("dynamic", "static", "f", "t", "yes", "no"):
            continue
        facts["mac"].append({"mac": hardware.group(1), "vlan": vlan, "port": where.split(",")[0]})


def read_status(text: str, facts: dict) -> None:
    """`show interfaces status`: which ports have something on them, and the VLAN each is in."""
    by_port = {port(item["name"]): item for item in facts["interfaces"]}
    for line in text.split("\n"):
        cells = line.split()
        if len(cells) < 3 or not re.match(r"^[A-Za-z][A-Za-z\-]*[\d/.:]+$", cells[0]):
            continue
        at = next((index for index, cell in enumerate(cells[1:], 1) if cell.lower() in _STATUS), None)
        if at is None:
            continue
        item = by_port.get(port(cells[0]))
        if item is None:
            item = common.interface(cells[0])
            facts["interfaces"].append(item)
            by_port[port(cells[0])] = item
        state = cells[at].lower()
        item["status"] = "up" if state in ("connected", "up") else "disabled" if state in ("disabled", "admindown") else "down"
        if state in ("disabled", "admindown"):
            item["shutdown"] = True
        if not item["description"] and at > 1 and " ".join(cells[1:at]).strip("-"):
            item["description"] = " ".join(cells[1:at])[:200]
        if at + 1 < len(cells):
            vlan = cells[at + 1].lower()
            if vlan.isdigit():
                item["access_vlan"] = item["access_vlan"] or int(vlan)
                item["mode"] = item["mode"] or "access"
            elif vlan == "trunk":
                item["mode"] = item["mode"] or "trunk"
            elif vlan == "routed":
                item["mode"] = item["mode"] or "routed"


def read_interfaces(text: str, facts: dict) -> None:
    """`show interfaces`: each interface's state and its own MAC address."""
    by_port = {port(item["name"]): item for item in facts["interfaces"]}
    item = None
    for line in text.split("\n"):
        head = re.match(r"^(\S+) is (administratively down|up|down)(?:, line protocol is (\w+))?", line)
        if head:
            item = by_port.get(port(head.group(1)))
            if item is None:
                item = common.interface(head.group(1))
                facts["interfaces"].append(item)
                by_port[port(head.group(1))] = item
            if head.group(2) == "administratively down":
                item["status"], item["shutdown"] = "disabled", True
            else:
                item["status"] = "up" if (head.group(3) or head.group(2)) == "up" else "down"
            continue
        if item is None:
            continue
        hardware = re.search(rf"address(?: is|:)\s*({_MAC})", line)
        if hardware:
            item["mac"] = item["mac"] or common.mac(hardware.group(1))
        described = re.match(r"^\s+Description:\s*(.+)$", line)
        if described and not item["description"]:
            item["description"] = described.group(1).strip()[:200]
        addressed = re.match(rf"^\s+Internet [Aa]ddress is ({_IP})/(\d+)", line)
        if addressed and not item["address"]:
            item["address"], item["prefix"], item["mode"] = addressed.group(1), int(addressed.group(2)), item["mode"] or "routed"


def read_ip_brief(text: str, facts: dict) -> None:
    """`show ip interface brief`: an address for an interface the configuration was not there to give one for."""
    by_port = {port(item["name"]): item for item in facts["interfaces"]}
    for line in text.split("\n"):
        found = re.match(rf"^(\S+)\s+({_IP})\s+(.*)$", line)
        if not found:
            continue
        item = by_port.get(port(found.group(1)))
        if item is None:
            item = common.interface(found.group(1))
            facts["interfaces"].append(item)
            by_port[port(found.group(1))] = item
        if not item["address"]:
            item["address"], item["mode"] = found.group(2), item["mode"] or "routed"
        rest = found.group(3).lower()
        if not item["status"]:
            item["status"] = "disabled" if "administratively" in rest or "admin-down" in rest else "up" if rest.rstrip().endswith("up") or "protocol-up" in rest else "down"


def read_vlans(text: str, facts: dict) -> None:
    vlans = {item["id"]: item for item in facts["vlans"]}
    for line in text.split("\n"):
        found = re.match(r"^(\d{1,4})\s+(\S+)\s+(active|act/unsup|act/lshut|suspended|sus/lshut)\b", line)
        if found:
            entry = vlans.setdefault(int(found.group(1)), {"id": int(found.group(1)), "name": ""})
            entry["name"] = entry["name"] or found.group(2)
    facts["vlans"] = [vlans[number] for number in sorted(vlans)]


def read_routes(text: str, facts: dict) -> None:
    have = {(route["prefix"], route["via"]) for route in facts["routes"]}
    pending = ""

    def add(prefix: str, via: str, where: str, kind: str) -> None:
        if (prefix, via) in have or len(facts["routes"]) > 400:
            return
        have.add((prefix, via))
        facts["routes"].append({"prefix": prefix, "via": via, "interface": where, "kind": kind})

    for line in text.split("\n"):
        nx = re.match(rf"^({_IP}/\d+), ubest/mbest", line)
        if nx:
            pending = nx.group(1)
            continue
        if pending and "*via" in line:
            found = re.search(rf"\*via ({_IP})(?:, (\S+?))?,\s*\[\d+/\d+\].*?,\s*(\w+)", line)
            if found and found.group(3) in ("static", "direct"):
                add(pending, found.group(1) if found.group(3) == "static" else "", found.group(2) or "", "static" if found.group(3) == "static" else "connected")
            continue
        found = re.match(rf"^([SC])\*?\s+({_IP})(?:/(\d+)| ({_IP}))?\s+(.*)$", line)
        if not found:
            continue
        length = found.group(3) or (str(common.prefix_of(found.group(4))) if found.group(4) else "")
        if not length:
            continue
        prefix, rest = f"{found.group(2)}/{length}", found.group(5)
        if found.group(1) == "S":
            via = re.search(rf"via ({_IP})", rest)
            add(prefix, via.group(1) if via else "", "", "static")
        else:
            where = re.search(r"directly connected, (\S+)", rest)
            add(prefix, "", where.group(1) if where else "", "connected")


def read_channels(text: str, facts: dict) -> None:
    by_port = {port(item["name"]): item for item in facts["interfaces"]}
    for line in text.split("\n"):
        bundle = re.search(r"\b(Po\d+)\(\w+\)", line)
        if not bundle:
            continue
        for member in re.findall(r"\b([A-Za-z]+[\d/]+)\(\w\)", line[bundle.end():]):
            item = by_port.get(port(member))
            if item is not None and not item["channel"]:
                item["channel"] = bundle.group(1).lower()


def read_standby(text: str, facts: dict) -> None:
    by_port = {port(item["name"]): item for item in facts["interfaces"]}
    for line in text.split("\n"):
        cells = line.split()
        if len(cells) >= 5 and common.is_address(cells[-1]) and by_port.get(port(cells[0])) is not None:
            common.add_unique(by_port[port(cells[0])]["virtual"], cells[-1])


def _first(pattern: str, text: str) -> str:
    found = re.search(pattern, text, re.I | re.M)
    return found.group(1).strip() if found else ""


# --------------------------------------------------------------------------- #
# The whole file
# --------------------------------------------------------------------------- #
def looks_like(text: str) -> bool:
    head = text[:200000]
    if re.search(r"^(hostname|switchname) \S+", head, re.M) and re.search(r"^interface \S+", head, re.M):
        return True
    return bool(re.search(r"Cisco (IOS|Nexus|Adaptive Security|NX-OS)|NX-OS|Arista (DCS|vEOS|Networks EOS)|show tech-support", head) and
                re.search(r"^-{4,}\s*show |^`show |^[\w.\-]+[#>]\s*sh(ow)? ", head, re.M | re.I))


def read(text: str) -> Parsed:
    from readiness import netdev

    facts = common.empty()
    found, prompt_name = sections(text)
    parts: dict[str, list[str]] = {}
    for command, body in found:
        key = known(command)
        if key:
            parts.setdefault(key, []).append(body)
            common.add_unique(facts["sections"], key)
    whole = "\n".join(parts.get("show running-config") or parts.get("show startup-config") or [])
    if whole.strip():
        read_config(whole, facts)
    # what the device is: its own `show version`, else whatever of it stands anywhere in the file
    told = netdev.parse("\n".join(parts.get("show version", [])) or text[:400000])
    device = facts["device"]
    if told.recognised:
        device.update(vendor=told.vendor, os=told.software, version=told.software_version or device["version"], firmware=told.firmware_version,
                      model=told.model or device["model"], serial=told.serial or device["serial"], uptime=told.uptime, role=told.role)
        device["hostname"] = device["hostname"] or told.hostname
        device["family"] = told.family
    inventory = "\n".join(parts.get("show inventory", []))
    if inventory:
        chassis = re.search(r"PID:\s*(\S+)\s*,\s*VID:[^,]*,\s*SN:\s*(\S+)", inventory)
        if chassis:
            device["model"], device["serial"] = device["model"] or chassis.group(1), device["serial"] or chassis.group(2)
    device["hostname"] = device["hostname"] or prompt_name
    for body in parts.get("show cdp neighbors detail", []):
        read_neighbors(body, "cdp", facts)
    for body in parts.get("show lldp neighbors detail", []):
        read_neighbors(body, "lldp", facts)
    for body in parts.get("show cdp neighbors", []):
        read_neighbor_table(body, "cdp", facts)
    for body in parts.get("show lldp neighbors", []):
        read_neighbor_table(body, "lldp", facts)
    for body in parts.get("show ip arp", []) + parts.get("show arp", []):
        read_arp(body, facts)
    for body in parts.get("show mac address-table", []):
        read_mac_table(body, facts)
    for body in parts.get("show interfaces", []):
        read_interfaces(body, facts)
    for body in parts.get("show interfaces status", []):
        read_status(body, facts)
    for body in parts.get("show ip interfaces brief", []) + parts.get("show interfaces brief", []):
        read_ip_brief(body, facts)
    for body in parts.get("show vlan", []):
        read_vlans(body, facts)
    for body in parts.get("show ip route", []) + parts.get("show route", []):
        read_routes(body, facts)
    for body in parts.get("show etherchannel summary", []) + parts.get("show port-channel summary", []):
        read_channels(body, facts)
    for body in parts.get("show standby brief", []) + parts.get("show hsrp brief", []):
        read_standby(body, facts)
    captured = next((moment for body in parts.get("show clock", []) for line in body.split("\n") for moment in [common.clock(line)] if moment), None)
    status = "\n".join(parts.get("show ntp status", []) + parts.get("show ntp peer-status", []) + parts.get("show ntp associations", []))
    if status.strip():
        if re.search(r"Clock is synchronized|^\s*[*=]\s*\d|sys\.peer", status, re.M):
            device["ntp_synced"] = True
        elif re.search(r"Clock is unsynchronized|not synchronized", status, re.I):
            device["ntp_synced"] = False
    # which of Cisco's systems it is, where `show version` was not there to say
    config_words = whole[:200000]
    if not device["os"]:
        if re.search(r"^(feature \S+|vrf context \S+|switchname \S+)", config_words, re.M):
            device.update(vendor="Cisco", os="NX-OS", role=device["role"] or "switch")
        elif re.search(r"^ nameif \S+|^ASA Version", config_words, re.M):
            device.update(vendor="Cisco", os="ASA", role="firewall")
        elif re.search(r"^!Command: show running-config|^! device: .*EOS|Arista", text[:20000], re.M):
            device.update(vendor="Arista", os="EOS", role=device["role"] or "switch")
        elif facts["interfaces"] or device["hostname"]:
            device.update(vendor=device["vendor"] or "Cisco", os="IOS")
    if not device["role"]:
        switched = any(item["mode"] in ("access", "trunk") for item in facts["interfaces"])
        device["role"] = "firewall" if device["os"] in ("ASA", "FTD") else "switch" if switched else "router" if facts["interfaces"] else ""
    platform = {"NX-OS": "cisco-nxos", "ASA": "cisco-asa", "FTD": "cisco-asa", "IOS XE": "cisco-ios", "IOS": "cisco-ios", "EOS": "eos", "FastIron": "fastiron"}.get(device["os"], "cisco-ios")
    return Parsed(kind="device", platform=platform, device=device["hostname"], captured_at=captured, facts=common.finish(facts))
