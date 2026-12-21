"""What every reader of a device's output shares: the shape of what is read, and the small conversions.

A device's output is read into plain facts, the same whoever made the device:

    device       {hostname, domain, vendor, os, version, firmware, model, serial, uptime, role}
    interfaces   [{name, description, address, prefix, secondary: ["10.1.2.1/24"], vlan, mode, access_vlan, trunk_vlans,
                   status, shutdown, channel, zone, vrf, mac, port_security, dot1x, virtual: [addresses], helpers: [...]}]
                 mode is routed | access | trunk | '' ; status is up | down | disabled | '' (not told)
    vlans        [{id, name}]
    neighbors    [{local, name, port, address, platform, protocol, capabilities}]      what CDP or LLDP heard on a port
    arp          [{address, mac, interface}]                                           who the device has spoken to
    mac          [{mac, vlan, port}]                                                   which port each address was learned on
    routes       [{prefix, via, interface, kind}]                                      static and default routes
    services     {ntp, syslog, aaa, snmp, dns, dhcp_relay: [addresses]}                what the device itself leans on
    zones        [{name, interfaces}]                                                  a firewall's zones
    peers        [{address, how}]                                                      the other half of a pair (failover, vPC, cluster)
    accounts     [names]                                                               its local accounts: the names, never what follows them
    notes        [words]                                                               what an inspector would ask about (Telnet allowed, ...)
    sections     [what the output held]

Nothing that is a secret is read: a password, a hash, a community string, a pre-shared key and a certificate are passed
over where they stand, and the text itself is not kept (validation.models.Evidence holds these facts only).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone

MAX_TABLE = 20000            # rows of an ARP or MAC table that are kept (a core switch has thousands)


@dataclass
class Parsed:
    kind: str = "device"            # device | nmap
    platform: str = ""
    device: str = ""                # the device's own name for itself
    captured_at: datetime | None = None
    facts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)

    @property
    def summary(self) -> dict:
        facts = self.facts
        if self.kind != "device":
            hosts = facts.get("hosts") or []
            return {"hosts": len(hosts), "up": sum(1 for host in hosts if host.get("state") == "up"), "asked": facts.get("asked") or len(hosts),
                    "networks": len(facts.get("networks") or [])}
        interfaces = facts.get("interfaces") or []
        return {"interfaces": len(interfaces), "addressed": sum(1 for item in interfaces if item.get("address")), "vlans": len(facts.get("vlans") or []),
                "neighbors": len(facts.get("neighbors") or []), "arp": len(facts.get("arp") or []), "mac": len(facts.get("mac") or []),
                "routes": len(facts.get("routes") or []), "rules": len(facts.get("rules") or []), "sections": len(facts.get("sections") or [])}


def empty() -> dict:
    return {"device": {"hostname": "", "domain": "", "vendor": "", "os": "", "version": "", "firmware": "", "model": "", "serial": "", "uptime": "", "role": ""},
            "interfaces": [], "vlans": [], "neighbors": [], "arp": [], "mac": [], "routes": [],
            "services": {"ntp": [], "syslog": [], "aaa": [], "snmp": [], "dns": [], "dhcp_relay": []}, "zones": [], "peers": [], "accounts": [], "notes": [],
            "sections": []}


def interface(name: str) -> dict:
    return {"name": name, "description": "", "address": "", "prefix": None, "secondary": [], "vlan": None, "mode": "", "access_vlan": None, "trunk_vlans": "",
            "status": "", "shutdown": False, "channel": "", "zone": "", "vrf": "", "mac": "", "port_security": False, "dot1x": False, "virtual": [], "helpers": []}


def mac(text: str) -> str:
    """Any way a MAC address is written (0050.56aa.bb01, 00-50-56-AA-BB-01, 00:50:56:aa:bb:01) as aa:bb:cc:dd:ee:ff; '' when it is none."""
    digits = re.sub(r"[^0-9a-fA-F]", "", text or "")
    if len(digits) != 12:
        return ""
    digits = digits.lower()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def is_address(text: str) -> bool:
    try:
        ipaddress.ip_address((text or "").strip())
        return True
    except ValueError:
        return False


def prefix_of(mask: str) -> int | None:
    """'255.255.255.0' -> 24; '24' -> 24; None for what is neither."""
    mask = (mask or "").strip().lstrip("/")
    if mask.isdigit() and int(mask) <= 128:
        return int(mask)
    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def split_address(text: str, mask: str = "") -> tuple[str, int | None]:
    """('10.1.2.1/24') or ('10.1.2.1', '255.255.255.0') -> ('10.1.2.1', 24)."""
    text = (text or "").strip()
    if "/" in text:
        address, _, length = text.partition("/")
        return (address, prefix_of(length)) if is_address(address) else ("", None)
    if not is_address(text):
        return "", None
    return text, prefix_of(mask) if mask else None


def network_of(address: str, prefix: int | None) -> str:
    """'10.1.2.1', 24 -> '10.1.2.0/24' ('' when it is no network: no address, no length, a host route)."""
    if not address or prefix is None:
        return ""
    try:
        network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    except ValueError:
        return ""
    return "" if network.num_addresses <= 2 and network.version == 4 and prefix == 32 else str(network)


def add_unique(items: list, value) -> None:
    if value and value not in items:
        items.append(value)


def short(name: str) -> str:
    """A device as another names it, without its domain and without what CDP puts after it: 'sw01.example.mil(FDO123)' -> 'sw01'."""
    name = re.sub(r"\(.*?\)\s*$", "", (name or "").strip())
    return name.split(".")[0].lower() if not is_address(name) else name


_MONTHS = {name: number for number, name in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


def clock(text: str) -> datetime | None:
    """A device's `show clock` as a moment: '*08:15:32.123 UTC Fri Nov 20 2026', '08:15:32 EST Fri Nov 20 2026',
    'Fri Nov 20 08:15:32 UTC 2026', '2026-11-20 08:15:32 UTC'. A zone other than UTC is taken as it stands: it is the day
    that matters here. None for what is no such line."""
    text = (text or "").strip().lstrip("*.")
    found = re.search(r"(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?\s+\S+\s+\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{4})", text)
    if found and found.group(4).lower() in _MONTHS:
        hour, minute, second, month, day, year = int(found.group(1)), int(found.group(2)), int(found.group(3)), _MONTHS[found.group(4).lower()], int(found.group(5)), int(found.group(6))
    else:
        found = re.search(r"\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})\s+\S+\s+(\d{4})", text)
        if found and found.group(1).lower() in _MONTHS:
            month, day, hour, minute, second, year = _MONTHS[found.group(1).lower()], int(found.group(2)), int(found.group(3)), int(found.group(4)), int(found.group(5)), int(found.group(6))
        else:
            found = re.search(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})", text)
            if not found:
                return None
            year, month, day, hour, minute, second = (int(found.group(n)) for n in range(1, 7))
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=dt_timezone.utc)
    except ValueError:
        return None


def vlan_list(text: str) -> list[int]:
    """'10,20,100-104' -> [10, 20, 100, 101, 102, 103, 104] (at most 4094 of them)."""
    out: list[int] = []
    for part in re.split(r"[,\s]+", text or ""):
        if not part:
            continue
        low, _, high = part.partition("-")
        if low.isdigit() and (not high or high.isdigit()):
            first, last = int(low), int(high or low)
            if 0 < first <= last <= 4094:
                out.extend(range(first, last + 1))
    return out[:4094]


def finish(facts: dict) -> dict:
    """Put what was read in order: tables without what they must not hold (broadcast and multicast addresses, entries a
    device keeps of itself), no row twice, and the interfaces in the order the device lists them."""
    seen, arp = set(), []
    for row in facts.get("arp", []):
        address, hardware = row.get("address", ""), mac(row.get("mac", ""))
        if not is_address(address) or not hardware or hardware in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or (address, hardware) in seen:
            continue
        if address.startswith(("224.", "239.", "255.", "169.254.")):
            continue
        seen.add((address, hardware))
        arp.append({"address": address, "mac": hardware, "interface": row.get("interface", "")})
    facts["arp"] = arp[:MAX_TABLE]
    seen, learned = set(), []
    for row in facts.get("mac", []):
        hardware = mac(row.get("mac", ""))
        port = row.get("port", "")
        first = int(hardware[:2], 16) if hardware else 1
        if not hardware or first & 1 or not port or port.lower() in ("cpu", "router", "switch", "sup-eth1(r)", "drop", "self") or (hardware, port, row.get("vlan")) in seen:
            continue                                        # a group address, or one the device answers itself
        seen.add((hardware, port, row.get("vlan")))
        learned.append({"mac": hardware, "vlan": row.get("vlan"), "port": port})
    facts["mac"] = learned[:MAX_TABLE]
    for key in ("ntp", "syslog", "aaa", "snmp", "dns", "dhcp_relay"):
        facts["services"][key] = list(dict.fromkeys(value for value in facts["services"].get(key, []) if value))[:16]
    facts["accounts"] = sorted(set(facts.get("accounts", [])))[:60]
    facts["notes"] = list(dict.fromkeys(facts.get("notes", [])))[:20]
    return facts
