"""What a network device says of itself: its model, its software and its firmware, read from `show version`.

System verification asks two things of every switch, router and firewall: which software it runs and which firmware
(the boot loader under it), each held against what the Configuration Control Board approved. A device is not logged in
to like a host, so its own words are taken: the output of `show version` (Cisco, Brocade / Ruckus), `show system info`
(Palo Alto), `show version` (Juniper), `get system status` (Fortinet), pasted on the page, loaded as a file per device,
or read over SSH by a scan account that may run that one command.

`parse(text)` recognises whose words they are and returns what they say. Nothing is guessed: a field the output does
not carry stays empty.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

COMMANDS = ("show version", "show system info", "get system status")


@dataclass
class Device:
    vendor: str = ""
    software: str = ""              # the operating system: IOS XE, IOS, NX-OS, FastIron, PAN-OS, Junos, FortiOS, ASA
    software_version: str = ""
    firmware_version: str = ""      # the boot loader / ROMMON / BIOS under it
    model: str = ""
    family: str = ""                # what the board approves firmware for: "Cisco 9300", "ICX 7250"
    serial: str = ""
    hostname: str = ""
    uptime: str = ""
    role: str = ""                  # switch, router, firewall ('' when the output does not say)

    def as_dict(self) -> dict:
        return asdict(self)

    @property
    def recognised(self) -> bool:
        return bool(self.vendor and self.software_version)


def _first(pattern: str, text: str, flags=re.I | re.M) -> str:
    found = re.search(pattern, text, flags)
    return found.group(1).strip() if found else ""


def family_of(vendor: str, model: str) -> str:
    """'C9300-48P' -> 'Cisco 9300'; 'WS-C3560CX-12PC-S' -> 'Cisco 3560CX'; 'ICX7250-48P' -> 'ICX 7250'."""
    text = (model or "").upper()
    if vendor == "Cisco":
        found = re.search(r"C?(9[2-6]00)[A-Z]{0,2}\b|C?(3560CX|3850|3750X?|3650|2960[A-Z]{0,2}|4500[A-Z]?|6[58]00|ISR ?\d{4}|ASR ?\d{4}|N[3579]K|NEXUS ?\d{4,5}|ASA ?\d{4}|FPR-?\d{4})", text)
        if found:
            return "Cisco " + (found.group(1) or found.group(2)).replace(" ", "")
        return f"Cisco {model}".strip()
    if vendor in ("Ruckus", "Brocade"):
        found = re.search(r"ICX ?-?(\d{4})", text)
        return f"ICX {found.group(1)}" if found else model
    return f"{vendor} {model}".strip()


def _cisco_ios(text: str) -> Device | None:
    if not re.search(r"Cisco IOS|IOS[- ]XE Software", text, re.I):
        return None
    xe = bool(re.search(r"IOS[- ]XE", text, re.I))
    version = _first(r"Cisco IOS XE Software,\s*Version\s+([^\s,]+)", text) if xe else ""
    version = version or _first(r"Cisco IOS Software.*?,\s*Version\s+([^\s,]+)", text) or _first(r"IOS \(tm\).*?Version\s+([^\s,]+)", text)
    firmware = _first(r"^BOOTLDR:.*?Version\s+([^\s,]+)", text) or _first(r"^ROM:.*?Version\s+([^\s,]+)", text) or _first(r"^ROM:\s*(\S.*?)\s*$", text)
    model = (_first(r"^Model [Nn]umber\s*:\s*(\S+)", text) or _first(r"^cisco\s+(\S+)\s+\(.*?\)\s+processor", text) or _first(r"^Cisco\s+(\S+)\s+\(.*?\)\s+processor", text))
    serial = _first(r"^System [Ss]erial [Nn]umber\s*:\s*(\S+)", text) or _first(r"^Processor board ID\s+(\S+)", text)
    kind = _first(r"Cisco IOS Software(?:\s*\[[^\]]*\])?,\s*(.*?)\s*\(", text).lower()
    role = "router" if re.search(r"\bisr|\basr|router|c8[0-9]{3}|c1[01]00", kind + " " + model.lower()) else "switch" if re.search(r"switch|catalyst|c9[2-6]00|c3[5-8]|c2960", kind + " " + model.lower()) else ""
    return Device(vendor="Cisco", software="IOS XE" if xe else "IOS", software_version=version, firmware_version=firmware.rstrip(","), model=model,
                  family=family_of("Cisco", model), serial=serial, hostname=_first(r"^(\S+)\s+uptime is", text), uptime=_first(r"uptime is\s+(.+?)\s*$", text), role=role)


def _cisco_nxos(text: str) -> Device | None:
    if "NX-OS" not in text and "Nexus Operating System" not in text:
        return None
    model = _first(r"cisco\s+(Nexus\s*\S+\s+\S+|Nexus\s*\S+)\s+[Cc]hassis", text)
    return Device(vendor="Cisco", software="NX-OS", software_version=_first(r"^\s*(?:NXOS|system):\s*version\s+(\S+)", text),
                  firmware_version=_first(r"^\s*BIOS:\s*version\s+(\S+)", text), model=model, family=family_of("Cisco", model),
                  serial=_first(r"Processor Board ID\s+(\S+)", text), hostname=_first(r"Device name:\s*(\S+)", text),
                  uptime=_first(r"Kernel uptime is\s+(.+?)\s*$", text), role="switch")


def _cisco_asa(text: str) -> Device | None:
    if not re.search(r"Adaptive Security Appliance|Firepower Threat Defense", text, re.I):
        return None
    model = _first(r"^Hardware:\s*([^,\s]+)", text)
    return Device(vendor="Cisco", software="ASA" if "Adaptive Security Appliance" in text else "FTD",
                  software_version=_first(r"(?:Appliance Software|Threat Defense.*?)\s+Version\s+(\S+)", text),
                  firmware_version=_first(r"^(?:ROMMON|Firmware|BIOS)\s+Version\s*:?\s*(\S+)", text), model=model, family=family_of("Cisco", model),
                  serial=_first(r"^Serial Number:\s*(\S+)", text), hostname=_first(r"^(\S+)\s+up\s+\d", text), uptime=_first(r"^\S+\s+up\s+(.+?)\s*$", text), role="firewall")


def _fastiron(text: str) -> Device | None:
    if not re.search(r"Ruckus|Brocade|FastIron|ICX\d{4}|\bSW:\s*Version", text, re.I):
        return None
    model = _first(r"HW:\s*(?:Stackable\s+)?(\S+)", text) or _first(r"(ICX\d{4}\S*)", text)
    vendor = "Ruckus" if re.search(r"ruckus|commscope", text, re.I) else "Brocade"
    return Device(vendor=vendor, software="FastIron", software_version=_first(r"SW:\s*Version\s+(\S+)", text),
                  firmware_version=_first(r"Boot[- ]?(?:Code|Monitor)?.*?Version\s*:?\s*(\S+)", text).rstrip(","), model=model, family=family_of(vendor, model),
                  serial=_first(r"Serial\s*#\s*:\s*(\S+)", text), uptime=_first(r"system uptime is\s+(.+?)\s*$", text), role="switch")


def _panos(text: str) -> Device | None:
    if not re.search(r"^sw-version:", text, re.I | re.M):
        return None
    model = _first(r"^model:\s*(\S+)", text)
    return Device(vendor="Palo Alto", software="PAN-OS", software_version=_first(r"^sw-version:\s*(\S+)", text), model=model, family=f"Palo Alto {model}".strip(),
                  serial=_first(r"^serial:\s*(\S+)", text), hostname=_first(r"^hostname:\s*(\S+)", text), uptime=_first(r"^uptime:\s*(.+?)\s*$", text), role="firewall")


def _junos(text: str) -> Device | None:
    if not re.search(r"^Junos:|JUNOS", text, re.M):
        return None
    model = _first(r"^Model:\s*(\S+)", text)
    return Device(vendor="Juniper", software="Junos", software_version=_first(r"^Junos:\s*(\S+)", text) or _first(r"JUNOS .*?\[(\S+)\]", text), model=model,
                  family=f"Juniper {model}".strip(), hostname=_first(r"^Hostname:\s*(\S+)", text),
                  role="firewall" if model.lower().startswith("srx") else "router" if model.lower().startswith(("mx", "acx", "ptx")) else "switch" if model else "")


def _fortios(text: str) -> Device | None:
    if not re.search(r"^Version:\s*Forti", text, re.I | re.M):
        return None
    found = re.search(r"^Version:\s*(Forti\S+?)-(\S+)\s+v([\d.]+)", text, re.I | re.M)
    model = f"{found.group(1)}-{found.group(2)}" if found else _first(r"^Version:\s*(\S+)", text)
    return Device(vendor="Fortinet", software="FortiOS", software_version=found.group(3) if found else "", firmware_version=_first(r"^BIOS version:\s*(\S+)", text),
                  model=model, family=model, serial=_first(r"^Serial-Number:\s*(\S+)", text), hostname=_first(r"^Hostname:\s*(\S+)", text), role="firewall")


_READERS = (_cisco_nxos, _cisco_asa, _cisco_ios, _fastiron, _panos, _junos, _fortios)


def parse(text: str) -> Device:
    """What a device's own output says of it (an empty Device where nobody's words are recognised)."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    for reader in _READERS:
        found = reader(text)
        if found is not None:
            return found
    return Device()


def from_scan_os(os_name: str) -> Device:
    """What a vulnerability scan's operating-system line says of a device ('Cisco IOS XE 17.9.4a', 'Cisco NX-OS 9.3(11)')."""
    text = (os_name or "").strip()
    for pattern, vendor, software, role in (
        (r"Cisco IOS[- ]XE(?: Software)?,?\s*(?:Version\s*)?([\d.()A-Za-z]+)", "Cisco", "IOS XE", ""),
        (r"Cisco NX-OS(?: Software)?,?\s*(?:Version\s*)?([\d.()A-Za-z]+)", "Cisco", "NX-OS", "switch"),
        (r"Cisco (?:Adaptive Security Appliance|ASA)\D*([\d.()]+)", "Cisco", "ASA", "firewall"),
        (r"Cisco IOS(?: Software)?,?\s*(?:Version\s*)?([\d.()A-Za-z]+)", "Cisco", "IOS", ""),
        (r"(?:Ruckus|Brocade).*?(?:FastIron|ICX)\D*([\d.]+[A-Za-z0-9]*)", "Ruckus", "FastIron", "switch"),
        (r"Palo Alto.*?PAN-OS\s*([\d.\-h]+)", "Palo Alto", "PAN-OS", "firewall"),
        (r"Juniper.*?Junos(?: OS)?\s*([\dA-Za-z.\-]+)", "Juniper", "Junos", ""),
        (r"Forti(?:net|Gate|OS).*?v?([\d.]+)", "Fortinet", "FortiOS", "firewall"),
    ):
        found = re.search(pattern, text, re.I)
        if found:
            return Device(vendor=vendor, software=software, software_version=found.group(1).rstrip("."), role=role)
    return Device()
