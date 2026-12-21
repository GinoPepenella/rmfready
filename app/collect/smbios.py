"""Which machine this is, as its firmware says it: the serial number its maker gave it and its hardware ID (HWID), the UUID
of the machine (SMBIOS type 1). Both stay the same when the operating system is installed again, and no two machines
share them, which neither a name nor an address promises.

Where each way of reading a machine finds them:

  * Windows over SMB: in the firmware's own tables as Windows keeps them in the registry (mssmbios\\Data, SMBiosData);
  * Windows over SSH: Win32_BIOS and Win32_ComputerSystemProduct (collect/winssh.py);
  * Linux: /sys/class/dmi/id, where only root may read them (collect/linux.py, ROOT_SCRIPT);
  * a Nessus scan: the plugins that list the BIOS and the maker of a computer (vulns/parsers.py).
"""
from __future__ import annotations

import re

# What firmware holds where the maker entered nothing.
NOTHING = {"", "none", "not specified", "not available", "n/a", "na", "to be filled by o.e.m.", "to be filled by oem", "default string", "system serial number",
           "chassis serial number", "base board serial number", "serial number", "not applicable", "unknown", "o.e.m.", "oem", "invalid", "empty"}
_UUID = re.compile(r"^\{?([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})\}?$", re.I)
NO_UUID = {"00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "03000200-0400-0500-0006-000700080009"}     # (the last: a board nobody programmed)


def serial(text) -> str:
    """A serial number worth keeping, or ''."""
    said = " ".join(str(text or "").split()).strip("\x00 ")
    return "" if said.lower().strip(".") in {n.strip(".") for n in NOTHING} or not said.strip("0.-_ xX") else said[:120]


def uuid(text) -> str:
    """A hardware ID in its usual form (capitals, with its dashes), or '' where the firmware holds none."""
    found = _UUID.match(re.sub(r"\s+", "", str(text or "")))
    said = "-".join(found.groups()).upper() if found else ""
    return "" if said in NO_UUID else said


def _structures(table: bytes):
    """(type, its formatted part, its strings) of each structure of a raw SMBIOS table."""
    at, size = 0, len(table)
    while at + 4 <= size:
        kind, length = table[at], table[at + 1]
        if length < 4 or at + length > size:
            return
        end = at + length
        stop = end
        while stop + 1 < size and not (table[stop] == 0 and table[stop + 1] == 0):
            stop += 1
        yield kind, table[at:end], [part.decode("latin-1", "replace").strip() for part in table[end:stop].split(b"\x00")]
        if kind == 127:
            return
        at = stop + 2


def identity(table: bytes, version: tuple[int, int] = (2, 6)) -> dict:
    """{serial, hardware_id, chassis_type} from a raw SMBIOS table. `version`: that of the table, which decides how its UUID
    is written (its first three parts low byte first since 2.6)."""
    found = {"serial": "", "hardware_id": "", "chassis_type": ""}
    spare = {"chassis": "", "board": ""}

    def text(strings, number):
        return strings[number - 1] if 0 < number <= len(strings) else ""

    for kind, part, strings in _structures(table or b""):
        if kind == 1 and not found["serial"] and not found["hardware_id"]:
            found["serial"] = serial(text(strings, part[7])) if len(part) > 7 else ""
            if len(part) >= 24:
                raw = part[8:24]
                if version >= (2, 6):
                    raw = raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:]
                found["hardware_id"] = uuid(raw.hex())
        elif kind == 2 and not spare["board"] and len(part) > 7:
            spare["board"] = serial(text(strings, part[7]))
        elif kind == 3 and not spare["chassis"] and len(part) > 7:
            spare["chassis"] = serial(text(strings, part[7]))
            found["chassis_type"] = str(part[5] & 0x7F)
    # (a machine whose maker left the system's own number empty often has it on the chassis or the board)
    found["serial"] = found["serial"] or spare["chassis"] or spare["board"]
    return found


def from_registry(value: bytes) -> dict:
    """The same from the value Windows keeps (SMBiosData): eight bytes of its own, the version among them, then the table."""
    if not value or len(value) <= 8:
        return {}
    return identity(value[8:], (value[1], value[2]) if value[1] else (2, 6))


def from_sys(lines) -> dict:
    """The same from what root read of a Linux host: lines `/sys/class/dmi/id/product_serial:ABC123`."""
    said: dict[str, str] = {}
    for line in lines or []:
        path, _colon, value = str(line).partition(":")
        said[path.strip().rsplit("/", 1)[-1]] = value.strip()
    return {"serial": serial(said.get("product_serial")) or serial(said.get("chassis_serial")) or serial(said.get("board_serial")),
            "hardware_id": uuid(said.get("product_uuid"))}


_SERIAL_LINE = re.compile(r"^[ \t]*(?:computer[ \t]+)?serial[ \t]*number[ \t]*:[ \t]*(\S.*?)\s*$", re.I | re.M)
_UUID_LINE = re.compile(r"^[ \t]*uuid[ \t]*:[ \t]*(\S+)\s*$", re.I | re.M)
# The Nessus plugins that say it: BIOS Info (WMI), BIOS Info (SSH), Computer Manufacturer Information (WMI), System
# Information Enumeration (via DMI). Their names too, for a scanner that numbers them otherwise.
NESSUS_PLUGINS = {34096, 34098, 24270, 35351}
NESSUS_NAMES = ("bios info", "computer manufacturer information", "system information enumeration (via dmi)")


def from_nessus(plugin_id: int, name: str, output: str) -> dict:
    """What one informational plugin of a Nessus scan says of the machine: {serial, hardware_id}, or {}."""
    if plugin_id not in NESSUS_PLUGINS and not (name or "").lower().startswith(NESSUS_NAMES):
        return {}
    text = output or ""
    # (the DMI plugin lists the chassis before the system: the system's own number is the machine's)
    _before, found, system = text.partition("System Information")
    for part in ([system, text] if found else [text]):
        number, code = _SERIAL_LINE.search(part), _UUID_LINE.search(part)
        told = {"serial": serial(number.group(1)) if number else "", "hardware_id": uuid(code.group(1)) if code else ""}
        if told["serial"] or told["hardware_id"]:
            return told
    return {}
