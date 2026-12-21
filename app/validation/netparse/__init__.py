"""Reading what the network says of itself: a device's own output, and what answered when a network was asked.

`read(text, filename)` tells whose words a file holds and has them read:

    cisco.py     IOS, IOS XE, NX-OS, ASA (and Arista EOS, written the same way): show tech-support, a terminal log, a
                 configuration by itself
    junos.py     Juniper: a configuration in braces or as `set` lines, a "request support information"
    panos.py     Palo Alto: running-config.xml, `set` format, `show system info`
    fortios.py   Fortinet: a FortiGate backup, `show full-configuration`, `get system status`
    gaia.py      Check Point: the clish configuration of a Gaia gateway
    nmap.py      nmap's XML and greppable output

Each returns a `Parsed` (common.py says what is in it). A file nobody's words are recognised in is None: nothing is
guessed from a file that is not understood.
"""
from __future__ import annotations

from . import cisco, common, fortios, gaia, junos, nmap, panos
from .common import Parsed

MAX_BYTES = 64 * 1024 * 1024          # a show tech-support of a chassis with many line cards is tens of megabytes
PLATFORM_LABEL = {"cisco-ios": "Cisco IOS / IOS XE", "cisco-nxos": "Cisco NX-OS", "cisco-asa": "Cisco ASA", "eos": "Arista EOS", "fastiron": "Ruckus FastIron", "junos": "Juniper Junos",
                  "panos": "Palo Alto PAN-OS", "fortios": "Fortinet FortiOS", "gaia": "Check Point Gaia"}
# asked in this order: the formats that cannot be mistaken for another first
_READERS = (("nmap", nmap), ("panos", panos), ("fortios", fortios), ("junos", junos), ("gaia", gaia), ("cisco", cisco))


def decode(data: bytes) -> str:
    """A file's bytes as text: UTF-8, UTF-16 where it says so (PowerShell's redirection writes that), else Latin-1."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def whose(text: str) -> str:
    """Which reader a text is for ('' when it is for none)."""
    for name, module in _READERS:
        try:
            if module.looks_like(text):
                return name
        except Exception:  # noqa: BLE001 - a file one reader chokes on may still be another's
            continue
    return ""


def read(text: str, filename: str = "") -> Parsed | None:
    """What a file says, read by whoever's words it holds; None when it holds nobody's."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    name = whose(text)
    if not name:
        return None
    found = dict(_READERS)[name].read(text)
    if found.kind == "device":
        # 5.4: what the device lets through, whoever made it (netparse/rules.py): the network map reads reachability from it
        from . import rules

        found.facts["rules"] = rules.read(found.platform, text)
        device = found.facts.get("device") or {}
        if not (device.get("hostname") or found.facts.get("interfaces")):
            return None                                 # recognised as somebody's words, and nothing of use in them
        if not found.device and filename:
            # a configuration without its name line: the file is usually called after the device
            import re

            stem = re.sub(r"\.(txt|log|cfg|conf|xml|config)$", "", filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1], flags=re.I)
            stem = re.sub(r"[-_ ]?(show[-_ ]?tech(-support)?|running[-_ ]?config|config(uration)?|backup|\d{4}-?\d{2}-?\d{2}.*)$", "", stem, flags=re.I).strip("-_ .")
            if re.fullmatch(r"[A-Za-z0-9][\w.\-]{1,62}", stem or ""):
                found.device = stem
                device["hostname"] = stem
                found.warnings.append(f"The output does not give the device's name: it is taken from the file's name ({stem}).")
    return found
