"""The ports a host listens on, as its own login read them (a host scan), and how they are kept.

Linux: `ss -tuln` as the scanning account (every listening socket, without the process: only root sees whose a socket
of another user is), and `ss -tulpn` again in the turn the scan reads as root, where it does (collect/linux.py). Where
`ss` is not there, `netstat -tuln` (and -tulpn). Windows, read with PowerShell (over SSH): Get-NetTCPConnection
-State Listen and Get-NetUDPEndpoint, with the name of the owning process (collect/winssh.py). A Windows host read
over SMB from its registry does not say what it listens on.

Nothing is opened, connected to or changed: these are lists the operating system keeps.
"""
from __future__ import annotations

import ipaddress
import re

from .services import service_of

MAX_SOCKETS = 800           # of one host: more than any server holds open; a list beyond it is cut
LIST_COMMAND = ("if command -v ss >/dev/null 2>&1; then ss -tuln 2>/dev/null; "
                "elif command -v netstat >/dev/null 2>&1; then netstat -tuln 2>/dev/null; fi")
ROOT_COMMAND = ("if command -v ss >/dev/null 2>&1; then ss -tulpn 2>/dev/null; "
                "elif command -v netstat >/dev/null 2>&1; then netstat -tulpn 2>/dev/null; fi")
_PROCESS = re.compile(r'\(\("([^"]+)"')
_PROTOCOLS = {"tcp": "tcp", "tcp6": "tcp", "udp": "udp", "udp6": "udp"}


def _address_port(text: str) -> tuple[str, int] | None:
    """'0.0.0.0:22' / '[::]:22' / ':::22' / '*:9090' / '[fe80::1%eth0]:546' / '127.0.0.53%lo:53' -> (address, port)."""
    text = text.strip()
    if ":" not in text:
        return None
    address, _, port = text.rpartition(":")
    if not port.isdigit():
        return None
    address = address.strip("[]")
    address = address.split("%", 1)[0]
    if address in ("", "*", "::", "0.0.0.0"):
        address = "*" if address in ("", "*") else address
    number = int(port)
    return (address, number) if 0 < number < 65536 else None


def loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return address.lower() == "localhost"


def parse_linux(lines: list[str]) -> list[dict]:
    """The lines `ss -tuln[p]` or `netstat -tuln[p]` printed -> [{protocol, port, address, process}]."""
    found = []
    for line in lines:
        cells = line.split()
        if len(cells) < 4 or cells[0].lower() not in _PROTOCOLS:
            continue
        protocol = _PROTOCOLS[cells[0].lower()]
        process = ""
        if cells[1].isdigit():
            # netstat: Proto Recv-Q Send-Q Local Foreign [State] [PID/Program]
            local = cells[3]
            tail = cells[5:]
            if tail and tail[0].upper() not in ("LISTEN",) and protocol == "tcp":
                continue            # (netstat -l lists only listening sockets; a line in another state is not one)
            for cell in tail:
                if "/" in cell and cell.split("/", 1)[0].isdigit():
                    process = cell.split("/", 1)[1][:200]
        else:
            # ss: Netid State Recv-Q Send-Q Local Peer [Process]
            if len(cells) < 5:
                continue
            state = cells[1].upper()
            if protocol == "tcp" and state != "LISTEN":
                continue
            local = cells[4]
            rest = " ".join(cells[6:])
            match = _PROCESS.search(rest)
            if match:
                process = match.group(1)[:200]
        place = _address_port(local)
        if place is None:
            continue
        found.append({"protocol": protocol, "port": place[1], "address": place[0], "process": process})
        if len(found) >= MAX_SOCKETS:
            break
    return found


# Windows lists, with its UDP endpoints, the sockets programs open to ask something and hear the answer (the DNS client,
# SSDP, WinHTTP), each on a port of the dynamic range: those are left out. TCP in that range is kept: what listens there
# (the RPC endpoints of lsass, services, spoolsv) listens, and a PPSM names it ("RPC dynamic 49152-65535").
WINDOWS_DYNAMIC = 49152


def parse_windows(items) -> list[dict]:
    """What the PowerShell part gave ([{P, A, N, S}]) -> [{protocol, port, address, process}]."""
    found = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        protocol = str(item.get("P") or "").lower()
        try:
            port = int(item.get("N"))
        except (TypeError, ValueError):
            continue
        if protocol not in ("tcp", "udp") or not 0 < port < 65536:
            continue
        address = str(item.get("A") or "").strip()
        if protocol == "udp" and port >= WINDOWS_DYNAMIC:
            continue                    # (5.7) a program's own end of a question it asked (DNS, SSDP...), not a service
        found.append({"protocol": protocol, "port": port, "address": address or "*", "process": str(item.get("S") or "")[:200]})
        if len(found) >= MAX_SOCKETS:
            break
    return found


def merged(sockets: list[dict]) -> list[dict]:
    """One line per protocol and port: the addresses it is bound to together, and whether anything but the loopback is."""
    by_port: dict[tuple, dict] = {}
    for socket in sockets:
        key = (socket["protocol"], socket["port"])
        entry = by_port.setdefault(key, {"protocol": key[0], "port": key[1], "bound": [], "process": "", "exposed": False})
        if socket["address"] not in entry["bound"]:
            entry["bound"].append(socket["address"])
        entry["process"] = entry["process"] or socket.get("process", "")
        if not loopback(socket["address"]):
            entry["exposed"] = True
    return sorted(by_port.values(), key=lambda entry: (entry["protocol"], entry["port"]))


def from_reading(kind: str, security: dict) -> tuple[list[dict], bool] | None:
    """The sockets a host scan's reading names: (sockets merged by port, whether the processes are known), or None
    where the reading does not say (an older scan, a Windows host read over SMB)."""
    if not isinstance(security, dict):
        return None
    if kind == "linux":
        as_root = ((security.get("root") or {}).get("listen")) or []
        if as_root:
            return merged(parse_linux(as_root)), True
        plain = ((security.get("facts") or {}).get("listen"))
        if plain is None:
            return None
        sockets = parse_linux(plain)
        return merged(sockets), any(socket["process"] for socket in sockets)
    if kind == "windows":
        if "listening" not in security:
            return None
        sockets = parse_windows(security.get("listening"))
        return merged(sockets), any(socket["process"] for socket in sockets)
    return None


def keep(record, kind: str, now) -> int | None:
    """Keep the ports a host scan read on one host (HostFacts `record`, as it was just saved): its rows from earlier
    readings are replaced, keeping when each port was first seen. Returns how many ports, or None where the reading
    did not say."""
    from .models import Observation

    told = from_reading(kind, record.security or {})
    if told is None:
        return None
    sockets, _with_process = told
    earlier = {(row.protocol, row.port): row for row in Observation.objects.filter(system=record.system, source=Observation.Source.HOST, host=record.key)}
    keep_ids = []
    for socket in sockets:
        row = earlier.get((socket["protocol"], socket["port"])) or Observation(system=record.system, source=Observation.Source.HOST, host=record.key,
                                                                               protocol=socket["protocol"], port=socket["port"], first_seen=now)
        row.name = record.shown_name[:255]
        row.address = record.address or ""
        row.asset_id = record.asset_id
        row.facts = record
        row.bound = ", ".join(socket["bound"])[:300]
        row.exposed = socket["exposed"]
        row.process = socket["process"] or (row.process if row.pk else "")
        row.service = service_of(socket["protocol"], socket["port"])
        row.last_seen = now
        row.save()
        keep_ids.append(row.pk)
    Observation.objects.filter(system=record.system, source=Observation.Source.HOST, host=record.key).exclude(pk__in=keep_ids).delete()
    return len(sockets)
