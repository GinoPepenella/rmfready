"""Which hosts a scan goes to: the addresses, names, subnets and ranges typed into it, its host lists (and the files
they were loaded from), and the assets on file."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass

MAX_HOSTS = 4096            # one scan: a /20's worth. A larger network is several scans
SSH_PORT, SMB_PORT = 22, 445
_NAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_RANGE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$")


@dataclass(frozen=True)
class Target:
    address: str            # what is connected to: an address, or a name the resolver knows
    name: str = ""          # what it is listed as, when that is a name
    origin: str = ""        # "asset" when it is listed because it is an asset of the ATO (not typed in, not in a host list)
    asset: int = 0          # that asset


@dataclass
class Probe:
    """What a host is read as, worked out from what answers on it and no login.

    kind         linux | windows | '' (not read by a login)
    via          ssh | smb | winssh: how it will be read ('' with no kind)
    why          for a host that is not read: the reason, in words
    there        something answers at the address (None: not asked)
    device       it is a network device or an appliance by its SSH server: never logged in to
    """

    kind: str = ""
    via: str = ""
    why: str = ""
    banner: str = ""
    smb: bool = False
    windows_ssh: bool = False
    there: bool | None = None
    device: str = ""


def _tokens(text: str) -> list[str]:
    """The entries of a list: separated by line breaks, commas, semicolons or spaces; what follows a # on a line is a note."""
    lines = [line.split("#", 1)[0] for line in (text or "").replace("\r", "\n").split("\n")]
    return [token for token in re.split(r"[\s,;]+", "\n".join(lines)) if token]


def parse(text: str) -> tuple[list[Target], list[str]]:
    """A list as a person types it -> (targets in order, each once; what could not be read, in plain words).

    10.1.2.3 · host or host.example.mil · 10.1.2.0/24 · 10.1.2.10-10.1.2.40 · 10.1.2.10-40
    """
    found: list[Target] = []
    seen: set[str] = set()
    problems: list[str] = []

    def add(address: str, name: str = "") -> bool:
        key = address.lower()
        if key in seen:
            return True
        if len(found) >= MAX_HOSTS:
            return False
        seen.add(key)
        found.append(Target(address, name))
        return True

    for token in _tokens(text):
        ranged = _RANGE.match(token)
        try:
            if ranged:
                first = ipaddress.IPv4Address(ranged.group(1))
                tail = ranged.group(2)
                last = ipaddress.IPv4Address(tail if "." in tail else ".".join(ranged.group(1).split(".")[:3] + [tail]))
                if last < first:
                    problems.append(f"{token}: the range ends before it starts")
                    continue
                if int(last) - int(first) >= MAX_HOSTS:
                    problems.append(f"{token}: more than {MAX_HOSTS:,} addresses; split it")
                    continue
                for number in range(int(first), int(last) + 1):
                    if not add(str(ipaddress.IPv4Address(number))):
                        break
            elif "/" in token:
                network = ipaddress.ip_network(token, strict=False)
                if network.num_addresses > MAX_HOSTS:
                    problems.append(f"{token}: more than {MAX_HOSTS:,} addresses; split it into smaller subnets")
                    continue
                for address in (network.hosts() if network.num_addresses > 2 else network):
                    if not add(str(address)):
                        break
            else:
                try:
                    add(str(ipaddress.ip_address(token)))
                except ValueError:
                    if _NAME.match(token) and not token.replace(".", "").isdigit():
                        add(token, token)
                    else:
                        problems.append(f"{token}: not an address, a name, a subnet or a range")
        except ValueError as exc:
            problems.append(f"{token}: {exc}")
        if len(found) >= MAX_HOSTS:
            problems.append(f"Only the first {MAX_HOSTS:,} hosts are used: make a second scan for the rest.")
            break
    return found, problems


def expand(scope) -> tuple[list[Target], list[str]]:
    """Every host a scan names, each once: the addresses typed into it, its host lists, the ATO's assets (by address,
    else by name), whichever of them its targets are, less what it excludes."""
    problems: list[str] = []
    out: list[Target] = []
    seen: set[str] = set()

    def add(found: list[Target]) -> None:
        for target in found:
            keys = {target.address.lower(), target.name.lower()} - {""}
            if keys & seen or len(out) >= MAX_HOSTS:
                continue
            seen.update(keys)
            out.append(target)

    if scope.use_hosts:
        listed, problems = parse(scope.hosts)
        add(listed)
    if scope.use_lists and scope.pk:
        for kept in scope.host_lists.all():
            listed, more = parse(kept.hosts)
            problems += [f"{kept.name}: {text}" for text in more]
            add(listed)
    if scope.use_assets:
        for asset in scope.system.assets.all().order_by("hostname"):
            address = (asset.ip_address or "").split(",")[0].split(";")[0].strip()
            name = (asset.fqdn or asset.hostname or "").strip()
            try:
                address = str(ipaddress.ip_address(address)) if address else ""
            except ValueError:
                address = ""
            where = address or name
            if where:
                add([Target(where, name, "asset", asset.pk)])
    left_out, more = parse(scope.exclude)
    problems += [f"Exclude: {text}" for text in more]
    drop = {t.address.lower() for t in left_out} | {t.name.lower() for t in left_out if t.name}
    out = [t for t in out if t.address.lower() not in drop and (not t.name or t.name.lower() not in drop)]
    return out, problems


# --------------------------------------------------------------------------- #
# Host files
# --------------------------------------------------------------------------- #
_ADDRESS_COLUMNS = ("ip address", "ip", "ipv4", "ipv4 address", "address", "ip_address", "ansible_host")
_NAME_COLUMNS = ("fqdn", "dns name", "dns", "host name", "hostname", "host", "name", "netbios name", "netbios", "computer name", "computer", "asset",
                 "asset name", "device", "server", "target")
_HOST_COLUMNS = _ADDRESS_COLUMNS + _NAME_COLUMNS
_INI_RANGE = re.compile(r"\[(\d+):(\d+)\]")


def _ini_expand(pattern: str) -> list[str]:
    """web[01:03].example.mil -> web01, web02, web03 (an Ansible inventory's way of writing a run of hosts)."""
    found = _INI_RANGE.search(pattern)
    if not found:
        return [pattern]
    low, high = found.group(1), found.group(2)
    if int(high) < int(low) or int(high) - int(low) > 1024:
        return [pattern]
    width = len(low) if low.startswith("0") else 0
    out: list[str] = []
    for number in range(int(low), int(high) + 1):
        out += _ini_expand(pattern[:found.start()] + str(number).zfill(width) + pattern[found.end():])
    return out


def _from_ini(lines: list[str]) -> list[str]:
    out, skipping = [], False
    for line in lines:
        text = line.split("#", 1)[0].split(";", 1)[0].strip() if not line.lstrip().startswith((";", "#")) else ""
        if not text:
            continue
        if text.startswith("[") and text.endswith("]"):
            skipping = ":" in text          # [group:vars] and [group:children] list no hosts
            continue
        if skipping:
            continue
        cells = text.split()
        address = next((cell.split("=", 1)[1].strip("\"'") for cell in cells[1:] if cell.lower().startswith("ansible_host=")), "")
        out += [address] if address else _ini_expand(cells[0])
    return out


def _from_yaml(lines: list[str]) -> list[str]:
    """The hosts of an Ansible inventory written as YAML: the keys under every `hosts:`, or their `ansible_host`."""
    out: list[str] = []
    hosts_at = None             # the indentation of the `hosts:` key we are under
    host_at = None              # the indentation of its host names
    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        key, _, value = raw.strip().partition(":")
        key, value = key.strip().strip("\"'"), value.split(" #", 1)[0].strip().strip("\"'")
        if hosts_at is not None and indent <= hosts_at:
            hosts_at = host_at = None
        if key == "hosts" and not value:
            hosts_at, host_at = indent, None
            continue
        if hosts_at is None:
            continue
        if host_at is None:
            host_at = indent
        if indent == host_at:
            out.append(key)
        elif key == "ansible_host" and value and out:
            out[-1] = value
    return out


def _from_csv(text: str) -> list[str] | None:
    """The host column of a CSV that has a heading for one; None when it has none."""
    import csv
    import io

    try:
        rows = list(csv.reader(io.StringIO(text)))
    except csv.Error:
        return None
    rows = [row for row in rows if any(cell.strip() for cell in row)]
    if not rows:
        return None
    for index, row in enumerate(rows[:10]):
        heading = [cell.strip().lower() for cell in row]
        columns = [heading.index(name) for name in _HOST_COLUMNS if name in heading]
        if columns:
            # a row is the host's address where it gives one, else its name
            out = []
            for line in rows[index + 1:]:
                value = next((line[column].strip() for column in columns if len(line) > column and line[column].strip()), "")
                if value:
                    out.append(value.split(";")[0].split()[0])
            return out
    return None


def _from_list(lines: list[str]) -> list[str]:
    """A plain list: a line counts when everything on it is a host (so a line of prose is not read as host names)."""
    out: list[str] = []
    for line in lines:
        tokens = _tokens(line)
        if tokens and not parse(" ".join(tokens))[1]:
            out += tokens
    return out


def read_host_file(text: str, filename: str = "") -> list[str]:
    """The hosts a file lists, one entry each, whatever the file is: a plain list (one per line, or separated by
    commas), a CSV with a host or address column, or an Ansible inventory (INI or YAML). What is not a host is left out."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    ending = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    found: list[str] | None = None
    if ending in ("yml", "yaml") or any(line.strip() in ("hosts:", "children:") for line in lines[:400]):
        found = _from_yaml(lines)
    elif ending == "csv" or (ending not in ("ini", "txt", "") and "," in lines[0]):
        found = _from_csv(text)
    if found is None and (ending in ("ini", "cfg") or any(line.strip().startswith("[") and line.strip().endswith("]") for line in lines[:400])
                          or any("ansible_host=" in line for line in lines[:400])):
        found = _from_ini(lines)
    if found is None:
        found = _from_csv(text) if "," in lines[0] and any(name in lines[0].lower().split(",") for name in _HOST_COLUMNS) else None
    if found is None:
        found = _from_list(lines)
    kept, seen = [], set()
    for entry in found:
        entry = entry.strip().strip("\"'")
        usable, problems = parse(entry)
        if not entry or problems or not usable or entry.lower() in seen:
            continue
        seen.add(entry.lower())
        kept.append(entry)
    return kept


def answers(address: str, port: int, timeout: float = 3.0) -> bool:
    """Does the host accept a connection on this port? (No login: the connection is closed at once.)"""
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def ssh_banner(address: str, port: int = SSH_PORT, timeout: float = 3.0) -> str | None:
    """What an SSH server says of itself before any login (its identification line, "SSH-2.0-OpenSSH_9.6"), '' when the
    port answers and says nothing in time, None when nothing answers there. No login is made."""
    try:
        with socket.create_connection((address, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = b""
            try:
                while len(data) < 2048 and not any(line.startswith(b"SSH-") for line in data.split(b"\n")[:-1]):
                    chunk = sock.recv(256)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass                    # it answered; it only did not finish its line in time
    except OSError:
        return None
    lines = [line.strip() for line in data.decode("ascii", "replace").split("\n")]
    return next((line for line in lines if line.startswith("SSH-")), lines[0] if lines else "")[:255]


def probe(address: str, ssh_port: int = SSH_PORT, wanted: str = "auto", timeout: float = 3.0, windows_ssh: bool = True) -> Probe:
    """What a host is read as, by what answers on it and no login.

    SSH is what decides. An SSH server that says it is Windows' own (OpenSSH for Windows, which a Windows host may well
    run) does not make the host a Linux host: it is a Windows host, read over SMB where SMB answers, and over that SSH
    server with PowerShell where it does not (collect/winssh.py; `windows_ssh` off: over SMB or not at all). A Linux
    host that also shares files over SMB is still a Linux host. An SSH server that is a device's own (a switch, a
    filer) makes the host a device: it is not logged in to, since a refused login there is a failed login all the same.

    Both ports are asked at the same time, so that a host that answers on neither is known to be silent after one
    network timeout and not after two."""
    import threading

    from .probe import device_by_ssh

    smb: dict = {}
    asking = None
    if wanted != "linux":
        asking = threading.Thread(target=lambda: smb.update(answers=answers(address, SMB_PORT, timeout)), daemon=True)
        asking.start()
    banner = ssh_banner(address, ssh_port, timeout) if wanted != "windows" or windows_ssh else None
    on_smb = False
    if asking is not None:
        asking.join()
        on_smb = bool(smb.get("answers"))
    found = Probe(banner=banner or "", smb=on_smb, windows_ssh=banner is not None and "windows" in banner.lower())
    if banner is not None or on_smb:
        found.there = True
    device = device_by_ssh(banner or "")
    if device and not on_smb:
        found.device = device
        found.why = (f"Its SSH server is a device's own ({banner}): {device}. It is not logged in to like a host; its software and firmware are read from its own "
                     "output (System verification) and its configuration (Network evidence).")
        return found
    if banner is not None and not found.windows_ssh and wanted != "windows":
        if hypervisor(address, min(float(timeout), 1.5)):
            found.device = "VMware ESXi"
            found.why = ("Port 902 greets as VMware's authentication daemon: an ESXi host. Its SSH server says what a Linux host's says, and a login there is only "
                         "refused, so none is made. What is known of it comes from its STIG checklist, its vulnerability scan and vCenter.")
            return found
        found.kind, found.via = "linux", "ssh"
        return found
    if wanted == "linux":
        found.why = f"No answer on port {ssh_port} (SSH)" if banner is None else f"Its SSH server is Windows' own ({banner}): a Windows host is read with a Windows credential."
        return found
    if on_smb:
        found.kind, found.via = "windows", "smb"
        return found
    if found.windows_ssh and windows_ssh:
        found.kind, found.via = "windows", "winssh"
        return found
    if found.windows_ssh:
        found.why = (f"A Windows host by its SSH server ({banner}), but it does not answer on port {SMB_PORT} (SMB), and this scan reads Windows hosts over SMB only "
                     "(its Advanced options).")
        return found
    if banner is not None:
        found.why = f"It answers on SSH ({banner}), and this scan has only Windows credentials for it."
        return found
    found.why = f"No answer on port {SMB_PORT} (SMB)" if wanted == "windows" and not windows_ssh else f"No answer on port {ssh_port} (SSH) or {SMB_PORT} (SMB)"
    return found


def hypervisor(address: str, timeout: float = 1.5) -> str:
    """What VMware's authentication daemon greets with on port 902, where the host has one ('' otherwise). An ESXi host
    with its SSH server switched on answers there as a Linux host does: this is what tells the two apart before a
    login is made, and a login to an ESXi host with a scan's Linux credential is a refused login."""
    from .probe import vmware_greeting

    greeting = vmware_greeting(address, timeout)
    return greeting if greeting.lower().startswith("220 vmware") else ""


def kind_of(address: str, ssh_port: int = SSH_PORT, wanted: str = "auto", timeout: float = 3.0) -> tuple[str, str]:
    """What a host is read as, by what answers on it and no login: ("linux" | "windows" | "", why not). See `probe`,
    which says more; this is the short form of it."""
    found = probe(address, ssh_port, wanted, timeout)
    return found.kind, found.why
