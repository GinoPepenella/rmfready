"""Asking a host what it is, without logging in to it.

Everything here is what any machine on a network may ask of another: is a port open, what does the server on it say of
itself before a login (an SSH server's identification line, the names a Windows host gives in the first step of an
NTLM login, the name on a web server's certificate), does it answer a ping, what does DNS call it. No account is
named, no password is sent, and nothing here can lock an account or leave a failed login behind.

Three things use it:

    a scan              to say more of a host that could not be read than "no answer": is anything at that address at
                        all, and if so, what (collect/engine.py)
    network discovery   the same questions asked of every address of a subnet
                        (validation/discovery.py)
    the picture         what an address that is on no list most likely is (validation/correlate.py)

`look(address)` asks one host everything; `fingerprint(seen)` says what the answers most likely mean, and why.
"""
from __future__ import annotations

import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field

# The ports asked, and what an open one usually is. Chosen to tell the kinds of machine in an enclave apart with a
# handful of connections each, not to list every service (nmap does that, and its results are read as they are).
PORTS: dict[int, str] = {
    22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 88: "Kerberos", 111: "RPC portmapper", 135: "Windows RPC", 139: "NetBIOS", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 515: "Print spooler (LPD)", 631: "Printing (IPP)", 636: "LDAPS", 902: "VMware ESXi", 1433: "SQL Server", 2049: "NFS",
    3260: "iSCSI", 3389: "Remote Desktop", 5432: "PostgreSQL", 5480: "VMware appliance management", 5985: "WinRM", 5986: "WinRM over TLS",
    8000: "Splunk web", 8089: "Splunk management", 8443: "HTTPS (ePO, management)", 8834: "Nessus", 9100: "Printer (raw)", 9997: "Splunk receiving",
}
QUICK = (22, 445, 135, 3389, 80, 443, 5985, 23, 902)        # enough to tell whether anything is there, and roughly what
TLS_PORTS = (443, 8443, 5986, 636, 8834, 8089, 5480)
HTTP_PORTS = (80, 443, 8443, 8834, 5480, 8000)
# What a Windows host's build number says (the newest release that carries it; a server and a client share some).
WINDOWS_BUILDS = (
    (26101, "Windows 11, 24H2 or later"), (26100, "Windows 11 24H2 / Server 2025"), (22631, "Windows 11 23H2"), (22621, "Windows 11 22H2"), (22000, "Windows 11 21H2"), (20348, "Windows Server 2022"),
    (19045, "Windows 10 22H2"), (19044, "Windows 10 21H2"), (19041, "Windows 10 2004"), (17763, "Windows 10 1809 / Server 2019"), (14393, "Windows 10 1607 / Server 2016"),
    (10240, "Windows 10"), (9600, "Windows 8.1 / Server 2012 R2"), (9200, "Windows 8 / Server 2012"), (7601, "Windows 7 / Server 2008 R2"), (6003, "Windows Server 2008"),
)
# SSH servers that are a device's own, not a general-purpose operating system's: such a host is not logged in to like
# a Linux host (a refused login on a switch is still a failed login for the account).
DEVICE_SSH = (
    (r"cisco", "Cisco network device"), (r"huawei", "Huawei network device"), (r"rosssh|mikrotik", "MikroTik router"), (r"comware", "HPE Comware switch"),
    (r"romsshell", "an embedded device (printer, UPS, switch)"), (r"mocana", "an embedded device"), (r"netscreen", "Juniper NetScreen firewall"),
    (r"fortissh|fortinet", "Fortinet device"), (r"data ontap|netapp", "NetApp filer"), (r"arubaos|aruba", "Aruba network device"), (r"lancom", "LANCOM device"),
    (r"zyxel|zywall", "Zyxel device"), (r"adtran", "Adtran device"), (r"ips-|serverscan", "a network appliance"), (r"dropbear", "an embedded Linux device"),
)


@dataclass
class Seen:
    """What one address answered."""

    address: str
    ports: list[int] = field(default_factory=list)
    ping: bool | None = None            # None: a ping could not be sent from here
    ssh: str = ""                       # the SSH server's identification line
    smb: dict = field(default_factory=dict)         # the names a Windows host gives of itself, and its build
    tls: dict = field(default_factory=dict)         # port -> {"subject", "names", "issuer"}
    http: dict = field(default_factory=dict)        # port -> {"server", "title"}
    vmware: str = ""                    # what port 902 says (an ESXi host's own greeting)
    dns: str = ""                       # what the resolver calls the address
    os: str = ""
    kind: str = ""                      # windows, linux, network, hypervisor, printer, appliance, '' when not told
    role: str = ""                      # a role of readiness.hosts where the answers say one
    why: list[str] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def up(self) -> bool:
        return bool(self.ports) or bool(self.ping)

    @property
    def name(self) -> str:
        """The best name the host gave: its own before what DNS or a certificate calls it."""
        for value in (self.smb.get("dns_computer"), self.smb.get("computer"), self.dns):
            if value:
                return str(value)
        for port in sorted(self.tls):
            for name in [self.tls[port].get("subject", "")] + list(self.tls[port].get("names", [])):
                if name and "*" not in name and " " not in name and not _is_address(name) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{1,252}", name) \
                        and name.lower() not in ("localhost", "localhost.localdomain"):
                    return name.lower()
        return ""

    def as_dict(self) -> dict:
        return {"address": self.address, "ports": sorted(self.ports), "ping": self.ping, "ssh": self.ssh, "smb": self.smb,
                "tls": {str(port): value for port, value in self.tls.items()}, "http": {str(port): value for port, value in self.http.items()},
                "vmware": self.vmware, "dns": self.dns, "os": self.os, "kind": self.kind, "role": self.role, "why": self.why, "name": self.name}


def _is_address(text: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", text or "")) or ":" in (text or "")


# --------------------------------------------------------------------------- #
# The questions
# --------------------------------------------------------------------------- #
def answers(address: str, port: int, timeout: float = 2.0) -> bool:
    from . import targets

    return targets.answers(address, port, timeout)


# Addresses nobody has: the blocks set aside for documentation (RFC 5737). Nothing is at them, so a port that "answers"
# there is answered by something on the way: a web proxy that takes every connection to ports 80 and 443 in the place
# of whatever it was meant for. Such a port says nothing of whether a host is there.
NOBODY = ("192.0.2.1", "198.51.100.1")
_intercepted: dict = {"at": 0.0, "ports": frozenset()}


def intercepted(timeout: float = 2.0, ports=(80, 443, 8080, 8443)) -> frozenset:
    """The ports something on this network answers for every address (remembered for ten minutes)."""
    if time.monotonic() - _intercepted["at"] < 600 and _intercepted["at"]:
        return _intercepted["ports"]
    found = set(open_ports(NOBODY[0], ports, timeout, honest=False))
    if found:
        found &= set(open_ports(NOBODY[1], tuple(found), timeout, honest=False))
    _intercepted.update(at=time.monotonic(), ports=frozenset(found))
    return _intercepted["ports"]


def open_ports(address: str, ports=QUICK, timeout: float = 2.0, honest: bool = True) -> list[int]:
    """Which of these ports accept a connection (asked at the same time; each connection is closed at once).
    `honest` leaves out the ports that something on the network answers for every address (`intercepted`)."""
    found: list[int] = []
    lock = threading.Lock()

    def ask(port: int) -> None:
        if answers(address, port, timeout):
            with lock:
                found.append(port)

    workers = [threading.Thread(target=ask, args=(port,), daemon=True) for port in ports]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout + 1.0)
    if honest and found and set(found) <= {80, 443, 8080, 8443}:
        # only web ports answer: make sure it is the host that answers them
        found = [port for port in found if port not in intercepted(min(timeout, 2.0))]
    elif honest and found:
        fake = intercepted(min(timeout, 2.0)) if set(found) & {80, 443, 8080, 8443} else frozenset()
        found = [port for port in found if port not in fake] if fake else found
    return sorted(found)


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def ping(address: str, timeout: float = 1.5) -> bool | None:
    """Does the address answer an ICMP echo? None when this computer lets the program send none.

    Sent through the operating system's unprivileged echo socket where it offers one (Linux, for the groups it is
    allowed to), else by the system's own `ping`. An address that does not answer a ping is not thereby absent:
    firewalls drop them. One that does is there."""
    if ":" not in address and sys.platform != "win32":
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
                sock.settimeout(timeout)
                body = struct.pack("!d", time.time()) + b"rmfready"
                packet = struct.pack("!BBHHH", 8, 0, _checksum(struct.pack("!BBHHH", 8, 0, 0, 0, 1) + body), 0, 1) + body
                sock.sendto(packet, (address, 0))
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    try:
                        data, peer = sock.recvfrom(1024)
                    except socket.timeout:
                        return False
                    if peer[0] == address and data[:1] == b"\x00":
                        return True
                return False
        except PermissionError:
            pass                            # this account may not open an echo socket: the system's ping may
        except OSError as error:
            if error.errno in (101, 113):   # network unreachable, no route to host: nothing is there to answer
                return False
    program = shutil.which("ping")
    if program is None:
        return None
    if sys.platform == "win32":
        args = [program, "-n", "1", "-w", str(int(timeout * 1000)), address]
    else:
        args = [program, "-c", "1", "-W", str(max(1, int(round(timeout)))), "-n", address]
    try:
        done = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout + 3, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode == 0:
        # Windows' ping ends with 0 for "destination host unreachable" too: it must have said TTL=
        return b"TTL=" in done.stdout.upper() if sys.platform == "win32" else True
    if b"not permitted" in done.stderr.lower() or b"permission" in done.stderr.lower():
        return None
    return False


def ssh_banner(address: str, port: int = 22, timeout: float = 3.0) -> str | None:
    from . import targets

    return targets.ssh_banner(address, port, timeout)


def smb_identity(address: str, timeout: float = 4.0, port: int = 445) -> dict:
    """The names a Windows host gives of itself in the first step of an NTLM login, and its build: what `nmap
    --script smb-os-discovery` reads. The login is not gone on with: no account is named and no password sent, so
    nothing is refused and nothing is counted on the host. {} when the host does not answer as one."""
    from .swb import swb_smb

    client = swb_smb.Client(address, "", "", lambda: "")

    def talk():
        yield from client.connect()
        _status, reply = yield from client._session_setup(swb_smb.ntlm_negotiate())
        challenge = swb_smb.ntlm_challenge(client._security_buffer(reply))
        message = challenge["message"]
        build = struct.unpack_from("<BBH", message, 48) if challenge["flags"] & 0x02000000 and len(message) >= 56 else None
        return challenge["names"], build

    def connect():
        sock = socket.create_connection((address, port), timeout=timeout)
        sock.settimeout(timeout)
        return sock

    try:
        sock = connect()
    except OSError:
        return {}
    try:
        names, build = swb_smb.run_blocking(talk(), sock, None, connect)
    except (swb_smb.SmbError, OSError, struct.error, ValueError):
        return {}
    finally:
        try:
            sock.close()
        except OSError:
            pass
    found = {key: value for key, value in names.items() if value}
    if build:
        found["build"] = int(build[2])
        found["version"] = f"{build[0]}.{build[1]}.{build[2]}"
    found["dialect"] = swb_smb.DIALECT_NAMES.get(client.dialect, "")
    found["signing_required"] = bool(client.sign_required)
    return found


def windows_release(build: int | None) -> str:
    if not build:
        return ""
    for floor, label in WINDOWS_BUILDS:
        if build >= floor:
            return label
    return "Windows"


# ---- certificates: the names on one, read from its DER without a library ------------------------------------------- #
def _tlv(data: bytes, at: int) -> tuple[int, int, int]:
    """(tag, where the value starts, where it ends) of the element at `at`."""
    tag, length, pos = data[at], data[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int):
    at = start
    while at + 2 <= end:
        tag, begin, stop = _tlv(data, at)
        if stop > end:
            return
        yield tag, begin, stop
        at = stop


def _common_name(data: bytes, start: int, end: int) -> str:
    for _tag, a, b in _children(data, start, end):                      # RDN sets
        for _tag2, c, d in _children(data, a, b):                       # attribute sequences
            parts = list(_children(data, c, d))
            if len(parts) == 2 and data[parts[0][1]:parts[0][2]] == b"\x55\x04\x03":
                return data[parts[1][1]:parts[1][2]].decode("utf-8", "replace").strip()
    return ""


def certificate_names(der: bytes) -> dict:
    """{"subject": common name, "names": [DNS names and addresses it is for], "issuer": common name} of a certificate."""
    out = {"subject": "", "names": [], "issuer": ""}
    try:
        _tag, start, end = _tlv(der, 0)
        _tag, tbs_start, tbs_end = _tlv(der, start)
        fields = list(_children(der, tbs_start, tbs_end))
        if fields and fields[0][0] == 0xA0:
            fields = fields[1:]
        if len(fields) < 5:
            return out
        out["issuer"] = _common_name(der, fields[2][1], fields[2][2])
        out["subject"] = _common_name(der, fields[4][1], fields[4][2])
        for tag, a, b in fields[6:]:
            if tag != 0xA3:
                continue
            _tag, seq_start, seq_end = _tlv(der, a)
            for _tag2, c, d in _children(der, seq_start, seq_end):
                parts = list(_children(der, c, d))
                if not parts or der[parts[0][1]:parts[0][2]] != b"\x55\x1d\x11":
                    continue
                _tag3, names_start, names_end = _tlv(der, parts[-1][1])
                for kind, e, f in _children(der, names_start, names_end):
                    if kind == 0x82:
                        out["names"].append(der[e:f].decode("ascii", "replace").lower())
                    elif kind == 0x87 and f - e == 4:
                        out["names"].append(".".join(str(part) for part in der[e:f]))
    except (IndexError, ValueError):
        pass
    out["names"] = list(dict.fromkeys(out["names"]))[:12]
    return out


def tls_names(address: str, port: int = 443, timeout: float = 3.0) -> dict:
    """The names on the certificate a TLS server shows ({} when it shows none). The certificate is read, not trusted:
    it is evidence of what the machine calls itself, and nothing is sent over the connection."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.set_ciphers("DEFAULT:@SECLEVEL=0")          # an old appliance's certificate is still what it calls itself
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=None) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, ValueError):
        return {}
    return certificate_names(der) if der else {}


def http_words(address: str, port: int = 80, timeout: float = 3.0) -> dict:
    """What a web server says of itself: its Server header and the title of its first page (one GET of "/")."""
    secure = port in (443, 8443, 8834, 5480, 5986)
    try:
        raw = socket.create_connection((address, port), timeout=timeout)
    except OSError:
        return {}
    try:
        raw.settimeout(timeout)
        if secure:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                context.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            raw = context.wrap_socket(raw, server_hostname=None)
        raw.sendall(f"GET / HTTP/1.0\r\nHost: {address}\r\nUser-Agent: rmfready-discovery\r\nAccept: */*\r\n\r\n".encode("ascii"))
        data = b""
        while len(data) < 16384:
            chunk = raw.recv(4096)
            if not chunk:
                break
            data += chunk
    except (OSError, ssl.SSLError, ValueError):
        data = locals().get("data", b"")
    finally:
        try:
            raw.close()
        except OSError:
            pass
    if not data:
        return {}
    text = data.decode("utf-8", "replace")
    server = re.search(r"^Server:\s*(.+?)\s*$", text, re.I | re.M)
    title = re.search(r"<title[^>]*>\s*(.*?)\s*</title>", text, re.I | re.S)
    out = {}
    if server:
        out["server"] = " ".join(server.group(1).split())[:120]
    if title:
        out["title"] = " ".join(re.sub(r"<[^>]+>", " ", title.group(1)).split())[:120]
    return out


def vmware_greeting(address: str, timeout: float = 3.0) -> str:
    """What port 902 says: an ESXi host greets with "220 VMware Authentication Daemon ..."."""
    try:
        with socket.create_connection((address, 902), timeout=timeout) as sock:
            sock.settimeout(timeout)
            return sock.recv(256).decode("ascii", "replace").strip()[:160]
    except OSError:
        return ""


NOT_NAMES = ("localhost", "localhost.localdomain", "_gateway", "gateway", "broadcasthost")


def reverse_name(address: str, timeout: float = 3.0) -> str:
    """What the resolver calls an address ('' when it has no name for it, or does not say in time)."""
    found: dict = {}

    def ask() -> None:
        try:
            found["name"] = socket.gethostbyaddr(address)[0]
        except (OSError, UnicodeError):
            found["name"] = ""

    worker = threading.Thread(target=ask, daemon=True)
    worker.start()
    worker.join(timeout)
    name = (found.get("name") or "").strip().rstrip(".").lower()
    return "" if _is_address(name) or name in NOT_NAMES or name.startswith("_") else name


def resolve(name: str, timeout: float = 4.0) -> list[str]:
    """The IPv4 addresses the resolver gives for a name ([] when it gives none, or not in time)."""
    found: dict = {}

    def ask() -> None:
        try:
            found["addresses"] = list(dict.fromkeys(item[4][0] for item in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)))
        except (OSError, UnicodeError):
            found["addresses"] = []

    worker = threading.Thread(target=ask, daemon=True)
    worker.start()
    worker.join(timeout)
    return found.get("addresses") or []


# --------------------------------------------------------------------------- #
# What the answers mean
# --------------------------------------------------------------------------- #
def device_by_ssh(banner: str) -> str:
    """What kind of device an SSH server's own identification line gives away ('' for a general-purpose host's)."""
    low = (banner or "").lower()
    for pattern, label in DEVICE_SSH:
        if re.search(pattern, low):
            return label
    return ""


def role_from_words(text: str) -> str:
    """The role a name (or any words about a machine) suggests: the words of readiness.hosts, asked of plain text."""
    from readiness.hosts import ROLE_WORDS

    low = (text or "").lower()
    for role, pattern in ROLE_WORDS:
        if re.search(pattern, low):
            return role
    return ""


def fingerprint(seen: Seen) -> Seen:
    """Fill in what the answers most likely mean: the operating system, the kind of machine, its role, and why."""
    ports, why = set(seen.ports), []
    words = " ".join([seen.vmware] + [f"{value.get('server', '')} {value.get('title', '')}" for value in seen.http.values()]
                     + [f"{value.get('subject', '')} {value.get('issuer', '')}" for value in seen.tls.values()]).lower()
    kind = os_name = role = ""
    device = device_by_ssh(seen.ssh)
    if seen.vmware.lower().startswith("220 vmware") or "vmware esxi" in words or "esxi" in words:
        kind, os_name, role = "hypervisor", "VMware ESXi", "hypervisor"
        why.append("port 902 greets as VMware's authentication daemon" if seen.vmware else "its web page says VMware ESXi")
    elif 5480 in ports and ("vmware" in words or "vcenter" in words or "photon" in words or 443 in ports):
        kind, os_name, role = "appliance", "VMware vCenter Server appliance", "vmanager"
        why.append("the VMware appliance management port (5480) is open")
    elif seen.smb:
        kind = "windows"
        os_name = windows_release(seen.smb.get("build")) or "Windows"
        why.append(f"it answers an SMB login as {seen.smb.get('computer') or 'a Windows host'}" + (f", build {seen.smb['build']}" if seen.smb.get("build") else ""))
        if {88, 389} <= ports or ({88, 636} <= ports):
            role = "dc"
            why.append("Kerberos and LDAP are open: a domain controller")
    elif "windows" in seen.ssh.lower():
        kind, os_name = "windows", "Windows"
        why.append(f"its SSH server is Windows' own ({seen.ssh})")
    elif device:
        kind, os_name = "network" if "embedded" not in device and "filer" not in device else "appliance", device
        role = "storage" if "filer" in device else role_from_words(device)
        why.append(f"its SSH server is a device's own ({seen.ssh})")
    elif ports & {3389, 135, 5985} and 22 not in ports:
        kind, os_name = "windows", "Windows"
        why.append("Windows' own ports are open (" + ", ".join(PORTS[p] for p in sorted(ports & {3389, 135, 139, 445, 5985})) + ")")
    elif ports and ports <= {9100, 515, 631, 80, 443, 23} and ports & {9100, 515, 631}:
        kind, os_name = "printer", "A printer"
        why.append("only printing ports are open")
    elif seen.ssh:
        kind = "linux"
        distro = re.search(r"(ubuntu|debian|freebsd|raspbian)", seen.ssh, re.I)
        os_name = {"ubuntu": "Ubuntu Linux", "debian": "Debian Linux", "freebsd": "FreeBSD", "raspbian": "Raspberry Pi OS"}.get(distro.group(1).lower(), "Linux") if distro else "Linux / Unix"
        why.append(f"it answers on SSH as {seen.ssh}")
    elif ports and ports <= {23, 80, 443, 161} and 23 in ports:
        kind, os_name = "network", "A network device"
        why.append("Telnet and a web page and nothing else: a device's management")
    # what the services on it make it, whatever it runs
    if not role:
        if ports & {8089, 9997} or "splunk" in words:
            role, note = "siem", "Splunk's ports are open"
        elif 8834 in ports or "nessus" in words or "tenable" in words:
            role, note = "scanner", "Nessus answers on 8834"
        elif "epolicy" in words or "trellix" in words or "mcafee" in words:
            role, note = "epo", "its web page names ePolicy Orchestrator"
        elif ports & {3260, 2049} and kind != "windows" and not seen.ssh.lower().startswith("ssh-2.0-openssh"):
            role, note = "storage", "it offers iSCSI or NFS"
        elif re.search(r"idrac|ilo|ipmi|bmc|lights.out", words):
            role, note = "other", "a server's management controller by its web page"
            kind, os_name = kind or "appliance", os_name or "Management controller"
        else:
            role = role_from_words(seen.name)
            note = f"its name ({seen.name})" if role else ""
        if role and note:
            why.append(note)
    if role in ("switch", "router", "firewall") and not kind:
        kind = "network"
    if role == "hypervisor" and not kind:
        kind, os_name = "hypervisor", os_name or "A hypervisor, by its name"
    seen.kind, seen.os, seen.role = kind, os_name, role
    seen.why = why
    return seen


# --------------------------------------------------------------------------- #
# Asking
# --------------------------------------------------------------------------- #
def look(address: str, ports=None, timeout: float = 2.0, deep: bool = True, with_ping: bool = True, with_dns: bool = True) -> Seen:
    """Ask one address everything. `deep` reads what the open ports say of themselves (a few more connections)."""
    started = time.monotonic()
    seen = Seen(address=address)
    seen.ports = open_ports(address, tuple(ports or PORTS), timeout)
    if with_ping and not seen.ports:
        seen.ping = ping(address, min(timeout, 2.0))
    elif seen.ports:
        seen.ping = None
    if not seen.up:
        seen.seconds = round(time.monotonic() - started, 2)
        return seen
    if deep:
        if 22 in seen.ports:
            seen.ssh = ssh_banner(address, 22, timeout) or ""
        if 445 in seen.ports:
            seen.smb = smb_identity(address, timeout)
        if 902 in seen.ports:
            seen.vmware = vmware_greeting(address, timeout)
        for port in TLS_PORTS:
            if port in seen.ports:
                names = tls_names(address, port, timeout)
                if names and (names["subject"] or names["names"]):
                    seen.tls[port] = names
        for port in HTTP_PORTS:
            if port in seen.ports and len(seen.http) < 2:
                words = http_words(address, port, timeout)
                if words:
                    seen.http[port] = words
    if with_dns:
        seen.dns = reverse_name(address, min(timeout + 1, 4.0))
    fingerprint(seen)
    seen.seconds = round(time.monotonic() - started, 2)
    return seen


def sweep(addresses: list[str], *, ports=None, timeout: float = 2.0, deep: bool = True, at_once: int = 48, each=None, stop=None) -> list[Seen]:
    """Ask every address, `at_once` of them at a time. `each(seen)` is called as each one is done (for a progress
    line); `stop()` returning true ends it early. Returns what answered and what did not, in the order asked."""
    found: dict[str, Seen] = {}
    lock = threading.Lock()

    def ask(address: str) -> None:
        try:
            seen = look(address, ports, timeout, deep)
        except Exception:  # noqa: BLE001 - one address that misbehaves does not end the sweep
            seen = Seen(address=address)
        with lock:
            found[address] = seen
        if each is not None:
            each(seen)

    for start in range(0, len(addresses), at_once):
        if stop is not None and stop():
            break
        workers = [threading.Thread(target=ask, args=(address,), daemon=True) for address in addresses[start:start + at_once]]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout * 12 + 30)
    return [found[address] for address in addresses if address in found]


def describe_silence(address: str, ssh_port: int = 22, timeout: float = 2.0) -> tuple[bool, str]:
    """For a host that answered on neither SSH nor SMB: (is anything there at all, what to tell the person).

    A scan reads a host over SSH or over SMB. One that answers on neither is either not there (off, or the address is
    no longer its own) or there and closed to both, and those two call for different things."""
    asked = tuple(port for port in QUICK if port not in (ssh_port, 445))
    ports = open_ports(address, asked, timeout)
    pinged = ping(address, min(timeout, 2.0)) if not ports else None
    if ports or pinged:
        heard = []
        if pinged:
            heard.append("it answers a ping")
        if ports:
            heard.append(("its " if not pinged else "") + ", ".join(f"{PORTS.get(port, 'port')} ({port})" for port in ports) + (" port is open" if len(ports) == 1 else " ports are open"))
        windows = bool(set(ports) & {135, 3389, 5985, 139})
        if windows:
            advice = ("A Windows host is read over SMB: allow “File and Printer Sharing (SMB-In)” through its firewall for this computer and let the Remote "
                      "Registry service start. Or switch on the OpenSSH Server that Windows carries: the host is then read over that.")
        elif set(ports) - {80, 443}:
            advice = ("It may be an appliance or a device, which is not read by a login: its versions come from its own output (System verification) and its "
                      "configuration (Network evidence).")
        else:
            advice = f"A Linux host is read over SSH (start sshd and allow port {ssh_port} for this computer); a Windows host over SMB or its OpenSSH Server."
        return True, f"The host is there ({' and '.join(heard)}), but it answers on neither SSH ({ssh_port}) nor SMB (445), which is how a host is read. " + advice
    said = "no reply to a ping, and " if pinged is False else ""
    proxy = intercepted(min(timeout, 2.0))
    note = (f" (Ports {', '.join(str(port) for port in sorted(proxy))} are answered for every address by a proxy on this network, and say nothing of this one.)"
            if proxy else "")
    return False, (f"Nothing answers at this address: {said}none of {len(asked) + 2} common ports is open (SSH {ssh_port}, SMB 445, Windows RPC, Remote Desktop, WinRM, "
                   f"HTTP, HTTPS, Telnet).{note} The host is switched off, the address is no longer its own (an address handed out by DHCP changes), or a "
                   "firewall in between drops everything.")
