"""What a port usually is, and the sets of ports a port scan asks."""
from __future__ import annotations

import re

from collect import probe

# What a port usually is (IANA's names, in words). Only to say what a port probably is: what runs on it is what the host
# says (its process) or what nmap found.
NAMES: dict[tuple[str, int], str] = {}
_TCP = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 49: "TACACS+", 53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 111: "RPC portmapper", 119: "NNTP", 123: "NTP", 135: "Windows RPC", 137: "NetBIOS name", 139: "NetBIOS session", 143: "IMAP",
    161: "SNMP", 162: "SNMP trap", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 464: "Kerberos password", 465: "SMTP over TLS",
    500: "IKE (IPsec)", 512: "rexec", 513: "rlogin", 514: "rsh / syslog", 515: "Print spooler (LPD)", 543: "Kerberos login", 544: "Kerberos shell",
    548: "AFP", 554: "RTSP", 587: "SMTP submission", 593: "RPC over HTTP", 623: "IPMI", 631: "Printing (IPP)", 636: "LDAPS", 873: "rsync",
    902: "VMware ESXi", 989: "FTPS data", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS proxy", 1194: "OpenVPN", 1433: "SQL Server",
    1434: "SQL Server browser", 1521: "Oracle", 1701: "L2TP", 1723: "PPTP", 1812: "RADIUS", 1813: "RADIUS accounting", 2049: "NFS",
    2375: "Docker API (no TLS)", 2376: "Docker API", 2379: "etcd", 2380: "etcd peers", 3128: "HTTP proxy", 3260: "iSCSI", 3268: "Global catalog",
    3269: "Global catalog over TLS", 3306: "MySQL", 3389: "Remote Desktop", 4369: "Erlang port mapper", 4443: "HTTPS (alternate)", 5000: "Web application",
    5044: "Logstash Beats", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5480: "VMware appliance management", 5601: "Kibana",
    5666: "Nagios NRPE", 5671: "AMQP over TLS", 5672: "AMQP", 5800: "VNC over HTTP", 5900: "VNC", 5901: "VNC", 5985: "WinRM", 5986: "WinRM over TLS",
    6379: "Redis", 6443: "Kubernetes API", 6514: "Syslog over TLS", 7001: "WebLogic", 8000: "Splunk web", 8008: "HTTP (alternate)",
    8080: "HTTP (alternate)", 8081: "HTTP (alternate)", 8088: "Splunk HTTP Event Collector", 8089: "Splunk management", 8443: "HTTPS (ePO, management)",
    8834: "Nessus", 8888: "HTTP (alternate)", 9000: "Web application", 9090: "Web console (Cockpit)", 9100: "Printer (raw)", 9200: "Elasticsearch",
    9300: "Elasticsearch nodes", 9389: "AD Web Services", 9443: "HTTPS (alternate)", 9997: "Splunk receiving", 10250: "Kubelet", 11211: "Memcached",
    27017: "MongoDB", 47001: "WinRM (local)", 49152: "Windows dynamic RPC",
}
_UDP = {
    53: "DNS", 67: "DHCP server", 68: "DHCP client", 69: "TFTP", 88: "Kerberos", 123: "NTP", 137: "NetBIOS name", 138: "NetBIOS datagram",
    161: "SNMP", 162: "SNMP trap", 323: "chrony (local)", 389: "LDAP (CLDAP)", 500: "IKE (IPsec)", 514: "Syslog", 546: "DHCPv6 client",
    547: "DHCPv6 server", 1194: "OpenVPN", 1812: "RADIUS", 1813: "RADIUS accounting", 1900: "SSDP", 2049: "NFS", 3389: "Remote Desktop (UDP)",
    4500: "IPsec NAT traversal", 5353: "mDNS", 5355: "LLMNR", 3702: "WS-Discovery", 6514: "Syslog over DTLS",
}
NAMES.update({("tcp", port): name for port, name in _TCP.items()})
NAMES.update({("udp", port): name for port, name in _UDP.items()})
# Services that send what they carry, logins included, in the clear: shown apart wherever they answer.
CLEAR_TEXT = {("tcp", 21), ("tcp", 23), ("udp", 69), ("tcp", 512), ("tcp", 513), ("tcp", 514), ("tcp", 5900), ("tcp", 5901), ("tcp", 2375)}


def service_of(protocol: str, port: int) -> str:
    name = NAMES.get((protocol, port), "")
    if not name and protocol == "tcp" and 49152 <= port <= 65535:
        return "Dynamic or private port"
    if not name and protocol == "tcp" and port in probe.PORTS:
        return probe.PORTS[port]
    return name


# --------------------------------------------------------------------------- #
# The sets of ports a scan asks
# --------------------------------------------------------------------------- #
COMMON = tuple(sorted((set(_TCP) | set(probe.PORTS)) - {49152}))
LOW = tuple(sorted(set(range(1, 1025)) | set(COMMON) | {1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 5986, 8000, 8080, 8089, 8443, 8834, 9997, 47001}))
ALL = tuple(range(1, 65536))
_RANGE = re.compile(r"^(\d{1,5})(?:\s*[-–]\s*(\d{1,5}))?$")


def parse_list(text: str) -> tuple[list[int], list[str]]:
    """'22, 80, 8000-8100' -> ([22, 80, 8000, …], problems)."""
    ports: set[int] = set()
    problems = []
    for token in re.split(r"[,\s;]+", (text or "").strip()):
        if not token:
            continue
        match = _RANGE.match(token)
        if not match:
            problems.append(f"“{token[:20]}” is not a port or a range of ports")
            continue
        low, high = int(match.group(1)), int(match.group(2) or match.group(1))
        if low > high:
            low, high = high, low
        if not (1 <= low <= 65535 and 1 <= high <= 65535):
            problems.append(f"{token}: ports run from 1 to 65535")
            continue
        ports.update(range(low, high + 1))
    return sorted(ports), problems


def ports_of(port_set: str, port_list: str = "") -> list[int]:
    if port_set == "all":
        return list(ALL)
    if port_set == "low":
        return list(LOW)
    if port_set == "list":
        return parse_list(port_list)[0]
    return list(COMMON)
