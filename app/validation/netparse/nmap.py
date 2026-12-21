"""nmap's words: its XML output (`-oX`), and its greppable output (`-oG`) for whoever has only that.

Read of every host: whether it answered, its addresses (the MAC address and its maker where nmap was near enough to
see them), its names, the open ports with what answers on them, the operating system nmap took it for, and the hops on
the way to it where a traceroute was made. From that, what the machine most likely is (collect/probe.py: the same
judgement the built-in discovery makes).
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone as dt_timezone

from defusedxml import ElementTree as ET

from . import common
from .common import Parsed

MAX_HOSTS = 20000
MAX_PORTS = 64
_TYPE_ROLE = {"switch": "switch", "router": "router", "firewall": "firewall", "wap": "network", "bridge": "network", "load balancer": "network", "broadband router": "router",
              "printer": "other", "print server": "other", "storage-misc": "storage", "hub": "network", "terminal server": "network"}


def looks_like(text: str) -> bool:
    head = text[:4000]
    return "<nmaprun" in head or bool(re.search(r"^# Nmap [\d.]+ scan initiated", head, re.M)) and "Host: " in text[:200000]


def judge(host: dict) -> dict:
    """What the host most likely is, from what answered: its operating system, the kind of machine, its role, and why."""
    from collect import probe

    seen = probe.Seen(address=host.get("address", ""))
    seen.ports = [item["port"] for item in host.get("ports", []) if item.get("proto", "tcp") == "tcp"]
    seen.dns = (host.get("names") or [""])[0]
    for item in host.get("ports", []):
        words = " ".join(str(item.get(key) or "") for key in ("service", "product", "version", "extra"))
        if item["port"] == 22 and not seen.ssh and (item.get("product") or item.get("service") == "ssh"):
            seen.ssh = f"SSH-2.0-{(item.get('product') or 'ssh').replace(' ', '_')}{'_' + item['version'] if item.get('version') else ''}"
            if re.search(r"windows", words, re.I):
                seen.ssh = "SSH-2.0-OpenSSH_for_Windows"
        if item["port"] == 902 and re.search(r"vmware", words, re.I):
            seen.vmware = "220 VMware Authentication Daemon"
        if re.search(r"https?|ssl", str(item.get("service") or ""), re.I) or item["port"] in (80, 443, 8443, 5480, 8834):
            seen.http[item["port"]] = {"server": str(item.get("product") or ""), "title": str(item.get("extra") or "")}
        if item["port"] == 445 and re.search(r"microsoft|windows", words, re.I):
            seen.smb = {"computer": host.get("smb_name") or ""}
    probe.fingerprint(seen)
    kind, os_name, role, why = seen.kind, seen.os, seen.role, list(seen.why)
    told = host.get("os") or ""
    family = (host.get("os_family") or "").lower()
    if told:
        accuracy = host.get("os_accuracy") or 0
        if accuracy >= 85 or not os_name:
            os_name = told
            why.append(f"nmap takes it for {told}" + (f" ({accuracy}%)" if accuracy else ""))
        device = _TYPE_ROLE.get((host.get("os_type") or "").lower(), "")
        if device and not role:
            role = device
            kind = "network" if device in ("switch", "router", "firewall", "network") else kind or "appliance"
        if "esx" in family or "esxi" in told.lower():
            kind, role = "hypervisor", "hypervisor"
        elif "windows" in family and not kind:
            kind = "windows"
        elif family in ("linux", "freebsd", "solaris", "mac os x", "aix") and not kind:
            kind = "linux"
        elif family in ("ios", "nx-os", "junos", "pan-os", "fortios", "ios xr") or re.search(r"cisco|juniper|fortinet|palo alto|aruba|arista", told, re.I) and not kind:
            kind = kind or "network"
    return {"kind": kind, "os": os_name, "role": role, "why": why[:6]}


def read_xml(text: str) -> Parsed:
    root = ET.fromstring(text.encode("utf-8", "replace"))
    if root.tag != "nmaprun":
        root = root.find(".//nmaprun") or root
    facts: dict = {"tool": f"nmap {root.get('version', '')}".strip(), "args": " ".join((root.get("args") or "").split())[:600], "networks": [], "hosts": [], "asked": 0}
    started = root.get("start", "")
    finished = root.find("./runstats/finished")
    stamp = (finished.get("time") if finished is not None else "") or started
    captured = None
    if str(stamp).isdigit():
        captured = datetime.fromtimestamp(int(stamp), dt_timezone.utc)
    counted = root.find("./runstats/hosts")
    if counted is not None and (counted.get("total") or "").isdigit():
        facts["asked"] = int(counted.get("total"))
    for node in root.findall("./host")[:MAX_HOSTS]:
        status = node.find("./status")
        host: dict = {"address": "", "state": status.get("state", "") if status is not None else "", "reason": status.get("reason", "") if status is not None else "",
                      "mac": "", "vendor": "", "names": [], "ports": [], "os": "", "os_accuracy": 0, "os_type": "", "os_family": "", "hops": [], "distance": None, "smb_name": ""}
        for address in node.findall("./address"):
            kind = address.get("addrtype", "")
            if kind == "ipv4" or (kind == "ipv6" and not host["address"]):
                host["address"] = address.get("addr", "")
            elif kind == "mac":
                host["mac"], host["vendor"] = common.mac(address.get("addr", "")), address.get("vendor", "")
        if not host["address"]:
            continue
        for name in node.findall("./hostnames/hostname"):
            common.add_unique(host["names"], (name.get("name") or "").lower().rstrip("."))
        for port in node.findall("./ports/port"):
            state = port.find("./state")
            if state is None or state.get("state") != "open" or len(host["ports"]) >= MAX_PORTS:
                continue
            service = port.find("./service")
            entry = {"port": int(port.get("portid", "0") or 0), "proto": port.get("protocol", "tcp"), "service": "", "product": "", "version": "", "extra": ""}
            if service is not None:
                entry.update(service=service.get("name", ""), product=service.get("product", ""), version=service.get("version", ""),
                             extra=" ".join(part for part in (service.get("extrainfo", ""), service.get("ostype", ""), service.get("devicetype", "")) if part)[:120])
                if service.get("hostname") and not host["names"]:
                    host["names"].append(service.get("hostname").lower())
            host["ports"].append(entry)
        match = node.find("./os/osmatch")
        if match is not None:
            host["os"], host["os_accuracy"] = match.get("name", ""), int(match.get("accuracy", "0") or 0)
            cls = match.find("./osclass")
            if cls is not None:
                host["os_type"], host["os_family"] = cls.get("type", ""), cls.get("osfamily", "")
        distance = node.find("./distance")
        if distance is not None and (distance.get("value") or "").isdigit():
            host["distance"] = int(distance.get("value"))
        for hop in node.findall("./trace/hop"):
            if hop.get("ipaddr"):
                host["hops"].append(hop.get("ipaddr"))
        for script in node.findall("./hostscript/script") + node.findall("./ports/port/script"):
            output = script.get("output") or ""
            if script.get("id") in ("smb-os-discovery", "nbstat", "smb2-security-mode", "rdp-ntlm-info", "ms-sql-ntlm-info", "http-ntlm-info"):
                name = re.search(r"(?:Computer name|NetBIOS[_ ]?(?:Computer[_ ])?[Nn]ame|NetBIOS name|DNS_Computer_Name)\s*:\s*([\w.\-]+)", output)
                if name:
                    host["smb_name"] = host["smb_name"] or name.group(1)
            elif script.get("id") == "ssl-cert" and not host["names"]:
                # the name a machine's own certificate is for, where DNS has none for its address
                name = re.search(r"commonName=([A-Za-z0-9][A-Za-z0-9.\-]{1,252})", output)
                if name and not re.fullmatch(r"[\d.]+", name.group(1)) and name.group(1).lower() not in ("localhost", "localhost.localdomain"):
                    host["cert_name"] = name.group(1).lower()
        if host["smb_name"] and not host["names"]:
            host["names"].append(host["smb_name"].lower())
        if host.get("cert_name") and not host["names"]:
            host["names"].append(host.pop("cert_name"))
        host.pop("cert_name", None)
        host.update(judge(host))
        facts["hosts"].append(host)
    facts["asked"] = max(facts["asked"], len(facts["hosts"]))
    facts["networks"] = networks_of(facts["args"], facts["hosts"])
    return Parsed(kind="nmap", platform="", device="", captured_at=captured, facts=facts)


def read_grep(text: str) -> Parsed:
    facts: dict = {"tool": "nmap", "args": "", "networks": [], "hosts": [], "asked": 0}
    head = re.search(r"^# Nmap ([\d.]+) scan initiated (.+?) as: (.+)$", text, re.M)
    captured = None
    if head:
        facts["tool"], facts["args"] = f"nmap {head.group(1)}", " ".join(head.group(3).split())[:600]
        captured = common.clock(head.group(2))
    hosts: dict[str, dict] = {}
    for line in text.split("\n"):
        found = re.match(r"^Host: (\S+) \(([^)]*)\)\s+(.*)$", line)
        if not found:
            continue
        host = hosts.setdefault(found.group(1), {"address": found.group(1), "state": "", "reason": "", "mac": "", "vendor": "", "names": [], "ports": [], "os": "",
                                                 "os_accuracy": 0, "os_type": "", "os_family": "", "hops": [], "distance": None, "smb_name": ""})
        if found.group(2):
            common.add_unique(host["names"], found.group(2).lower())
        rest = found.group(3)
        status = re.search(r"Status: (\w+)", rest)
        if status:
            host["state"] = status.group(1).lower()
        ports = re.search(r"Ports: (.*?)(?:\t|$)", rest)
        if ports:
            host["state"] = host["state"] or "up"
            for cell in ports.group(1).split(","):
                parts = cell.strip().split("/")
                if len(parts) >= 5 and parts[1] == "open" and parts[0].isdigit() and len(host["ports"]) < MAX_PORTS:
                    host["ports"].append({"port": int(parts[0]), "proto": parts[2], "service": parts[4], "product": parts[6] if len(parts) > 6 else "", "version": "", "extra": ""})
        os_name = re.search(r"OS: (.*?)(?:\t|$)", rest)
        if os_name:
            host["os"] = os_name.group(1).strip()
    for host in list(hosts.values())[:MAX_HOSTS]:
        host.update(judge(host))
        facts["hosts"].append(host)
    facts["asked"] = len(facts["hosts"])
    facts["networks"] = networks_of(facts["args"], facts["hosts"])
    return Parsed(kind="nmap", platform="", device="", captured_at=captured, facts=facts)


def networks_of(args: str, hosts: list[dict]) -> list[str]:
    """The networks a scan asked: what its command line names, else the /24 around every address it lists."""
    found: list[str] = []
    for word in args.split():
        if word.startswith("-") or "/" not in word and not re.fullmatch(r"\d+\.\d+\.\d+\.[\d\-,*]+", word):
            continue
        try:
            common.add_unique(found, str(ipaddress.ip_network(word, strict=False)))
        except ValueError:
            dashed = re.fullmatch(r"(\d+\.\d+\.\d+)\.(\d+)-(\d+)", word)
            if dashed:
                common.add_unique(found, f"{dashed.group(1)}.0/24")
    if not found:
        for host in hosts:
            try:
                address = ipaddress.ip_address(host["address"])
            except ValueError:
                continue
            if address.version == 4:
                common.add_unique(found, str(ipaddress.ip_network(f"{address}/24", strict=False)))
    return found[:64]


def read(text: str) -> Parsed:
    return read_xml(text) if "<nmaprun" in text[:4000] else read_grep(text)
