"""Which operating system a host runs, as one stable name.

A scanner reports the operating system in full: "Linux Kernel 4.18.0-553.el8_10.x86_64 on Red Hat
Enterprise Linux release 8.10 (Ootpa)", "Microsoft Windows Server 2019 Standard 10.0.17763". That
text changes with every kernel update and differs between editions, so a decision recorded against
it (whitelist every CentOS 7 host, risk accept Windows Server 2012 R2) would stop applying the next
time the hosts are patched or scanned.

`os_label` reduces what a scan or a checklist reports to the product and its major release:

    Linux Kernel 3.10.0-1160.el7.x86_64 on CentOS Linux release 7.9.2009 (Core)   ->  CentOS Linux 7
    Red Hat Enterprise Linux 9.6 (Plow)                                           ->  Red Hat Enterprise Linux 9
    Microsoft Windows Server 2022 Standard 21H2                                   ->  Microsoft Windows Server 2022
    Microsoft Windows 11 Enterprise 24H2                                          ->  Microsoft Windows 11
    Cisco IOS XE 17.12                                                            ->  Cisco IOS XE 17
    VMware ESXi 8.0 Update 3                                                      ->  VMware ESXi 8

The label is stored on the asset (`Asset.os_label`) and rebuilt for every asset when the
application starts after an update, so a better rule here reaches the data that is already on file.
"""
from __future__ import annotations

import re
from functools import lru_cache

UNKNOWN = ""
UNKNOWN_LABEL = "Not identified"

_SPACE = re.compile(r"\s+")
_PARENS = re.compile(r"\s*\([^)]*\)")
_KERNEL_ON = re.compile(r"^linux kernel \S+ on (.+)$", re.I)
_EDITION = re.compile(
    r"\b(standard|datacenter|data center|enterprise|professional|pro|home|education|essentials|foundation|ultimate|business|"
    r"embedded|iot|ltsc|ltsb|core|server core|evaluation|for workstations|multi-session|n|kn)\b", re.I)

# (pattern, replacement): the first that matches decides. `\1` is the major release.
_RULES: list[tuple[re.Pattern, str]] = [(re.compile(pattern, re.I), label) for pattern, label in [
    # Red Hat family
    (r"red hat enterprise linux(?: server| workstation| client| desktop| coreos)?(?: release)? (\d+)", r"Red Hat Enterprise Linux \1"),
    (r"\brhel(?: server)?[ -]?(\d+)", r"Red Hat Enterprise Linux \1"),
    (r"centos stream(?: release)? (\d+)", r"CentOS Stream \1"),
    (r"centos(?: linux)?(?: release)? (\d+)", r"CentOS Linux \1"),
    (r"rocky linux(?: release)? (\d+)", r"Rocky Linux \1"),
    (r"alma ?linux(?: os)?(?: release)? (\d+)", r"AlmaLinux \1"),
    (r"oracle linux(?: server)?(?: release)? (\d+)", r"Oracle Linux \1"),
    (r"scientific linux(?: release)? (\d+)", r"Scientific Linux \1"),
    (r"fedora(?: linux)?(?: release)? (\d+)", r"Fedora Linux \1"),
    (r"amazon linux(?: release)? (\d+)", r"Amazon Linux \1"),
    # Debian family (Ubuntu's release is year.month)
    (r"ubuntu(?: linux)? (\d+\.\d+)", r"Ubuntu \1"),
    (r"debian(?: gnu/linux)? (\d+)", r"Debian \1"),
    # SUSE
    (r"suse linux enterprise server (\d+)", r"SUSE Linux Enterprise Server \1"),
    (r"suse linux enterprise desktop (\d+)", r"SUSE Linux Enterprise Desktop \1"),
    (r"\bsles ?(\d+)", r"SUSE Linux Enterprise Server \1"),
    (r"opensuse(?: leap)? (\d+)", r"openSUSE Leap \1"),
    # Windows: the server release is a year (with R2 where there is one), the client release a number
    (r"windows server (\d{4})( r2)?", r"Microsoft Windows Server \1\2"),
    (r"windows (\d{4}) server( r2)?", r"Microsoft Windows Server \1\2"),
    (r"windows (xp|vista)\b", r"Microsoft Windows \1"),
    (r"windows (\d{1,2}(?:\.\d)?)\b", r"Microsoft Windows \1"),
    # Hypervisors and virtual infrastructure
    (r"vmware esxi? (\d+)", r"VMware ESXi \1"),
    (r"vmware vcenter server(?: appliance)? (\d+)", r"VMware vCenter Server \1"),
    (r"vmware photon(?: os)?(?: linux)? (\d+)", r"VMware Photon OS \1"),
    (r"citrix hypervisor (\d+)", r"Citrix Hypervisor \1"),
    (r"nutanix (?:ahv|aos) (\d+)", r"Nutanix AOS \1"),
    # Network devices
    (r"cisco ios[ -]?xe(?: software)?(?:,? version)? (\d+)", r"Cisco IOS XE \1"),
    (r"cisco ios[ -]?xr(?: software)?(?:,? version)? (\d+)", r"Cisco IOS XR \1"),
    (r"cisco nx-?os(?: software)?(?:,? version)? (\d+)", r"Cisco NX-OS \1"),
    (r"cisco (?:adaptive security appliance|asa)(?: software)?(?:,? version)? (\d+)", r"Cisco ASA \1"),
    (r"\bcisco ios(?: software)?(?:,? version)? (\d+)", r"Cisco IOS \1"),
    (r"\b(?:juniper )?junos(?: os)?(?: evolved)? (\d+)", r"Juniper Junos OS \1"),
    (r"\b(?:palo alto networks )?pan-?os (\d+)", r"Palo Alto Networks PAN-OS \1"),
    (r"\b(?:fortinet )?fortios (\d+)", r"Fortinet FortiOS \1"),
    (r"arista eos (\d+)", r"Arista EOS \1"),
    (r"(?:f5 )?big-?ip (\d+)", r"F5 BIG-IP \1"),
    (r"(?:hpe? |aruba )?arubaos(?:-cx)? (\d+)", r"ArubaOS \1"),
    (r"sonicos(?: enhanced)? (\d+)", r"SonicWall SonicOS \1"),
    # Unix and Apple
    (r"\b(?:apple )?mac ?os(?: x)? (\d+)", r"Apple macOS \1"),
    (r"(?:oracle )?solaris (\d+)", r"Oracle Solaris \1"),
    (r"\baix (\d+)", r"IBM AIX \1"),
    (r"hp-ux (?:b\.)?(\d+)", r"HP-UX \1"),
    (r"freebsd (\d+)", r"FreeBSD \1"),
    (r"\b(?:apple )?(?:ios|ipados) (\d+)", r"Apple iOS \1"),
    (r"\bandroid (\d+)", r"Android \1"),
]]
_NAMES_ONLY: list[tuple[re.Pattern, str]] = [(re.compile(pattern, re.I), label) for pattern, label in [
    (r"red hat enterprise linux", "Red Hat Enterprise Linux"), (r"centos", "CentOS Linux"), (r"rocky linux", "Rocky Linux"),
    (r"alma ?linux", "AlmaLinux"), (r"oracle linux", "Oracle Linux"), (r"ubuntu", "Ubuntu"), (r"debian", "Debian"),
    (r"windows server", "Microsoft Windows Server"), (r"vmware esx", "VMware ESXi"),
    (r"cisco ios[ -]?xe", "Cisco IOS XE"), (r"cisco nx-?os", "Cisco NX-OS"), (r"\bcisco ios\b", "Cisco IOS"), (r"\bjunos\b", "Juniper Junos OS"),
    (r"\bpan-?os\b", "Palo Alto Networks PAN-OS"), (r"fortios", "Fortinet FortiOS"),
]]
_GENERIC = re.compile(r"^(.*?[A-Za-z][A-Za-z+/&. -]*?)[ ,-]+v?(\d+)(?:[.\d]*)\b")


def _tidy(text: str) -> str:
    return _SPACE.sub(" ", text).strip(" ,;:-")


@lru_cache(maxsize=4096)
def os_label(os_name: str | None) -> str:
    """The product and major release of what a scan or checklist reports ('' when nothing is reported)."""
    text = _tidy(str(os_name or "").splitlines()[0] if os_name else "")
    if not text:
        return UNKNOWN
    kernel = _KERNEL_ON.match(text)
    if kernel:  # Nessus: "Linux Kernel <version> on <distribution>"
        text = _tidy(kernel.group(1))
    for pattern, label in _RULES:
        found = pattern.search(text)
        if found:
            return _tidy(found.expand(label).replace(" r2", " R2").replace("xp", "XP").replace("vista", "Vista"))[:120]
    for pattern, label in _NAMES_ONLY:
        if pattern.search(text):
            return label
    # Anything else: the name up to its first version number, with the major release.
    plain = _tidy(_PARENS.sub("", text))
    generic = _GENERIC.match(plain)
    if generic:
        name = _tidy(re.sub(r"\b(release|version|build|update|software)\b", " ", generic.group(1), flags=re.I))
        if name:
            return f"{name} {generic.group(2)}"[:120]
    return plain[:120] or UNKNOWN


def display(label: str | None) -> str:
    return label or UNKNOWN_LABEL
