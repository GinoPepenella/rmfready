"""Defense in depth: the layers a control can be protected at.

A control is rarely met in one place. Account management (AC-2) is enforced by the directory and
again by each operating system's own settings; boundary protection (SC-7) by the firewall and again
by the host firewall. Each independent place is a *layer*. Evidence is sorted into layers so a
control's page, the control list and the defense-in-depth view can show where a control is
protected more than once, and where a single mechanism is all that stands behind it.

  host          STIG results of operating systems and hypervisors
  application   STIG results of applications, databases, web servers, browsers
  network       STIG results of network devices, and network capabilities (firewall, switch ACLs,
                NAC, remote access, intrusion detection, proxies)
  enterprise    enterprise services, as STIG results or as capabilities (directory, SIEM, endpoint
                protection, patch and scan services, DNS, shared storage, backup, time)
  facility      physical security and programs inherited from the facility or another authorization

Where a STIG result belongs is read from its benchmark's title (a benchmark can be given a layer by
hand on its page in the STIG library); where a capability belongs is read from the technology of
its component, then from its catalog category.
"""
from __future__ import annotations

import re
from functools import lru_cache

HOST, APPLICATION, NETWORK, ENTERPRISE, FACILITY = "host", "application", "network", "enterprise", "facility"

LAYERS: list[tuple[str, str, str]] = [
    (HOST, "Host", "Operating systems and hypervisors, from their STIG results"),
    (APPLICATION, "Application", "Applications, databases, web servers and browsers, from their STIG results"),
    (NETWORK, "Network", "Network devices' STIG results and network capabilities: firewalls, switch ACLs, NAC, remote access, intrusion detection"),
    (ENTERPRISE, "Enterprise services", "Directory, SIEM, endpoint protection, patch and scan services, DNS, shared storage, backup, time"),
    (FACILITY, "Facility and program", "Physical security and programs inherited from the facility or another authorization"),
]
LAYER_KEYS = [key for key, _label, _note in LAYERS]
LAYER_LABEL = {key: label for key, label, _note in LAYERS}
LAYER_NOTE = {key: note for key, _label, note in LAYERS}
LAYER_SHORT = {HOST: "Host", APPLICATION: "App", NETWORK: "Net", ENTERPRISE: "Ent", FACILITY: "Fac"}
# The layers a capability can sit at (STIG results alone speak for host and application).
CAPABILITY_LAYERS = [NETWORK, ENTERPRISE, FACILITY]

# Technology of a catalog component (controls/refdata.py "functions") -> layer.
FUNCTION_LAYER = {
    "firewall": NETWORK, "alg": NETWORK, "idps": NETWORK, "vpn": NETWORK, "nac": NETWORK, "aaa": NETWORK, "l2switch": NETWORK,
    "router": NETWORK, "wireless": NETWORK, "emailgw": NETWORK, "encryptor": NETWORK, "ndm": NETWORK, "netpolicy": NETWORK, "voip": NETWORK,
    "virtualization": ENTERPRISE, "appliance": ENTERPRISE, "uem": ENTERPRISE,
    "directory": ENTERPRISE, "gpo": ENTERPRISE, "pki": ENTERPRISE, "mfa": ENTERPRISE, "pam": ENTERPRISE, "logserver": ENTERPRISE,
    "dns": ENTERPRISE, "antimalware": ENTERPRISE, "edr": ENTERPRISE, "hostfw": ENTERPRISE, "appcontrol": ENTERPRISE,
    "vulnscan": ENTERPRISE, "patch": ENTERPRISE, "inventory": ENTERPRISE, "time": ENTERPRISE, "backup": ENTERPRISE,
    "pds": FACILITY, "physical": FACILITY, "media": FACILITY, "training": FACILITY, "personnel": FACILITY, "incident": FACILITY,
}
# Catalog category -> layer, for components without a technology (locally entered capabilities).
_CATEGORY_RULES = [
    (re.compile(r"facility|physical|program|inherit|personnel|training", re.I), FACILITY),
    (re.compile(r"router|switch|acl|firewall|boundary|network access|nac|proxy|gateway|remote access|vpn|encryption in transit|"
                r"intrusion|network monitoring|wireless|network", re.I), NETWORK),
]

_NETWORK = re.compile(
    r"\b(cisco|juniper|junos|arista|palo alto|fortinet|fortigate|f5\b|big-?ip|router|switch|firewall|network device|network infrastructure|"
    r"ndm|l2s|rtr|vpn|wlan|wireless|infoblox|brocade|aruba|nx-?os|ios[ -]x[er]|\basa\b|sonicwall|check point|riverbed|citrix adc|netscaler|"
    r"nsx|load balancer|\bavi\b|a10 networks|ivanti connect|pulse secure|tippingpoint|intrusion|idps|\bips\b|proxy|network access control|"
    r"forescout|identity services engine|\bise\b|gateway|sd-?wan|multifunction device|voice video|vvoip|enclave|trellix network)\b", re.I)
_HOST_FIREWALL = re.compile(r"windows (defender )?firewall|host[- ]based|firewalld|\bufw\b|iptables", re.I)
_ENTERPRISE = re.compile(
    r"\b(active directory|domain controller|domain name system|\bdns\b|\bbind\b|splunk|siem|arcsight|qradar|elastic|log insight|"
    r"operations for logs|mcafee|trellix|hbss|endpoint security|\bens\b|tanium|acas|nessus|sccm|mecm|configuration manager|wsus|"
    r"ansible|satellite|defender antivirus|microsoft defender|antivirus|symantec endpoint|crowdstrike|keycloak|identity manager|"
    r"identity management|\bidm\b|ldap|certificate|\bpki\b|backup|veeam|netbackup|commvault|\bntp\b|chrony|group policy|intune|"
    r"jamf|mobile device management|\bmdm\b|vulnerability|patch|bitlocker network|kerberos|cyberark|privileged access|duo|rsa securid|"
    r"okta|ping identity|certificate authority|netapp|ontap|storage)\b", re.I)
_HOST = re.compile(
    r"\b(red hat enterprise linux|rhel|centos|oracle linux|rocky linux|almalinux|alma linux|suse|sles|ubuntu|debian|amazon linux|"
    r"photon os|windows (10|11|7|8|xp|vista|server|2008|2012|2016|2019|2022|2025)|microsoft windows|mac ?os|os x|solaris|\baix\b|hp-ux|"
    r"general purpose operating system|gpos|esxi?(?! agent)|hypervisor|virtual machine(?! manager)|z/os|ipados|android|apple ios|chrome os|"
    r"tos\b|bottlerocket|core ?os|operating system)\b", re.I)


@lru_cache(maxsize=4096)
def benchmark_layer(title: str, stig_id: str = "", chosen: str = "") -> str:
    """The layer a benchmark's results speak for."""
    if chosen in LAYER_KEYS:
        return chosen
    text = f"{title or ''} {(stig_id or '').replace('_', ' ')}"
    if _HOST_FIREWALL.search(text):
        return HOST
    if _NETWORK.search(text):
        return NETWORK
    if _ENTERPRISE.search(text):
        return ENTERPRISE
    if _HOST.search(text):
        return HOST
    return APPLICATION


def capability_layer(function: str = "", category: str = "") -> str:
    """The layer a capability component protects at."""
    found = FUNCTION_LAYER.get(function or "")
    if found:
        return found
    for pattern, layer in _CATEGORY_RULES:
        if pattern.search(category or ""):
            return layer
    return ENTERPRISE
