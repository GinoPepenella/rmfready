"""Every system of an ATO as one row: what each source on file says of it, put together once.

Four things speak about a machine, and none of them knows of the others:

    a host scan         (collect/)   the machine itself: disk encryption, the firmware password, the ePO agent, antivirus
                                     signatures, time, log forwarding, the software installed on it
    Trellix ePO         (epo/)       whether it is managed, when its agent last reported, the Trellix products on it, the
                                     age of their content, what an encryption product reports
    STIG checklists     (stigs/)     open CAT I findings
    vulnerability scans (vulns/)     open critical and high findings, and for a network device its operating system

`views(system)` joins them per asset, and `checks(view)` turns the join into the answers System validation, System
verification, the readiness checklist and the picture of the enclave all show, so that the four can never disagree:

    agent      is the ePO agent installed, and is it reaching ePO
    dar        is the drive encrypted (LUKS, BitLocker, or what ePO's encryption product reports)
    antivirus  are the signatures within thirty days
    bios       is the firmware protected by a password (and Secure Boot on)
    time       is the clock synchronised
    logging    is a Splunk forwarder (or log forwarding) in place
    software   Nessus, Trellix, Splunk: installed, at which version, and is that what the board approved
    device     a network device's software and firmware, held against the board's

Each answer is a `Check`: a state (good, bad, warn, unknown, na), a few words, the detail, and where it came from.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from django.core.cache import cache
from django.db.models import Count, Q
from django.utils import timezone

from collect import security
from collect.models import HostFacts, HostSoftware
from core.models import Asset, DataVersion
from core.util import CACHE_SECONDS

from . import netdev, versions
from .models import Baseline, DeviceInfo

GOOD, BAD, WARN, UNKNOWN, NA = security.GOOD, security.BAD, security.WARN, security.UNKNOWN, security.NA
TONE = security.TONE
SIGNATURE_DAYS = security.SIGNATURE_DAYS
# The columns of System health, in order, and what each is called.
COLUMNS = ("agent", "dar", "antivirus", "bios", "time", "logging")
LABEL = {"agent": "ePO agent", "dar": "Data at rest", "antivirus": "AV signatures", "bios": "BIOS / UEFI", "time": "Time", "logging": "Log forwarding",
         "cat1": "CAT I", "critical": "Critical"}
# The security software System verification asks about (the keys of the software baselines, readiness/catalog.py).
SECURITY_SOFTWARE = (("nessus-agent", "Nessus Agent"), ("trellix-agent", "Trellix Agent"), ("trellix-ens", "Trellix ENS"), ("splunk-forwarder", "Splunk forwarder"))
SERVER_SOFTWARE = (("nessus-scanner", "Nessus"), ("security-center", "Security Center"), ("splunk-enterprise", "Splunk Enterprise"), ("trellix-epo", "ePO server"),
                   ("trellix-dlp", "Trellix DLP"))
# Words in a host's name or operating system that say what it is in the enclave, for the picture and the filters.
ROLE_WORDS = [
    ("firewall", r"firewall|\bfw\b|\bfw[-_]|[-_]fw\d*\b|\basa\b|palo ?alto|pan-os|forti|\bsrx|firepower|checkpoint|sonicwall"),
    ("router", r"router|\brtr\b|[-_]rtr\d*\b|\bisr\d|\basr\d|\bgw\d*\b|[-_]gw\d*\b"),
    ("switch", r"switch|\bsw\b|\bsw[-_]|[-_]sw\d*\b|catalyst|nexus|nx-os|\bicx|fastiron|ios[- ]xe|\bcisco ios\b"),
    ("dc", r"domain controller|\bdc\d*\b|[-_]dc\d*\b|\bad\d*\b[-_]|active directory"),
    ("epo", r"\bepo\d*\b|[-_]epo\d*\b|epolicy|trellix"),
    ("siem", r"splunk|\bsiem\d*\b|qmulos|\bidx\d*\b|indexer|syslog"),
    ("scanner", r"nessus|\bacas\d*\b|security ?center|tenable|scanner"),
    ("storage", r"\bnas\d*\b|\bsan\d*\b|netapp|ontap|backup|veeam"),
    ("hypervisor", r"esxi?|vcenter|hyper-v|hypervisor|proxmox"),
]
# What a checklist's target comment calls the machine ("Function: ..."), and what the STIGs it is checked against are of.
# Both say more than a name does, and are asked first (role_of).
FUNCTION_WORDS = [
    ("vmanager", r"vcenter|virtuali[sz]ation manager|nsx manager|scvmm"),
    ("nac", r"network access control|\bnac\b|\bise\b|clearpass|forescout|tacacs"),
    ("firewall", r"firewall"), ("router", r"router"), ("switch", r"switch"),
    ("dc", r"domain controller"), ("epo", r"\bepo\b|epolicy"), ("siem", r"splunk|\bsiem\b|log server|syslog"),
    ("scanner", r"nessus|\bacas\b|security center|vulnerability scan"),
    ("storage", r"filer|netapp|ontap|storage|backup|\bnas\b|\bsan\b"),
    ("hypervisor", r"hypervisor|\besxi\b"),
]
STIG_WORDS = [
    ("vmanager", r"vcenter|nsx[^,]*manager"), ("hypervisor", r"\besxi\b|hyper-v"),
    ("firewall", r"\bsrx\b|palo alto|cisco asa|fortigate|firepower|sonicwall|checkpoint|firewall"),
    ("nac", r"cisco ise|clearpass|forescout|network access control"),
    ("switch", r"switch|\bl2s\b"), ("router", r"router"),
    ("dc", r"active directory (domain|forest)"), ("storage", r"netapp|ontap|nimble|alletra|storage"), ("siem", r"splunk"),
]
ROLE_LABEL = {"firewall": "Firewall", "router": "Router", "switch": "Switch", "dc": "Domain controller", "epo": "ePO server", "siem": "Splunk / SIEM",
              "scanner": "Vulnerability scanner", "storage": "Storage / backup", "hypervisor": "Hypervisor", "vmanager": "Virtualization manager",
              "nac": "Network access control", "server": "Server", "workstation": "Workstation",
              "network": "Network device", "other": "Other", "unknown": "Unclassified"}
# Roles other boundaries lean on: an asset in one of them is a shared resource of the ATOs under its own.
SHARED_ROLES = frozenset({"dc", "epo", "siem", "scanner"})
# Operating systems a host scan logs in to and an ePO agent runs on; and what marks a machine as an appliance instead.
GENERAL_PURPOSE = ("windows", "red hat", "rhel", "rocky", "centos", "alma", "oracle linux", "ubuntu", "debian", "suse", "macos", "mac os")
APPLIANCE_WORDS = ("esxi", "vcenter", "photon", "ontap", "netapp", "data domain", "idrac", "ilo ", "appliance", "nutanix", "truenas", "synology", "printer", "kvm switch")


@dataclass
class Check:
    key: str
    state: str
    value: str
    detail: str = ""
    source: str = ""
    rule: int | None = None         # the STIG rule the answer was taken from, where a checklist gave it (readiness/stigfacts.py)

    @property
    def tone(self) -> str:
        return TONE[self.state]

    @property
    def label(self) -> str:
        return LABEL.get(self.key, self.key)


@dataclass
class Software:
    key: str
    label: str
    version: str = ""
    source: str = ""                # "host scan", "ePO"
    approved: str = ""              # what the board approved ('' when it entered nothing)
    ok: bool | None = None          # the version is an approved one (None: nothing to hold it against)

    @property
    def installed(self) -> bool:
        return bool(self.version) or bool(self.source)

    @property
    def state(self) -> str:
        if not self.installed:
            return WARN
        return GOOD if self.ok else BAD if self.ok is False else UNKNOWN

    @property
    def tone(self) -> str:
        return TONE[self.state]


@dataclass
class HostView:
    asset: Asset
    facts: HostFacts | None = None
    answers: dict = field(default_factory=dict)           # collect.security answers by key
    endpoint: object = None                               # epo.models.Endpoint
    software: dict = field(default_factory=dict)          # baseline key -> Software
    scanned_software: bool = False                        # a host scan listed its software
    device: DeviceInfo | None = None
    subnet: object = None                                 # validation.models.Subnet
    cat1: int = 0
    critical: int = 0
    high: int = 0
    role: str = ""
    place: object = None                                  # validation.placement.Placement: what its checklists say of where it sits
    stigs: tuple = ()                                     # the titles of the STIGs it is checked against
    checks: dict = field(default_factory=dict)            # key -> Check
    said: dict = field(default_factory=dict)              # what its STIG checklists say of how it is protected: topic -> stigfacts.Said
    seen: object = None                                   # validation.correlate.Presence: when anything last saw it, and what
    addresses: tuple = ()                                 # every address the sources give it, the one it holds now first
    macs: tuple = ()
    _inherited: str = ""
    _now: object = None

    @property
    def last_seen(self):
        return self.seen.last if self.seen is not None else None

    @property
    def seen_by(self) -> str:
        return self.seen.by if self.seen is not None else ""

    @property
    def seen_days(self) -> int | None:
        return self.seen.days(self._now) if self.seen is not None else None

    @property
    def stale(self) -> bool:
        """Nothing on file has seen it for three months: a scan, an agent, a switch's tables, a checklist. It may be gone."""
        return self.seen is not None and self.seen.stale(self._now)

    @property
    def name(self) -> str:
        return self.asset.hostname

    @property
    def is_network(self) -> bool:
        return self.asset.kind == Asset.Kind.NETWORK or self.role in ("switch", "router", "firewall")

    @property
    def software_standing(self) -> dict:
        """The security software found on it, in one line: how many are at an approved version, which are not, and
        every one of them with its version for whoever asks."""
        found = [item for item in self.software.values() if item.installed]
        short = dict(SECURITY_SOFTWARE)
        return {"found": len(found), "approved": sum(1 for item in found if item.ok),
                "bad": [{"item": item, "label": short.get(item.key, item.label).replace(" Agent", "").replace(" forwarder", "")} for item in found if item.ok is False],
                "open": sum(1 for item in found if item.ok is None),
                "all": "; ".join(f"{item.label} {item.version}".strip() + (" (approved)" if item.ok else f" (not approved: {item.approved})" if item.ok is False else " (no approved version entered)")
                                 + (f", from the {item.source}" if item.source else "") for item in found)}

    @property
    def gives_output(self) -> bool:
        """A switch, a router or a firewall: a device whose own output (a show tech-support, a configuration) says how
        the network is put together. An appliance that is kept with the network devices (an ISE node) is not asked for one."""
        return self.role in ("switch", "router", "firewall", "network")

    @property
    def is_appliance(self) -> bool:
        """A machine that is no network device and takes no agent either: a hypervisor, a filer, a vendor's appliance.
        What is asked of a computer (the ePO agent, disk encryption, antivirus) is not asked of it, unless something on
        file shows that it does run them."""
        if self.is_network or self.facts is not None or self.endpoint is not None:
            return False
        text = f"{self.asset.os_name} {self.asset.os_label}".lower()
        if any(word in text for word in GENERAL_PURPOSE):
            return False
        return self.role in ("hypervisor", "storage", "vmanager", "nac") or any(word in text for word in APPLIANCE_WORDS)

    @property
    def inherited(self) -> str:
        """The ATO above this one that the machine's readings were taken from ('' when they are this ATO's own)."""
        return self._inherited

    @property
    def blockers(self) -> list[str]:
        """What stands between this system and being ready to deploy, in a few words each."""
        found = []
        if self.cat1:
            found.append(f"{self.cat1} open CAT I")
        if self.critical:
            found.append(f"{self.critical} critical")
        for key in ("agent", "dar", "antivirus"):
            check = self.checks.get(key)
            if check is not None and check.state == BAD:
                found.append(f"{check.label}: {check.value}")
        for item in self.software.values():
            if item.ok is False:
                found.append(f"{item.label} {item.version} is not the approved version")
        device = self.checks.get("device")
        if device is not None and device.state == BAD:
            found.append(device.value)
        return found

    @property
    def unknowns(self) -> list[str]:
        """What decides its standing and has not been read: for a computer the agent, the drive and the signatures; for a
        network device its software (a version that is not on file, or one the board's list has nothing to hold against)."""
        if self.stale:
            return [f"nothing has seen it in {self.seen_days} days"]
        return [("Software / firmware" if key == "device" else check.label) for key, check in self.checks.items()
                if key in ("agent", "dar", "antivirus", "device") and check.state == UNKNOWN]

    @property
    def verdict(self) -> str:
        """ready | blocked | unverified"""
        if self.stale:
            # Nothing has seen it for months: gone, or out of reach of every source. What is on file of it is that old,
            # and says neither that it is ready nor what blocks it now.
            return "unverified"
        if self.blockers:
            return "blocked"
        if self.is_appliance:
            # nothing is read from it directly: it is as ready as its checklist and its scan say, if it has them
            return "ready" if self.asset.last_checklist_at or self.asset.last_scan_at else "unverified"
        return "unverified" if self.unknowns or (not self.is_network and self.facts is None and self.endpoint is None) else "ready"


def role_of(asset: Asset, device: DeviceInfo | None = None, place=None, stigs=()) -> str:
    """What an asset is in the enclave. In the order of how much each knows: what was said of it under System
    verification; what its checklists' comment calls it; what the STIGs it is checked against are of; and last what its
    name and operating system suggest."""
    if device is not None and device.role:
        return device.role
    function = (getattr(place, "function", "") or "").lower()
    if function:
        for role, pattern in FUNCTION_WORDS:
            if re.search(pattern, function):
                return role
    titles = [title.lower() for title in stigs if "windows defender firewall" not in title.lower()]
    if titles:
        for role, pattern in STIG_WORDS:
            if any(re.search(pattern, title) for title in titles):
                return role
    text = f"{asset.hostname} {asset.fqdn} {asset.os_name}".lower()
    for role, pattern in ROLE_WORDS:
        if re.search(pattern, text):
            if role in ("switch", "router", "firewall") and asset.kind not in (Asset.Kind.NETWORK, Asset.Kind.UNKNOWN, Asset.Kind.OTHER):
                continue                                   # a Windows server called "sw-build-01" is no switch
            return role
    return {Asset.Kind.NETWORK: "network", Asset.Kind.SERVER: "server", Asset.Kind.WORKSTATION: "workstation", Asset.Kind.OTHER: "other"}.get(asset.kind, "unknown")


def roles(system) -> dict[int, str]:
    """What each asset of an ATO is in the enclave: {asset id: role}. The same answer `views` gives, worked out without
    anything else of a view, for what needs only that (validation/correlate.py, which `views` itself then reads)."""
    from stigs.models import Checklist
    from validation import placement

    key = f"readiness:roles:{system.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is not None:
        return found
    titles: dict[int, set[str]] = {}
    for asset_id, title in Checklist.objects.filter(system=system).values_list("asset_id", "benchmark__title").order_by():
        titles.setdefault(asset_id, set()).add(title)
    devices = {row.asset_id: row for row in DeviceInfo.objects.filter(asset__system=system)}
    found = {asset.pk: role_of(asset, devices.get(asset.pk), placement.read(asset.target_comment), tuple(sorted(titles.get(asset.pk, ()))))
             for asset in Asset.objects.filter(system=system)}
    cache.set(key, found, CACHE_SECONDS)
    return found


def _software_baselines() -> list[Baseline]:
    return list(Baseline.objects.filter(category=Baseline.Category.SOFTWARE))


def _match_software(names_versions, baselines: list[Baseline], source: str, into: dict) -> None:
    """Find each baseline's product among (name, version) pairs; the first source to name a product is kept."""
    compiled = [(baseline, re.compile(baseline.pattern, re.I)) for baseline in baselines if baseline.pattern]
    for name, version in names_versions:
        if not name:
            continue
        for baseline, pattern in compiled:
            if baseline.key in into and into[baseline.key].version:
                continue
            if pattern.search(str(name)):
                found = str(version or "").strip()
                into[baseline.key] = Software(key=baseline.key, label=baseline.label, version=found, source=source, approved=baseline.approved,
                                              ok=versions.satisfies(found, baseline.approved))


def _subnet_of(address: str, subnets: list) -> object:
    if not address:
        return None
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return None
    best = None
    for subnet in subnets:
        network = subnet.network
        if network is not None and ip in network and (best is None or network.prefixlen > best.network.prefixlen):
            best = subnet
    return best


def _above(system, assets: list[Asset]) -> dict[int, dict]:
    """For each asset that an ATO above this one lists too (same name, and the same address where both give one): what
    was read of that machine there. {asset id: {facts, endpoint, device, software, acronym}}"""
    from epo.models import Endpoint

    chain, seen, current = [], {system.pk}, system.parent_ato
    while current is not None and current.pk not in seen:
        chain.append(current)
        seen.add(current.pk)
        current = current.parent_ato
    if not chain or not assets:
        return {}
    mine = {asset.hostname: asset for asset in assets}
    out: dict[int, dict] = {}
    for ancestor in chain:                                    # nearest first: the nearest ATO that has a reading wins
        twins = {twin.hostname: twin for twin in Asset.objects.filter(system=ancestor, hostname__in=list(mine))}
        twins = {name: twin for name, twin in twins.items()
                 if not (twin.ip_address and mine[name].ip_address) or twin.ip_address == mine[name].ip_address}
        if not twins:
            continue
        ids = [twin.pk for twin in twins.values()]
        facts = {row.asset_id: row for row in HostFacts.objects.filter(system=ancestor, asset_id__in=ids)}
        software = {row.key: row for row in HostSoftware.objects.filter(system=ancestor, key__in=[f.key for f in facts.values()])}
        endpoints = {}
        for endpoint in Endpoint.objects.filter(asset_id__in=ids, gone=False).select_related("server").order_by("last_update"):
            endpoints[endpoint.asset_id] = endpoint
        devices = {row.asset_id: row for row in DeviceInfo.objects.filter(asset_id__in=ids)}
        for name, twin in twins.items():
            entry = out.setdefault(mine[name].pk, {"facts": None, "endpoint": None, "device": None, "software": None, "acronym": ancestor.acronym})
            found = facts.get(twin.pk)
            for key, value in (("facts", found), ("endpoint", endpoints.get(twin.pk)), ("device", devices.get(twin.pk)),
                               ("software", software.get(found.key) if found is not None else None)):
                if entry[key] is None and value is not None:
                    entry[key] = value
    return out


def epo_configured() -> bool:
    from epo.models import Server

    return Server.objects.filter(enabled=True).exclude(synced_at=None).exists()


def views(system, *, now=None) -> list[HostView]:
    """Every system of an ATO that is in its inventory, with what every source says of it (cached until any data
    changes). A system a deployment is still bringing in is not among them: it is asked about by `of`."""
    key = f"readiness:hosts:{system.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        found = build(system, now=now)
        cache.set(key, found, CACHE_SECONDS)
    return found


def of(system, asset_ids) -> dict[int, HostView]:
    """The same view of the systems named, whatever their lifecycle: {asset id: HostView}. This is how a deployment reads
    what was read off a machine that is not in the inventory yet (deployment/evaluate.py)."""
    wanted = sorted({int(pk) for pk in asset_ids})
    if not wanted:
        return {}
    key = f"readiness:hosts-of:{system.pk}:{hash(tuple(wanted))}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        found = {view.asset.pk: view for view in build(system, assets=list(Asset.objects.filter(system=system, pk__in=wanted).order_by("hostname")))}
        cache.set(key, found, CACHE_SECONDS)
    return found


def build(system, *, now=None, assets=None) -> list[HostView]:
    from epo.models import Endpoint
    from stigs.models import Checklist, Finding
    from validation import placement
    from validation.models import Subnet
    from vulns.models import VulnFinding

    now = now or timezone.now()
    assets = list(Asset.operational.filter(system=system).order_by("hostname")) if assets is None else list(assets)
    titles: dict[int, set[str]] = {}
    for asset_id, title in Checklist.objects.filter(system=system).values_list("asset_id", "benchmark__title").order_by():
        titles.setdefault(asset_id, set()).add(title)
    facts = {row.asset_id: row for row in HostFacts.objects.filter(system=system).exclude(asset=None)}
    software_rows = {row.key: row for row in HostSoftware.objects.filter(system=system)}
    endpoints: dict[int, object] = {}
    for endpoint in Endpoint.objects.filter(system=system, gone=False).select_related("server").order_by("last_update"):
        endpoints[endpoint.asset_id] = endpoint          # where two servers hold it, the one it reported to last
    devices = {row.asset_id: row for row in DeviceInfo.objects.filter(asset__system=system)}
    subnets = list(Subnet.objects.filter(system=system))
    cat1 = dict(Finding.objects.filter(system=system, status=Finding.Status.OPEN, severity=1, counted=True, accepted=False)
                .values_list("asset_id").annotate(n=Count("id")).order_by())
    vulns = {row["asset_id"]: row for row in VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted=False, severity__gte=3)
             .values("asset_id").annotate(critical=Count("id", filter=Q(severity=4)), high=Count("id", filter=Q(severity=3))).order_by()}
    baselines = _software_baselines()
    firmware = list(Baseline.objects.filter(category=Baseline.Category.FIRMWARE))
    has_epo = epo_configured()
    # A machine that an ATO above this one also lists (the domain's directory, its ePO server, its core switch: every
    # enclave's package names them) is read once, in the ATO that owns it. What was read of it there is this asset's too.
    above = _above(system, assets)
    from . import stigfacts

    told = stigfacts.said(system)
    try:
        from validation import correlate

        known = correlate.for_system(system)
    except Exception:  # noqa: BLE001 - the pages of an ATO are shown without it rather than not at all
        import logging

        logging.getLogger("rmfready.readiness").exception("what the sources say together could not be worked out for %s", system)
        known = None
    from epo.firewall import Readers

    firewalls = Readers(now)             # the host firewall is read where each machine's own program says it is (epo/firewall.py)
    out = []
    for asset in assets:
        view = HostView(asset=asset, facts=facts.get(asset.pk), endpoint=endpoints.get(asset.pk), device=devices.get(asset.pk),
                        cat1=cat1.get(asset.pk, 0), critical=(vulns.get(asset.pk) or {}).get("critical", 0), high=(vulns.get(asset.pk) or {}).get("high", 0), _now=now)
        view.said = told.get(asset.pk, {})
        if known is not None:
            view.seen = known.presence.get(asset.pk)
            view.addresses = tuple(known.addresses.get(asset.pk, ()))
            view.macs = tuple(known.macs.get(asset.pk, ()))
        theirs = above.get(asset.pk)
        if theirs is not None:
            for name in ("facts", "endpoint", "device"):
                if getattr(view, name) is None and theirs[name] is not None:
                    setattr(view, name, theirs[name])
                    view._inherited = theirs["acronym"]
        view.place = placement.read(asset.target_comment)
        view.stigs = tuple(sorted(titles.get(asset.pk, ())))
        view.role = role_of(asset, view.device, view.place, view.stigs)
        # the address it holds now, by what saw it last, before the one that happens to be on its record
        current = next((address for address in view.addresses if known is not None and known.holder.get(address) == asset.pk), "")
        view.subnet = _subnet_of(current or asset.ip_address or (view.facts.address if view.facts else ""), subnets) or \
            _subnet_of(asset.ip_address or (view.facts.address if view.facts else ""), subnets)
        if view.facts is not None:
            view.answers = {answer.key: answer for answer in security.answers(view.facts, firewalls)}
            listed = (theirs["software"] if theirs is not None and view._inherited and view.facts is theirs["facts"] else None) or software_rows.get(view.facts.key)
            if listed is not None:
                view.scanned_software = True
                _match_software(((row[0], row[1] if len(row) > 1 else "") for row in listed.rows if row), baselines, "host scan", view.software)
        if "firewall" not in view.answers:
            # no scan has read its firewall: where the program's host firewall is Trellix's, ePO still says whether it is on it
            listed = firewalls.of(asset.system_id).unscanned(asset)
            if listed is not None:
                view.answers["firewall"] = listed
        if view.endpoint is not None:
            _match_software(view.endpoint.products.items(), baselines, "ePO", view.software)
            if view.endpoint.agent_version and "trellix-agent" not in view.software:
                agent = next((b for b in baselines if b.key == "trellix-agent"), None)
                if agent is not None:
                    view.software["trellix-agent"] = Software(key=agent.key, label=agent.label, version=view.endpoint.agent_version, source="ePO",
                                                              approved=agent.approved, ok=versions.satisfies(view.endpoint.agent_version, agent.approved))
        view.checks = checks(view, now=now, has_epo=has_epo, firmware=firmware)
        out.append(view)
    return out


# --------------------------------------------------------------------------- #
# The answers
# --------------------------------------------------------------------------- #
APPLIANCE = ("Not asked of an appliance (a hypervisor, a filer, a vendor's own system): it takes no agent and is not logged in to. Its hardening is in its STIG "
             "checklist. If it does run an agent, a host scan or ePO's record of it brings it back in.")


def _from_answer(key: str, answer, source: str = "host scan") -> Check:
    return Check(key, answer.state, answer.brief, f"{answer.value}{'. ' + answer.detail if answer.detail else ''}", source)


def _days(count: int) -> str:
    return f"{count} day{'s' if count != 1 else ''}"


# What a checklist's result is called in a cell, by what was asked: (as it should be, not).
CHECKLIST_WORDS = {"dar": ("Encrypted (checklist)", "Not encrypted (checklist)"), "time": ("Configured (checklist)", "Not configured (checklist)"),
                   "logging": ("Forwarding (checklist)", "Not forwarding (checklist)")}


def _from_checklist(key: str, said) -> Check:
    """An answer taken from the machine's own STIG checklist: the result of the rule that asks for it. It is the third
    source, after the machine itself (a host scan) and ePO, and it says so."""
    good, bad = CHECKLIST_WORDS[key]
    where = f"{said.reference} of its {said.stig} checklist"
    when = f" (evaluated {said.when:%-d %b %Y})" if said.when else ""
    rule = f" The rule: “{said.title[:200].rstrip('. ')}”."
    if said.status == "NF":
        return Check(key, GOOD, good, f"{where} is Not a Finding{when}.{rule} The machine itself has not been read: a host scan confirms it.", "STIG checklist", said.rule_pk)
    if said.status == "O":
        return Check(key, BAD, bad, f"{where} is Open{when}.{rule}" + (f" As the checklist notes: {said.comment}" if said.comment else ""), "STIG checklist", said.rule_pk)
    if said.status == "NA":
        return Check(key, WARN, "N/A per checklist", f"{where} is marked Not Applicable{when}." + (f" As the checklist notes: {said.comment}" if said.comment else
                                                                                               " The checklist gives no reason.") + rule,
                     "STIG checklist", said.rule_pk)
    return Check(key, UNKNOWN, "Not reviewed", f"{where} has not been reviewed, and the machine itself has not been read: a host scan reads it.{rule}", "STIG checklist", said.rule_pk)


def agent_check(view: HostView, now, has_epo: bool) -> Check:
    """Is the ePO agent installed, and is it reaching ePO: ePO's own record first, the host's second."""
    if view.is_network:
        return Check("agent", NA, "–", "A network device runs no ePO agent.")
    if view.is_appliance:
        return Check("agent", NA, "–", APPLIANCE)
    endpoint, host = view.endpoint, view.answers.get("agent")
    if endpoint is not None:
        age = endpoint.age_days(now)
        version = f", agent {endpoint.agent_version}" if endpoint.agent_version else ""
        if endpoint.managed is False or not endpoint.agent_version:
            return Check("agent", BAD, "In ePO, not managed", f"{endpoint.server.name} lists {endpoint.name} and holds no agent for it: it is detected, not managed.", "ePO")
        if age is None:
            return Check("agent", WARN, "Managed, no contact time", f"{endpoint.server.name} manages it{version} and holds no time of its last communication.", "ePO")
        when = f"{endpoint.last_update:%-d %b %Y}"
        if not endpoint.communicating(now):
            return Check("agent", BAD, f"No contact, {_days(age)}", f"Its agent last reached {endpoint.server.name} on {when} ({_days(age)} ago){version}: "
                                                                     f"past {endpoint.server.stale_days} days it is not being managed.", "ePO")
        return Check("agent", GOOD, "Communicating", f"Its agent last reached {endpoint.server.name} on {when} ({'today' if age == 0 else _days(age) + ' ago'}){version}.", "ePO")
    if has_epo:
        if host is not None and host.state in (GOOD, WARN) and "not installed" not in host.value.lower():
            return Check("agent", WARN, "Installed, not in ePO", f"The host scan found the agent ({host.value}); ePO holds no system of this name. {host.detail}".strip(), "host scan")
        return Check("agent", BAD, "Not in ePO", "ePO holds no system of this name" + (", and the host scan found no agent on it." if host is not None else "; it has not been scanned either."), "ePO")
    if host is not None:
        return _from_answer("agent", host)
    return Check("agent", UNKNOWN, "Not read", "No ePO server is connected and the host has not been scanned.")


def dar_check(view: HostView) -> Check:
    """Is the drive encrypted: what the host itself said (LUKS, BitLocker), else what ePO's encryption product reports."""
    if view.is_network or view.is_appliance:
        return Check("dar", NA, "–", "Not asked of a network device." if view.is_network else APPLIANCE)
    host, endpoint = view.answers.get("disk"), view.endpoint
    told = endpoint.encryption if endpoint is not None else ""
    if host is not None and host.state != UNKNOWN:
        check = _from_answer("dar", host)
        if told and ((told == "encrypted") != (host.state == GOOD)):
            check.detail += f" ePO disagrees: {endpoint.encryption_detail or told}."
            check.state = WARN if check.state == GOOD else check.state
        return check
    if told:
        state = {"encrypted": GOOD, "not encrypted": BAD, "partial": WARN}.get(told, UNKNOWN)
        return Check("dar", state, {"encrypted": "Encrypted", "not encrypted": "Not encrypted", "partial": "Partly"}.get(told, "Not reported"),
                     endpoint.encryption_detail or f"ePO reports the drive as {told}.", "ePO")
    said = view.said.get("dar")
    if said is not None:
        return _from_checklist("dar", said)
    if host is not None:
        return _from_answer("dar", host)
    return Check("dar", UNKNOWN, "Not read", "The host has not been scanned, ePO holds no encryption product's report of it, and no STIG checklist of it has the rule that "
                                             "asks for it (BitLocker on Windows, encrypted partitions on Linux).")


def antivirus_check(view: HostView, now) -> Check:
    if view.is_network or view.is_appliance:
        return Check("antivirus", NA, "–", "Not asked of a network device." if view.is_network else APPLIANCE)
    host, endpoint = view.answers.get("antivirus"), view.endpoint
    if endpoint is not None and endpoint.dat_date is not None:
        age = max(0, (now - endpoint.dat_date).days)
        words = f"Content {endpoint.dat_version or ''} of {endpoint.dat_date:%-d %b %Y} ({_days(age)} old), as {endpoint.server.name} holds it.".replace("  ", " ")
        epo = Check("antivirus", GOOD if age <= SIGNATURE_DAYS else BAD, f"{_days(age)} old", words, "ePO")
        # the newer of the two readings is the one to go by
        if host is None or host.state == UNKNOWN or (view.facts is not None and (view.facts.security_at or view.facts.collected_at) < endpoint.seen_at):
            return epo
    if host is not None:
        return _from_answer("antivirus", host)
    return Check("antivirus", UNKNOWN, "Not read", "The host has not been scanned, and ePO holds no content date for it.")


def bios_check(view: HostView) -> Check:
    if view.is_network or view.is_appliance:
        return Check("bios", NA, "–", "Not asked of a network device." if view.is_network else APPLIANCE)
    host, facts = view.answers.get("firmware"), view.facts
    if host is None:
        return Check("bios", UNKNOWN, "Not read", "The host has not been scanned.")
    check = _from_answer("bios", host)
    if facts is not None and facts.secure_boot != HostFacts.SecureBoot.UNKNOWN:
        boot = facts.get_secure_boot_display()
        check.detail += f" Secure Boot: {boot}."
        if facts.secure_boot == HostFacts.SecureBoot.OFF and check.state == GOOD:
            check.state, check.value = WARN, "Password set, Secure Boot off"
    return check


def device_check(view: HostView, firmware: list[Baseline]) -> Check | None:
    """A network device's software and firmware against what the board approved for its family."""
    if not view.is_network:
        return None
    device = view.device
    if device is None or not (device.software_version or device.firmware_version):
        return Check("device", UNKNOWN, "Version not on file", "Paste its “show version” under System verification, or type the versions in.")
    words = " ".join(part for part in (device.software, device.software_version) if part) + (f", firmware {device.firmware_version}" if device.firmware_version else "")
    text = f"{device.family} {device.model}"
    baseline = next((b for b in firmware if b.pattern and re.search(b.pattern, text, re.I)), None)
    if baseline is None or not baseline.approved:
        return Check("device", UNKNOWN, words, ("No baseline is on file for this family of device." if baseline is None
                                               else f"The board's approved version for {baseline.label} has not been entered.") + " System verification holds the list.",
                     device.get_source_display())
    ok = versions.satisfies(device.software_version, baseline.approved)
    if ok:
        return Check("device", GOOD, words, f"{baseline.label}: approved {baseline.approved}.", device.get_source_display())
    return Check("device", BAD if ok is False else UNKNOWN, f"{words}: not {baseline.approved}" if ok is False else words,
                 f"{baseline.label}: the board approved {baseline.approved}.", device.get_source_display())


def checks(view: HostView, *, now=None, has_epo: bool | None = None, firmware: list[Baseline] | None = None) -> dict:
    now = now or timezone.now()
    has_epo = epo_configured() if has_epo is None else has_epo
    found = {"agent": agent_check(view, now, has_epo), "dar": dar_check(view), "antivirus": antivirus_check(view, now), "bios": bios_check(view)}
    for key in ("time", "logging"):
        answer = view.answers.get(key)
        said = view.said.get(key)
        found[key] = (Check(key, NA, "–", "Not asked of a network device." if view.is_network else APPLIANCE) if view.is_network or view.is_appliance else
                      _from_answer(key, answer) if answer is not None and (answer.state != UNKNOWN or said is None) else
                      _from_checklist(key, said) if said is not None else Check(key, UNKNOWN, "Not read", "The host has not been scanned, and no STIG checklist of it speaks of it."))
    device = device_check(view, firmware if firmware is not None else list(Baseline.objects.filter(category=Baseline.Category.FIRMWARE)))
    if device is not None:
        found["device"] = device
    return found


def summary(rows: list[HostView]) -> dict:
    """The counts over a set of systems: the verdicts, and good / bad / not known for every column."""
    out = {"total": len(rows), "ready": 0, "blocked": 0, "unverified": 0, "cat1": 0, "critical": 0, "high": 0, "columns": {}, "software_bad": 0, "device_bad": 0,
           "with_cat1": 0, "with_critical": 0, "stale": sum(1 for view in rows if view.stale)}
    for key in COLUMNS:
        out["columns"][key] = {"good": 0, "bad": 0, "warn": 0, "unknown": 0, "na": 0, "label": LABEL[key]}
    for view in rows:
        out[view.verdict] += 1
        out["cat1"] += view.cat1
        out["critical"] += view.critical
        out["high"] += view.high
        out["with_cat1"] += bool(view.cat1)
        out["with_critical"] += bool(view.critical)
        if view.stale:
            continue                                      # counted as not seen, and in no column: what was read of it is months old
        out["software_bad"] += any(item.ok is False for item in view.software.values())
        out["device_bad"] += bool(view.checks.get("device") is not None and view.checks["device"].state == BAD)
        for key in COLUMNS:
            check = view.checks.get(key)
            if check is not None:
                out["columns"][key][check.state] += 1
    for column in out["columns"].values():
        asked = column["good"] + column["bad"] + column["warn"] + column["unknown"]
        column["asked"] = asked
        column["share"] = round(100 * column["good"] / asked) if asked else None
    return out


def learn_devices(system) -> int:
    """Fill in what the scans on file say of the network devices that nobody has described yet (their operating-system
    line names the software and its version). What a person typed or pasted is never replaced. Returns how many."""
    made = 0
    for asset in Asset.objects.filter(system=system):
        device = DeviceInfo.objects.filter(asset=asset).first()
        if device is not None and device.source != DeviceInfo.Source.SCAN:
            continue
        told = netdev.from_scan_os(asset.os_name)
        if not told.recognised:
            continue
        if device is None:
            device = DeviceInfo(asset=asset, source=DeviceInfo.Source.SCAN)
        if (device.vendor, device.software, device.software_version) == (told.vendor, told.software, told.software_version):
            continue
        device.vendor, device.software, device.software_version, device.role = told.vendor, told.software, told.software_version, told.role or device.role
        device.updated_at = timezone.now()
        device.save()
        made += 1
    return made
