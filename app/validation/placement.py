"""Where a machine sits, as its STIG checklists say it.

A checklist's asset block has more than the host's name and address. STIG Viewer and Evaluate-STIG write a role, a
technology area and a free-text target comment into every .ckl and .cklb, and a site that keeps its checklists well
uses the comment for what nothing else records: what the machine is for, where it stands, what it is wired to.
This module reads such a comment. It takes lines (or parts parted by a semicolon) of "Key: value":

    Function: Domain controller and DNS of example.mil
    Site: Bldg 400, Rm 102 (server room), Rack R03 U22
    Subnet: 10.60.1.0/24 (Domain services)        the subnet, and the name it goes by
    VLAN: 20
    Gateway: 10.60.1.1 (prgm1-core01)              the address, and the device it is on
    Zone: Servers                                 workstations | servers | management | DMZ / boundary | other
    Uplink: prgm1-core01 Eth1/11, prgm1-core02 Eth1/11      of a network device: where it goes up, and from which port
    Connected to: prgm2-asw02 Gi1/0/14             of anything else: the switch and the port it is patched to
    Hosted on: prgm2-esx03 (cluster PRGM2-CL01)     of a virtual machine: the hypervisor it runs on
    Managed by: prgm1-vc01                         of a hypervisor: its vCenter; of an appliance: its manager
    Storage: prgm2-nas01 (NFS datastores)          of a hypervisor: the filer its datastores are on
    HA peer: prgm1-fw02                            the other half of a pair
    Serves: every enclave of example.mil          of a shared service: who leans on it (ATO acronyms, or "every ...")
    Serial: FDO2521X0AB

Several words are taken for each key ("Location" for "Site", "Switch port" for "Connected to", "vCenter" for "Managed
by": KEYS below). A device is named as its checklists name it; a name that is no asset of any ATO on file is drawn as
something outside (an upstream network). Whatever is not understood is kept as a note and changes nothing. Nothing
here is required: a comment that says nothing of the kind reads as an empty Placement.

What is read is used three ways, and each says where it came from: the role of the machine in the picture of the
enclave (readiness/hosts.py), the subnets the checklists name (learn(), which System validation offers as "Learn from
the checklists"), and the connections between machines and between ATOs (validation/topology.py, as "recorded").
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field

KEYS = {
    "function": ("function", "role", "purpose", "used for", "use"),
    "site": ("site", "location", "room", "rack", "building", "where"),
    "subnet": ("subnet", "network", "cidr", "segment"),
    "vlan": ("vlan", "vlan id"),
    "gateway": ("gateway", "default gateway", "gw", "router"),
    "zone": ("zone", "security zone"),
    "uplink": ("uplink", "uplinks", "upstream", "trunk", "trunks"),
    "connected": ("connected to", "connects to", "connected", "switch", "switch port", "switchport", "patched to", "access port", "port"),
    "hosted": ("hosted on", "runs on", "hypervisor", "esxi host", "esx host", "vm host", "host server"),
    "cluster": ("cluster",),
    "managed": ("managed by", "manager", "vcenter", "management server", "managed from"),
    "storage": ("storage", "datastore", "datastores", "filer", "nas", "san"),
    "peer": ("ha peer", "peer", "partner", "failover peer", "ha", "pair"),
    "serves": ("serves", "used by", "shared with", "provides to", "service to"),
    "serial": ("serial", "serial number", "s/n", "sn"),
}
_KEY = {re.sub(r"[^a-z0-9]+", "", word): key for key, words in KEYS.items() for word in words}
LABEL = {"function": "Function", "site": "Site", "subnet": "Subnet", "vlan": "VLAN", "gateway": "Gateway", "zone": "Zone", "uplink": "Uplink",
         "connected": "Connected to", "hosted": "Hosted on", "cluster": "Cluster", "managed": "Managed by", "storage": "Storage", "peer": "HA peer",
         "serves": "Serves", "serial": "Serial"}
_CIDR = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\s*/\s*(\d{1,2})\b")
_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PAREN = re.compile(r"\(([^()]*)\)")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
ZONE_WORDS = (("user", r"workstation|user|client|desktop|endpoint"), ("mgmt", r"manage|mgmt|oob|out[- ]of[- ]band|admin"),
              ("dmz", r"dmz|boundary|perimeter|edge|transit"), ("server", r"server|data ?cent|compute|service|storage|virtual"))
EVERY = re.compile(r"\b(every|all|each|whole|entire)\b", re.I)


@dataclass(frozen=True)
class End:
    """Something a comment names: a device, the port it is reached at, and what was said of it in brackets."""

    name: str
    port: str = ""
    note: str = ""

    @property
    def key(self) -> str:
        return short(self.name)

    @property
    def external(self) -> bool:
        return "external" in self.note.lower() or "outside" in self.note.lower()


@dataclass
class Placement:
    function: str = ""
    site: str = ""
    subnet: str = ""                 # as a network, 10.60.1.0/24
    subnet_name: str = ""
    vlan: int | None = None
    gateway: str = ""                # the address
    gateway_device: str = ""
    zone: str = ""                   # a key of validation.Subnet.Zone
    uplinks: list = field(default_factory=list)       # [End]
    connected: list = field(default_factory=list)     # [End]
    hosted_on: str = ""
    cluster: str = ""
    managed_by: list = field(default_factory=list)    # [End]
    storage: list = field(default_factory=list)       # [End]
    peer: str = ""
    serves: str = ""
    serial: str = ""
    notes: list = field(default_factory=list)         # what was not understood, as it was written
    read: list = field(default_factory=list)          # [(label, value as written)] of what was understood, in the comment's order

    @property
    def weight(self) -> int:
        """How much the comment says: what decides which of a host's checklists speaks for it."""
        return len(self.read)

    def __bool__(self) -> bool:
        return bool(self.read)


def short(name: str) -> str:
    """A host as the application keys it: lower case, without its domain (an address is kept whole)."""
    name = (name or "").strip().strip(".").lower()
    if _ADDRESS.fullmatch(name):
        return name
    return name.split(".", 1)[0]


def _split(value: str) -> list[str]:
    """Parts parted by commas (or 'and'), leaving what stands in brackets whole."""
    parts, depth, current = [], 0, ""
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += ch
    parts.append(current)
    out = []
    for part in parts:
        out.extend(re.split(r"\s+and\s+", part) if "(" not in part else [part])
    return [part.strip() for part in out if part.strip()]


def _ends(value: str) -> list[End]:
    out = []
    for part in _split(value):
        note = "; ".join(m.strip() for m in _PAREN.findall(part))
        bare = _PAREN.sub(" ", part).split()
        if not bare or not _NAME.match(bare[0]):
            continue
        out.append(End(name=bare[0], port=" ".join(bare[1:])[:40], note=note[:120]))
    return out


def zone_of(text: str) -> str:
    lowered = (text or "").lower()
    for key, pattern in ZONE_WORDS:
        if re.search(pattern, lowered):
            return key
    return "other" if lowered.strip() else ""


def read(comment: str) -> Placement:
    """What a target comment says of where the machine sits. Never raises: what it cannot read becomes a note."""
    found = Placement()
    for raw in re.split(r"[\r\n;]+", comment or ""):
        line = raw.strip().strip("-*•").strip()
        if not line:
            continue
        head, sep, value = line.partition(":")
        key = _KEY.get(re.sub(r"[^a-z0-9]+", "", head.lower())) if sep else None
        value = value.strip()
        if key is None or not value:
            found.notes.append(line[:300])
            continue
        understood = True
        if key == "function":
            found.function = found.function or value[:200]
        elif key == "site":
            found.site = (found.site + ", " + value if found.site else value)[:200]
        elif key == "subnet":
            match = _CIDR.search(value)
            try:
                network = ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False) if match else None
            except ValueError:
                network = None
            if network is None:
                understood = False
            else:
                found.subnet = str(network)
                rest = (_PAREN.search(value).group(1) if _PAREN.search(value) else (value[:match.start()] + value[match.end():])).strip(" ,-()")
                found.subnet_name = found.subnet_name or rest[:80]
        elif key == "vlan":
            number = re.search(r"\d{1,4}", value)
            if number and 0 < int(number.group()) < 4095:
                found.vlan = int(number.group())
            else:
                understood = False
        elif key == "gateway":
            address = _ADDRESS.search(value)
            names = [word for word in re.split(r"[\s(),]+", _ADDRESS.sub(" ", value)) if _NAME.match(word) and not word.isdigit()]
            found.gateway = address.group() if address else found.gateway
            found.gateway_device = names[0] if names else found.gateway_device
            understood = bool(address or names)
        elif key == "zone":
            found.zone = zone_of(value)
        elif key in ("uplink", "connected", "managed", "storage"):
            ends = _ends(value)
            getattr(found, {"uplink": "uplinks", "connected": "connected", "managed": "managed_by", "storage": "storage"}[key]).extend(ends)
            understood = bool(ends)
        elif key == "hosted":
            ends = _ends(value)
            understood = bool(ends)
            if ends:
                found.hosted_on = ends[0].name
                cluster = re.search(r"cluster\s+([A-Za-z0-9_.-]+)", ends[0].note, re.I)
                found.cluster = found.cluster or (cluster.group(1) if cluster else "")
        elif key == "cluster":
            found.cluster = value.split()[0][:60]
        elif key == "peer":
            ends = _ends(value)
            found.peer = ends[0].name if ends else ""
            understood = bool(ends)
        elif key == "serves":
            found.serves = value[:200]
        elif key == "serial":
            found.serial = value.split()[0][:60]
        if understood:
            found.read.append((LABEL[key], value[:300]))
        else:
            found.notes.append(line[:300])
    if found.subnet and not found.zone:
        found.zone = zone_of(found.subnet_name)
    return found


def better(new: str, old: str) -> bool:
    """Whether a checklist's comment should replace the one on file for its host: it says at least as much. (A host has
    several checklists; the one somebody filled in speaks for it, not the one that only notes the day of a review.)"""
    if not (new or "").strip():
        return False
    return read(new).weight >= read(old).weight


def served(serves: str, acronyms: list[str]) -> list[str]:
    """Which of the ATOs a 'Serves:' line names: the acronyms it mentions, or all of them when it says 'every ...'."""
    if not serves:
        return []
    named = [acronym for acronym in acronyms if re.search(rf"(?<![A-Za-z0-9]){re.escape(acronym)}(?![A-Za-z0-9])", serves, re.I)]
    if named:
        return named
    return list(acronyms) if EVERY.search(serves) else []


# --------------------------------------------------------------------------- #
# The subnets the checklists name
# --------------------------------------------------------------------------- #
@dataclass
class Named:
    """A subnet as the checklists of an ATO name it, and how many of its machines say so."""

    cidr: str
    name: str = ""
    vlan: int | None = None
    gateway: str = ""
    gateway_device: str = ""
    zone: str = ""
    hosts: int = 0
    guessed: bool = False          # no checklist names it: its machines' addresses share a /24
    serves: bool = False           # a machine on it says it serves other ATOs

    @property
    def label(self) -> str:
        return self.name or f"Subnet {self.cidr}"


def named_subnets(system) -> list[Named]:
    """Every subnet the checklists of an ATO's machines name, most machines first; then, for machines whose checklists
    name none, the /24 their addresses share (marked as a guess: a checklist holds no mask)."""
    from core.models import Asset

    found: dict[str, Named] = {}
    votes: dict[str, dict[str, defaultdict]] = {}
    loose: dict[str, int] = defaultdict(int)
    for asset in Asset.objects.filter(system=system).only("ip_address", "target_comment", "kind"):
        place = read(asset.target_comment)
        if place.subnet:
            entry = found.setdefault(place.subnet, Named(cidr=place.subnet))
            entry.hosts += 1
            tally = votes.setdefault(place.subnet, {name: defaultdict(int) for name in ("name", "vlan", "gateway", "gateway_device", "zone")})
            for name in tally:
                value = getattr(place, "subnet_name" if name == "name" else name)
                if value:
                    tally[name][value] += 1
            entry.serves = entry.serves or bool(place.serves)
        elif asset.ip_address:
            try:
                loose[str(ipaddress.ip_network(f"{asset.ip_address.strip()}/24", strict=False))] += 1
            except ValueError:
                continue
    for cidr, entry in found.items():
        for name, counts in votes[cidr].items():
            if counts:
                setattr(entry, name, max(counts.items(), key=lambda item: (item[1], str(item[0])))[0])     # what most of its machines say
    covered = [ipaddress.ip_network(cidr) for cidr in found]
    for cidr, count in loose.items():
        network = ipaddress.ip_network(cidr)
        if count >= 2 and not any(network.overlaps(other) for other in covered):
            found[cidr] = Named(cidr=cidr, hosts=count, guessed=True, zone="")
    return sorted(found.values(), key=lambda entry: (-entry.hosts, entry.cidr))


def missing(system) -> list[Named]:
    """The subnets the checklists name that are not on file for the ATO (nor overlap one that is)."""
    from .models import Subnet

    have = [subnet.network for subnet in Subnet.objects.filter(system=system) if subnet.network is not None]
    # a subnet that another ATO of the domain has on file (the devices that route it said so) is that ATO's: not missing here
    from . import evidence

    elsewhere = set(Subnet.objects.filter(system__in=evidence.domain_of(system)).exclude(system=system).values_list("cidr", flat=True))
    return [entry for entry in named_subnets(system) if entry.cidr not in elsewhere and not any(ipaddress.ip_network(entry.cidr).overlaps(other) for other in have)]


def learn(system, by: str = "") -> list:
    """Put the subnets the checklists name on file for the ATO. One that is on file (or overlaps one that is) is left
    exactly as it is: what a person entered is never changed from here. Returns the subnets made."""
    from core.models import DataVersion

    from .models import Subnet

    made = []
    for entry in missing(system):
        if entry.guessed and entry.hosts < 2:
            continue
        said = (f"As the checklists of {entry.hosts} machine{'s' if entry.hosts != 1 else ''} name it." if not entry.guessed else
                f"No checklist names it: {entry.hosts} machines have an address in it (a /24 is assumed).")
        made.append(Subnet.objects.create(
            system=system, name=entry.label[:80], cidr=entry.cidr, vlan=entry.vlan, zone=entry.zone or Subnet.Zone.OTHER, gateway=entry.gateway[:64],
            description=said[:300], shared=entry.serves, created_by=(by or "checklists")[:150], origin=Subnet.Origin.CHECKLISTS))
    if made:
        DataVersion.bump()
    return made
