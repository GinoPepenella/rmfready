"""Putting together what every source says of the machines and of the network they are on.

Seven kinds of source speak of an enclave, and they are not believed alike. In this order:

    device      what the network's own devices say: their configuration and their tables (ARP, MAC, CDP / LLDP).
                A switch knows which port a machine is on; nobody else does.
    seen        what answered when the network was asked (nmap, the discovery built in)
    host        what a machine said of itself when a scan logged in to it (its adapters, its gateway)
    epo         what its ePO agent reported
    scan        what a vulnerability scan saw
    recorded    what a STIG checklist's asset block says (paperwork: right when it was written)
    assumed     nothing on file: drawn from the kinds of device, and said to be

What a person entered (a subnet, a link) is kept as entered and never changed by a reading; where a device says
otherwise the two are shown side by side (`Picture.conflicts`).

Three things are worked out here, once for a domain (`picture(root)`, kept until any data changes):

    who is who    A source names a machine by its MAC address, its name or its address. They are tried in that order:
                  a MAC address is the machine, a name nearly always is, an address is whoever holds it now. An address
                  two machines claim belongs to the one that was seen with it last, by the source believed most.
    who is there  When each asset was last seen by anything, and by what. One that nothing has seen for STALE_DAYS is
                  past: it stays on file and what is open on it still counts, it stands as not verified and in no
                  count of what is protected, is drawn apart, and shapes nothing in the picture. An address that
                  answers, or that a switch has in its tables or hears as a neighbour, and that is no asset is listed
                  as what it is: on the network and on no list.
    what hangs    The port of the switch each machine is on (from the MAC tables, not counting the ports that lead to
     where        another switch; a machine on a pair of switches is on a port of each), the subnets the devices
                  route (from their interfaces; an interface a device is only managed over routes nothing), who
                  routes each (the address a pair answers together, else the address the devices on it route
                  through), and the links between devices (CDP / LLDP, two devices on one point-to-point subnet, a
                  route whose next hop is on the link a neighbour is heard on).
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from core.models import Asset, DataVersion, System
from core.util import CACHE_SECONDS

from .models import Evidence, Subnet
from .netparse import cisco, common

STALE_DAYS = 90
TIERS = ("device", "seen", "host", "epo", "scan", "recorded")
TIER_LABEL = {"device": "the devices' own output", "seen": "what answered on the network", "host": "a host scan", "epo": "Trellix ePO", "scan": "a vulnerability scan",
              "recorded": "a STIG checklist", "stated": "entered by a person", "assumed": "nothing on file"}
RANK = {tier: index for index, tier in enumerate(TIERS)}
MAX_UNKNOWN = 400
INFRA_WORDS = re.compile(r"cisco|nexus|catalyst|n\dk|c9\d|juniper|ex\d|qfx|srx|arista|dcs-|palo alto|pa-\d|forti|aruba|procurve|brocade|icx|ruckus|extreme|switch|router|firewall", re.I)


def not_unicast(address: str) -> bool:
    """An address that is no single machine's: multicast, broadcast, loopback, link-local, or none at all."""
    try:
        parsed = ipaddress.ip_address((address or "").strip())
    except ValueError:
        return True
    return parsed.is_multicast or parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified or str(parsed) == "255.255.255.255"


def short(name: str) -> str:
    return common.short(name or "")


def macs_of(text: str) -> list[str]:
    """Every MAC address in a field that may hold several, however they are written and separated."""
    found = re.findall(r"(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}|\b[0-9A-Fa-f]{12}\b", text or "")
    return [value for value in (common.mac(item) for item in found) if value and value != "00:00:00:00:00:00"]


def is_group_mac(mac: str) -> bool:
    """A MAC address a router pair answers together (HSRP, VRRP, GLBP), or one that is no single machine's."""
    return mac.startswith(("00:00:0c:07:ac", "00:00:0c:9f:f", "00:00:5e:00:01", "00:00:5e:00:02", "00:07:b4:00", "01:", "33:33", "ff:ff"))


@dataclass
class Sighting:
    tier: str
    label: str                      # "Host scan", "ARP table of core-sw01", "nmap"
    when: object                    # datetime, or None where the source gives no date
    address: str = ""


@dataclass
class Presence:
    """When an asset was last seen by anything, and by what."""

    sightings: list = field(default_factory=list)

    @property
    def last(self):
        dated = [item.when for item in self.sightings if item.when is not None]
        return max(dated) if dated else None

    @property
    def by(self) -> str:
        last = self.last
        return next((item.label for item in self.sightings if item.when == last), "") if last is not None else ""

    def stale(self, now=None) -> bool:
        last = self.last
        return last is not None and last < (now or timezone.now()) - timedelta(days=STALE_DAYS)

    def days(self, now=None) -> int | None:
        last = self.last
        return None if last is None else max(0, ((now or timezone.now()) - last).days)

    def newest(self, limit: int = 6) -> list:
        """The newest sighting of each kind of source, newest first."""
        best: dict[str, Sighting] = {}
        for item in self.sightings:
            kept = best.get(item.label)
            if kept is None or (item.when is not None and (kept.when is None or item.when > kept.when)):
                best[item.label] = item
        far = timezone.now() - timedelta(days=36500)
        return sorted(best.values(), key=lambda item: item.when or far, reverse=True)[:limit]


@dataclass
class Attachment:
    """The port of a switch a machine is on, as that switch's MAC table shows."""

    device: int                     # the switch's asset
    port: str
    vlan: int | None
    when: object
    shared_with: int = 0            # how many other addresses the switch learned on that port (0: the machine's own port)
    behind: int | None = None       # the hypervisor on that port, where the machine is one of several behind it
    also: list = field(default_factory=list)          # [(device, port)] its other legs: a machine on two switches is on a port of each


@dataclass
class Net:
    """A subnet a device routes, as its interfaces say."""

    cidr: str
    name: str = ""
    vlan: int | None = None
    gateway: str = ""               # the address the hosts on it route through: the pair's shared address where there is one
    devices: list = field(default_factory=list)       # [(asset id, interface name, its address)]
    zone: str = ""                  # a firewall's zone, or what the interface is named
    when: object = None
    transit: bool = False           # a point-to-point link between two devices, not a subnet of hosts
    vrf: str = ""
    routers: list = field(default_factory=list)       # the assets whose interface is (or answers) the gateway
    managed: list = field(default_factory=list)       # [(asset id, interface name, its address)] devices that are only managed over it
    beyond: bool = False            # its gateway is an address no device on file has: what routes it is further out


@dataclass
class Unknown:
    """Something on the network that is no asset of any ATO on file."""

    address: str
    mac: str = ""
    names: list = field(default_factory=list)
    vendor: str = ""
    os: str = ""
    kind: str = ""
    role: str = ""
    why: list = field(default_factory=list)
    ports: list = field(default_factory=list)
    seen: list = field(default_factory=list)          # Sighting
    system: int | None = None       # the ATO whose subnet holds the address
    subnet: int | None = None
    device: int | None = None       # the switch whose table has it (or that hears it), and where
    port: str = ""
    vlan: int | None = None
    behind: str = ""                # the device on no list that the port leads to, where it was learned behind one
    heard: bool = False             # a device of the network itself, that a neighbour hears (CDP, LLDP)

    @property
    def last(self):
        dated = [item.when for item in self.seen if item.when is not None]
        return max(dated) if dated else None

    @property
    def label(self) -> str:
        return (self.names[0].split(".")[0] if self.names else "") or self.address


@dataclass
class Picture:
    """Everything worked out for a domain. Kept until any data changes."""

    systems: list = field(default_factory=list)                   # ids, the top of the domain first
    presence: dict = field(default_factory=dict)                  # asset id -> Presence
    attachments: dict = field(default_factory=dict)               # asset id -> Attachment
    nets: list = field(default_factory=list)                      # Net
    neighbors: list = field(default_factory=list)                 # (asset id, its port, the other asset id or None, the other's name, the other's port, platform, when)
    unknown: list = field(default_factory=list)                   # Unknown
    conflicts: list = field(default_factory=list)                 # {"about", "asset", "label", "says", "but", "tier"}
    addresses: dict = field(default_factory=dict)                 # asset id -> every address the sources give it, the one it holds now first
    macs: dict = field(default_factory=dict)                      # asset id -> its MAC addresses
    holder: dict = field(default_factory=dict)                    # address -> the asset that holds it now
    devices: dict = field(default_factory=dict)                   # asset id -> the Evidence pk of its newest output
    gateways: dict = field(default_factory=dict)                  # asset id -> the address the host itself gives as its gateway
    routes: list = field(default_factory=list)                    # (asset id, prefix, the next hop's address, the asset it is or None, when)
    services: dict = field(default_factory=dict)                  # asset id -> {kind: [asset ids]} what a device leans on
    peers: list = field(default_factory=list)                     # (asset id, asset id, how)
    seen_addresses: dict = field(default_factory=dict)            # address -> (when, label): what answered a scan, for what is asked later
    scans: list = field(default_factory=list)                     # {"pk", "networks", "when", "tool", "up"} the scans of networks on file

    def stale(self, asset_id: int, now=None) -> bool:
        found = self.presence.get(asset_id)
        return found is not None and found.stale(now)


# --------------------------------------------------------------------------- #
# Who is who
# --------------------------------------------------------------------------- #
class Index:
    """Assets by what a source may name them by."""

    def __init__(self) -> None:
        self.by_mac: dict[str, int] = {}
        self.by_name: dict[str, list[int]] = defaultdict(list)
        self.claims: dict[str, list[tuple]] = defaultdict(list)      # address -> [(when, -rank, asset id)]
        self.system_of: dict[int, int] = {}
        self.name_of: dict[int, str] = {}
        self.far = timezone.now() - timedelta(days=36500)

    def name(self, asset_id: int, *names: str) -> None:
        for value in names:
            key = short(value)
            if key and not common.is_address(key) and asset_id not in self.by_name[key]:
                self.by_name[key].append(asset_id)

    def mac(self, asset_id: int, *values: str) -> None:
        for value in values:
            if value and not is_group_mac(value):
                self.by_mac.setdefault(value, asset_id)

    def claim(self, address: str, asset_id: int, tier: str, when) -> None:
        address = (address or "").split("/")[0].strip()
        if address and not not_unicast(address):
            self.claims[address].append((when or self.far, -RANK[tier], asset_id))

    def holder(self, address: str) -> int | None:
        """The asset that holds an address now: whoever was seen with it last; of two seen alike, the one a better source saw."""
        found = self.claims.get((address or "").split("/")[0].strip())
        return max(found)[2] if found else None

    def find(self, *, mac: str = "", names=(), address: str = "", system: int | None = None) -> int | None:
        """The asset a source means: by its MAC address, else by its name, else by its address."""
        if mac and mac in self.by_mac:
            return self.by_mac[mac]
        for name in names:
            found = self.by_name.get(short(name))
            if found:
                return next((asset for asset in found if self.system_of.get(asset) == system), found[0])
        return self.holder(address) if address else None


def _load(systems: list[System]) -> tuple[Index, dict, list, dict]:
    """Every asset of the domain with what each source gives to know it by, and the evidence on file."""
    from collect.models import HostFacts
    from epo.models import Endpoint

    index = Index()
    assets = {asset.pk: asset for asset in Asset.objects.filter(system__in=systems).order_by("system_id", "id")}
    order = {system.pk: number for number, system in enumerate(systems)}
    for asset in sorted(assets.values(), key=lambda item: (order.get(item.system_id, 99), item.pk)):
        index.system_of[asset.pk], index.name_of[asset.pk] = asset.system_id, asset.hostname
        index.name(asset.pk, asset.hostname, asset.fqdn)
        index.mac(asset.pk, *macs_of(asset.mac_address))
    facts = {}
    for row in HostFacts.objects.filter(system__in=systems).exclude(asset=None):
        facts[row.asset_id] = row
        index.name(row.asset_id, row.name, row.fqdn)
        for adapter in row.network or []:
            if isinstance(adapter, dict):
                index.mac(row.asset_id, common.mac(str(adapter.get("mac") or "")))
                for address in adapter.get("addresses") or []:
                    index.claim(str(address), row.asset_id, "host", row.collected_at)
        index.claim(row.address, row.asset_id, "host", row.collected_at)
    endpoints = {}
    for row in Endpoint.objects.filter(system__in=systems, gone=False).exclude(asset=None).order_by("last_update"):
        endpoints[row.asset_id] = row
        index.mac(row.asset_id, *macs_of(row.mac_address))
        index.claim(row.ip_address, row.asset_id, "epo", row.last_update)
    evidence = list(Evidence.objects.filter(system__in=systems, superseded=False).select_related("asset").order_by("captured_at", "id"))
    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE or item.asset_id not in assets:
            continue
        index.name(item.asset_id, item.device)
        for port in item.facts.get("interfaces", []):
            index.mac(item.asset_id, port.get("mac") or "")
            for address in [port.get("address")] + list(port.get("secondary") or []) + list(port.get("virtual") or []):
                if address:
                    index.claim(str(address), item.asset_id, "device", item.captured_at)
    for asset in assets.values():
        # what the asset's own record says its address is: from the newest of whatever put it there (a scan, a checklist)
        when = max((moment for moment in (asset.last_scan_at, asset.last_checklist_at) if moment is not None), default=None)
        tier = "scan" if asset.last_scan_at and when == asset.last_scan_at else "recorded"
        for address in re.split(r"[,;\s]+", asset.ip_address or ""):
            index.claim(address, asset.pk, tier, when)
    return index, assets, evidence, {"facts": facts, "endpoints": endpoints}


# --------------------------------------------------------------------------- #
# The network, as its devices say it
# --------------------------------------------------------------------------- #
def _zone_of(*words: str) -> str:
    text = " ".join(word for word in words if word).lower()
    if re.search(r"\bmgmt\b|manage|\boob\b|\bilo\b|idrac|bmc", text):
        return Subnet.Zone.MGMT
    if re.search(r"dmz|untrust|outside|\bwan\b|boundary|extranet|perimeter", text):
        return Subnet.Zone.DMZ
    if re.search(r"srv|server|\bsvc|service|data ?cent|\bdc\b|storage|\bvm\b|virtual|cluster|compute|\bhpc", text):
        return Subnet.Zone.SERVER
    if re.search(r"\bws\b|work ?station|user|client|desktop|\beng\b|engineer|\blab\b|office|voice|print", text):
        return Subnet.Zone.USER
    return ""


MANAGEMENT_PORT = re.compile(r"^(mgmt|management|fxp|me|em|vme|ma|oob|bme)[\d/]*(\.\d+)?$", re.I)
MANAGEMENT_VRF = re.compile(r"^(mgmt|management|mgmt-intf|mgmt-vrf|mgmtvrf|oob)$", re.I)


def is_management(port: dict) -> bool:
    """An interface a device is managed over: mgmt0, fxp0, Management1/1, an interface in the management VRF. The
    device sits on that subnet as a host does: it routes nothing to or from it, and its address there is no gateway."""
    return bool(MANAGEMENT_PORT.match(port.get("name") or "") or MANAGEMENT_VRF.match(port.get("vrf") or "") or (port.get("zone") or "").lower() == "management")


def _nets(evidence: list, assets: dict) -> list[Net]:
    """The subnets the devices route, each once, with every device that has an interface on it. A subnet a device is
    only managed over is known by it too (its address and prefix say which subnet that is), and is not routed by it."""
    found: dict[str, Net] = {}
    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE or item.asset_id not in assets:
            continue
        names = {vlan["id"]: vlan["name"] for vlan in item.facts.get("vlans", []) if vlan.get("name")}
        for port in item.facts.get("interfaces", []):
            if port.get("shutdown") or not port.get("address"):
                continue
            if re.match(r"^(lo|loopback|tunnel|tu)\d", port["name"], re.I) or port.get("zone") in ("HA",):
                continue
            for address, length in [(port["address"], port.get("prefix"))] + [tuple(common.split_address(text)) for text in port.get("secondary") or []]:
                cidr = common.network_of(address, length)
                if not cidr or length is None or length >= 32:
                    continue
                net = found.setdefault(cidr, Net(cidr=cidr, transit=length >= 30))
                net.when = max(net.when, item.captured_at) if net.when else item.captured_at
                if is_management(port):
                    net.managed.append((item.asset_id, port["name"], address))
                    continue
                net.devices.append((item.asset_id, port["name"], address))
                vlan = port.get("vlan")
                if vlan and net.vlan is None:
                    net.vlan = vlan
                name = names.get(vlan, "") if vlan else ""
                described = (port.get("description") or "").strip()
                if not net.name or (name and net.name == described):
                    net.name = name or described or net.name
                net.zone = net.zone or port.get("zone") or ""
                net.vrf = net.vrf or port.get("vrf") or ""
                virtual = [value for value in port.get("virtual") or [] if common.network_of(value, length) == cidr]
                if virtual:
                    if net.gateway != virtual[0]:
                        net.routers = []
                    net.gateway = virtual[0]                      # the address a pair answers together is the one the hosts are given
                    if item.asset_id not in net.routers:
                        net.routers.append(item.asset_id)
                elif not net.gateway:
                    net.gateway = address
    # Who routes a subnet and who only goes out through it. A device whose own default route points at an address on a
    # subnet is on that subnet as a host is (an access switch's management interface, a firewall's outside one): the
    # address it points at is the gateway there, whoever has it. Where nothing says so, the gateway is the address a
    # pair answers together, else the one other routes point at, else the address a gateway is given by habit (.1, .254).
    hops: dict[str, int] = defaultdict(int)
    out: dict[str, int] = defaultdict(int)                # the addresses default routes point at
    leaves: dict[int, set[str]] = defaultdict(set)        # a device -> the addresses its own default routes point at
    for item in evidence:
        if item.kind == Evidence.Kind.DEVICE:
            for route in item.facts.get("routes", []):
                if route.get("via") and not route.get("vrf"):
                    hops[route["via"]] += 1
                    if route.get("prefix") in ("0.0.0.0/0", "::/0") and common.is_address(route["via"]):
                        out[route["via"]] += 1
                        leaves[item.asset_id].add(route["via"])
    shared = {value for item in evidence if item.kind == Evidence.Kind.DEVICE for port in item.facts.get("interfaces", []) for value in port.get("virtual") or []}
    for net in found.values():
        network = ipaddress.ip_network(net.cidr)
        if not net.devices:
            net.transit = False                           # nothing on file routes it: a subnet devices are managed over, known by their addresses on it
        if not net.name:
            net.name = (f"VLAN {net.vlan}" if net.vlan else net.zone.title() if net.zone else "Management" if net.managed and not net.devices else net.cidr)
        ways = {via: count for via, count in out.items() if ipaddress.ip_address(via) in network}
        routing = [(asset, port, address) for asset, port, address in net.devices if not (leaves.get(asset, set()) & set(ways))]
        addresses = [address for _asset, _port, address in routing]
        if net.gateway in shared and net.routers:
            continue                                      # the address a pair answers together
        if ways:
            net.gateway = max(ways, key=lambda via: (ways[via], via))
            net.routers = [asset for asset, _port, address in net.devices + net.managed if address == net.gateway][:1]
            net.beyond = not net.routers                  # no device on file has that address: what routes this subnet is further out
            continue
        if len(addresses) > 1:
            net.gateway = max(addresses, key=lambda address: (hops.get(address, 0), address.rsplit(".", 1)[-1] in ("1", "254"), -addresses.index(address)))
        elif addresses:
            net.gateway = addresses[0]
        else:
            net.gateway = ""
        net.routers = [asset for asset, _port, address in routing if address == net.gateway][:1]
    return sorted(found.values(), key=lambda net: ipaddress.ip_network(net.cidr))


def _neighbors(evidence: list, index: Index, assets: dict) -> list[tuple]:
    out = []
    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE or item.asset_id not in assets:
            continue
        seen = set()
        for row in item.facts.get("neighbors", []):
            other = index.find(mac=row.get("chassis") or "", names=[row.get("name") or ""], address=row.get("address") or "", system=item.system_id)
            key = (cisco.port(row.get("local") or ""), other or short(row.get("name") or "") or row.get("chassis"))
            if other == item.asset_id or key in seen:
                continue
            seen.add(key)
            out.append((item.asset_id, row.get("local") or "", other, row.get("name") or row.get("chassis") or "", row.get("port") or "", row.get("platform") or "",
                        item.captured_at, row.get("capabilities") or "", row.get("address") or ""))
    return out


def _uplink_ports(item: Evidence, index: Index, roles: dict, strangers: dict | None = None) -> set[str]:
    """The ports of a device that lead to another device of the network, not to a machine: where a neighbour that is
    a switch, a router or a firewall was heard, and the bundle such a port is a member of. `strangers` is filled with
    the ports on which the device heard is no asset on file: {port: its name}."""
    ports: set[str] = set()
    by_port = {cisco.port(port["name"]): port for port in item.facts.get("interfaces", [])}
    for row in item.facts.get("neighbors", []):
        other = index.find(mac=row.get("chassis") or "", names=[row.get("name") or ""], address=row.get("address") or "", system=item.system_id)
        words = f"{row.get('platform', '')} {row.get('capabilities', '')}"
        infra = roles.get(other) in ("switch", "router", "firewall", "network") if other is not None else False
        if not infra and other is not None and roles.get(other) not in (None, "", "unknown", "other"):
            continue                                        # a server that speaks LLDP is a machine on that port
        if infra or INFRA_WORDS.search(words) or re.search(r"\b(Router|Switch|Bridge)\b|\b[RSB]\b", row.get("capabilities") or ""):
            local = cisco.port(row.get("local") or "")
            ports.add(local)
            if other is None and strangers is not None and local:
                strangers[local] = short(row.get("name") or "") or row.get("chassis") or ""
            bundle = (by_port.get(local) or {}).get("channel")
            if bundle:
                ports.add(cisco.port(bundle))
    for name, port in by_port.items():
        if port.get("channel") and cisco.port(port["channel"]) in ports:
            ports.add(name)
    return ports


def _attachments(evidence: list, index: Index, assets: dict, roles: dict, arp: dict) -> tuple[dict, dict]:
    """Which port of which switch every machine is on, and for the addresses that are no asset's: where they were seen.

    A switch learns a machine's address on the port it is plugged into, and on every port that leads towards it. The
    ports that lead to another device are known (`_uplink_ports`); of the rest, a machine's own port is the one on
    which the fewest addresses were learned."""
    best: dict[int, Attachment] = {}
    every: dict[int, list[Attachment]] = defaultdict(list)
    loose: dict[str, tuple] = {}                          # a MAC that is no asset's -> (device, port, vlan, when, how many share the port, what it is behind)
    far: dict[str, tuple] = {}                            # the same, for the ones learned on a port that leads to a device on no list
    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE or item.asset_id not in assets or not item.facts.get("mac"):
            continue
        strangers: dict[str, str] = {}
        uplinks = _uplink_ports(item, index, roles, strangers)
        by_port: dict[str, list] = defaultdict(list)
        for row in item.facts["mac"]:
            port = cisco.port(row.get("port") or "")
            if port and port not in uplinks and not port.startswith(("vl", "lo", "cpu")):
                by_port[port].append(row)
            elif port in strangers and index.by_mac.get(row["mac"]) is None and index.holder(arp.get(row["mac"], "")) is None:
                # behind a switch nobody listed: all that can be said of where it is, and worth saying
                far.setdefault(row["mac"], (item.asset_id, row.get("port") or port, row.get("vlan"), item.captured_at, 0, strangers[port]))
        for port, rows in by_port.items():
            macs = {row["mac"] for row in rows}
            owners = {mac: (index.by_mac.get(mac) or index.holder(arp.get(mac, ""))) for mac in macs}
            hypervisor = next((owner for owner in owners.values() if owner is not None and roles.get(owner) == "hypervisor"), None)
            shown = next((p["name"] for p in item.facts.get("interfaces", []) if cisco.port(p["name"]) == port), rows[0].get("port") or port)
            for row in rows:
                owner = owners[row["mac"]]
                if owner is None:
                    kept = loose.get(row["mac"])
                    if kept is None or len(macs) < kept[4]:
                        loose[row["mac"]] = (item.asset_id, shown, row.get("vlan"), item.captured_at, len(macs), "")
                    continue
                if owner == item.asset_id:
                    continue
                found = Attachment(device=item.asset_id, port=shown, vlan=row.get("vlan"), when=item.captured_at, shared_with=len(macs) - 1,
                                   behind=hypervisor if hypervisor is not None and hypervisor != owner and len(macs) > 1 else None)
                every[owner].append(found)
                kept = best.get(owner)
                if kept is None or (found.shared_with, -found.when.timestamp()) < (kept.shared_with, -kept.when.timestamp()):
                    best[owner] = found
    # A machine on two switches (a bond over a pair) is learned on a port of each, and as few addresses share the one
    # port as the other: those are its other legs. A port further up, towards it, has more behind it and is none.
    for owner, kept in best.items():
        legs: dict[int, str] = {}
        for found in sorted(every[owner], key=lambda item: item.when):
            same_vlan = found.vlan is None or kept.vlan is None or found.vlan == kept.vlan
            if found.device != kept.device and found.shared_with <= kept.shared_with and same_vlan:
                legs[found.device] = found.port
        kept.also = sorted(legs.items())[:3]
    for mac, found in far.items():
        loose.setdefault(mac, found)                      # (a port of its own, where a switch has one for it, says more)
    return best, loose


def _across(item, via: str, heard: dict) -> int | None:
    """The asset at the far end of the point-to-point link an address is on: where a device's route points at an
    address nothing on file holds, that address is on one of the device's own links (a /30 or a /31 has two ends), and
    the device hears a neighbour on that very port (CDP, LLDP), the neighbour is the next hop."""
    for port in item.facts.get("interfaces", []):
        length = port.get("prefix")
        if not port.get("address") or length is None or length < 30 or port["address"] == via:
            continue
        if common.network_of(port["address"], length) == common.network_of(via, length):
            # (a neighbour is heard on the port itself: ge-0/0/1 for the unit ge-0/0/1.0, Ethernet1/3 for Ethernet1/3.50)
            for name in (port["name"], port["name"].split(".")[0]):
                found = heard.get((item.asset_id, cisco.port(name)))
                if found is not None:
                    return found
    return None


# --------------------------------------------------------------------------- #
# The whole picture
# --------------------------------------------------------------------------- #
def _roles(systems: list[System]) -> dict[int, str]:
    """What each asset is in the enclave, as every page says it (readiness.hosts)."""
    from readiness import hosts

    out: dict[int, str] = {}
    for system in systems:
        try:
            out.update(hosts.roles(system))
        except Exception:  # noqa: BLE001 - without the roles the picture is still drawn; with a crash here nothing would be
            continue
    return out


def build(root: System, now=None) -> Picture:
    from . import evidence as keeping

    now = now or timezone.now()
    systems = keeping.domain_of(root)
    index, assets, evidence, more = _load(systems)
    roles = _roles(systems)
    picture = Picture(systems=[system.pk for system in systems])
    presence: dict[int, Presence] = defaultdict(Presence)
    arp: dict[str, str] = {}                              # MAC -> the address a device spoke to it at, newest reading last
    by_address_mac: dict[str, str] = {}

    # ---- what each asset's own records say -------------------------------------------------------------------------
    for asset in assets.values():
        seen = presence[asset.pk]
        if asset.last_checklist_at:
            seen.sightings.append(Sighting("recorded", "STIG checklist", asset.last_checklist_at, asset.ip_address))
        if asset.last_scan_at:
            seen.sightings.append(Sighting("scan", "Vulnerability scan" + ("" if asset.last_scan_credentialed is not False else " (no credentials)"), asset.last_scan_at, asset.ip_address))
    for asset_id, row in more["facts"].items():
        presence[asset_id].sightings.append(Sighting("host", "Host scan", row.collected_at, row.address))
        gateway = next((value for adapter in row.network or [] if isinstance(adapter, dict) for value in adapter.get("gateways") or []), "")
        if gateway:
            picture.gateways[asset_id] = gateway
    for asset_id, row in more["endpoints"].items():
        if row.last_update:
            presence[asset_id].sightings.append(Sighting("epo", "Trellix ePO agent", row.last_update, row.ip_address))

    # ---- what the devices say --------------------------------------------------------------------------------------
    own: set[str] = set()                                 # the devices' own addresses: never somebody unknown
    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE:
            continue
        if item.asset_id in assets:
            picture.devices[item.asset_id] = item.pk
            presence[item.asset_id].sightings.append(Sighting("device", "Its own output", item.captured_at))
        for port in item.facts.get("interfaces", []):
            for address in [port.get("address")] + [text.split("/")[0] for text in port.get("secondary") or []] + list(port.get("virtual") or []):
                if address:
                    own.add(address)
        for peer in item.facts.get("peers", []):
            own.add(peer.get("address", ""))
        for row in item.facts.get("arp", []):
            arp[row["mac"]] = row["address"]
            by_address_mac[row["address"]] = row["mac"]
    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE or item.asset_id not in assets:
            continue
        label = f"ARP table of {item.device}"
        for row in item.facts.get("arp", []):
            if is_group_mac(row["mac"]):
                continue
            owner = index.by_mac.get(row["mac"]) or index.find(address=row["address"])
            if owner is not None and owner != item.asset_id:
                presence[owner].sightings.append(Sighting("device", label, item.captured_at, row["address"]))
                index.mac(owner, row["mac"])
                index.claim(row["address"], owner, "device", item.captured_at)
        label = f"MAC table of {item.device}"
        for row in item.facts.get("mac", []):
            owner = index.by_mac.get(row["mac"])
            if owner is not None and owner != item.asset_id:
                presence[owner].sightings.append(Sighting("device", label, item.captured_at))

    # ---- what answered when the network was asked -------------------------------------------------------------------
    answered: dict[str, dict] = {}                        # address -> the newest answer of it
    for item in evidence:
        if item.kind == Evidence.Kind.DEVICE:
            continue
        label = "nmap" if item.kind == Evidence.Kind.NMAP else "Discovery"
        picture.scans.append({"pk": item.pk, "networks": item.networks.split(), "when": item.captured_at, "tool": label, "up": (item.summary or {}).get("up", 0),
                              "system": item.system_id})
        for host in item.facts.get("hosts", []):
            if host.get("state") != "up" or not host.get("address"):
                continue
            answered[host["address"]] = {**host, "_when": item.captured_at, "_label": label, "_system": item.system_id}
            picture.seen_addresses[host["address"]] = (item.captured_at, label)
            owner = index.find(mac=host.get("mac") or "", names=list(host.get("names") or []) + [host.get("smb_name") or ""], address=host["address"], system=item.system_id)
            if owner is not None:
                presence[owner].sightings.append(Sighting("seen", label, item.captured_at, host["address"]))
                index.claim(host["address"], owner, "seen", item.captured_at)
                if host.get("mac"):
                    index.mac(owner, host["mac"])

    # ---- who holds which address, and what every asset is known by ---------------------------------------------------
    for address in index.claims:
        holder = index.holder(address)
        if holder is not None:
            picture.holder[address] = holder
    # (turned round once: asking every asset about every address is the square of a domain, and was most of this function's time)
    claimed_by: dict[int, set[str]] = defaultdict(set)
    for address, claims in index.claims.items():
        for claim in claims:
            claimed_by[claim[2]].add(address)
    for asset_id, asset in assets.items():
        on_record = (asset.ip_address or "").strip()
        claimed = sorted(claimed_by.get(asset_id, ()), key=lambda address, me=asset_id, mine=on_record: (picture.holder.get(address) != me, address != mine, address))
        picture.addresses[asset_id] = claimed[:16]
    for mac, asset_id in index.by_mac.items():
        picture.macs.setdefault(asset_id, []).append(mac)

    # ---- the network as its devices say it ---------------------------------------------------------------------------
    picture.nets = _nets(evidence, assets)
    picture.neighbors = _neighbors(evidence, index, assets)
    picture.attachments, loose = _attachments(evidence, index, assets, roles, arp)
    heard = {(row[0], cisco.port(row[1])): row[2] for row in picture.neighbors if row[2] is not None}        # (a device, its port) -> the asset it hears there
    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE or item.asset_id not in assets:
            continue
        for route in item.facts.get("routes", []):
            if route.get("kind") == "static" and route.get("via") and not route.get("vrf"):
                hop = index.holder(route["via"])
                if hop is None or hop == item.asset_id:
                    hop = _across(item, route["via"], heard)
                picture.routes.append((item.asset_id, route["prefix"], route["via"], hop, item.captured_at))
        leaning = {}
        for kind, addresses in (item.facts.get("services") or {}).items():
            found = [owner for owner in (index.holder(address) if common.is_address(address) else index.find(names=[address]) for address in addresses)
                     if owner is not None and owner != item.asset_id]
            if found:
                leaning[kind] = list(dict.fromkeys(found))
        if leaning:
            picture.services[item.asset_id] = leaning
        for peer in item.facts.get("peers", []):
            other = index.holder(peer.get("address", ""))
            if other is not None and other != item.asset_id and (other, item.asset_id, peer.get("how", "")) not in picture.peers:
                picture.peers.append((item.asset_id, other, peer.get("how", "")))

    # ---- what is on the network and on no list -----------------------------------------------------------------------
    cutoff = now - timedelta(days=STALE_DAYS)
    subnets = list(Subnet.objects.filter(system__in=systems))
    nets = [(ipaddress.ip_network(net.cidr), net) for net in picture.nets]
    unknown: dict[str, Unknown] = {}

    def place(found: Unknown) -> None:
        try:
            address = ipaddress.ip_address(found.address)
        except ValueError:
            return
        best = None
        for subnet in subnets:
            network = subnet.network
            if network is not None and address in network and (best is None or network.prefixlen > best.network.prefixlen):
                best = subnet
        if best is not None:
            found.system, found.subnet = best.system_id, best.pk

    def skip(address: str) -> bool:
        if address in own or not_unicast(address) or index.holder(address) is not None:
            return True
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return True
        for network, net in nets:
            if parsed in network:
                # (a link between two devices holds nothing else; a link out of the enclave holds what is outside it)
                return net.transit or net.beyond or parsed in (network.network_address, network.broadcast_address)
        return False

    for item in evidence:
        if item.kind != Evidence.Kind.DEVICE or item.captured_at < cutoff or item.asset_id not in assets:
            continue
        for row in item.facts.get("arp", []):
            if is_group_mac(row["mac"]) or row["mac"] in index.by_mac or skip(row["address"]):
                continue
            found = unknown.setdefault(row["address"], Unknown(address=row["address"], system=item.system_id))
            found.mac = found.mac or row["mac"]
            found.seen.append(Sighting("device", f"ARP table of {item.device}", item.captured_at, row["address"]))
    for address, host in answered.items():
        if host["_when"] < cutoff or skip(address):
            continue
        if host.get("mac") and host["mac"] in index.by_mac:
            continue
        found = unknown.setdefault(address, Unknown(address=address, system=host["_system"]))
        found.mac = found.mac or host.get("mac") or ""
        found.names = list(dict.fromkeys(found.names + list(host.get("names") or [])))[:4]
        found.vendor, found.os, found.kind, found.role = host.get("vendor") or "", host.get("os") or "", host.get("kind") or "", host.get("role") or ""
        found.why = list(host.get("why") or [])[:5]
        found.ports = [{"port": port["port"], "service": port.get("service") or port.get("product") or ""} for port in host.get("ports") or []][:16]
        found.seen.append(Sighting("seen", host["_label"], host["_when"], address))
    # a device the network's own devices hear as a neighbour, with an address inside a subnet on file, that no ATO lists
    for asset_id, local, other, name, _far_port, platform, when, capabilities, address in picture.neighbors:
        if other is not None or when < cutoff or not address or skip(address):
            continue
        heard_as = Unknown(address=address)
        place(heard_as)
        if heard_as.subnet is None:
            continue                                      # outside every subnet on file: the picture draws it as what is outside
        found = unknown.setdefault(address, heard_as)
        words = f"{platform} {capabilities}"
        found.names = list(dict.fromkeys(found.names + ([name] if name and not common.is_address(name) else [])))[:4]
        found.role = found.role or ("firewall" if re.search(r"firewall|\bASA\b|PA-\d|FortiGate|SRX", words, re.I) else
                                    "router" if re.search(r"\bRouter\b", capabilities) and not re.search(r"\bSwitch\b", capabilities) else
                                    "switch" if INFRA_WORDS.search(words) or re.search(r"\b(Switch|Bridge)\b|\b[SB]\b", capabilities) else "")
        found.kind = found.kind or ("network" if found.role in ("switch", "router", "firewall") else "")       # (a server that speaks LLDP is heard too, and is no device)
        found.os = found.os or platform
        found.heard = True
        found.device, found.port = found.device or asset_id, found.port or local
        found.why = (found.why + [f"{index.name_of.get(asset_id, 'A device')} hears it on {local} as a neighbour" + (f": {platform}" if platform else "")])[:5]
        found.seen.append(Sighting("device", f"Neighbour of {index.name_of.get(asset_id, 'a device')}", when, address))
    for found in unknown.values():
        if found.mac and found.mac in loose and not found.heard:
            found.device, found.port, found.vlan, found.behind = loose[found.mac][0], loose[found.mac][1], loose[found.mac][2], loose[found.mac][5]
        if not found.role and found.names:
            from collect.probe import role_from_words

            found.role = role_from_words(found.names[0])
        place(found)
    picture.unknown = sorted(unknown.values(), key=lambda item: ipaddress.ip_address(item.address))[:MAX_UNKNOWN]

    # ---- where a person's entry and a device do not agree -------------------------------------------------------------
    by_cidr = {net.cidr: net for net in picture.nets}
    for subnet in subnets:
        net = by_cidr.get(subnet.cidr)
        if net is None or subnet.origin != Subnet.Origin.PERSON:
            continue
        device = index.name_of.get(net.devices[0][0], "a device") if net.devices else "a device"
        if subnet.vlan and net.vlan and subnet.vlan != net.vlan:
            picture.conflicts.append({"about": "subnet", "subnet": subnet.pk, "label": f"{subnet.name} {subnet.cidr}", "says": f"VLAN {subnet.vlan} was entered for it",
                                      "but": f"{device} routes it on VLAN {net.vlan} ({net.devices[0][1]})", "tier": "device"})
        gateways = {address for _asset, _port, address in net.devices} | ({net.gateway} if net.gateway else set())
        if subnet.gateway and gateways and subnet.gateway.strip() not in gateways:
            picture.conflicts.append({"about": "subnet", "subnet": subnet.pk, "label": f"{subnet.name} {subnet.cidr}", "says": f"the gateway {subnet.gateway} was entered for it",
                                      "but": f"{device} has {net.gateway or net.devices[0][2]} on it", "tier": "device"})
    # ---- an address two machines are seen with ----------------------------------------------------------------------------
    for address, claims in index.claims.items():
        fresh = {}
        for when, rank, asset_id in claims:
            if when >= cutoff and (asset_id not in fresh or (when, rank) > fresh[asset_id]):
                fresh[asset_id] = (when, rank)
        if len(fresh) < 2 or address in own:
            continue
        holder = picture.holder.get(address)
        others = [asset_id for asset_id in fresh if asset_id != holder]
        if holder is None or not others:
            continue
        tier = TIERS[-fresh[holder][1]]
        picture.conflicts.append({"about": "address", "asset": others[0], "label": address,
                                  "says": f"{index.name_of.get(others[0], 'a machine')} is on file with {address}",
                                  "but": f"{index.name_of.get(holder, 'another machine')} was seen with it last ({TIER_LABEL[tier]}, {fresh[holder][0]:%d %b %Y})", "tier": tier,
                                  "holder": holder})
    picture.presence = dict(presence)
    return picture


def picture(root: System) -> Picture:
    """What is worked out for a domain, kept until any data changes."""
    key = f"correlate:{root.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        found = build(root)
        cache.set(key, found, CACHE_SECONDS)
    return found


def for_system(system: System) -> Picture:
    from . import services

    return picture(services.root_of(system))


def conflicts_of(system: System) -> list[dict]:
    """Where two sources say different things of this ATO's machines or subnets (an address two machines claim, a subnet
    on file that a device routes otherwise): this ATO's part of what the correlation found. It needs no picture of the
    enclave. What a checklist says of the cabling against what a switch says is found only where the picture is drawn
    (validation/topology.py), and is listed with the network map."""
    assets = set(Asset.objects.filter(system=system).values_list("pk", flat=True))
    subnets = set(Subnet.objects.filter(system=system).values_list("pk", flat=True))
    return [item for item in for_system(system).conflicts if item.get("asset") in assets or item.get("subnet") in subnets]


# --------------------------------------------------------------------------- #
# Subnets, from the devices that route them
# --------------------------------------------------------------------------- #
WRITTEN_HERE = re.compile(r"^Routed on |^Its gateway, .* is an address no device on file has$|no device on file routes it$")       # the descriptions learn_subnets writes


def _port_of(net: Net, asset_id: int) -> str:
    return next((port for asset, port, _address in net.devices + net.managed if asset == asset_id), "")


def learn_subnets(system: System, by: str = "network evidence") -> list[Subnet]:
    """Put on file the subnets the devices of the ATO's domain route, and put right the ones on file that were read from
    a lesser source (a checklist's comment, what answered). A subnet a person entered is never changed: where a device
    says otherwise, the picture says so. Returns what was made or changed."""
    from . import evidence as keeping

    systems = keeping.domain_of(system)
    index, assets, evidence, _more = _load(systems)
    nets = _nets(evidence, assets)
    existing: dict[str, Subnet] = {}
    for subnet in Subnet.objects.filter(system__in=systems):
        existing.setdefault(subnet.cidr, subnet)
    counts: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    kinds: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    parsed = [(ipaddress.ip_network(net.cidr), net) for net in nets if not net.transit]
    for asset in assets.values():
        try:
            address = ipaddress.ip_address((asset.ip_address or "").split(",")[0].strip())
        except ValueError:
            continue
        for network, net in parsed:
            if address in network:
                if asset.kind != Asset.Kind.NETWORK:
                    counts[net.cidr][asset.system_id] += 1
                kinds[net.cidr][asset.kind] += 1
    changed = []
    for network, net in parsed:
        device = ", ".join(index.name_of.get(asset, "") for asset in net.routers[:2])
        zone = _zone_of(net.name, net.zone) or (Subnet.Zone.USER if kinds[net.cidr].get(Asset.Kind.WORKSTATION, 0) > kinds[net.cidr].get(Asset.Kind.SERVER, 0)
                                               else Subnet.Zone.SERVER if kinds[net.cidr].get(Asset.Kind.SERVER) else Subnet.Zone.OTHER)
        subnet = existing.get(net.cidr)
        if subnet is None and net.beyond and not counts.get(net.cidr):
            continue                                      # the link out of the enclave: no machine is on it, and the picture draws it as the way out
        over = ", ".join(sorted({index.name_of.get(asset, "") for asset, _port, _address in net.managed} - {""})[:3])
        described = (f"Routed on {device} ({_port_of(net, net.routers[0])})" if device else
                     f"Its gateway, {net.gateway}, is an address no device on file has" if net.beyond else
                     f"{over} {'is' if ',' not in over else 'are'} managed over it ({net.managed[0][1]}); no device on file routes it" if over else "")[:300]
        if subnet is None:
            owners = counts.get(net.cidr) or {}
            known_by = net.devices or net.managed
            home = max(owners, key=owners.get) if owners else (assets[known_by[0][0]].system_id if known_by else system.pk)
            subnet = Subnet(system_id=home, name=net.name[:80], cidr=net.cidr, vlan=net.vlan, zone=zone, gateway=net.gateway, origin=Subnet.Origin.DEVICES,
                            device=device[:255], created_by=by[:150], description=described)
            subnet.save()
            existing[net.cidr] = subnet
            changed.append(subnet)
            continue
        if subnet.origin == Subnet.Origin.PERSON or not (net.routers or net.beyond):
            continue                                      # (a subnet devices are only on, and none routes: nothing of it is put right by them)
        if described and (not subnet.description or WRITTEN_HERE.search(subnet.description)) and subnet.description != described:
            subnet.description = described                # what was written here of who routes it follows what the devices say now
            subnet.save(update_fields=["description"])
        before = (subnet.vlan, subnet.gateway, subnet.device, subnet.origin)
        subnet.vlan = net.vlan or subnet.vlan
        subnet.gateway = net.gateway or subnet.gateway
        subnet.device = device[:255] or subnet.device
        subnet.origin = Subnet.Origin.DEVICES
        if not subnet.name or subnet.name == subnet.cidr:
            subnet.name = net.name[:80]
        if before != (subnet.vlan, subnet.gateway, subnet.device, subnet.origin):
            subnet.save()
            changed.append(subnet)
    return changed


# --------------------------------------------------------------------------- #
# For the pages
# --------------------------------------------------------------------------- #
def where_is(system: System, *, asset: int = 0, name: str = "", mac: str = "", was: str = "") -> tuple[str, str, object] | None:
    """Where a machine that does not answer at `was` has been seen since, by anything on file: (the address, by what,
    when), or None when nothing saw it anywhere else. For a scan to say "it was seen at … since" of a host whose
    address has changed (an address handed out by DHCP does), in the place of only "no answer".

    The machine is the asset the scan names, else the asset that held `was`, else whatever a scan of the network saw
    under the same name or MAC address. A sighting counts only where it is newer than the last one at `was`, and where
    the machine was seen itself: a switch's or a router's table, a discovery, a host scan, its agent. What a scan result
    or a checklist recorded is somebody's list, and says nothing of where the machine is now."""
    found = for_system(system)
    was = (was or "").split("/")[0].strip()
    wanted = short(name)
    asset_id = asset or found.holder.get(was)
    if asset_id:
        presence = found.presence.get(asset_id)
        sightings = [item for item in (presence.sightings if presence is not None else ()) if item.when is not None and item.address]
        here = max((item.when for item in sightings if item.address == was), default=None)
        elsewhere = [item for item in sightings if item.address != was and item.tier in ("device", "seen", "host", "epo") and (here is None or item.when > here)
                     and found.holder.get(item.address) == asset_id]
        if elsewhere:
            best = max(elsewhere, key=lambda item: (item.when, -RANK[item.tier]))
            return best.address, best.label, best.when
    if not wanted and not mac:
        return None
    for evidence in Evidence.objects.filter(pk__in=[scan["pk"] for scan in found.scans]).order_by("-captured_at"):
        for host in evidence.facts.get("hosts", []):
            if host.get("state") != "up" or host.get("address") == was:
                continue
            names = {short(value) for value in list(host.get("names") or []) + [host.get("smb_name") or ""] if value}
            if (wanted and wanted in names) or (mac and host.get("mac") == mac):
                return host["address"], "nmap" if evidence.kind == Evidence.Kind.NMAP else "the discovery", evidence.captured_at
    return None
