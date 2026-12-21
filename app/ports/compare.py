"""What is open on a program's hosts, held against its PPSM.

Every source of open ports is put together host by host (a host is its asset where one is known, else its address):
what each host read of itself, what a port scan found, and the network evidence on file (an nmap result brought in, a
discovery). A port listening on the loopback address only is not reachable from anywhere else: it is listed apart and
needs no registration.

    not in the PPSM     a port open on a host (not loopback only) that no line of the PPSM covers, or that only a
                        line marked as not approved covers
    in the PPSM         covered by a line that is approved, or that does not say
    not seen            a line of the PPSM no host was seen with: it may no longer be used, or what was asked did not
                        reach it (UDP is seen only on a host that was read; a port scan asks TCP). A line for what the
                        hosts send out (direction "outbound") is not looked for: a host does not listen for it

Nothing here is part of the score.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

from .models import Observation, Ppsm, PpsmEntry
from .services import CLEAR_TEXT, service_of

SOURCE_LABEL = {"host": "Host scan", "scan": "Port scan", "nmap": "nmap", "sweep": "Discovery"}      # (5.7) a word or two each: the "Seen by" filter and column


def asset_index(system):
    """A finder: an address or a name -> the program's asset, or None."""
    by: dict[str, object] = {}
    for asset in system.assets.all():
        for value in [asset.hostname, asset.fqdn, (asset.fqdn or "").split(".")[0]] + [part.strip() for part in (asset.ip_address or "").replace(";", ",").split(",")]:
            if value:
                by.setdefault(value.strip().lower(), asset)

    def find(text: str):
        text = (text or "").strip().lower()
        return by.get(text) or (by.get(text.split(".")[0]) if text and not _is_ip(text) else None)

    return find


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


@dataclass
class Seen:
    """One port of one host, as every source saw it."""

    host: str                       # the key the host is grouped by
    name: str
    address: str
    asset_id: int | None
    facts_id: int | None
    protocol: str
    port: int
    exposed: bool = True
    bound: str = ""
    processes: list = field(default_factory=list)
    services: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    last_seen: datetime | None = None
    status: str = ""                # registered, unregistered, not_approved
    entry: PpsmEntry | None = None

    @property
    def service(self) -> str:
        return next((name for name in self.services if name), "") or service_of(self.protocol, self.port)

    @property
    def process(self) -> str:
        return ", ".join(self.processes[:3])

    @property
    def source_labels(self) -> str:
        return ", ".join(SOURCE_LABEL.get(source, source) for source in self.sources)

    @property
    def clear_text(self) -> bool:
        return (self.protocol, self.port) in CLEAR_TEXT


def observed(system) -> list[Seen]:
    """Every open port of the program's hosts, one per host and port, from every source."""
    from validation.models import Evidence

    find = asset_index(system)
    seen: dict[tuple, Seen] = {}

    def add(*, key_name: str, name: str, address: str, asset, facts_id, protocol: str, port: int, exposed: bool, bound: str, process: str, service: str, source: str, when):
        asset = asset or find(address) or find(name)
        host = f"a{asset.pk}" if asset is not None else (address or key_name).lower()
        label = (asset.hostname if asset is not None else "") or name or address or key_name
        entry = seen.get((host, protocol, port))
        if entry is None:
            entry = seen[(host, protocol, port)] = Seen(host=host, name=label, address=address or (asset.ip_address.split(",")[0].strip() if asset is not None and asset.ip_address else ""),
                                                        asset_id=asset.pk if asset is not None else None, facts_id=facts_id, protocol=protocol, port=port, exposed=exposed,
                                                        bound=bound, last_seen=when)
        else:
            # reachable from anywhere a source says: a port scan that reached it, or a host bound to more than the loopback
            entry.exposed = entry.exposed or exposed
            entry.bound = entry.bound or bound
            entry.facts_id = entry.facts_id or facts_id
            entry.address = entry.address or address
            if when and (entry.last_seen is None or when > entry.last_seen):
                entry.last_seen = when
        if process and process not in entry.processes:
            entry.processes.append(process)
        if service and service not in entry.services:
            entry.services.append(service)
        if source not in entry.sources:
            entry.sources.append(source)

    for row in Observation.objects.filter(system=system).select_related("asset"):
        add(key_name=row.host, name=row.name, address=row.address, asset=row.asset, facts_id=row.facts_id, protocol=row.protocol, port=row.port, exposed=row.exposed,
            bound=row.bound, process=row.process, service=row.service if row.source == Observation.Source.SCAN else "", source=row.source, when=row.last_seen)
    for item in Evidence.objects.filter(system=system, superseded=False, kind__in=(Evidence.Kind.NMAP, Evidence.Kind.SWEEP)).order_by("-captured_at")[:20]:
        for host in (item.facts or {}).get("hosts", []):
            if host.get("state") != "up":
                continue
            names = host.get("names") or []
            for port in host.get("ports") or []:
                try:
                    number = int(port.get("port"))
                except (TypeError, ValueError):
                    continue
                protocol = (port.get("proto") or "tcp").lower()
                if protocol not in ("tcp", "udp"):
                    continue
                add(key_name=host.get("address", ""), name=names[0].split(".")[0] if names else "", address=host.get("address", ""), asset=None, facts_id=None,
                    protocol=protocol, port=number, exposed=True, bound="", process="", service=port.get("service") or "", source=item.kind, when=item.captured_at)
    order = list(SOURCE_LABEL)
    for entry in seen.values():
        entry.sources.sort(key=order.index)
    return sorted(seen.values(), key=lambda entry: (entry.name.lower(), entry.protocol, entry.port))


@dataclass
class Comparison:
    ppsm: Ppsm | None
    entries: list
    ports: list                     # every Seen, loopback ones too
    exposed: list
    loopback: list
    unregistered: list              # not covered, or covered only by a line not approved
    registered: list
    stale: list                     # entries no host was seen with (outbound ones aside)
    outbound: list                  # entries for what the hosts send out, not seen: a host does not listen for those, so they are not looked for
    groups: list                    # the unregistered ones by protocol and port: [{protocol, port, service, hosts: [Seen], processes}]
    hosts: int                      # hosts with a port known
    udp_read: bool                  # whether any host told its UDP ports (only a host's own reading does)
    clear_text: list

    @property
    def unregistered_hosts(self) -> int:
        return len({seen.host for seen in self.unregistered})


def compare(system) -> Comparison:
    from . import ppsm as ppsm_files

    held = ppsm_files.current(system)
    entries = list(held.entries.all()) if held is not None else []
    ports = observed(system)
    exposed = [seen for seen in ports if seen.exposed]
    loopback = [seen for seen in ports if not seen.exposed]
    unregistered, registered = [], []
    used: set[int] = set()
    for seen in exposed:
        covering = [entry for entry in entries if entry.covers(seen.protocol, seen.port)]
        good = next((entry for entry in covering if entry.approved is not False), None)
        if good is not None:
            seen.status, seen.entry = "registered", good
            registered.append(seen)
        else:
            seen.status, seen.entry = ("not_approved", covering[0]) if covering else ("unregistered", None)
            unregistered.append(seen)
        used.update(entry.pk for entry in covering)
    outbound = [entry for entry in entries if entry.outbound and entry.pk not in used]
    stale = [entry for entry in entries if entry.pk not in used and not entry.outbound] if held is not None else []
    grouped: dict[tuple, dict] = {}
    for seen in unregistered:
        group = grouped.setdefault((seen.protocol, seen.port), {"protocol": seen.protocol, "port": seen.port, "service": seen.service, "hosts": [], "processes": [],
                                                                "status": seen.status, "clear_text": seen.clear_text})
        group["hosts"].append(seen)
        for process in seen.processes:
            if process not in group["processes"]:
                group["processes"].append(process)
    groups = sorted(grouped.values(), key=lambda group: (-len(group["hosts"]), group["protocol"], group["port"]))
    return Comparison(ppsm=held, entries=entries, ports=ports, exposed=exposed, loopback=loopback, unregistered=unregistered, registered=registered, stale=stale, outbound=outbound,
                      groups=groups, hosts=len({seen.host for seen in ports}), udp_read=any("host" in seen.sources and seen.protocol == "udp" for seen in ports),
                      clear_text=[seen for seen in exposed if seen.clear_text])
