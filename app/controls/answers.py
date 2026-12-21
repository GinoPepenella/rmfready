"""What answers one control: the services around the hosts, and the hosts themselves.

  around the hosts   the facility, the network and the enterprise services: the capabilities applied to the ATO, and
                     the STIG checklists of its network devices and enterprise services
  on the hosts       the hosts and their applications, from their STIG checklists

A capability reaches a control through the CCIs its mapping names, a STIG check through the CCIs its rule cites, and
DISA's CCI list places each CCI in a control. Where the same CCI is answered on both sides, one requirement is met
twice; where the two sides answer different CCIs of one control, each covers a part of it.

A CCI nearly every STIG rule cites (CM-6 b, AC-3, CM-7 a) counts as the same requirement on both sides only where a
capability enforces it for the whole boundary: a switch and a server that each meet it for their own settings have
each configured themselves. It is the rule the engine applies before it lets a capability take precedence over a host
finding (`engine.takes_precedence`).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from core.models import System

from . import engine
from .layers import APPLICATION, ENTERPRISE, FACILITY, HOST, LAYER_LABEL, LAYER_SHORT, NETWORK
from .models import AppliedCapability

NETWORK_SIDE = (FACILITY, NETWORK, ENTERPRISE)
HOST_SIDE = (HOST, APPLICATION)

TIED, HELD, NETWORK_ONLY, HOST_ONLY, UNPROTECTED = "tied", "held", "network", "host", "none"
TIE_LABEL = {
    TIED: "Both sides answer it",
    HELD: "Held around the hosts, the hosts are open",
    NETWORK_ONLY: "Around the hosts only",
    HOST_ONLY: "Hosts only",
    UNPROTECTED: "Not answered",
}


@dataclass
class Source:
    """One thing that answers a control: an applied capability, or the checklists of one STIG."""

    name: str
    kind: str                 # "capability" | "stig"
    layer: str
    wide: bool = False        # a capability that enforces the requirement for the whole boundary, not only for itself
    passing: int = 0          # check results that pass (a STIG)
    open: int = 0             # check results that are open (a STIG)
    key: str = ""             # the capability's key in the catalog
    pk: int | None = None     # the benchmark in the STIG library

    @property
    def layer_label(self) -> str:
        return LAYER_LABEL[self.layer]

    @property
    def layer_short(self) -> str:
        return LAYER_SHORT[self.layer]

    @property
    def protects(self) -> bool:
        return self.kind == "capability" or self.passing > 0

    @property
    def tip(self) -> str:
        if self.kind == "capability":
            return (f"{self.layer_label} capability\n"
                    + ("Enforces the requirement for the whole boundary" if self.wide else "Meets the requirement on its own platform"))
        return (f"{self.layer_label} · STIG checklists\n{self.passing:,} check result{'s' if self.passing != 1 else ''} pass"
                + (f", {self.open:,} open" if self.open else ""))


@dataclass
class Tie:
    """One control, read from both sides."""

    control: engine.ControlStatus
    kind: str
    network: list[Source] = field(default_factory=list)
    hosts: list[Source] = field(default_factory=list)
    same: list[str] = field(default_factory=list)       # CCIs answered on both sides: the same requirement, twice
    own: list[str] = field(default_factory=list)        # catch-all CCIs each side meets for its own components (see the module's note)
    held: list[str] = field(default_factory=list)       # CCIs with an open host finding an applied capability takes precedence over
    ccis_network: int = 0     # CCIs of the control the network side answers
    ccis_host: int = 0        # CCIs of the control the hosts answer
    wide: bool = False        # a capability on the network side enforces it for the whole boundary
    host_pass: int = 0
    host_open: int = 0

    @property
    def label(self) -> str:
        return TIE_LABEL[self.kind]

    @property
    def proof(self) -> str:
        """How the mappings show the tie: 'cci' the same requirement on both sides, 'control' different requirements
        of the one control, '' for a control only one side answers."""
        if self.kind not in (TIED, HELD):
            return ""
        return "cci" if self.same or self.held else "control"

    @property
    def network_names(self) -> list[str]:
        return [s.name for s in self.network if s.protects]

    @property
    def host_names(self) -> list[str]:
        return [s.name for s in self.hosts]

    @property
    def mark(self) -> str:
        """One character for the wall of ties, so that the kind of tie never rests on colour: '=' the same CCI on both
        sides, '+' both sides at the control, '!' the hosts open under the network side, '' one side only."""
        if self.kind == TIED:
            return "=" if self.same else "+"
        return "!" if self.kind == HELD else ""

    @property
    def tip(self) -> str:
        """The tie in a few lines: what shows it, and who answers the control on each side."""
        lines = [self.label + (f": the same CCI ({', '.join(self.same[:3])}{'…' if len(self.same) > 3 else ''})" if self.kind == TIED and self.same else "")]
        for side, names in (("Network side", self.network_names), ("On the hosts", self.host_names)):
            if names:
                lines.append(f"{side}: {', '.join(names[:3])}" + (f" and {len(names) - 3} more" if len(names) > 3 else ""))
        if self.control.offset:
            lines.append(f"{self.control.offset:,} open finding{'s' if self.control.offset != 1 else ''} answered by a capability")
        return "\n".join(lines)


def _sources(layers: dict, keys, capability_keys: dict[str, str], benchmark_pks: dict[str, int]) -> list[Source]:
    """What speaks for a control on one side, the strongest first: capabilities, then the STIGs whose checks pass, then
    those with open checks only."""
    found: list[Source] = []
    for key in keys:
        layer = layers.get(key)
        if layer is None:
            continue
        for name, wide in layer.capability_rows:
            found.append(Source(name=name, kind="capability", layer=key, wide=wide, key=capability_keys.get(name, "")))
        for name, (passing, still_open) in layer.by_source.items():
            if passing or still_open:
                found.append(Source(name=name, kind="stig", layer=key, passing=passing, open=still_open, pk=benchmark_pks.get(name)))
    found.sort(key=lambda s: (s.kind != "capability", not s.wide, not s.passing, -s.passing, s.name))
    return found


def _protects(layers: dict, keys) -> bool:
    return any(key in layers and layers[key].protects for key in keys)


def _catch_all() -> frozenset[int]:
    """The CCIs nearly every STIG rule cites (CM-6 b, AC-3, CM-7 a)."""
    return engine._catch_all_ccis(engine._refdata_stamp())


def _same_requirement(state: engine.CciState, catch_all: frozenset[int]) -> bool:
    """Both sides answer this CCI: is it one requirement met twice? Yes, unless it is a catch-all CCI that each side
    meets only for its own components (no capability enforces it for the whole boundary)."""
    if state.pk not in catch_all:
        return True
    return any(state.layers[key].system_wide for key in NETWORK_SIDE if key in state.layers)


def _links(system: System, applied=None, benchmark_layer=None) -> tuple[dict[str, str], dict[str, int]]:
    """Where a source's name leads: {capability name: its key in the catalog}, {STIG title: its benchmark in the library}."""
    if applied is None:
        applied = AppliedCapability.objects.filter(system=system).select_related("capability")
    if benchmark_layer is None:
        benchmark_layer = engine._benchmark_layers(system)
    capability_keys = {a.capability.name: a.capability.key for a in applied}
    benchmark_pks: dict[str, int] = {}
    for pk, (_layer, title) in benchmark_layer.items():
        benchmark_pks.setdefault(title, pk)
    return capability_keys, benchmark_pks


def tie_of(row: engine.ControlStatus, capability_keys: dict[str, str], benchmark_pks: dict[str, int]) -> Tie:
    """One control read from both sides. `row` is a control with evidence, evaluated with its per-CCI detail."""
    net = _protects(row.layers, NETWORK_SIDE)
    host = _protects(row.layers, HOST_SIDE)
    host_open = sum(row.layers[key].open for key in HOST_SIDE if key in row.layers)
    if net and host:
        kind = TIED
    elif net:
        kind = HELD if host_open else NETWORK_ONLY
    elif host:
        kind = HOST_ONLY
    else:
        kind = UNPROTECTED
    tie = Tie(control=row, kind=kind, host_open=host_open,
              host_pass=sum(row.layers[key].passing for key in HOST_SIDE if key in row.layers),
              network=_sources(row.layers, NETWORK_SIDE, capability_keys, benchmark_pks),
              hosts=_sources(row.layers, HOST_SIDE, capability_keys, benchmark_pks),
              wide=any(row.layers[key].system_wide for key in NETWORK_SIDE if key in row.layers))
    catch_all = _catch_all()
    for state in row.ccis:
        on_network = _protects(state.layers, NETWORK_SIDE)
        on_hosts = _protects(state.layers, HOST_SIDE)
        tie.ccis_network += on_network
        tie.ccis_host += on_hosts
        if on_network and on_hosts:
            (tie.same if _same_requirement(state, catch_all) else tie.own).append(state.cci_id)
        if state.status == "compensated":
            tie.held.append(state.cci_id)
    return tie


def control_tie(system: System, row: engine.ControlStatus) -> Tie | None:
    """The tie of one control, for its own page (`row` evaluated with detail). None where nothing speaks to it."""
    if not row.has_own_evidence:
        return None
    return tie_of(row, *_links(system))


def held_findings_by_capability(system: System, cfg: dict) -> tuple[int, dict[int, int]]:
    """Open host findings an applied capability takes precedence over: how many there are (each finding once, whatever
    the number of CCIs its rule cites), and how many each applied capability answers.

    Counted the way the STIG figures count them (posture/facts.py): by rule, where the capability holds one of the
    CCIs the rule cites, for the categories the tailoring lets a capability take precedence over.
    """
    from django.db.models import Count

    from stigs.models import Finding

    precedence = engine.Precedence(system, cfg)
    allowed = [cat for cat in (1, 2, 3) if cfg["controls"]["offset_cats"].get(f"cat{cat}")]
    if not allowed or not (precedence.by_cci or precedence.edits.added):
        return 0, {}
    statuses = [Finding.Status.OPEN] + ([Finding.Status.NOT_REVIEWED] if cfg["stig"]["not_reviewed_counts_open"] else [])
    per_rule: dict[tuple, list] = {}       # (rule, category, status) -> [findings, the applied capabilities that hold them]
    for rule_id, severity, status, cci, n in (
        Finding.objects.filter(system=system, counted=True, accepted=False, status__in=statuses, severity__in=allowed)
        .values_list("rule_id", "severity", "status", "rule__cci_refs").annotate(n=Count("id")).order_by()
    ):
        entry = per_rule.setdefault((rule_id, severity, status), [n, set()])
        entry[1] |= precedence.holders(rule_id, cci)
    total = 0
    by_capability: dict[int, int] = {}
    for n, holders in per_rule.values():
        if holders:
            total += n
        for applied_id in holders:
            by_capability[applied_id] = by_capability.get(applied_id, 0) + n
    return total, by_capability
