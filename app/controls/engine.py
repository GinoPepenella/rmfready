"""Control status: what answers each control of an ATO, and whether that is enough.

Three kinds of evidence meet at the CCI, the unit DISA uses to tie a requirement to a control:

  STIG results   every checklist finding whose rule cites the CCI (pass, open, not reviewed)
  capabilities   network and enterprise mechanisms applied to the ATO whose mapping names the CCI
  POA&M          eMASS POA&M items that name the control

A CCI is

  pass         its STIG checks pass
  open         at least one STIG check on it is open (or not reviewed, when that counts as open)
  compensated  open on the hosts, but a capability applied to the ATO answers the same CCI and
               so takes precedence (where the tailoring lets it: `takes_precedence` below)
  accepted     the only findings left on it are covered by a risk acceptance (risk/services.py)
  attested     no STIG check speaks to it; an applied capability answers it
  none         nothing speaks to it

and a control rolls its CCIs up:

  satisfied    something speaks to it and nothing is left open
  partial      partially satisfied: a host finding is open on it, and a capability answers that
               same requirement. The finding stays open in STIG compliance; the control is not
               unsatisfied, because the requirement is met at another layer
  accepted     nothing is left open, but a weakness on it is carried under a risk acceptance
  poam         something is open, and an active POA&M item names the control
  open         something is open and untracked (not satisfied)
  none         no evidence
  na           marked not applicable for this ATO

Which CCIs belong to a control depends on the ATO's catalog revision (controls/refdata.py).

Every piece of evidence also belongs to a defense-in-depth *layer* (controls/layers.py): the host,
the application, the network, an enterprise service, the facility. A control keeps what each layer
says about it, so the pages can show where it is protected more than once.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache

from django.core.cache import cache
from django.db.models import Count
from django.utils import timezone

from core.models import DataVersion, Setting, System
from poam.models import PoamItem
from stigs.models import Finding

from . import refdata
from .layers import CAPABILITY_LAYERS, HOST, LAYER_KEYS, LAYER_LABEL, LAYER_SHORT, benchmark_layer, capability_layer
from .models import AppliedCapability, CapabilityMapping, Cci, CciRef, Control, ControlState

SATISFIED, PARTIAL, ACCEPTED, POAM, OPEN, NONE, NA = "satisfied", "partial", "accepted", "poam", "open", "none", "na"
STATUS_LABEL = {SATISFIED: "Satisfied", PARTIAL: "Partially satisfied", ACCEPTED: "Risk accepted", POAM: "On POA&M", OPEN: "Not satisfied",
                NONE: "No evidence", NA: "Not applicable"}
# Satisfied is the darker green, partially satisfied the lighter one.
STATUS_TONE = {SATISFIED: "good-strong", PARTIAL: "good-soft", ACCEPTED: "accent", POAM: "warning", OPEN: "critical", NONE: "muted", NA: "muted"}
STATUS_ORDER = [OPEN, POAM, PARTIAL, ACCEPTED, SATISFIED, NONE, NA]
EVIDENCED = (SATISFIED, PARTIAL, ACCEPTED, POAM, OPEN)
CCI_LABEL = {"pass": "Passing", "open": "Open", "compensated": "Open, answered by a capability", "accepted": "Risk accepted",
             "attested": "Attested", "none": "No evidence"}
CCI_TONE = {"pass": "good-strong", "open": "critical", "compensated": "good-soft", "accepted": "accent", "attested": "good-strong", "none": "muted"}


@dataclass
class Coverage:
    """One applied capability component answering one CCI."""

    applied_id: int
    capability: str
    capability_key: str
    component: str
    scope: str
    origin: str
    provider: str
    offsets: bool  # takes precedence over an open host finding on this CCI (set when the ATO is evaluated)
    counts: bool = True  # applied in the mode that lets it take precedence at all (not "evidence only")
    requirements: list = field(default_factory=list)
    why: str = ""
    layer: str = "enterprise"  # the defense-in-depth layer the component protects at
    # It answers this CCI only for the STIG rules that were named for it by hand (AppliedCapability.rules_added): it
    # holds those findings, and says nothing of the requirement otherwise.
    rule_only: bool = False


CLAIMED_LABEL = "Controls added for this ATO"
RULES_LABEL = "STIG rules added for this ATO"


@dataclass
class RuleEdits:
    """What was said by hand, for one ATO, about single STIG rules: which applied capability answers a rule that no
    mapped CCI of it reaches, and which does not answer a rule that one does."""

    added: dict[int, set[int]] = field(default_factory=dict)      # rule pk -> applied capabilities that answer it
    removed: dict[int, set[int]] = field(default_factory=dict)    # rule pk -> applied capabilities that do not
    cover: dict[int, Coverage] = field(default_factory=dict)      # applied capability -> how it is shown where it answers a named rule

    @property
    def rules(self) -> set[int]:
        return set(self.added) | set(self.removed)


@dataclass
class Layer:
    """What one defense-in-depth layer says about one control."""

    key: str
    passing: int = 0  # STIG checks at this layer that pass
    open: int = 0  # STIG checks at this layer that are open (or not reviewed), risk-accepted ones left out
    accepted: int = 0
    capabilities: list[str] = field(default_factory=list)
    system_wide: bool = False  # one of those capabilities enforces the requirement for the whole boundary
    scopes: dict = field(default_factory=dict)  # capability name -> True when it enforces the requirement system-wide
    sources: list[str] = field(default_factory=list)  # benchmark titles behind the STIG checks
    by_source: dict = field(default_factory=dict)  # benchmark title -> [checks that pass, checks that are open]

    @property
    def capability_rows(self) -> list[tuple[str, bool]]:
        return [(name, bool(self.scopes.get(name))) for name in self.capabilities]

    @property
    def label(self) -> str:
        return LAYER_LABEL[self.key]

    @property
    def short(self) -> str:
        return LAYER_SHORT[self.key]

    @property
    def protects(self) -> bool:
        """Something at this layer positively answers the control."""
        return bool(self.passing or self.capabilities)

    @property
    def state(self) -> str:
        """'strong' protects with nothing open, 'partial' protects but has open checks, 'gap' only open checks."""
        if self.protects:
            return "partial" if self.open else "strong"
        return "gap" if self.open else ("accepted" if self.accepted else "none")

    @property
    def mark(self) -> str:
        """One character beside the layer's name, so its state is never carried by colour alone."""
        return {"strong": "✓", "partial": "±", "gap": "!", "accepted": "A", "none": ""}[self.state]

    @property
    def state_label(self) -> str:
        return {"strong": "protects the control", "partial": "protects the control, with open checks", "gap": "open checks only",
                "accepted": "risk-accepted findings only", "none": "says nothing"}[self.state]

    @property
    def tip(self) -> str:
        """What this layer contributes, in one line per kind of evidence."""
        lines = []
        if self.passing or self.open:
            lines.append(f"{self.passing:,} check{'s' if self.passing != 1 else ''} pass" + (f", {self.open:,} open" if self.open else ""))
        if self.accepted:
            lines.append(f"{self.accepted:,} risk accepted or on the POA&M")
        if self.sources:
            lines.append(", ".join(self.sources[:4]) + (f" and {len(self.sources) - 4} more" if len(self.sources) > 4 else ""))
        for name, wide in self.capability_rows:
            lines.append(f"{name} ({'system-wide' if wide else 'the device itself'})")
        return "\n".join(lines)


@dataclass
class CciState:
    cci_id: str
    pk: int
    item: str
    native: bool
    definition: str = ""
    legacy: bool = False  # DISA's list places the CCI in Revision 3 only; it is read here by control number
    nf: int = 0
    na: int = 0
    open: dict = field(default_factory=lambda: {1: 0, 2: 0, 3: 0})  # still counted against the control
    offset: dict = field(default_factory=lambda: {1: 0, 2: 0, 3: 0})  # open findings a capability compensates
    accepted: dict = field(default_factory=lambda: {1: 0, 2: 0, 3: 0})  # unresolved findings under a risk acceptance
    not_reviewed: int = 0
    coverage: list[Coverage] = field(default_factory=list)
    status: str = "none"
    # What each defense-in-depth layer says about this one requirement (kept with the per-CCI detail): the same
    # requirement answered at two layers is the strictest proof of depth a mapping can give.
    layers: dict[str, Layer] = field(default_factory=dict)

    @property
    def layer_list(self) -> list[Layer]:
        return [self.layers[key] for key in LAYER_KEYS if key in self.layers]

    @property
    def protecting(self) -> list[Layer]:
        return [layer for layer in self.layer_list if layer.protects]

    @property
    def depth(self) -> int:
        """How many layers positively answer this requirement."""
        return len(self.protecting)

    @property
    def open_total(self) -> int:
        return sum(self.open.values())

    @property
    def accepted_total(self) -> int:
        return sum(self.accepted.values())

    @property
    def offset_total(self) -> int:
        return sum(self.offset.values())

    @property
    def label(self) -> str:
        return CCI_LABEL[self.status]

    @property
    def tone(self) -> str:
        return CCI_TONE[self.status]


@dataclass
class ControlStatus:
    control_id: str
    title: str
    family: str
    sort_key: str
    in_scope: bool
    status: str = NONE
    by_stig: bool = False
    by_capability: bool = False
    open: dict = field(default_factory=lambda: {1: 0, 2: 0, 3: 0})
    offset: int = 0
    accepted: int = 0  # unresolved findings on it that are under a risk acceptance
    passing: int = 0
    not_reviewed: int = 0
    ccis_total: int = 0
    ccis_evidenced: int = 0
    capabilities: list[str] = field(default_factory=list)
    poam: list[int] = field(default_factory=list)
    poam_accepted: bool = False
    note: str = ""
    ccis: list[CciState] = field(default_factory=list)
    layers: dict[str, Layer] = field(default_factory=dict)
    # What the checklists, scans and capabilities on file make of it by themselves, before what the monitoring platform
    # says of the control is counted (the method: controls.monitoring). The two are the same where it says nothing.
    evidence_status: str = NONE
    monitoring: str = ""            # how the monitoring platform has the control, as conmon reads it ('' when it does not say)
    monitoring_product: str = ""    # ... and which product says so ("Q-Compliance")
    by_monitoring: bool = False     # the status is the platform's: the evidence here said nothing, or said less

    @property
    def layer_list(self) -> list[Layer]:
        """The layers that say anything about the control, in the fixed layer order."""
        return [self.layers[key] for key in LAYER_KEYS if key in self.layers]

    @property
    def protecting(self) -> list[Layer]:
        return [layer for layer in self.layer_list if layer.protects]

    @property
    def depth(self) -> int:
        """How many layers positively answer the control."""
        return len(self.protecting)

    @property
    def capability_layer(self) -> str:
        """For a control that rests on capabilities alone: the layer of the strongest of them."""
        found = [layer.key for layer in self.protecting if layer.capabilities]
        return next((key for key in CAPABILITY_LAYERS if key in found), found[0] if found else "")

    @property
    def label(self) -> str:
        # 5.4: findings an ongoing POA&M item documents are set aside, and the control says where they are: on the
        # POA&M. "Risk accepted" is said of what somebody accepted.
        if self.status == ACCEPTED and self.poam and not self.poam_accepted:
            return STATUS_LABEL[POAM]
        return STATUS_LABEL[self.status]

    @property
    def tone(self) -> str:
        return STATUS_TONE[self.status]

    @property
    def open_total(self) -> int:
        return sum(self.open.values())

    @property
    def source(self) -> str:
        """What a satisfied control rests on: 'stig', 'capability' or 'both' ('' when not satisfied)."""
        if self.status != SATISFIED:
            return ""
        if self.by_monitoring:
            return "monitoring"
        if self.by_stig and self.by_capability:
            return "both"
        return "stig" if self.by_stig else "capability"

    @property
    def source_label(self) -> str:
        return {"stig": "STIG results", "capability": "Capability", "both": "STIG results and capability", "": "",
                "monitoring": self.monitoring_product or "The monitoring platform"}[self.source]

    @property
    def glyph(self) -> str:
        """One letter for the control wall, so status is never carried by colour alone."""
        if self.status == SATISFIED:
            return {"stig": "S", "capability": "C", "both": "B", "monitoring": self.monitoring_glyph}[self.source]
        if self.status == ACCEPTED and self.poam and not self.poam_accepted:
            return "P"          # (5.4) closed because the POA&M documents it: said as the label says it, on the POA&M
        return {PARTIAL: "½", ACCEPTED: "A", POAM: "P", OPEN: "!", NONE: "", NA: "–"}[self.status]

    @property
    def has_evidence(self) -> bool:
        return self.status in EVIDENCED

    @property
    def has_own_evidence(self) -> bool:
        """Something on file here speaks to it. A control only the monitoring platform assesses has a status and no
        layer to count, so the defense-in-depth figures leave it out."""
        return self.evidence_status in EVIDENCED

    @property
    def monitoring_glyph(self) -> str:
        """The letter of a control that is satisfied because the monitoring platform has it so: Q for Qmulos, M for another."""
        return "Q" if self.monitoring_product.upper().startswith("Q") else "M"


@dataclass
class Evaluation:
    system_id: int
    revision: str
    baseline: str
    controls: dict[str, ControlStatus]
    unmapped_checks: int = 0
    derived_refs: int = 0  # findings read through a reference carried over from the other revision

    @property
    def in_scope(self) -> list[ControlStatus]:
        return [c for c in self.controls.values() if c.in_scope]

    @property
    def outside(self) -> list[ControlStatus]:
        """Controls with evidence that are not in the ATO's control set."""
        return [c for c in self.controls.values() if not c.in_scope and c.has_evidence]

    def counts(self) -> dict[str, int]:
        out = {status: 0 for status in STATUS_ORDER}
        for c in self.in_scope:
            out[c.status] += 1
        return out

    def summary(self) -> dict:
        counts = self.counts()
        scoped = self.in_scope
        applicable = len(scoped) - counts[NA]
        evidenced = sum(counts[status] for status in EVIDENCED)
        sources = {"stig": 0, "capability": 0, "both": 0, "monitoring": 0}
        depth = {"d0": 0, "d1": 0, "d2": 0, "d3": 0}  # controls with evidence, by how many layers protect them (d3: three or more)
        layers = {key: 0 for key in LAYER_KEYS}  # controls each layer protects
        capability_only = {key: 0 for key in CAPABILITY_LAYERS}  # satisfied by a capability alone, by its layer
        layered_satisfied = single_point = 0
        product = ""
        for c in scoped:
            if c.source:
                sources[c.source] += 1
            if c.by_monitoring and not product:
                product = c.monitoring_product
            if not c.has_own_evidence:
                continue
            reach = c.depth
            depth[f"d{min(reach, 3)}"] += 1
            for layer in c.protecting:
                layers[layer.key] += 1
            if c.status == SATISFIED:
                if reach >= 2:
                    layered_satisfied += 1
                if c.source == "capability":
                    capability_only[c.capability_layer or "enterprise"] += 1
                    if len(c.capabilities) == 1:
                        single_point += 1
        documented_controls = sum(1 for c in scoped if c.status == ACCEPTED and c.poam and not c.poam_accepted)
        return {
            "total": len(scoped),
            "applicable": applicable,
            "evidenced": evidenced,
            "coverage_pct": round(100.0 * evidenced / applicable, 1) if applicable else None,
            "satisfied_pct": round(100.0 * counts[SATISFIED] / evidenced, 1) if evidenced else None,
            **counts,
            "sources": sources,
            "monitoring_product": product,      # the platform whose word is counted for any control of the set ('' when none is)
            "by_monitoring": sum(1 for c in scoped if c.by_monitoring),
            "offset_findings": sum(c.offset for c in scoped),
            "accepted_findings": sum(c.accepted for c in scoped),
            # (5.4) of the controls counted as accepted, those closed because the POA&M documents their findings (they read
            # "On POA&M"): what is left of `accepted` is what somebody risk accepted
            "documented_controls": documented_controls,
            "risk_accepted_controls": counts[ACCEPTED] - documented_controls,
            "open_untracked": counts[OPEN],
            "outside": len(self.outside),
            "unmapped_checks": self.unmapped_checks,
            "depth": depth,
            "layers": layers,
            "layered": depth["d2"] + depth["d3"],
            "layered_pct": round(100.0 * (depth["d2"] + depth["d3"]) / evidenced, 1) if evidenced else None,
            "layered_satisfied": layered_satisfied,
            "capability_only": capability_only,
            "single_point": single_point,
        }

    def families(self) -> list[dict]:
        rows: dict[str, dict] = {}
        for c in sorted(self.in_scope, key=lambda c: c.sort_key):
            row = rows.setdefault(c.family, {"family": c.family, "controls": [], **{s: 0 for s in STATUS_ORDER}})
            row["controls"].append(c)
            row[c.status] += 1
        for row in rows.values():
            evidenced = sum(row[status] for status in EVIDENCED)
            row["total"] = len(row["controls"])
            row["evidenced"] = evidenced
            row["satisfied_pct"] = round(100.0 * row[SATISFIED] / evidenced, 1) if evidenced else None
        return list(rows.values())




# --------------------------------------------------------------------------- #
# Reference data, cached per process until the reference files change
# --------------------------------------------------------------------------- #
def _refdata_stamp() -> str:
    state = Setting.get(refdata.STATE_KEY, {}) or {}
    return f"{state.get('controls', '')[:12]}:{state.get('cci', '')[:12]}"


@lru_cache(maxsize=4)
def _catalog(revision: str, stamp: str) -> dict:
    controls = {c.control_id: c for c in Control.objects.filter(revision=revision)}
    refs: dict[int, list[tuple[int, str, bool]]] = defaultdict(list)  # control pk -> [(cci pk, item, native)]
    for control_pk, cci_pk, item, native in CciRef.objects.filter(control__revision=revision).values_list("control_id", "cci_id", "item", "native"):
        refs[control_pk].append((cci_pk, item, native))
    families = {}
    for c in controls.values():
        families.setdefault(c.family, c.family_name)
    by_pk = {c.pk: control_id for control_id, c in controls.items()}
    cci_controls: dict[int, set[str]] = defaultdict(set)  # CCI pk -> control ids of this revision
    for control_pk, pairs in refs.items():
        for cci_pk, _item, _native in pairs:
            cci_controls[cci_pk].add(by_pk[control_pk])
    # CCIs the list places in neither revision (Revision 3 only): no reference of theirs is native anywhere.
    placed = set(CciRef.objects.filter(native=True).values_list("cci_id", flat=True))
    legacy = frozenset(cci_pk for cci_pk in cci_controls if cci_pk not in placed)
    return {"controls": controls, "refs": refs, "families": families, "cci_controls": cci_controls, "legacy": legacy}


@lru_cache(maxsize=1)
def _cci_names(stamp: str) -> dict[int, tuple[str, str]]:
    return {pk: (cci_id, definition) for pk, cci_id, definition in Cci.objects.values_list("pk", "cci_id", "definition")}


def catalog(revision: str) -> dict:
    return _catalog(revision, _refdata_stamp())


def family_names(revision: str) -> dict[str, str]:
    return catalog(revision)["families"]


# --------------------------------------------------------------------------- #
# The control set of an ATO
# --------------------------------------------------------------------------- #
BASELINE_NOTE = {
    "dcsa": "From the DAAPM's table of security controls for the Moderate-Low-Low baseline (Revision 4). Check it against the "
            "control set eMASS shows for the system; tailoring beyond the overlay needs the Authorizing Official's approval.",
    "dcsa_r5": "This is the Revision 5 Moderate-Low-Low baseline: every control CNSSI No. 1253 (29 July 2022, Appendix D) selects "
               "for confidentiality Moderate, integrity Low and availability Low. Check it against the control set eMASS shows "
               "for the system, and upload that list where they differ.",
    "dcsa_r5_overlay": "This is the Revision 5 Moderate-Low-Low baseline of CNSSI No. 1253 (29 July 2022, Appendix D), less the "
                       "controls the DCSA overlay does not select for this type of system. The overlay is the DAAPM's and is "
                       "applied by control number. Check the set against what eMASS shows for the system, and upload that list "
                       "where they differ.",
}


def baseline_ids(system: System) -> set[str] | None:
    """Control ids in the ATO's control set; None when the set is 'whatever has evidence'."""
    controls = catalog(system.revision)["controls"]
    kind = system.baseline
    if kind == System.Baseline.EVIDENCE:
        return None
    if kind == System.Baseline.CUSTOM:
        return {cid for cid in (system.custom_controls or []) if cid in controls}
    if kind == System.Baseline.QMULOS:
        return monitoring_set(system)["ids"]
    if kind in (System.Baseline.LOW, System.Baseline.MODERATE, System.Baseline.HIGH):
        flag = f"baseline_{kind}"
        return {cid for cid, c in controls.items() if getattr(c, flag) and not c.withdrawn}
    if kind == System.Baseline.LIBRARY:
        chosen = system.library_set
        return {cid for cid in (chosen.controls if chosen else []) if cid in controls}
    if kind == System.Baseline.CNSSI:
        if system.revision != "5":
            return set()        # the table on file is the 2022 one, for Revision 5 (the ATO's form does not offer it otherwise)
        return {cid for cid in refdata.cnssi_baseline(*system.levels) if cid in controls and not controls[cid].withdrawn}
    if kind in refdata.published_keys():
        published = refdata.baseline_set(kind, system.revision)
        return {cid for cid in (published["controls"] if published else []) if cid in controls and not controls[cid].withdrawn}
    column = {System.Baseline.DCSA_MLL: None, System.Baseline.DCSA_ISOL: "isol", System.Baseline.DCSA_MUSA: "musa",
              System.Baseline.DCSA_SUSA: "susa"}[kind]
    if system.revision == "5":
        # Revision 5 has a Moderate-Low-Low baseline of its own (CNSSI No. 1253, 2022). The DCSA overlay for the
        # type of system then takes out what it does not select, by control number.
        removed = {row["id"] for row in refdata.dcsa_overlay()["controls"] if column is not None and not row[column]}
        return {cid for cid in refdata.cnssi_baseline("m", "l", "l") if cid in controls and not controls[cid].withdrawn and cid not in removed}
    chosen = [row["id"] for row in refdata.dcsa_overlay()["controls"] if column is None or row[column]]
    out: set[str] = set()
    for cid in chosen:
        row = controls.get(cid)
        if row is None:
            continue
        if not row.withdrawn:
            out.add(cid)
        else:
            out.update(s for s in (row.successors or []) if s in controls and not controls[s].withdrawn)
    return out


def baseline_available(kind: str, revision: str) -> bool:
    """Can an ATO of this revision be given this control set? (A published baseline exists for the revisions it was
    published for; the CNSSI No. 1253 table on file is the 2022 one, for Revision 5.)"""
    if kind == System.Baseline.CNSSI:
        return str(revision) == "5"
    if kind in refdata.published_keys():
        return refdata.baseline_set(kind, revision) is not None
    return kind in System.Baseline.values


def monitoring_control_ids(system: System) -> set[str]:
    """The controls the monitoring platform holds for an ATO (the ids of what conmon read of them), whatever it says of
    each. Q-Compliance keeps one row per control that is applied to a system, so the rows are the set."""
    from conmon.models import ControlReading

    return set(ControlReading.objects.filter(system=system, feed__enabled=True).values_list("control_id", flat=True))


def monitoring_set(system: System) -> dict:
    """The control set that follows the monitoring platform: {"ids", "held", "moved", "unknown", "library", "read_at"}.

    `ids` are the controls of the ATO's revision; a control the platform holds that this revision has withdrawn is
    taken as what it became (`moved`), as for the other sets written for the revision before, and one the catalog on
    file does not know is left out (`unknown`)."""
    from conmon.models import ControlReading

    controls = catalog(system.revision)["controls"]
    held = monitoring_control_ids(system)
    ids: set[str] = set()
    moved, unknown = [], []
    for cid in held:
        row = controls.get(cid)
        if row is None:
            unknown.append(cid)
        elif not row.withdrawn:
            ids.add(cid)
        else:
            became = [s for s in (row.successors or []) if s in controls and not controls[s].withdrawn]
            ids.update(became)
            (moved if became else unknown).append(cid)
    newest = ControlReading.objects.filter(system=system, feed__enabled=True).order_by("-observed_at").first()
    return {"ids": ids, "held": len(held), "moved": sorted(moved), "unknown": sorted(unknown),
            "library": str((newest.detail or {}).get("library", "")) if newest else "", "read_at": newest.observed_at if newest else None,
            "product": (newest.feed.product or "The monitoring platform") if newest else "Q-Compliance"}


def monitoring_statuses(system: System, cfg: dict) -> dict[str, tuple[str, str]]:
    """{control id: (how the monitoring platform has it, the product that says so)} where the method has what it says
    count (controls.monitoring.count), else nothing. The newest reading of a control is the one that speaks."""
    if not ((cfg.get("controls") or {}).get("monitoring") or {}).get("count"):
        return {}
    from conmon.models import ControlReading

    found: dict[str, tuple[str, str]] = {}
    for reading in ControlReading.objects.filter(system=system, feed__enabled=True).select_related("feed").order_by("observed_at", "id"):
        found[reading.control_id] = (reading.status, reading.feed.product or "The monitoring platform")
    return found


def with_monitoring(here: str, there: str, tracked: bool, against: bool) -> str | None:
    """What a control's status becomes when the monitoring platform's word is counted, or None where it changes nothing.

    Where nothing on file speaks to a control, the platform's assessment is its status. Where the evidence here has it
    satisfied and the platform's assessor found it wanting, it is not satisfied (`against`: the method could leave that
    out). Open findings on the hosts are never talked away by an assessment: such a control stays as the evidence has
    it, and the two differing is shown on the monitoring pages."""
    if there in ("compliant", "inherited"):
        return SATISFIED if here == NONE else None
    if there == "partial":
        return PARTIAL if here == NONE or (against and here == SATISFIED) else None
    if there == "noncompliant":
        # a control that is partially satisfied or risk accepted here is already counted as less than satisfied, for
        # reasons this side knows better (a capability, the AO's acceptance): the platform's finding leaves those alone
        return (POAM if tracked else OPEN) if here == NONE or (against and here == SATISFIED) else None
    if there == "na":
        return NA if here == NONE else None
    return None             # not assessed, or a status that was not recognised: it says nothing


def source_segments(summary: dict, capability: str = "Capability") -> list[dict]:
    """What the satisfied controls rest on, as the parts of one bar. The monitoring platform is a part where it answers any."""
    sources = summary["sources"]
    parts = [{"label": "STIG results", "value": sources["stig"], "tone": "1"}, {"label": capability, "value": sources["capability"], "tone": "2"},
             {"label": "Both", "value": sources["both"], "tone": "3"}]
    if sources.get("monitoring"):
        parts.append({"label": summary.get("monitoring_product") or "The monitoring platform", "value": sources["monitoring"], "tone": "4"})
    return parts


def baseline_note(system: System) -> str:
    kind = system.baseline
    if kind == System.Baseline.QMULOS:
        found = monitoring_set(system)
        if not found["held"]:
            return ("Nothing has been read from the monitoring platform for this ATO yet, so the set is empty. Connect to Splunk under "
                    "ConMon, and say which of Q-Compliance's systems this ATO is.")
        said = f"The {found['held']} controls {found['product']} holds for this system, as read on {timezone.localtime(found['read_at']):%d %b %Y %H:%M}."
        if found["library"] and f"rev. {system.revision}" not in found["library"].lower().replace("revision", "rev.").replace("rev ", "rev. "):
            said += f" It holds them under {found['library']}; this ATO is assessed under Revision {system.revision}, and the controls are matched by number."
        if found["moved"]:
            said += (f" {len(found['moved'])} that Revision {system.revision} withdrew are counted as the controls they became "
                     f"({', '.join(found['moved'][:4])}{'…' if len(found['moved']) > 4 else ''}).")
        if found["unknown"]:
            said += (f" {len(found['unknown'])} {'have' if len(found['unknown']) != 1 else 'has'} no counterpart in the Revision {system.revision} "
                     f"catalog on file and {'are' if len(found['unknown']) != 1 else 'is'} left out ({', '.join(found['unknown'][:6])}{'…' if len(found['unknown']) > 6 else ''}).")
        return said + " The set follows it: a control that is applied or taken off there is in or out of the set the next time it is read."
    if kind.startswith("dcsa"):
        if system.revision != "5":
            return BASELINE_NOTE["dcsa"]
        return BASELINE_NOTE["dcsa_r5" if kind == System.Baseline.DCSA_MLL else "dcsa_r5_overlay"]
    if kind == System.Baseline.CNSSI:
        if system.revision != "5":
            return "The CNSSI No. 1253 table on file is the 2022 one, for Revision 5: choose another control set for this Revision 4 ATO."
        c, i, a = (System.LEVELS[level] for level in system.levels)
        return (f"Every control CNSSI No. 1253 (29 July 2022, Appendix D) selects for confidentiality {c}, integrity {i} and availability {a}. "
                "Its overlays (privacy, classified information, space platform and the others) are not applied: check the set against "
                "what eMASS or Xacta shows for the system, and upload that list where they differ.")
    published = refdata.baseline_set(kind, system.revision) if kind in refdata.published_keys() else None
    if published is not None:
        catalog_ids = catalog(system.revision)["controls"]
        missing = [cid for cid in published["controls"] if cid not in catalog_ids or catalog_ids[cid].withdrawn]
        left = (f" {len(missing)} of them are not active controls of the Revision {system.revision} catalog on file and are left out "
                f"({', '.join(missing[:6])}{'…' if len(missing) > 6 else ''}).") if missing else ""
        return (f"{published['name']} as its publisher lists it ({published['published_as']}, version {published['version']}, "
                f"{published['modified']}): the {len(published['controls'])} controls it selects, by number.{left} The publisher's "
                "parameter values and added requirements are not part of what is checked here; where the system's own list differs, upload it.")
    if kind in refdata.published_keys():
        return f"{system.get_baseline_display()} was not published for Revision {system.revision}: choose another control set."
    if kind == System.Baseline.LIBRARY:
        chosen = system.library_set
        if chosen is None:
            return "The library control set this ATO used is no longer on file: choose another control set."
        return (f"{chosen.name}: {len(chosen.controls)} controls" + (f", issued by {chosen.issuer}" if chosen.issuer else "")
                + (f". Source: {chosen.source}" if chosen.source else "") + f". Loaded {chosen.created_at:%d %b %Y}.")
    return ""


def baseline_source(system: System) -> str:
    """Where the ATO's control set comes from, in a few words (shown beside the set's name)."""
    kind = system.baseline
    if kind == System.Baseline.QMULOS:
        return "Q-Compliance, through Splunk"
    if kind.startswith("dcsa"):
        return "CNSSI No. 1253 (2022), Revision 5" if system.revision == "5" else "DAAPM table, Revision 4"
    if kind in (System.Baseline.LOW, System.Baseline.MODERATE, System.Baseline.HIGH, System.Baseline.PRIVACY):
        return "NIST SP 800-53B" if system.revision == "5" else "NIST SP 800-53 Revision 4, Appendix D"
    if kind == System.Baseline.CNSSI:
        return "CNSSI No. 1253 (2022), Appendix D"
    if kind.startswith("fedramp"):
        return "FedRAMP's OSCAL profile"
    if kind.startswith("cms"):
        return "CMS ARS 5.0 control profile"
    if kind == System.Baseline.LIBRARY:
        chosen = system.library_set
        return (chosen.issuer or "library") if chosen else ""
    return ""


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #
def _benchmark_layers(system: System) -> dict[int, tuple[str, str]]:
    """Per benchmark with a checklist in the ATO: (layer, short title)."""
    from stigs.models import Benchmark, short_title

    rows = Benchmark.objects.filter(checklists__system=system, checklists__counted=True).distinct().values_list("pk", "title", "stig_id", "layer")
    return {pk: (benchmark_layer(title or "", stig_id or "", layer or ""), short_title(title) or stig_id) for pk, title, stig_id, layer in rows}


def _stig_by_cci(system: System, apart=()) -> tuple[dict[int, dict], int]:
    """Per CCI: what the STIG results say, in all and per defense-in-depth layer; and the number of findings citing no CCI.

    {'nf': n, 'na': n, 'open': {cat: n}, 'nr': {cat: n}, 'accepted': {cat: n},
     'layers': {layer: {'pass': n, 'open': n, 'nr': n, 'accepted': n, 'sources': {benchmark, ...},
                        'by': {benchmark: [pass, open, not reviewed, accepted]}}},
     'rules': {rule pk: {'open': {cat: n}, 'nr': {cat: n}}}}

    The unresolved findings of the rules in `apart` (those a capability was told by hand that it does, or does not,
    answer) are not in 'open' and 'nr' but under 'rules', so that each can be decided on its own.
    """
    out: dict[int, dict] = {}
    layer_of = _benchmark_layers(system)
    findings = Finding.objects.filter(system=system, counted=True)  # a STIG the ATO took out of its metrics says nothing here
    rows = findings.values_list("rule__cci_refs", "rule__benchmark_id", "status", "severity", "accepted").annotate(n=Count("id")).order_by()
    unmapped = 0
    for cci, benchmark_id, status, severity, accepted, n in rows:
        if cci is None:
            if status != Finding.Status.NOT_APPLICABLE:
                unmapped += n
            continue
        entry = out.get(cci)
        if entry is None:
            entry = out[cci] = {"nf": 0, "na": 0, "open": {1: 0, 2: 0, 3: 0}, "nr": {1: 0, 2: 0, 3: 0}, "accepted": {1: 0, 2: 0, 3: 0},
                                "layers": {}, "rules": {}}
        if status == Finding.Status.NOT_APPLICABLE:
            entry["na"] += n
            continue
        layer_key, source = layer_of.get(benchmark_id, (HOST, ""))
        slot = entry["layers"].get(layer_key)
        if slot is None:
            slot = entry["layers"][layer_key] = {"pass": 0, "open": 0, "nr": 0, "accepted": 0, "sources": set(), "by": {}}
        tally = [0, 0, 0, 0]
        if source:
            slot["sources"].add(source)
            tally = slot["by"].setdefault(source, tally)
        cat = severity if severity in (1, 2, 3) else 2
        if status == Finding.Status.NOT_A_FINDING:
            entry["nf"] += n
            slot["pass"] += n
            tally[0] += n
        elif accepted:
            entry["accepted"][cat] += n
            slot["accepted"] += n
            tally[3] += n
        elif status == Finding.Status.OPEN:
            entry["open"][cat] += n
            slot["open"] += n
            tally[1] += n
        else:
            entry["nr"][cat] += n
            slot["nr"] += n
            tally[2] += n
    apart = sorted(set(apart))
    for at in range(0, len(apart), 400):   # in parts: SQLite takes a limited number of values in one statement
        rows = (findings.filter(rule_id__in=apart[at:at + 400], accepted=False)
                .exclude(status__in=(Finding.Status.NOT_A_FINDING, Finding.Status.NOT_APPLICABLE))
                .values_list("rule__cci_refs", "status", "severity", "rule_id").annotate(n=Count("id")).order_by())
        for cci, status, severity, rule_pk, n in rows:
            entry = out.get(cci)
            if entry is None:
                continue
            cat = severity if severity in (1, 2, 3) else 2
            kind = "open" if status == Finding.Status.OPEN else "nr"
            entry[kind][cat] -= n
            own = entry["rules"].setdefault(rule_pk, {"open": {1: 0, 2: 0, 3: 0}, "nr": {1: 0, 2: 0, 3: 0}})
            own[kind][cat] += n
    return out, unmapped


MAX_RULE_EDITS = 400   # rules named by hand for one applied capability, each way
_SV_REVISED = re.compile(r"(?i)^(SV-\d+)r\d+(?:_rule)?$")


def rule_tokens(values) -> list[str]:
    """Rule identifiers as they are kept: 'sv-257777r1155676_rule' -> 'SV-257777R1155676', 'v-257777' -> 'V-257777';
    a STIG ID stays as it is written."""
    out: list[str] = []
    for value in values or []:
        token = " ".join(str(value or "").split())
        if not token:
            continue
        if re.match(r"(?i)^(sv|v)-", token):
            token = re.sub(r"(?i)_rule$", "", token).upper()
        if token not in out:
            out.append(token[:160])
    return out


def _sv_of(rule_id: str) -> str:
    """'xccdf_mil.disa.stig_rule_SV-257777r1155676_rule' or 'SV-257777r1155676_rule' -> 'SV-257777R1155676'."""
    found = re.search(r"(?i)SV-[^\s]+$", (rule_id or "").strip())
    return re.sub(r"(?i)_rule$", "", found.group(0)).upper() if found else ""


def rule_token(vuln_num: str, rule_id: str) -> str:
    """The identifier a rule is kept under when it is named by hand: its SV number without the revision
    ('SV-257777r1155676_rule' -> 'SV-257777'), so that what was said of the rule holds when DISA revises its wording."""
    sv = _sv_of(rule_id)
    revised = _SV_REVISED.match(sv)
    if revised:
        return revised.group(1).upper()
    return sv or (vuln_num or "").strip().upper()


def rule_matches(token: str, vuln_num: str, rule_ver: str, rule_id: str) -> bool:
    """Does a kept identifier name this rule? By Vuln ID, by STIG ID, or by SV number with or without its revision."""
    upper = token.upper()
    if upper == (vuln_num or "").upper() or (rule_ver and upper == rule_ver.upper()):
        return True
    if upper.startswith("SV-"):
        sv = _sv_of(rule_id)
        return sv == upper or (sv.startswith(upper + "R") and sv[len(upper) + 1:].isdigit())
    return False


def rules_named(tokens, system: System | None = None) -> dict[str, list]:
    """{identifier: [rules it names]} for identifiers as people write them. With `system`, only rules the ATO has a result for."""
    from django.db.models import Q

    from stigs.models import Rule

    tokens = rule_tokens(tokens)
    found: dict[str, list] = {token: [] for token in tokens}
    for at in range(0, len(tokens), 60):
        part = tokens[at:at + 60]
        wanted = Q(vuln_num__in=part)
        for token in part:
            if token.startswith("SV-"):
                wanted |= Q(rule_id__icontains=token)
            elif not token.startswith("V-"):
                wanted |= Q(rule_ver__iexact=token)
            else:
                wanted |= Q(vuln_num__iexact=token)
        rules = Rule.objects.filter(wanted)
        if system is not None:
            rules = rules.filter(pk__in=Finding.objects.filter(system=system).values("rule_id"))
        for rule in rules.select_related("benchmark").distinct():
            for token in part:
                if rule_matches(token, rule.vuln_num, rule.rule_ver, rule.rule_id):
                    found[token].append(rule)
    return found


@lru_cache(maxsize=2)
def _item_index(stamp: str):
    return refdata.ItemIndex()


def _coverage_by_cci(system: System, applied: list[AppliedCapability] | None = None) -> tuple[dict[int, list[Coverage]], dict[int, set[str]], RuleEdits]:
    """Per CCI: the applied capability components that answer it; per applied capability, the controls it excludes; and
    what was said by hand about single STIG rules.

    `applied` replaces what is stored for the ATO (used to preview a capability before it is applied).
    """
    coverage: dict[int, list[Coverage]] = defaultdict(list)
    excluded: dict[int, set[str]] = {}
    edits = RuleEdits()
    if applied is None:
        applied = list(AppliedCapability.objects.filter(system=system).select_related("capability"))
    named: dict[int, tuple[list[str], list[str]]] = {}
    for number, app in enumerate(applied):
        if app.status != AppliedCapability.Status.IMPLEMENTED:
            continue
        if app.pk is None:
            app.pk = -(number + 1)  # a preview row that is not stored
        excluded[app.pk] = set(app.excluded or [])
        counts = app.mode == AppliedCapability.Mode.RECOMMENDED
        keys = list(app.components or [])
        if not keys:
            continue
        default_layer = capability_layer("", app.capability.category)
        have: set[int] = set()
        rows = CapabilityMapping.objects.filter(component__capability=app.capability, component__key__in=keys).values_list(
            "cci_id", "scope", "origin", "component__label", "requirements", "why", "component__function"
        )
        for cci, scope, origin, component, requirements, why, function in rows:
            have.add(cci)
            default_layer = capability_layer(function or "", app.capability.category)
            coverage[cci].append(Coverage(
                applied_id=app.pk, capability=app.capability.name, capability_key=app.capability.key, component=component,
                scope=scope, origin=origin, provider=app.provider, offsets=False, counts=counts,
                requirements=requirements or [], why=why or "", layer=default_layer,
            ))
        # controls and CCIs it was said to answer for this ATO as well: the whole item, for the whole boundary
        if app.claimed:
            index = _item_index(_refdata_stamp())
            catch_all = _catch_all_ccis(_refdata_stamp())
            for item in app.claimed:
                for cci in index.resolve(str(item)):
                    if cci not in have:
                        have.add(cci)
                        # for the whole boundary, as the person who claimed it means it; except through the CCIs nearly
                        # every STIG rule cites, where a claim attests the control and holds no host finding
                        scope = CapabilityMapping.Scope.DEVICE if cci in catch_all else CapabilityMapping.Scope.SYSTEM
                        coverage[cci].append(Coverage(
                            applied_id=app.pk, capability=app.capability.name, capability_key=app.capability.key, component=CLAIMED_LABEL,
                            scope=scope, origin=CapabilityMapping.Origin.CUSTOM, provider=app.provider, offsets=False,
                            counts=counts, why=f"{item}: claimed for this ATO by the person who applied the capability.", layer=default_layer,
                        ))
        if counts and (app.rules_added or app.rules_removed):   # a capability that never takes precedence holds no rule either way
            named[app.pk] = (rule_tokens(app.rules_added), rule_tokens(app.rules_removed))
            edits.cover[app.pk] = Coverage(
                applied_id=app.pk, capability=app.capability.name, capability_key=app.capability.key, component=RULES_LABEL,
                scope=CapabilityMapping.Scope.DEVICE, origin=CapabilityMapping.Origin.CUSTOM, provider=app.provider, offsets=True, counts=True,
                why="Named by hand as a rule this capability answers.", layer=default_layer, rule_only=True,
            )
    if named:
        found = rules_named([token for added, removed in named.values() for token in added + removed], system)
        for applied_id, (added, removed) in named.items():
            for token in added:
                for rule in found.get(token, ()):
                    edits.added.setdefault(rule.pk, set()).add(applied_id)
            for token in removed:
                for rule in found.get(token, ()):
                    if applied_id not in edits.added.get(rule.pk, ()):   # named both ways: what was added by hand stands
                        edits.removed.setdefault(rule.pk, set()).add(applied_id)
    return coverage, excluded, edits


@lru_cache(maxsize=2)
def _catch_all_ccis(stamp: str) -> frozenset[int]:
    """The CCIs nearly every STIG rule cites (CM-6 b, AC-3, CM-7 a): no capability answers a host finding through them."""
    index = refdata.ItemIndex()
    found: set[int] = set()
    for spec in refdata.catalog_functions()["catch_all"]:
        found.update(index.resolve(spec))
    return frozenset(found)


def takes_precedence(cover: Coverage, cci_pk: int, cfg: dict, catch_all: frozenset[int] | None = None) -> bool:
    """Does this applied capability component take precedence over an open host finding on the CCI?

    Never when the capability was applied as evidence only. Always where it enforces the requirement
    for the whole boundary. Where it maps to the CCI for its own platform, when the tailoring says a
    capability takes precedence wherever it maps to the finding's CCI (the default), except through
    the catch-all CCIs.
    """
    if not cover.counts:
        return False
    if cover.scope == CapabilityMapping.Scope.SYSTEM:
        return True
    if cfg["controls"].get("precedence", "cci") != "cci":
        return False
    return cci_pk not in (catch_all if catch_all is not None else _catch_all_ccis(_refdata_stamp()))


class Precedence:
    """Which open host findings an applied capability takes precedence over, finding by finding.

    A capability holds a finding when its mapping takes precedence at one of the CCIs the finding's rule cites (and it was
    not told that it does not answer that rule, and claims a control of that CCI), or when it was told that it answers
    the rule.
    """

    def __init__(self, system: System, cfg: dict, applied: list[AppliedCapability] | None = None):
        coverage, self.excluded, self.edits = _coverage_by_cci(system, applied)
        catch_all = _catch_all_ccis(_refdata_stamp())
        self.cci_controls = catalog(system.revision)["cci_controls"]
        self.by_cci: dict[int, set[int]] = {}
        for cci, covers in coverage.items():
            holders = {c.applied_id for c in covers if takes_precedence(c, cci, cfg, catch_all) and self._claims(c.applied_id, cci)}
            if holders:
                self.by_cci[cci] = holders

    def _claims(self, applied_id: int, cci_pk: int | None) -> bool:
        """Does the applied capability claim a control this CCI belongs to (or does the CCI belong to none)?"""
        controls = self.cci_controls.get(cci_pk)
        return not controls or not controls <= self.excluded.get(applied_id, set())

    def holders(self, rule_pk: int, cci_pk: int | None) -> set[int]:
        """The applied capabilities that take precedence over an open finding of the rule through this CCI."""
        found = {applied_id for applied_id in self.edits.added.get(rule_pk, ()) if self._claims(applied_id, cci_pk)}
        mapped = self.by_cci.get(cci_pk)
        if mapped:
            found |= mapped - self.edits.removed.get(rule_pk, set())
        return found

    def holds(self, rule_pk: int, cci_pk: int | None) -> bool:
        return bool(self.holders(rule_pk, cci_pk))

    @property
    def ccis(self) -> set[int]:
        return set(self.by_cci)


def offsetting_ccis(system: System, cfg: dict, applied: list[AppliedCapability] | None = None) -> set[int]:
    """The CCIs on which an applied capability takes precedence over an open host finding."""
    return Precedence(system, cfg, applied).ccis


def _poam_by_control(system: System) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for pk, status, control_ids in PoamItem.objects.filter(system=system, status__in=PoamItem.ACTIVE).values_list("pk", "status", "control_ids"):
        for cid in control_ids or []:
            out[cid].append((pk, status))
    return out


def _layers_of(row: ControlStatus, state: CciState | None, key: str) -> list[Layer]:
    """The layer `key` of a control, made when it is first spoken for; and, where the per-CCI detail is kept, the same
    layer of the one requirement being read."""
    found = []
    for holder in (row, state):
        if holder is None:
            continue
        layer = holder.layers.get(key)
        if layer is None:
            layer = holder.layers[key] = Layer(key=key)
        found.append(layer)
    return found


def evaluate(system: System, cfg: dict, *, detail: bool = False, only: str | None = None,
             applied: list[AppliedCapability] | None = None) -> Evaluation:
    """Status of every control in the ATO's control set (and of any other control that has evidence).

    `detail` keeps the per-CCI breakdown on each control; `only` evaluates a single control id;
    `applied` evaluates as if those capabilities (and no others) were applied.
    """
    cat = catalog(system.revision)
    controls: dict[str, Control] = cat["controls"]
    refs = cat["refs"]
    legacy = cat["legacy"]
    names = _cci_names(_refdata_stamp())
    coverage, excluded, edits = _coverage_by_cci(system, applied)
    stig, unmapped = _stig_by_cci(system, edits.rules)
    poam = _poam_by_control(system)
    states = {s.control_id: s for s in ControlState.objects.filter(system=system)}
    nr_open = bool(cfg["stig"]["not_reviewed_counts_open"])
    may_offset = {c: bool(cfg["controls"]["offset_cats"].get(f"cat{c}")) for c in (1, 2, 3)}
    catch_all = _catch_all_ccis(_refdata_stamp())
    scope_ids = baseline_ids(system)
    said = monitoring_statuses(system, cfg)
    against = bool(((cfg.get("controls") or {}).get("monitoring") or {}).get("against"))

    evaluation = Evaluation(system_id=system.pk, revision=system.revision, baseline=system.baseline, controls={}, unmapped_checks=unmapped)
    for control_id, control in controls.items():
        if only is not None and control_id != only:
            continue
        if control.withdrawn and (scope_ids is None or control_id not in scope_ids):
            continue
        row = ControlStatus(control_id=control_id, title=control.title, family=control.family, sort_key=control.sort_key,
                            in_scope=scope_ids is not None and control_id in scope_ids)
        any_open = any_good = any_accepted = any_held = False
        for cci_pk, item, native in refs.get(control.pk, ()):
            s = stig.get(cci_pk)
            covers = [c for c in coverage.get(cci_pk, ()) if control_id not in excluded.get(c.applied_id, ())]
            if s is None and not covers and cci_pk in legacy:
                continue  # a Revision 3 requirement: part of the control only where a check or a capability still cites it
            row.ccis_total += 1
            for c in covers:
                c.offsets = takes_precedence(c, cci_pk, cfg, catch_all)
            # rules a capability was told that it answers here, although its mapping does not reach this CCI
            for rule_pk in (s["rules"] if s is not None else ()):
                for applied_id in edits.added.get(rule_pk, ()):
                    # (shown beside its own mapping too where that mapping does not take precedence here: the rule is held all the same)
                    if control_id not in excluded.get(applied_id, ()) and not any(c.applied_id == applied_id and (c.offsets or c.rule_only) for c in covers):
                        covers.append(edits.cover[applied_id])
            if s is None and not covers:
                if detail:
                    cci_id, definition = names.get(cci_pk, ("", ""))
                    row.ccis.append(CciState(cci_id=cci_id, pk=cci_pk, item=item, native=native, definition=definition))
                continue
            cci_id, definition = names.get(cci_pk, ("", ""))
            state = CciState(cci_id=cci_id, pk=cci_pk, item=item, native=native, definition=definition, coverage=covers,
                             legacy=cci_pk in legacy)
            offsetting = any(c.offsets for c in covers if not c.rule_only)
            if s is not None:
                state.nf, state.na = s["nf"], s["na"]
                state.not_reviewed = sum(s["nr"].values()) + sum(sum(own["nr"].values()) for own in s["rules"].values())
                state.accepted = dict(s["accepted"])
                for c in (1, 2, 3):
                    failing = s["open"][c] + (s["nr"][c] if nr_open else 0)
                    if failing and offsetting and may_offset[c]:
                        state.offset[c] = failing
                    else:
                        state.open[c] = failing
                # the rules that were decided by hand: held where a capability that was not told otherwise takes precedence
                # here, or where one was told that it answers the rule
                for rule_pk, own in s["rules"].items():
                    told_not = edits.removed.get(rule_pk, ())
                    held = (any(control_id not in excluded.get(applied_id, ()) for applied_id in edits.added.get(rule_pk, ()))
                            or any(c.offsets and not c.rule_only and c.applied_id not in told_not for c in covers))
                    for c in (1, 2, 3):
                        failing = own["open"][c] + (own["nr"][c] if nr_open else 0)
                        if failing and held and may_offset[c]:
                            state.offset[c] += failing
                        else:
                            state.open[c] += failing
                if not native and (state.nf or state.open_total or state.offset_total or state.accepted_total):
                    evaluation.derived_refs += state.nf + state.open_total + state.offset_total + state.accepted_total
                for key, slot in s["layers"].items():
                    # the control's layer, and (with the detail) this requirement's own
                    for layer in _layers_of(row, state if detail else None, key):
                        layer.passing += slot["pass"]
                        layer.open += slot["open"] + (slot["nr"] if nr_open else 0)
                        layer.accepted += slot["accepted"]
                        for source in sorted(slot["sources"]):
                            if source not in layer.sources:
                                layer.sources.append(source)
                        for source, tally in slot["by"].items():
                            have = layer.by_source.setdefault(source, [0, 0])
                            have[0] += tally[0]
                            have[1] += tally[1] + (tally[2] if nr_open else 0)
            for c in covers:
                wide = c.scope == CapabilityMapping.Scope.SYSTEM
                for layer in _layers_of(row, state if detail else None, c.layer):
                    if c.capability not in layer.capabilities:
                        layer.capabilities.append(c.capability)
                    layer.scopes[c.capability] = layer.scopes.get(c.capability, False) or wide
                    layer.system_wide = layer.system_wide or wide
            if state.open_total:
                state.status = "open"
            elif state.offset_total:
                state.status = "compensated"
            elif state.accepted_total:
                state.status = "accepted"
            elif state.nf:
                state.status = "pass"
            elif any(not c.rule_only for c in covers):
                state.status = "attested"
            else:
                state.status = "none"  # every check on it was not applicable
            if state.status != "none":
                row.ccis_evidenced += 1
            if state.status == "open":
                any_open = True
                for c in (1, 2, 3):
                    row.open[c] += state.open[c]
            if state.accepted_total:
                any_accepted = True
                row.accepted += state.accepted_total
            if state.status == "compensated":
                any_held = True
            if state.status in ("pass", "compensated", "attested"):
                any_good = True
            if state.status == "pass" or (state.nf and state.status in ("compensated", "accepted")):
                row.by_stig = True
            # a capability counts as answering the control where it stands alone, where it compensates a finding,
            # and where it backs up a requirement the STIG checks already pass (the control then rests on both)
            if state.status in ("compensated", "attested") or (state.status == "pass" and any(not c.rule_only for c in covers)):
                row.by_capability = True
            row.offset += state.offset_total
            row.passing += state.nf
            row.not_reviewed += state.not_reviewed
            for c in covers:
                if c.capability not in row.capabilities:
                    row.capabilities.append(c.capability)
            if detail:
                row.ccis.append(state)

        tracked = poam.get(control_id, [])
        row.poam = [pk for pk, _ in tracked]
        row.poam_accepted = bool(tracked) and all(status == PoamItem.Status.RISK_ACCEPTED for _, status in tracked)
        mark = states.get(control_id)
        if mark is not None:
            row.note = mark.note
        if mark is not None and mark.not_applicable:
            row.status = NA
        elif any_open:
            row.status = POAM if tracked else OPEN
        elif any_held:
            # open on the hosts, and a capability answers the same requirement: the capability takes precedence
            row.status = PARTIAL
        elif any_accepted:
            row.status = ACCEPTED
        elif any_good:
            row.status = SATISFIED
        elif tracked:
            row.status = POAM
        else:
            row.status = NONE
        row.evidence_status = row.status
        if control_id in said and row.status != NA:
            row.monitoring, row.monitoring_product = said[control_id]
            counted = with_monitoring(row.status, row.monitoring, bool(tracked), against)
            if counted is not None:
                row.status, row.by_monitoring = counted, True
        if scope_ids is None:
            row.in_scope = row.has_evidence or row.status == NA
        if row.in_scope or row.has_evidence or only is not None:
            evaluation.controls[control_id] = row
    return evaluation


def evaluation_for(system: System, cfg: dict) -> Evaluation:
    """The cached evaluation of an ATO (without per-CCI detail), valid until any data changes."""
    key = f"controls:{system.pk}:{DataVersion.current()}"
    cached = cache.get(key)
    if cached is None:
        cached = evaluate(system, cfg)
        cache.set(key, cached, 300)
    return cached
