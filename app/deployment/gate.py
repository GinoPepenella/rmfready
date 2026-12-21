"""Where a deployment stands, and the gate in front of authorizing it.

Nothing here is stored and nothing here can be set. Where a system stands is worked out from its requirements, and where
the deployment stands from its systems, every time somebody asks:

    a system      approved   an approval names it
                  blocked    a mandatory requirement failed, or a finding at the top severity is open on it without a
                             disposition
                  ready      every mandatory requirement is satisfied, or set Not Applicable or excepted by an approved
                             disposition; nothing blocks it; nothing about it waits for anybody
                  pending    anything else: something is not started, in progress, or waiting for a reviewer or a decision

    a deployment  approved             every system is approved
                  partly approved      some are (only where the policy allows a part to be approved)
                  blocked              a system is blocked, or a mandatory requirement of the deployment itself failed
                  ready for approval   every system is ready and so is the deployment itself
                  pending approval     nothing is blocked and nothing is left to do but decisions: dispositions and
                                       assessments that wait for somebody
                  partly ready         some systems are ready and others are not
                  in progress          none is ready yet
                  not started          no system has been added
                  cancelled

`evaluate()` also answers the one question the Authorize action asks: may this be approved, now, by this person, for
these systems. `authorize()` asks it again itself, inside the transaction that records the decision, from the records
as they are at that moment. What the page showed, what the form sent and what any column says are not consulted: there
is no column to say it. A request that names a status changes nothing, because no status is taken from a request.

The two checks at the top severity are part of the gate itself and not of any template: an open CAT I STIG finding or a
critical vulnerability without a disposition blocks the system it is on whatever its checklist asks, so that a
template without those requirements cannot be a way round them.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from django.db import transaction
from django.urls import reverse
from django.utils import timezone

from core.models import Asset, DataVersion, Setting

from . import evaluate
from .models import Approval, Deployment, Disposition, Event, Member, Requirement

APPROVED, BLOCKED, READY, PENDING = "approved", "blocked", "ready", "pending"
SYSTEM_LABEL = {APPROVED: "Approved", BLOCKED: "Blocked", READY: "Ready", PENDING: "Pending"}
SYSTEM_TONE = {APPROVED: "good-strong", BLOCKED: "critical", READY: "good", PENDING: "warning"}
DEPLOYMENT_LABEL = {"approved": "Approved", "partly_approved": "Partly approved", "blocked": "Deployment blocked", "ready": "Ready for approval", "pending_approval": "Pending approval",
                    "partial": "Partially ready", "in_progress": "In progress", "empty": "No systems yet", "cancelled": "Cancelled"}
DEPLOYMENT_TONE = {"approved": "good-strong", "partly_approved": "accent", "blocked": "critical", "ready": "good", "pending_approval": "accent", "partial": "warning",
                   "in_progress": "muted", "empty": "muted", "cancelled": "muted"}
POLICY_KEY = "deployment_policy"


class Refused(Exception):
    """An authorization that is not carried out, with the reason in words and what is outstanding."""

    def __init__(self, message: str, outstanding: list | None = None):
        super().__init__(message)
        self.outstanding = outstanding or []


# --------------------------------------------------------------------------- #
# Policy: what the organization allows, set by an administrator
# --------------------------------------------------------------------------- #
def policy() -> dict:
    """The organization's rules for deployments (Administration, Application settings).

    partial_approval   some systems of a deployment may be approved while others are not ready. Off unless the
                       organization says so: a deployment is then approved whole or not at all.
    two_person         whoever asked for a disposition does not decide it, and whoever handed a requirement in for review
                       does not assess it. On for an installation with accounts; a Windows program has one person.
    block_high         a high vulnerability without a disposition blocks a system, as a critical one always does.
    """
    from django.conf import settings

    stored = Setting.get(POLICY_KEY, {}) or {}
    return {"partial_approval": bool(stored.get("partial_approval", False)), "two_person": bool(stored.get("two_person", True)),
            "block_high": bool(stored.get("block_high", True))}


def set_policy(values: dict) -> dict:
    current = policy()
    current.update({key: bool(values[key]) for key in ("partial_approval", "two_person", "block_high") if key in values})
    Setting.put(POLICY_KEY, current)
    return current


# --------------------------------------------------------------------------- #
# What is outstanding, and where things stand
# --------------------------------------------------------------------------- #
@dataclass
class Item:
    """One thing that is outstanding: on which system, what, and where it is dealt with."""

    kind: str                # failed | finding | evidence | review | approval | open | inventory
    text: str
    system: str = ""         # the system's name ('' for the deployment itself)
    asset: int | None = None
    requirement: int | None = None
    key: str = ""
    url: str = ""
    blocks: bool = False     # it blocks (a failure), as against being merely not done yet
    severity: str = ""


@dataclass
class SystemState:
    member: Member
    status: str
    requirements: list = field(default_factory=list)
    outstanding: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    by_category: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return SYSTEM_LABEL[self.status]

    @property
    def tone(self) -> str:
        return SYSTEM_TONE[self.status]

    @property
    def asset(self):
        return self.member.asset

    @property
    def percent(self) -> int | None:
        """Requirements satisfied, of the required ones that apply (one set Not Applicable does not apply). It is a count
        of the rows on the page and nothing else: an excepted requirement is not satisfied, and is not counted as if it were."""
        applies = self.counts["applies"]
        return round(100 * self.counts["satisfied"] / applies) if applies else None

    @property
    def blockers(self) -> list:
        return [item for item in self.outstanding if item.blocks]


@dataclass
class Condition:
    key: str
    label: str
    met: bool
    detail: str


@dataclass
class Gate:
    deployment: Deployment
    status: str
    systems: list
    own: list                       # the requirements of the deployment as a whole
    own_outstanding: list
    conditions: list
    summary: dict
    policy: dict
    eligible: bool                  # may the whole deployment be authorized now
    ready_members: list             # the systems that could be approved now (all of them, when eligible)
    approvals: list = field(default_factory=list)

    @property
    def label(self) -> str:
        return DEPLOYMENT_LABEL[self.status]

    @property
    def tone(self) -> str:
        return DEPLOYMENT_TONE[self.status]

    @property
    def outstanding(self) -> list:
        return self.own_outstanding + [item for state in self.systems for item in state.outstanding]

    @property
    def blockers(self) -> list:
        return [item for item in self.outstanding if item.blocks]

    def as_record(self) -> dict:
        """The gate as it is written into an approval: every condition, the summary, every system's standing."""
        return {"status": self.status, "label": self.label, "summary": self.summary, "policy": self.policy,
                "conditions": [{"key": c.key, "label": c.label, "met": c.met, "detail": c.detail} for c in self.conditions],
                "systems": [{"asset": state.member.asset_id, "hostname": state.asset.hostname, "status": state.status, **state.counts} for state in self.systems],
                "outstanding": [{"kind": item.kind, "system": item.system, "text": item.text, "blocks": item.blocks} for item in self.outstanding][:400],
                "data_version": DataVersion.current(), "evaluated_at": timezone.now().isoformat()}


def _requirement_url(deployment: Deployment, requirement: Requirement) -> str:
    if requirement.member_id:
        return reverse("deployment_system", args=[deployment.pk, requirement.member_id]) + f"#r-{requirement.pk}"
    return reverse("deployment_detail", args=[deployment.pk]) + "#own"


def _outstanding_of(deployment: Deployment, requirement: Requirement, name: str, asset_id: int | None) -> list[Item]:
    """What one requirement leaves outstanding ([] when it is met, or is not held against the deployment: an optional
    check, and a required one that is not mandatory, are shown on the system's own page where they stand, failed or
    not, and hold nothing)."""
    if requirement.met or not requirement.required or not requirement.mandatory:
        return []
    url = _requirement_url(deployment, requirement)
    trace = requirement.trace or {}
    base = dict(system=name, asset=asset_id, requirement=requirement.pk, key=requirement.key, url=url, severity=requirement.severity)
    out: list[Item] = []
    if requirement.status == Requirement.Status.FAILED:
        out.append(Item("failed", f"{requirement.title}: {requirement.explanation}"[:500], blocks=requirement.mandatory, **base))
        for finding in (trace.get("findings") or [])[:8]:
            out.append(Item("finding", f"{finding.get('severity') or ''} {finding.get('label') or ''}".strip()[:300], blocks=requirement.mandatory,
                            **{**base, "url": finding.get("url") or url}))
        more = int(trace.get("findings_total") or 0) - min(8, len(trace.get("findings") or []))
        if more > 0:
            out.append(Item("finding", f"and {more} more", blocks=requirement.mandatory, **base))
        return out
    awaiting = trace.get("awaiting")
    if awaiting == "approval":
        pending = trace.get("pending") or {}
        out.append(Item("approval", f"{requirement.title}: a request to set it {'Not Applicable' if pending.get('kind') == 'na' else 'as an accepted risk'} "
                                    f"(by {pending.get('by') or 'somebody'}) awaits a decision.", **base))
    elif awaiting == "review":
        out.append(Item("review", f"{requirement.title}: uploaded for review by {requirement.submitted_by or 'somebody'}; awaiting an assessment.", **base))
    elif trace.get("expired"):
        out.append(Item("evidence", f"{requirement.title}: {requirement.explanation}"[:500], **base))
    elif requirement.status == Requirement.Status.NOT_STARTED and (requirement.evidence_kinds or requirement.method in ("stig", "vuln_scan", "config")):
        out.append(Item("evidence", f"{requirement.title}: {requirement.explanation}"[:500], **base))
    else:
        out.append(Item("open", f"{requirement.title}: {requirement.explanation}"[:500], **base))
    return out


def _counts(requirements: list) -> dict:
    required = [row for row in requirements if row.required]
    return {
        "total": len(requirements), "required": len(required), "mandatory": sum(1 for row in requirements if row.required and row.mandatory),
        "applies": sum(1 for row in required if row.status != Requirement.Status.NA),
        "satisfied": sum(1 for row in required if row.status == Requirement.Status.SATISFIED), "failed": sum(1 for row in required if row.status == Requirement.Status.FAILED),
        "na": sum(1 for row in required if row.status == Requirement.Status.NA), "exception": sum(1 for row in required if row.status == Requirement.Status.EXCEPTION),
        "in_progress": sum(1 for row in required if row.status == Requirement.Status.IN_PROGRESS),
        "not_started": sum(1 for row in required if row.status == Requirement.Status.NOT_STARTED),
        "optional_open": sum(1 for row in requirements if not row.required and not row.met),
    }


def _top_severity(deployment: Deployment, members: list[Member], rules: dict) -> dict[int, list[Item]]:
    """The gate's own check, whatever the templates ask: per system, the open CAT I STIG findings and the critical (and,
    where the policy says so, high) vulnerabilities that have no disposition. Read from the findings themselves.

    A disposition is: a risk acceptance of the ATO that covers the finding, a POA&M item that names it, or an exception
    of this deployment that names it and was approved (deployment.Disposition)."""
    from posture.facts import PoamIndex
    from stigs.models import Finding
    from vulns.models import VulnFinding

    ids = [member.asset_id for member in members if member.approved_at is None]
    out: dict[int, list[Item]] = defaultdict(list)
    if not ids:
        return out
    poam = PoamIndex(deployment.system)
    names = {member.asset_id: member.asset.hostname for member in members}
    # An exception that was asked for, approved by somebody who may and has not run out is a disposition of the findings
    # it names on that system (their Vuln IDs, their plugin numbers), and of no other: one that turns up later is open.
    excepted: dict[int, set[str]] = defaultdict(set)
    for item in Disposition.objects.filter(requirement__deployment=deployment, requirement__member__isnull=False, state=Disposition.State.APPROVED,
                                           kind=Disposition.Kind.EXCEPTION).select_related("requirement__member"):
        if item.in_force:
            excepted[item.requirement.member.asset_id].update(str(key) for key in (item.covers or {}).get("keys") or [])
    cat1: dict[int, list] = defaultdict(list)
    for asset_id, vuln_num in Finding.objects.filter(asset_id__in=ids, status="O", severity=1, accepted=False).values_list("asset_id", "rule__vuln_num"):
        if vuln_num not in poam.vulns and vuln_num not in excepted[asset_id]:
            cat1[asset_id].append(vuln_num)
    floor = 3 if rules["block_high"] else 4
    vulns: dict[int, list] = defaultdict(list)
    for asset_id, plugin, severity in VulnFinding.objects.filter(asset_id__in=ids, state=VulnFinding.State.OPEN, severity__gte=floor, accepted=False).values_list(
            "asset_id", "plugin__plugin_id", "severity"):
        if plugin not in poam.plugins and str(plugin) not in excepted[asset_id]:
            vulns[asset_id].append((severity, plugin))
    for asset_id, found in cat1.items():
        out[asset_id].append(Item("finding", f"{len(found)} open CAT I STIG finding{'s' if len(found) != 1 else ''} without a disposition "
                                             f"({', '.join(sorted(found)[:5])}{'…' if len(found) > 5 else ''})", system=names[asset_id], asset=asset_id, blocks=True,
                                  severity="critical", url=reverse("stig_findings") + f"?asset={asset_id}&status=O&cat=1"))
    for asset_id, found in vulns.items():
        critical = sum(1 for severity, _plugin in found if severity == 4)
        high = len(found) - critical
        words = " and ".join(part for part in (f"{critical} critical" if critical else "", f"{high} high" if high else "") if part)
        out[asset_id].append(Item("finding", f"{words} vulnerabilit{'ies' if len(found) != 1 else 'y'} without a disposition", system=names[asset_id], asset=asset_id, blocks=True,
                                  severity="critical", url=reverse("vuln_findings") + f"?asset={asset_id}"))
    return out


def evaluate_gate(deployment: Deployment, *, fresh: bool = False, by: str = "") -> Gate:
    """Where a deployment stands and whether it may be authorized. `fresh` works every requirement out again first,
    whatever was kept: that is what a decision is taken on."""
    from artifacts.models import Artifact

    evaluate.run(deployment, by=by, force=fresh)
    rules = policy()
    members = list(Member.objects.filter(deployment=deployment).select_related("asset", "template_version", "template_version__template", "approval", "subnet"))
    by_member: dict[int | None, list] = defaultdict(list)
    for requirement in Requirement.objects.filter(deployment=deployment).order_by("order", "id"):
        by_member[requirement.member_id].append(requirement)
    hard = _top_severity(deployment, members, rules)
    in_flight = defaultdict(int)
    for asset_id in Artifact.objects.filter(deployment=deployment, withdrawn_at__isnull=True, status__in=[Artifact.Status.UPLOADED, Artifact.Status.QUEUED, Artifact.Status.PROCESSING]
                                            ).values_list("asset_id", flat=True):
        in_flight[asset_id] += 1

    systems: list[SystemState] = []
    for member in members:
        requirements = by_member.get(member.pk, [])
        name = member.asset.hostname
        outstanding: list[Item] = []
        if member.approved_at is None:
            if not requirements:
                outstanding.append(Item("inventory", "No checklist applies to it yet: choose the template it is held to.", system=name, asset=member.asset_id,
                                        url=reverse("deployment_system", args=[deployment.pk, member.pk])))
            # (Until 5.2 a record that did not say its type and its operating system held the deployment. A system has
            # its checklist from the day it is added, and its scan and its checklist say what it runs: nothing is held
            # for a field nobody typed.)
            for requirement in requirements:
                outstanding += _outstanding_of(deployment, requirement, name, member.asset_id)
            # the same finding is not said twice: the gate's own check adds what no requirement of the checklist has said already
            said = any(item.kind in ("failed", "finding") and item.blocks and item.key in ("stig-cat1", "vuln-critical-high") for item in outstanding)
            outstanding += [item for item in hard.get(member.asset_id, []) if not (said and item.kind == "finding" and _already(outstanding, item))]
            if in_flight.get(member.asset_id):
                outstanding.append(Item("evidence", f"{in_flight[member.asset_id]} artifact{'s' if in_flight[member.asset_id] != 1 else ''} of it {'is' if in_flight[member.asset_id] == 1 else 'are'} still being read.",
                                        system=name, asset=member.asset_id, url=reverse("deployment_evidence") + f"?deployment={deployment.pk}"))
        status = APPROVED if member.approved_at is not None else BLOCKED if any(item.blocks for item in outstanding) else PENDING if outstanding else READY
        categories: dict[str, dict] = {}
        for requirement in requirements:
            if not requirement.required:
                continue
            cell = categories.setdefault(requirement.category, {"total": 0, "met": 0, "failed": 0, "waiting": 0})
            cell["total"] += 1
            cell["met"] += 1 if requirement.met else 0
            cell["failed"] += 1 if requirement.status == Requirement.Status.FAILED else 0
            cell["waiting"] += 1 if (requirement.trace or {}).get("awaiting") else 0
        for cell in categories.values():
            cell["tone"] = "critical" if cell["failed"] else "good" if cell["met"] == cell["total"] else "accent" if cell["waiting"] else "warning" if cell["met"] else "muted"
        systems.append(SystemState(member, status, requirements, outstanding, _counts(requirements), categories))

    own = by_member.get(None, [])
    own_outstanding: list[Item] = []
    for requirement in own:
        own_outstanding += _outstanding_of(deployment, requirement, "", None)
    loose = in_flight.get(None, 0)
    if loose:
        own_outstanding.append(Item("evidence", f"{loose} artifact{'s' if loose != 1 else ''} of the deployment {'is' if loose == 1 else 'are'} still being read.",
                                    url=reverse("deployment_evidence") + f"?deployment={deployment.pk}"))
    expected = deployment.expected_systems
    if not members:
        own_outstanding.append(Item("inventory", "No system has been added to the deployment.", url=reverse("deployment_detail", args=[deployment.pk]) + "#add"))
    elif expected and len(members) != expected:
        own_outstanding.append(Item("inventory", f"{len(members)} system{'s' if len(members) != 1 else ''} added, and the deployment is of {expected}: "
                                                 + ("add the rest, or correct the number expected." if len(members) < expected else "correct the number expected, or remove what is not part of it."),
                                    url=reverse("deployment_detail", args=[deployment.pk]) + "#add"))

    live = [state for state in systems if state.status != APPROVED]
    counts = {status: sum(1 for state in systems if state.status == status) for status in (APPROVED, BLOCKED, READY, PENDING)}
    everything = own_outstanding + [item for state in systems for item in state.outstanding]
    approved_exceptions = Disposition.objects.filter(requirement__deployment=deployment, state=Disposition.State.APPROVED).count()
    # the lines of the systems' checklists, counted the way the page of a deployment shows them (the required ones)
    shown = [(state.status, row) for state in systems for row in state.requirements if row.required] + [("", row) for row in own if row.required]
    waits = [row.waits_for for status, row in shown if status != APPROVED]
    summary = {
        "lines": len(shown), "lines_done": sum(1 for _status, row in shown if row.met), "files": waits.count("file"), "answers": waits.count("answer"), "for_issm": waits.count("issm"),
        "total": len(systems), "ready": counts[READY], "pending": counts[PENDING], "blocked": counts[BLOCKED], "approved": counts[APPROVED],
        "missing_evidence": sum(1 for item in everything if item.kind == "evidence"),
        "unresolved_findings": sum(1 for item in everything if item.kind in ("finding", "failed")),
        "outstanding_approvals": sum(1 for item in everything if item.kind in ("approval", "review")),
        "approved_exceptions": approved_exceptions, "expected": expected,
    }
    own_blocked = any(item.blocks for item in own_outstanding)
    waits_only = bool(everything) and all(item.kind in ("approval", "review") for item in everything)

    def said(kind: str, none: str, some: str) -> tuple[bool, str]:
        found = [item for item in everything if item.kind == kind]
        return (not found, none if not found else some.format(n=len(found), s="" if len(found) == 1 else "s",
                                                               systems=len({item.system for item in found if item.system})))

    inventory_ok, inventory_text = said("inventory", f"{len(systems)} system{'s' if len(systems) != 1 else ''} on the inventory, each described and held to a checklist.",
                                        "{n} thing{s} about the inventory to settle.")
    failures = [item for item in everything if item.kind == "failed"]
    opened = [item for item in everything if item.kind == "open"]
    evidence_ok, evidence_text = said("evidence", "Every artifact a requirement needs is in the repository and has been read.",
                                      "{n} requirement{s} lack evidence, or rest on evidence that is stale or still being read.")
    findings = [item for item in everything if item.kind == "finding"]
    decisions = [item for item in everything if item.kind == "approval"]
    reviews = [item for item in everything if item.kind == "review"]
    stig = _rollup(systems, ("stig-assessed",))
    scan = _rollup(systems, ("vuln-scan",))
    conditions = [
        Condition("inventory", "Every system of the deployment is on the inventory", inventory_ok and bool(systems), inventory_text if systems else "No system has been added."),
        Condition("requirements", "The mandatory requirements of every checklist are satisfied", not failures and not opened,
                  "None is failed or left to do." if not failures and not opened else f"{len(failures)} failed, {len(opened)} not done yet."),
        Condition("evidence", "The required artifacts were uploaded and processed", evidence_ok, evidence_text),
        Condition("stig", "A STIG checklist is on file for every system", stig[0], stig[1]),
        Condition("scans", "A current vulnerability scan is on file for every system", scan[0], scan[1]),
        Condition("findings", "Critical findings are remediated or formally dispositioned", not findings and not any(item.blocks and item.kind == "failed" for item in everything),
                  "No finding at the top severity is open without a disposition." if not findings else f"{len({item.system for item in findings})} system(s) carry findings without a disposition."),
        Condition("exceptions", "Every exception is documented and decided", not decisions,
                  f"{approved_exceptions} approved; none awaits a decision." if not decisions else f"{len(decisions)} await a decision."),
        Condition("reviews", "The reviews are complete", not reviews, "Nothing awaits a reviewer's assessment." if not reviews else f"{len(reviews)} await a reviewer's assessment."),
        Condition("blockers", "No mandatory blocker is unresolved", not any(item.blocks for item in everything),
                  "None." if not any(item.blocks for item in everything) else f"{sum(1 for item in everything if item.blocks)} unresolved."),
    ]
    eligible = bool(systems) and not deployment.cancelled and not everything and all(condition.met for condition in conditions) and bool(live)
    # a part of a deployment: the systems that are ready, where nothing of the deployment's own is outstanding
    ready_members = [state.member for state in systems if state.status == READY] if not own_outstanding and not deployment.cancelled else []

    if deployment.cancelled:
        status = "cancelled"
    elif not systems:
        status = "empty"
    elif not live:
        status = "approved"
    elif counts[BLOCKED] or own_blocked:
        status = "blocked"
    elif eligible:
        status = "ready"
    elif counts[APPROVED]:
        status = "partly_approved"
    elif waits_only:
        status = "pending_approval"
    elif counts[READY]:
        status = "partial"
    else:
        status = "in_progress"
    return Gate(deployment, status, systems, own, own_outstanding, conditions, summary, rules, eligible, ready_members,
                approvals=list(Approval.objects.filter(deployment=deployment)))


def _already(outstanding: list, item: Item) -> bool:
    """Has a requirement of the checklist already said that this kind of finding is open on the system?"""
    wanted = "stig-cat1" if "STIG" in item.text else "vuln-critical-high"
    return any(other.key == wanted and other.blocks for other in outstanding)


def _rollup(systems: list, keys: tuple) -> tuple[bool, str]:
    """Of the systems whose checklist asks for it, how many have it."""
    asked = done = 0
    for state in systems:
        rows = [row for row in state.requirements if row.key in keys and row.required]
        if not rows:
            continue
        asked += 1
        done += 1 if all(row.met for row in rows) else 0
    if not asked:
        return True, "No checklist of this deployment asks for one."
    return asked == done, f"{done} of {asked} system{'s' if asked != 1 else ''}."


def status_of(deployment: Deployment) -> Gate:
    """Where a deployment stands, for a page that lists several: kept in memory until the data changes."""
    from django.core.cache import cache

    from core.util import CACHE_SECONDS

    key = f"deployment:gate:{deployment.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        found = evaluate_gate(deployment)
        cache.set(f"deployment:gate:{deployment.pk}:{DataVersion.current()}", found, CACHE_SECONDS)       # (working it out may itself have moved the version on)
    return found


# --------------------------------------------------------------------------- #
# The decision
# --------------------------------------------------------------------------- #
def _snapshot(gate: Gate, chosen: list[Member]) -> tuple[list, list, list]:
    """What an approval rested on, as it stands: the systems, the evidence, the dispositions."""
    from artifacts.models import Artifact

    ids = {member.pk for member in chosen}
    systems = []
    for state in gate.systems:
        if state.member.pk not in ids:
            continue
        asset, version = state.asset, state.member.template_version
        systems.append({"asset": asset.pk, "hostname": asset.hostname, "ip": asset.ip_address, "os": asset.os_text, "type": asset.get_system_type_display() if asset.system_type else "",
                        "criticality": asset.get_criticality_display() if asset.criticality else "", "owner": asset.owner,
                        "template": version.template.name if version else "", "version": version.number if version else None, **state.counts,
                        "requirements": [{"key": row.key, "title": row.title, "status": row.status, "basis": row.basis, "mandatory": row.mandatory, "why": row.explanation[:400]}
                                         for row in state.requirements]})
    names = {member.asset_id: member.asset.hostname for member in chosen}
    # Each artifact once, whatever number of the systems it speaks of (a scan of five is one file): the systems are named.
    mine = Artifact.objects.filter(deployment=gate.deployment, withdrawn_at__isnull=True).filter(_of_assets(list(names))).values("pk")
    evidence = []
    for row in Artifact.objects.filter(pk__in=mine).select_related("asset").prefetch_related("subjects"):
        spoken = sorted({names[subject.asset_id] for subject in row.subjects.all() if subject.asset_id in names})
        evidence.append({"artifact": row.pk, "name": row.name, "sha256": row.sha256, "kind": row.get_kind_display(), "status": row.status_label, "review": row.get_review_display(),
                         "system": row.asset.hostname if row.asset_id else ", ".join(spoken), "uploaded_by": row.uploaded_by, "uploaded_at": row.uploaded_at.isoformat()})
    exceptions = [{"system": item.requirement.member.asset.hostname if item.requirement.member_id else "", "requirement": item.requirement.title, "kind": item.get_kind_display(),
                   "justification": item.justification, "reference": item.reference, "expires": item.expires_on.isoformat() if item.expires_on else "",
                   "requested_by": item.requested_by, "decided_by": item.decided_by, "decided_at": item.decided_at.isoformat() if item.decided_at else ""}
                  for item in Disposition.objects.filter(requirement__deployment=gate.deployment, state=Disposition.State.APPROVED).select_related("requirement", "requirement__member__asset")
                  # (the ones a line stands by: an acceptance of something that was fixed since, or that ran out, is no part of what the decision rests on)
                  if (item.requirement.member_id is None or item.requirement.member_id in ids) and item.in_force and item.requirement.basis == Requirement.Basis.DISPOSITION]
    # ... and what was answered "not applicable": the reason, who gave it, and that this approval accepted it
    for state in gate.systems:
        if state.member.pk not in ids:
            continue
        for row in state.requirements:
            if row.status == Requirement.Status.NA and row.answer == "na":
                exceptions.append({"system": state.asset.hostname, "requirement": row.title, "kind": "Not applicable (answered)", "justification": row.answer_note,
                                   "reference": "", "expires": "", "requested_by": row.answered_by, "decided_by": "accepted with this approval",
                                   "decided_at": row.answered_at.isoformat() if row.answered_at else ""})
    return systems, evidence, exceptions


def _of_assets(assets: list[int]):
    from django.db.models import Q

    return Q(asset_id__in=assets) | Q(asset__isnull=True) | Q(subjects__asset_id__in=assets)


# (5.7) An override: whoever may decide approves what the gate does not allow, after saying why. It is recorded on the
# approval, in the deployment's history and in the audit log, with what was outstanding at that moment, and it is shown
# wherever the approval is. It passes the gate and nothing else: no score, grade, finding or line of a checklist moves.
MIN_OVERRIDE = 20


def authorize(request, deployment: Deployment, *, comments: str = "", member_ids=None, override: str = "") -> Approval:
    """Approve a deployment, or the systems named. Raises Refused when it may not be approved, with what is outstanding.

    Everything is asked again here, of the records, at this moment, inside the transaction that writes the approval:
    who is asking, what the policy allows, and where every system stands. `override` is the justification of an
    approval the gate does not allow (the deployment is not ready, a system named is not ready, the policy does not
    allow a part): with it the approval is recorded as one taken by override, with what was outstanding then."""
    from core.audit import audit
    from core.permissions import can

    user = request.user
    if not can(user, "deploy_decide"):
        raise Refused("Your role does not authorize a deployment.")
    reason = " ".join((override or "").split())
    if override and len(reason) < MIN_OVERRIDE:
        raise Refused(f"An approval by override is recorded with its justification: write at least a sentence ({MIN_OVERRIDE} characters).")
    with transaction.atomic():
        locked = Deployment.objects.select_for_update().get(pk=deployment.pk)
        if locked.cancelled:
            raise Refused("The deployment was cancelled.")
        gate = evaluate_gate(locked, fresh=True, by=user.get_username())
        live = [state for state in gate.systems if state.status != APPROVED]
        if not live:
            raise Refused("Every system of the deployment is approved already.")
        set_aside: list[str] = []                      # what the gate said, that the override sets aside
        if member_ids is None:
            if not gate.eligible:
                if not reason:
                    raise Refused("The deployment is not ready to be authorized: " + _why(gate), gate.outstanding)
                set_aside.append("The deployment is not ready to be authorized: " + _why(gate))
            chosen, scope = [state.member for state in live], Approval.Scope.FULL
        else:
            wanted = {int(pk) for pk in member_ids}
            if not wanted:
                raise Refused("Name the systems to approve.")
            unknown = wanted - {state.member.pk for state in gate.systems}
            if unknown:
                raise Refused("A system that was named is not part of this deployment.")
            if not gate.policy["partial_approval"] and len(wanted & {state.member.pk for state in live}) < len(live):
                if not reason:
                    raise Refused("The organization's policy does not allow a part of a deployment to be approved: it is approved whole, when every system is ready.")
                set_aside.append("The organization's policy does not allow a part of a deployment to be approved.")
            if gate.own_outstanding:
                if not reason:
                    raise Refused("The deployment's own requirements are not met: " + "; ".join(item.text for item in gate.own_outstanding[:3]), gate.own_outstanding)
                set_aside.append("The deployment's own requirements are not met: " + "; ".join(item.text for item in gate.own_outstanding[:3]))
            not_ready = [state for state in live if state.member.pk in wanted and state.status != READY]
            if not_ready:
                words = ", ".join(f"{state.asset.hostname} ({state.label.lower()})" for state in not_ready[:8])
                if not reason:
                    raise Refused(f"Not ready: {words}. Only a system that is ready is approved.", [item for state in not_ready for item in state.outstanding])
                set_aside.append(f"Not ready: {words}.")
            chosen = [state.member for state in live if state.member.pk in wanted]
            if not chosen:
                raise Refused("Every system that was named is approved already.")
            scope = Approval.Scope.FULL if len(chosen) == len(live) else Approval.Scope.PARTIAL
        by_override = bool(set_aside)
        ids = {member.pk for member in chosen}
        overridden = ([{"system": "", "kind": "gate", "text": text[:600]} for text in set_aside]
                      + [{"system": item.system, "kind": item.kind, "text": item.text[:600]} for item in gate.own_outstanding]
                      + [{"system": item.system, "kind": item.kind, "text": item.text[:600]} for state in gate.systems if state.member.pk in ids for item in state.outstanding]
                      )[:400] if by_override else []
        systems, evidence, exceptions = _snapshot(gate, chosen)
        now = timezone.now()
        note = (comments or "").strip()
        if reason and not by_override:
            note = (note + ("\n" if note else "") + reason).strip()      # an override that was not needed: the words are kept as comments
        approval = Approval.objects.create(
            deployment=locked, decision=Approval.Decision.APPROVED, scope=scope, decided_by=user.get_username(), decided_name=getattr(user, "label", "") or "",
            decided_role=getattr(user, "role", ""), decided_at=now, comments=note, systems=systems, evidence=evidence, exceptions=exceptions, gate=gate.as_record(),
            override=by_override, override_reason=reason[:4000] if by_override else "", overridden=overridden)
        Member.objects.filter(pk__in=[member.pk for member in chosen]).update(approval=approval, approved_at=now)
        # The systems enter the inventory: the same records, from now on counted with the ATO's.
        Asset.objects.filter(pk__in=[member.asset_id for member in chosen]).update(lifecycle=Asset.Lifecycle.ACTIVE)
        names = ", ".join(member.asset.hostname for member in chosen[:12]) + ("…" if len(chosen) > 12 else "")
        what = "the deployment" if scope == Approval.Scope.FULL else "a part of the deployment"
        text = (f"Approved {what} by override: {len(chosen)} system{'s' if len(chosen) != 1 else ''} ({names}). Justification: {reason}" if by_override else
                f"Approved {what}: {len(chosen)} system{'s' if len(chosen) != 1 else ''} ({names}).")
        Event.objects.create(deployment=locked, at=now, by=user.get_username(), kind="deployment.approved_override" if by_override else "deployment.approved", text=text[:600],
                             detail={"approval": approval.pk, "scope": scope, "systems": [member.asset_id for member in chosen], "comments": approval.comments[:1000],
                                     "override": by_override, "justification": reason[:1000] if by_override else "", "set_aside": set_aside[:20]})
        Event.objects.bulk_create([Event(deployment=locked, asset_id=member.asset_id, system_label=member.asset.hostname, at=now, by=user.get_username(), kind="system.approved",
                                         text=(f"{member.asset.hostname} approved{' by override' if by_override else ''}: it is in the inventory of {locked.system.acronym} from now on."),
                                         detail={"approval": approval.pk, "override": by_override})
                                   for member in chosen])
    if by_override:
        audit(request, "deployment.approved_override", f"{deployment.system.acronym}: {deployment.name}"[:255], approval=approval.pk, scope=scope, systems=len(chosen),
              names=names[:400], justification=reason[:600], outstanding=len(overridden), set_aside="; ".join(set_aside)[:600])
    else:
        audit(request, "deployment.approved", f"{deployment.system.acronym}: {deployment.name}"[:255], approval=approval.pk, scope=scope, systems=len(chosen),
              names=names[:400])
    from core import derived

    derived.refresh(deployment.system)                      # the findings of the systems that entered count from now on
    DataVersion.bump()
    return approval


def _why(gate: Gate) -> str:
    unmet = [condition for condition in gate.conditions if not condition.met]
    return "; ".join(f"{condition.label.lower()} ({condition.detail.rstrip('.')})" for condition in unmet[:4]) + ("." if unmet else "")


def send_back(request, deployment: Deployment, comments: str) -> Approval:
    """Record that the deployment was looked at and sent back for more work, with the reviewer's words. Nothing else changes."""
    from core.audit import audit
    from core.permissions import can

    user = request.user
    if not can(user, "deploy_decide"):
        raise Refused("Your role does not decide on a deployment.")
    if not (comments or "").strip():
        raise Refused("Say what is to be done before it comes back.")
    gate = evaluate_gate(deployment, fresh=True, by=user.get_username())
    approval = Approval.objects.create(deployment=deployment, decision=Approval.Decision.RETURNED, scope=Approval.Scope.FULL, decided_by=user.get_username(),
                                       decided_name=getattr(user, "label", "") or "", decided_role=getattr(user, "role", ""), comments=comments.strip(), gate=gate.as_record(),
                                       statement="Returned for more work. Nothing was approved.")
    Event.objects.create(deployment=deployment, by=user.get_username(), kind="deployment.returned", text=f"Returned for more work: {comments.strip()[:400]}",
                         detail={"approval": approval.pk})
    audit(request, "deployment.returned", f"{deployment.system.acronym}: {deployment.name}"[:255], approval=approval.pk)
    DataVersion.bump()
    return approval
