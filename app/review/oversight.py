"""ISSM / SCA oversight across the ATOs: the deficiencies on file, and where each ATO stands in its review.

Everything here is read from the tables the pages of ISSO Operations write (the findings, the POA&M items, the control
evaluation, the assessments, the evidence repository, the deployments). Nothing is kept twice, so a figure here is the
figure there. A system that is still being deployed is not part of its ATO's figures until it is approved
(core.Asset.lifecycle): its findings stand on its deployment, and are not here.

    deficiencies(filters)   what is not compliant, narrowed by ATO, domain, system, severity, control family,
                            compliance status and assessment status
    standing(systems)       where each ATO stands: what is compliant, what waits for a reviewer, what is late, and what
                            stands in the way of an authorization
    queue(systems)          the evidence that waits for a reviewer to look at it
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlencode

from django.core.paginator import Paginator
from django.db.models import Count, Min, Q
from django.urls import reverse
from django.utils import timezone

from controls import engine
from controls.models import ControlAssessment
from core.models import System
from risk.services import documented_q

# Compliance status: what stands of a deficiency.
STATUSES = [("open", "Open"), ("overdue", "Overdue"), ("poam", "On a POA&M"), ("accepted", "Risk accepted"), ("all", "All unresolved")]
# Assessment status: what an assessor has made of a control (controls.ControlAssessment).
ASSESSMENTS = [("none", "Not assessed"), ("noncompliant", "Assessed non-compliant"), ("compliant", "Assessed compliant"), ("na", "Assessed not applicable")]
KINDS = [("stig", "STIG findings"), ("vuln", "Vulnerabilities"), ("poam", "POA&M items"), ("control", "Controls")]
KIND_LABEL = dict(KINDS)
SEVERITIES = [(1, "CAT I"), (2, "CAT II"), (3, "CAT III")]
PER_PAGE = 50
PREVIEW = 8            # rows of each kind while all four are on the page
# What the control evaluation says of a control, as a compliance status.
# ("Open" is what is unresolved and not accepted, with a plan or without one: the same for a control as for a finding.)
CONTROL_STATUS = {"open": (engine.OPEN, engine.PARTIAL, engine.POAM), "poam": (engine.POAM,), "accepted": (engine.ACCEPTED,),
                  "all": (engine.OPEN, engine.PARTIAL, engine.POAM, engine.ACCEPTED)}


def domains_of(systems: list) -> list:
    """The ATOs that others stand inside: a domain and its enclaves (core.System.parent)."""
    parents = {s.parent_id for s in systems if s.parent_id and s.parent_id != s.pk}
    return [s for s in systems if s.pk in parents]


def inside(domain, systems: list) -> list:
    """A domain and every ATO inside it, however deep."""
    found, grew = {domain.pk}, True
    while grew:
        grew = False
        for s in systems:
            if s.pk not in found and s.parent_id in found:
                found.add(s.pk)
                grew = True
    return [s for s in systems if s.pk in found]


@dataclass
class Filters:
    every: list                     # every ATO the person is shown
    systems: list                   # the ones the choice of ATO and domain leaves
    domains: list
    ato: object = None
    domain: object = None
    host: str = ""
    severity: int | None = None
    family: str = ""
    status: str = "open"
    assessment: str = ""
    kind: str = ""
    page: int = 1
    locked: bool = False            # the page of one program: the program is not a choice, and no part of the query

    @property
    def narrowed(self) -> bool:
        return bool((self.ato and not self.locked) or self.domain or self.host or self.severity or self.family or self.status != "open" or self.assessment)

    def query(self, **changes) -> str:
        """The query string of this choice with something changed (a link to one kind, to the next page)."""
        values = {"ato": self.ato.pk if self.ato and not self.locked else "", "domain": self.domain.pk if self.domain else "", "system": self.host, "severity": self.severity or "",
                  "family": self.family, "status": "" if self.status == "open" else self.status, "assessment": self.assessment, "kind": self.kind, "page": ""}
        values.update(changes)
        return urlencode({key: value for key, value in values.items() if value not in ("", None)})

    @property
    def said(self) -> list[str]:
        """The choice in words, for the head of the page and of an export."""
        out = []
        if self.domain:
            out.append(f"domain {self.domain.acronym}")
        if self.ato and not self.locked:
            out.append(f"ATO {self.ato.acronym}")
        if self.host:
            out.append(f"system “{self.host}”")
        if self.severity:
            out.append(dict(SEVERITIES)[self.severity])
        if self.family:
            out.append(f"family {self.family}")
        if self.status != "open":
            out.append(dict(STATUSES)[self.status].lower())
        if self.assessment:
            out.append(dict(ASSESSMENTS)[self.assessment].lower())
        return out


def read(request, only=None) -> Filters:
    """The choice a request makes. Anything it does not understand is left out rather than refused. With `only`, the
    list is that program's and the choice of program or domain is not offered (5.5: the page of one program)."""
    every = list(request.scope.systems)
    by_pk = {s.pk: s for s in every}
    get = request.GET

    def number(name: str) -> int | None:
        raw = (get.get(name) or "").strip()
        return int(raw) if raw.isdigit() else None

    domains = domains_of(every)
    domain = next((d for d in domains if d.pk == number("domain")), None)
    ato = by_pk.get(number("ato"))
    if only is not None:
        domain, ato = None, by_pk.get(only.pk, only)
    systems = inside(domain, every) if domain is not None else every
    if ato is not None:
        systems = [s for s in systems if s.pk == ato.pk]
    severity = number("severity")
    family = (get.get("family") or "").strip().upper()[:4]
    status = get.get("status") or "open"
    assessment = get.get("assessment") or ""
    kind = get.get("kind") or ""
    return Filters(
        every=every, systems=systems, domains=domains, ato=ato, domain=domain, host=" ".join((get.get("system") or "").split())[:80],
        severity=severity if severity in dict(SEVERITIES) else None, family=family if family.isalpha() else "",
        status=status if status in dict(STATUSES) else "open", assessment=assessment if assessment in dict(ASSESSMENTS) else "",
        kind=kind if kind in KIND_LABEL else "", page=max(1, number("page") or 1), locked=only is not None,
    )


def families(systems: list) -> list[tuple[str, str]]:
    """The control families of the catalogs the ATOs in view are held to, as (letters, name)."""
    names: dict[str, str] = {}
    for revision in sorted({s.revision for s in systems} or {"5"}):
        for key, name in engine.family_names(revision).items():
            names.setdefault(key, name)
    return sorted(names.items())


# --------------------------------------------------------------------------- #
# What the POA&Ms cover
# --------------------------------------------------------------------------- #
class Plans:
    """The active POA&M items of the ATOs in view, by what each names: so that a finding can say which item tracks it
    and whether that item is late. The rule is posture.facts.PoamIndex's: an item covers a STIG rule it names, or a
    rule of a control it names without listing any check."""

    def __init__(self, systems: list, today=None):
        from poam.models import PoamItem

        self.today = today or timezone.localdate()
        self.vulns: dict[tuple, object] = {}
        self.plugins: dict[tuple, object] = {}
        self.controls: dict[tuple, object] = {}        # ... by a control, for the items that list no check
        self.any_control: dict[tuple, object] = {}     # ... by a control, whatever else the item lists
        by_pk = {system.pk: system for system in systems}
        # (the long texts of an item are not read: a list of several thousand items is made of their heads)
        self.items = list(PoamItem.objects.filter(system__in=systems, status__in=PoamItem.ACTIVE)
                          .defer("description", "security_checks", "source", "resources", "mitigations", "comments", "affected", "milestones", "extra"))
        for item in self.items:
            item.system = by_pk[item.system_id]
            for vuln in item.vuln_ids or []:
                self._keep(self.vulns, (item.system_id, vuln), item)
            for plugin in item.plugin_ids or []:
                try:
                    self._keep(self.plugins, (item.system_id, int(plugin)), item)
                except (TypeError, ValueError):
                    continue
            for control in item.control_ids or []:
                self._keep(self.any_control, (item.system_id, control), item)
                if not item.vuln_ids and not item.plugin_ids:
                    self._keep(self.controls, (item.system_id, control), item)

    def _keep(self, where: dict, key: tuple, item) -> None:
        """Of two items that name the same thing, the one that tells more: the late one, then the one due first."""
        held = where.get(key)
        if held is None or self._rank(item) < self._rank(held):
            where[key] = item

    def _rank(self, item) -> tuple:
        return (not self.late(item), item.scheduled_completion is None, item.scheduled_completion or self.today, item.pk)

    def late(self, item) -> bool:
        return bool(item is not None and item.is_open and item.scheduled_completion and item.scheduled_completion < self.today)

    def of_rule(self, system_id: int, vuln_num: str, controls=()):
        found = self.vulns.get((system_id, vuln_num))
        if found is not None:
            return found
        for control in controls:
            found = self.controls.get((system_id, control))
            if found is not None:
                return found
        return None

    def of_plugin(self, system_id: int, plugin_id: int):
        return self.plugins.get((system_id, plugin_id))

    def of_control(self, system_id: int, control_id: str):
        return self.any_control.get((system_id, control_id))


def _host(prefix: str, text: str) -> Q:
    return Q(**{f"{prefix}hostname__icontains": text}) | Q(**{f"{prefix}fqdn__icontains": text}) | Q(**{f"{prefix}ip_address__icontains": text})


def _rule_controls(systems: list, rule_ids: set[int]) -> dict[tuple, set[str]]:
    """Per (catalog revision, rule): the controls its CCIs map to."""
    from stigs.models import Rule

    out: dict[tuple, set[str]] = {}
    if not rule_ids:
        return out
    pairs = list(Rule.cci_refs.through.objects.filter(rule_id__in=list(rule_ids)).values_list("rule_id", "cci_id"))
    for revision in {s.revision for s in systems}:
        by_cci = engine.catalog(revision)["cci_controls"]
        for rule_id, cci_id in pairs:
            out.setdefault((revision, rule_id), set()).update(by_cci.get(cci_id, ()))
    return out


def _family_of(control_id: str) -> str:
    return control_id.split("-", 1)[0].upper()


# --------------------------------------------------------------------------- #
# The four kinds of deficiency
# --------------------------------------------------------------------------- #
def stig_rows(f: Filters, plans: Plans) -> list[dict]:
    """Open STIG findings, one row for each rule of each ATO, with how many systems it is open on."""
    from stigs.models import Finding, Rule

    if f.assessment or not f.systems:        # an assessment is of a control, not of a finding
        return []
    found = Finding.objects.filter(system__in=f.systems, counted=True, status=Finding.Status.OPEN)
    if f.status == "open":
        found = found.filter(accepted=False)
    elif f.status == "accepted":
        found = found.filter(accepted=True)
    if f.severity:
        found = found.filter(severity=f.severity)
    if f.host:
        found = found.filter(_host("asset__", f.host))
    # (grouped by the rule alone: what a rule is called is read once for each rule, not carried through the grouping)
    grouped = list(found.values("system_id", "rule_id", "severity")
                   .annotate(hosts=Count("asset_id", distinct=True), since=Min("first_seen"), accepted_n=Count("id", filter=Q(accepted=True)),
                             documented_n=Count("id", filter=documented_q()), n=Count("id")).order_by())
    by_pk = {s.pk: s for s in f.systems}
    rule_ids = {row["rule_id"] for row in grouped}
    rules = {rule["pk"]: rule for rule in Rule.objects.filter(pk__in=rule_ids).values("pk", "vuln_num", "rule_ver", "title", "benchmark__title")}
    controls = _rule_controls(f.systems, rule_ids)
    out = []
    for row in grouped:
        system = by_pk[row["system_id"]]
        rule = rules[row["rule_id"]]
        mine = controls.get((system.revision, row["rule_id"]), set())
        if f.family and not any(_family_of(control) == f.family for control in mine):
            continue
        item = plans.of_rule(system.pk, rule["vuln_num"], mine)
        if (f.status == "poam" and item is None) or (f.status == "overdue" and not plans.late(item)):
            continue
        out.append({
            "kind": "stig", "system": system, "severity": row["severity"], "number": rule["vuln_num"], "also": rule["rule_ver"],
            "title": rule["title"], "source": rule["benchmark__title"], "hosts": row["hosts"], "since": row["since"],
            "accepted": row["accepted_n"] == row["n"], "documented": row["documented_n"] == row["n"], "poam": item, "late": plans.late(item), "controls": sorted(mine)[:4],
            "to": reverse("stig_rule", args=[row["rule_id"]]),
        })
    out.sort(key=lambda r: (r["severity"], -r["hosts"], r["number"], r["system"].acronym))
    return out


def vuln_rows(f: Filters, plans: Plans, cfg: dict) -> list[dict]:
    """Open vulnerabilities, one row for each plugin of each ATO. A scan finding is not tied to a control, so a choice
    of control family or of assessment leaves none."""
    from posture.facts import _overdue_q
    from vulns.models import CAT_TO_SEVERITIES, SEVERITY_LABEL, VulnFinding

    if f.assessment or f.family or not f.systems:
        return []
    now = timezone.now()
    late = _overdue_q(1, cfg, now) | _overdue_q(2, cfg, now) | _overdue_q(3, cfg, now)
    found = VulnFinding.objects.filter(system__in=f.systems, counted=True, state=VulnFinding.State.OPEN, severity__gte=1)
    if f.status == "open":
        found = found.filter(accepted=False)
    elif f.status == "accepted":
        found = found.filter(accepted=True)
    elif f.status == "overdue":
        found = found.filter(accepted=False).filter(late)
    if f.severity:
        found = found.filter(severity__in=CAT_TO_SEVERITIES[f.severity])
    if f.host:
        found = found.filter(_host("asset__", f.host))
    grouped = list(found.values("system_id", "plugin_id", "severity", "plugin__plugin_id", "plugin__name", "plugin__family", "plugin__known_exploited")
                   .annotate(hosts=Count("asset_id", distinct=True), since=Min("first_seen"), accepted_n=Count("id", filter=Q(accepted=True)), n=Count("id"),
                             documented_n=Count("id", filter=documented_q()),
                             late_n=Count("id", filter=late & Q(accepted=False))).order_by())
    by_pk = {s.pk: s for s in f.systems}
    cat_of = {severity: cat for cat, severities in CAT_TO_SEVERITIES.items() for severity in severities}
    out = []
    for row in grouped:
        system = by_pk[row["system_id"]]
        item = plans.of_plugin(system.pk, row["plugin__plugin_id"])
        if f.status == "poam" and item is None:
            continue
        out.append({
            "kind": "vuln", "system": system, "severity": cat_of.get(row["severity"], 3), "level": SEVERITY_LABEL.get(row["severity"], ""),
            "number": str(row["plugin__plugin_id"]), "also": "", "title": row["plugin__name"], "source": row["plugin__family"], "hosts": row["hosts"],
            "since": row["since"], "accepted": row["accepted_n"] == row["n"], "documented": row["documented_n"] == row["n"], "poam": item, "late": bool(row["late_n"]) or plans.late(item),
            "kev": row["plugin__known_exploited"], "rank": row["severity"], "to": reverse("vuln_plugin", args=[row["plugin__plugin_id"]]),
        })
    out.sort(key=lambda r: (not r["kev"], -r["rank"], -r["hosts"], r["number"], r["system"].acronym))
    return out


def poam_rows(f: Filters, plans: Plans) -> list[dict]:
    """The POA&M items that are open (or accepted, when that is what was asked for), the latest first."""
    if f.assessment or f.host or not f.systems:        # an item is of an ATO, not of one system; and nobody assesses an item
        return []
    out = []
    for item in plans.items:
        if f.status in ("open", "overdue", "poam") and not item.is_open:
            continue
        if f.status == "accepted" and item.is_open:
            continue
        if f.status == "overdue" and not plans.late(item):
            continue
        if f.severity and item.severity != f.severity:
            continue
        if f.family and not any(_family_of(control) == f.family for control in item.control_ids or []):
            continue
        days = (plans.today - item.scheduled_completion).days if item.scheduled_completion else None
        out.append({
            "kind": "poam", "system": item.system, "severity": item.severity, "number": item.emass_id or f"row {item.row}", "also": "", "title": item.title,
            "source": item.office, "hosts": None, "since": None, "due": item.scheduled_completion, "days_late": days if days and days > 0 else None,
            "accepted": not item.is_open, "poam": item, "late": plans.late(item), "controls": list(item.control_ids or [])[:4],
            "to": reverse("poam_detail", args=[item.pk]),
        })
    out.sort(key=lambda r: (not r["late"], -(r["days_late"] or 0), r["severity"], r["due"] is None, r["due"] or plans.today, r["number"]))
    return out


def latest_assessments(systems: list) -> dict[tuple, ControlAssessment]:
    """The assessment that stands of each control of each ATO: the newest one (controls.ControlAssessment)."""
    out: dict[tuple, ControlAssessment] = {}
    for assessment in ControlAssessment.objects.filter(system__in=systems).order_by("id"):
        out[(assessment.system_id, assessment.control_id)] = assessment
    return out


def control_rows(f: Filters, plans: Plans, cfg: dict, assessed: dict | None = None) -> list[dict]:
    """The controls that are not satisfied, one row for each control of each ATO, with what the assessor made of it.

    With an assessment status chosen the question is the assessor's, not the engine's: every control something speaks
    to is looked at, whatever its status ("assessed compliant" and still open is exactly what the page is asked for)."""
    if f.host or not f.systems:           # a control is of an ATO, not of one system
        return []
    assessed = latest_assessments(f.systems) if assessed is None else assessed
    wanted = CONTROL_STATUS.get(f.status, ())
    rank = {status: number for number, status in enumerate(engine.STATUS_ORDER)}
    out = []
    for system in f.systems:
        evaluation = engine.evaluation_for(system, cfg)
        for control in evaluation.in_scope:
            if not control.has_evidence:
                continue
            item = plans.of_control(system.pk, control.control_id)
            if f.assessment:
                if f.status == "overdue" and not plans.late(item):
                    continue
                if f.status not in ("overdue", "all", "open") and control.status not in wanted:
                    continue
            elif f.status == "overdue":
                if control.status not in CONTROL_STATUS["all"] or not plans.late(item):
                    continue
            elif control.status not in wanted:
                continue
            if f.family and control.family != f.family:
                continue
            worst = next((cat for cat in (1, 2, 3) if control.open.get(cat)), None)
            if f.severity and worst != f.severity:
                continue
            assessment = assessed.get((system.pk, control.control_id))
            state = assessment.determination if assessment is not None else "none"
            if f.assessment and state != f.assessment:
                continue
            out.append({
                "kind": "control", "system": system, "severity": worst, "number": control.control_id, "also": "", "title": control.title, "source": control.label,
                "tone": control.tone, "status": control.status, "hosts": None, "open": control.open_total or control.offset, "since": None,
                "accepted": control.status == engine.ACCEPTED,
                "poam": item, "late": plans.late(item), "assessment": assessment, "moved": bool(assessment and assessment.engine_status and assessment.engine_status != control.status),
                "sort": (rank.get(control.status, 9), worst or 9, -control.open_total, control.sort_key),
                "to": reverse("control_detail", args=[control.control_id]),
            })
    out.sort(key=lambda r: (r["sort"], r["system"].acronym))
    return out


@dataclass
class Section:
    key: str
    label: str
    rows: list = field(default_factory=list)       # the rows of the page that is shown
    total: int = 0
    note: str = ""                                 # why it is empty, when a filter is the reason
    pages: int = 1
    page: int = 1
    link: str = ""                                 # the query that shows this kind alone
    paged: object = None                           # (5.7) the Page shown, for the numbered pager above and below the table

    @property
    def more(self) -> int:
        return max(0, self.total - len(self.rows))


def _why_empty(key: str, f: Filters) -> str:
    """Why a kind shows nothing when the choice itself rules it out, so that an empty table is never read as "none"."""
    if key in ("stig", "vuln", "poam") and f.assessment:
        return "An assessment is recorded of a control: the choice of assessment status leaves only controls."
    if key == "vuln" and f.family:
        return "A scan finding is not tied to a control, so a choice of control family leaves none."
    if key in ("poam", "control") and f.host:
        return "A POA&M item and a control are of the ATO, not of one system: the choice of a system leaves only its findings."
    return ""


def deficiencies(f: Filters, cfg: dict) -> dict:
    """The page: a section for each kind (all four in short, or one in full), and the answers at its head."""
    plans = Plans(f.systems)
    assessed = latest_assessments(f.systems)
    builders = {"stig": lambda: stig_rows(f, plans), "vuln": lambda: vuln_rows(f, plans, cfg), "poam": lambda: poam_rows(f, plans),
                "control": lambda: control_rows(f, plans, cfg, assessed)}
    sections, everything = [], {}
    for key, label in KINDS:
        rows = builders[key]()
        everything[key] = rows
        section = Section(key=key, label=label, total=len(rows), note="" if rows else _why_empty(key, f), link=f.query(kind=key))
        if f.kind == key:
            section.paged = Paginator(rows, PER_PAGE).get_page(f.page)
            section.pages, section.page = section.paged.paginator.num_pages, section.paged.number
            section.rows = list(section.paged.object_list)
        elif not f.kind:
            section.rows = rows[:PREVIEW]
        sections.append(section)
    return {"sections": sections, "answers": answers(f, everything, assessed, cfg), "rows": everything}


def answers(f: Filters, rows: dict, assessed: dict, cfg: dict) -> dict:
    """What the head of the page says of the choice: what is not compliant, what waits for review and what is
    late. Counted from the rows the choice leaves, so the figures and the lists cannot differ."""
    from artifacts.models import Artifact

    stig, vuln, poam, control = rows["stig"], rows["vuln"], rows["poam"], rows["control"]
    waiting_evidence = Artifact.objects.filter(system__in=f.systems, withdrawn_at__isnull=True, review="",
                                               status__in=[Artifact.Status.MANUAL, Artifact.Status.PARTIAL, Artifact.Status.FAILED]).count() if f.systems else 0
    unassessed = sum(1 for row in control if row["assessment"] is None)
    return {
        "cat1_stig": sum(1 for row in stig if row["severity"] == 1), "stig": len(stig),
        "cat1_vuln": sum(1 for row in vuln if row["severity"] == 1), "vuln": len(vuln), "kev": sum(1 for row in vuln if row.get("kev")),
        "controls": len(control), "controls_open": sum(1 for row in control if row["status"] == engine.OPEN),
        "controls_partial": sum(1 for row in control if row["status"] == engine.PARTIAL),
        "controls_poam": sum(1 for row in control if row["status"] == engine.POAM),
        "unassessed": unassessed, "moved": sum(1 for row in control if row["moved"]), "waiting_evidence": waiting_evidence,
        "late_poam": sum(1 for row in poam if row["late"]), "late_vuln": sum(1 for row in vuln if row["late"]), "late_stig": sum(1 for row in stig if row["late"]),
        "poam": len(poam),
    }


# --------------------------------------------------------------------------- #
# Where each ATO stands in its review
# --------------------------------------------------------------------------- #
def standing(systems: list, cfg: dict) -> dict:
    """One row for each ATO: its authorization and how long it has, what the evidence adds up to, what waits for a
    reviewer, what is late, and what stands in the way of an authorization (the conditions that fail, by name)."""
    from artifacts.models import Artifact
    from deployment import gate as deployment_gate
    from deployment.models import Deployment, Disposition
    from poam.models import PoamItem
    from posture.services import scorecard_for
    from readiness.models import Item, Response, Signoff

    today = timezone.localdate()
    ids = [s.pk for s in systems]

    def count(queryset) -> dict:
        return {row["system_id"]: row["n"] for row in queryset.values("system_id").annotate(n=Count("id")).order_by()}

    waiting = count(Artifact.objects.filter(system__in=ids, withdrawn_at__isnull=True, review="",
                                            status__in=[Artifact.Status.MANUAL, Artifact.Status.PARTIAL, Artifact.Status.FAILED]))
    late = count(PoamItem.objects.filter(system__in=ids, status=PoamItem.Status.ONGOING, scheduled_completion__lt=today))
    # (5.7) the items the checklist lists (readiness/options.py); and no answer waits for the SCA where the SCA does not
    # review them one by one
    from readiness import options as checklist_options, services as checklist

    listed = checklist.counted_ids()
    review = checklist_options.sca_review()
    answered, unassessed, nonconcur = Counter(), Counter(), Counter()
    for (system_id, _item), response in checklist.answers(ids).items():
        answered[system_id] += 1
        if review:
            unassessed[system_id] += not response.determination
            nonconcur[system_id] += response.determination == Response.Determination.NONCONCUR
    items = Item.objects.filter(pk__in=listed, hidden=False).count()
    signed: dict[int, dict] = {}
    for signoff in Signoff.objects.filter(system__in=ids).order_by("at", "id"):
        signed.setdefault(signoff.system_id, {})[signoff.role] = signoff            # (the newest of each role stands)
    assessed = latest_assessments(systems)
    deployments: dict[int, list] = {}
    for deployment in Deployment.objects.filter(system__in=ids, cancelled_at__isnull=True).select_related("system"):
        state = deployment_gate.status_of(deployment)
        if state.status not in ("approved",):
            deployments.setdefault(deployment.system_id, []).append({"deployment": deployment, "gate": state})
    pending = {}
    for row in (Disposition.objects.filter(requirement__deployment__system__in=ids, requirement__deployment__cancelled_at__isnull=True, state=Disposition.State.PENDING)
                .values("requirement__deployment__system_id").annotate(n=Count("id")).order_by()):
        pending[row["requirement__deployment__system_id"]] = row["n"]

    rows = []
    for system in systems:
        card = scorecard_for(system, cfg)
        cautions = list(card.failed_gates) if card.score is not None else []          # the conditions that are not met
        controls = (card.facts or {}).get("controls", {}) if card.score is not None else {}
        mine = [a for (system_id, _control), a in assessed.items() if system_id == system.pk]
        evidenced = controls.get("evidenced", 0)
        days = system.days_to_atd
        # What stands in the way of an authorization is a fact of the authorization itself: it ran out, or there is none.
        stops = []
        if days is not None and days < 0:
            stops.insert(0, {"text": f"The authorization ran out {-days} day{'s' if days != -1 else ''} ago",
                             "detail": f"Its termination date was {system.atd_date:%d %b %Y}. The system operates without an authorization unless eMASS says otherwise."})
        if system.auth_status == System.AuthStatus.NONE:
            stops.insert(0, {"text": "No authorization on record", "detail": "Its authorization status is recorded with the ATO (ATO Management)."})
        waits = (waiting.get(system.pk, 0) + unassessed.get(system.pk, 0) + max(0, evidenced - len(mine)) + pending.get(system.pk, 0)
                 + sum(1 for d in deployments.get(system.pk, []) if d["gate"].status in ("ready", "pending_approval")))
        rows.append({
            "system": system, "card": card, "score": card.score, "grade": card.grade, "verdict": card.verdict, "passing": card.passing,
            "atd_days": days, "cautions": cautions, "stops": stops,
            "controls": {"evidenced": evidenced, "satisfied": controls.get("satisfied", 0), "open": controls.get("open", 0),
                         "assessed": len(mine), "noncompliant": sum(1 for a in mine if a.determination == "noncompliant"),
                         "compliant": sum(1 for a in mine if a.determination == "compliant")},
            "checklist": {"items": items, "answered": answered.get(system.pk, 0), "unassessed": unassessed.get(system.pk, 0), "nonconcur": nonconcur.get(system.pk, 0),
                          "signed": signed.get(system.pk, {})},
            "evidence_waiting": waiting.get(system.pk, 0), "poam_late": late.get(system.pk, 0), "exceptions_pending": pending.get(system.pk, 0),
            "deployments": deployments.get(system.pk, []), "waits": waits,
            "state": "stopped" if stops else ("late" if late.get(system.pk, 0) or cautions else ("waiting" if waits else "clear")),
        })
    order = {"stopped": 0, "late": 1, "waiting": 2, "clear": 3}
    rows.sort(key=lambda r: (order[r["state"]], r["atd_days"] if r["atd_days"] is not None else 10 ** 6, r["system"].acronym))
    totals = {
        "atos": len(rows), "stopped": sum(1 for r in rows if r["state"] == "stopped"), "late": sum(1 for r in rows if r["poam_late"]),
        "waiting": sum(r["waits"] for r in rows), "clear": sum(1 for r in rows if r["state"] == "clear"),
        "expiring": sum(1 for r in rows if r["atd_days"] is not None and 0 <= r["atd_days"] <= 180),
        "poam_late": sum(r["poam_late"] for r in rows), "evidence_waiting": sum(r["evidence_waiting"] for r in rows),
        "unassessed_answers": sum(r["checklist"]["unassessed"] for r in rows),
        "sca_review": review,
        "unassessed_controls": sum(max(0, r["controls"]["evidenced"] - r["controls"]["assessed"]) for r in rows),
        "exceptions_pending": sum(r["exceptions_pending"] for r in rows),
        "deployments": sum(len(r["deployments"]) for r in rows),
    }
    return {"rows": rows, "totals": totals}


# --------------------------------------------------------------------------- #
# Evidence that waits for a reviewer
# --------------------------------------------------------------------------- #
def queue(systems: list, *, ato=None, show: str = "waiting"):
    """The artifacts of the evidence repository a reviewer is asked to look at: the ones the application could not
    read, or read only in part, that nobody has validated or rejected yet. `show` = "reviewed" lists the ones somebody
    has, newest first."""
    from artifacts.models import Artifact

    found = Artifact.objects.filter(system__in=[ato] if ato is not None else systems, withdrawn_at__isnull=True)
    if show == "reviewed":
        return found.exclude(review="").select_related("system", "asset", "deployment").order_by("-reviewed_at", "-id")
    return (found.filter(review="", status__in=[Artifact.Status.MANUAL, Artifact.Status.PARTIAL, Artifact.Status.FAILED])
            .select_related("system", "asset", "deployment").order_by("uploaded_at", "id"))
