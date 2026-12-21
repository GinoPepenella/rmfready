"""Collect the raw counts the posture engine works from, for one ATO.

Everything the engine needs is gathered here with a handful of aggregate queries, so the engine
itself (engine.py) is arithmetic over this dictionary: it can be tested, stored in a snapshot and
explained without a database.
"""
from __future__ import annotations

from datetime import timedelta

from django.db.models import Count, F, Q, Sum
from django.utils import timezone

from controls import engine as control_engine
from core.models import Asset
from poam.models import PoamItem
from risk import services as risk_services
from software.services import software_facts
from stigs.models import UNRESOLVED, Checklist, Finding, Rule
from vulns.models import CAT_TO_SEVERITIES, VulnFinding


def _overdue_q(cat: int, cfg: dict, now, times: int = 1) -> Q:
    """Open findings of a category that have outlived their deadline `times` times over."""
    cutoff = now - timedelta(days=times * cfg["vuln"]["sla_days"][f"cat{cat}"])
    q = Q(severity__in=CAT_TO_SEVERITIES[cat])
    if cfg["vuln"].get("age_basis") == "patch_published":
        return q & (Q(plugin__patch_published__lt=cutoff.date()) | Q(plugin__patch_published__isnull=True, first_seen__lt=cutoff))
    return q & Q(first_seen__lt=cutoff)


class PoamIndex:
    """What the ATO's active POA&M items cover: STIG Vuln IDs, plugin IDs and controls."""

    def __init__(self, system):
        self.vulns: set[str] = set()
        self.vulns_accepted: set[str] = set()
        self.plugins: set[int] = set()
        self.controls: set[str] = set()  # named by an item that lists no specific check
        self.controls_accepted: set[str] = set()
        for status, vuln_ids, plugin_ids, control_ids in PoamItem.objects.filter(
            system=system, status__in=PoamItem.ACTIVE
        ).values_list("status", "vuln_ids", "plugin_ids", "control_ids"):
            accepted = status == PoamItem.Status.RISK_ACCEPTED
            self.vulns.update(vuln_ids or [])
            self.plugins.update(int(p) for p in plugin_ids or [])
            if accepted:
                self.vulns_accepted.update(vuln_ids or [])
            if not vuln_ids and not plugin_ids:
                self.controls.update(control_ids or [])
                if accepted:
                    self.controls_accepted.update(control_ids or [])

    def covers_rule(self, vuln_num: str, rule_controls: set[str], *, accepted_only: bool = False) -> bool:
        """An item names the rule's Vuln ID, or names one of its controls without listing specific checks."""
        if vuln_num in (self.vulns_accepted if accepted_only else self.vulns):
            return True
        return bool(rule_controls & (self.controls_accepted if accepted_only else self.controls))


def rule_controls(system, rule_ids) -> dict[int, set[str]]:
    """Per rule: the controls of the ATO's catalog its CCIs map to."""
    by_cci = control_engine.catalog(system.revision)["cci_controls"]
    out: dict[int, set[str]] = {}
    through = Rule.cci_refs.through
    for rule_id, cci_id in through.objects.filter(rule_id__in=list(rule_ids)).values_list("rule_id", "cci_id"):
        out.setdefault(rule_id, set()).update(by_cci.get(cci_id, ()))
    return out


def collect_facts(system, cfg: dict, now=None, *, cached: bool = True, applied=None) -> dict:
    """Every count the score is computed from.

    Findings under a risk acceptance are counted on their own ("accepted") and are not in the open
    counts; so are the scan findings of whitelisted hosts ("whitelisted"), and a whitelisted host is
    not among the hosts the scan figures are measured over. Checklists of a STIG the ATO took out of
    its metrics are counted nowhere. `cached=False` evaluates the controls afresh with `cfg` instead
    of using the evaluation kept for the stored tailoring (what a preview of other values needs).
    `applied` evaluates as if those capabilities, and no others, were applied to the ATO (an empty
    list: none at all).
    """
    now = now or timezone.now()
    today = timezone.localdate(now)
    weights = cfg["severity_weights"]

    # ---- assets and evidence coverage ---------------------------------------
    scan_cutoff = now - timedelta(days=cfg["currency"]["scan_max_age_days"])
    checklist_cutoff = now - timedelta(days=cfg["currency"]["checklist_max_age_days"])
    scan_grace = now - timedelta(days=2 * cfg["currency"]["scan_max_age_days"])
    checklist_grace = now - timedelta(days=2 * cfg["currency"]["checklist_max_age_days"])
    whitelisted = risk_services.whitelisted_assets(system)
    scannable = ~Q(pk__in=whitelisted) if whitelisted else Q()
    assets = Asset.operational.filter(system=system).aggregate(
        total=Count("id"),
        # the hosts the scan figures are measured over: every asset that is not whitelisted
        scan_base=Count("id", filter=scannable),
        scanned=Count("id", filter=scannable & Q(last_scan_at__isnull=False)),
        scan_current=Count("id", filter=scannable & Q(last_scan_at__gte=scan_cutoff)),
        with_checklist=Count("id", filter=Q(last_checklist_at__isnull=False)),
        checklist_current=Count("id", filter=Q(last_checklist_at__gte=checklist_cutoff)),
        # evidence that is no more than one further period old: late, not absent
        scan_late=Count("id", filter=scannable & Q(last_scan_at__lt=scan_cutoff, last_scan_at__gte=scan_grace)),
        checklist_late=Count("id", filter=Q(last_checklist_at__lt=checklist_cutoff, last_checklist_at__gte=checklist_grace)),
    )
    assets["whitelisted"] = len(whitelisted)

    # ---- STIG -----------------------------------------------------------------
    poam_index = PoamIndex(system)
    everything = Checklist.objects.filter(system=system)
    checklists = everything.filter(counted=True)
    sums = checklists.aggregate(
        n=Count("id"),
        benchmarks=Count("benchmark", distinct=True),
        outdated=Count("id", filter=Q(version__lt=F("benchmark__latest_version"))
                       | Q(version=F("benchmark__latest_version"), release__lt=F("benchmark__latest_release"))),
        unmapped=Sum("unmapped"),
        **{name: Sum(name) for name in Checklist.COUNT_FIELDS},
    )
    left_out = everything.filter(counted=False).aggregate(n=Count("id"), benchmarks=Count("benchmark", distinct=True))
    stig = {"checklists": sums["n"] or 0, "benchmarks": sums["benchmarks"] or 0, "outdated": sums["outdated"] or 0,
            "unmapped": sums["unmapped"] or 0,
            # the hosts the STIG figures are measured over: those with a checklist that counts
            "assets": checklists.values("asset").distinct().count(),
            # STIGs the ATO took out of its metrics in the STIG library: on file, counted nowhere
            "excluded": {"checklists": left_out["n"] or 0, "benchmarks": left_out["benchmarks"] or 0}}
    # Unresolved findings under a risk acceptance: taken out of the open counts and reported on their own.
    accepted = {cat: {"open": 0, "nr": 0} for cat in (1, 2, 3)}
    for severity, status, n in (
        Finding.objects.filter(system=system, counted=True, accepted=True, status__in=UNRESOLVED)
        .values_list("severity", "status").annotate(n=Count("id")).order_by()
    ):
        accepted[severity if severity in (1, 2, 3) else 2]["open" if status == Finding.Status.OPEN else "nr"] += n
    for cat in (1, 2, 3):
        stig[f"cat{cat}"] = {
            "open": max(0, (sums[f"o{cat}"] or 0) - accepted[cat]["open"]),
            "nr": max(0, (sums[f"nr{cat}"] or 0) - accepted[cat]["nr"]),
            "nf": sums[f"nf{cat}"] or 0, "na": sums[f"na{cat}"] or 0,
            "accepted": accepted[cat]["open"] + accepted[cat]["nr"], "accepted_open": accepted[cat]["open"],
            "compensated": 0, "compensated_open": 0,
        }
    stig["accepted"] = sum(stig[f"cat{cat}"]["accepted"] for cat in (1, 2, 3))
    # (5.4) of what is not counted, what an ongoing POA&M item documents: closed for the counts, and not risk accepted
    documented = {cat: 0 for cat in (1, 2, 3)}
    for severity, n in (Finding.objects.filter(system=system, counted=True, status__in=UNRESOLVED).filter(risk_services.documented_q(system))
                        .values_list("severity").annotate(n=Count("id")).order_by()):
        documented[severity if severity in (1, 2, 3) else 2] += n
    for cat in (1, 2, 3):
        stig[f"cat{cat}"]["documented"] = documented[cat]
        stig[f"cat{cat}"]["risk_accepted"] = max(0, stig[f"cat{cat}"]["accepted"] - documented[cat])
    stig["documented"] = sum(documented.values())
    stig["risk_accepted"] = max(0, stig["accepted"] - stig["documented"])
    # Open findings on a requirement an applied capability answers too (and whose category the tailoring lets a
    # capability take precedence over). They stay open; the tailoring decides whether STIG compliance credits them.
    precedence = control_engine.Precedence(system, cfg, applied)
    allowed = [cat for cat in (1, 2, 3) if cfg["controls"]["offset_cats"].get(f"cat{cat}")]
    if (precedence.by_cci or precedence.edits.added) and allowed:
        statuses = [Finding.Status.OPEN] + ([Finding.Status.NOT_REVIEWED] if cfg["stig"]["not_reviewed_counts_open"] else [])
        per_rule: dict[tuple[int, int, str], list] = {}  # (rule, category, status) -> [findings, compensated?]
        for rule_id, severity, status, cci, n in (
            Finding.objects.filter(system=system, counted=True, accepted=False, status__in=statuses, severity__in=allowed)
            .values_list("rule_id", "severity", "status", "rule__cci_refs").annotate(n=Count("id")).order_by()
        ):
            entry = per_rule.setdefault((rule_id, severity, status), [n, False])
            if precedence.holds(rule_id, cci):
                entry[1] = True
        for (_rule_id, severity, status), (n, compensated) in per_rule.items():
            if compensated:
                stig[f"cat{severity}"]["compensated"] += n
                if status == Finding.Status.OPEN:
                    stig[f"cat{severity}"]["compensated_open"] += n
    stig["compensated"] = sum(stig[f"cat{cat}"]["compensated"] for cat in (1, 2, 3))
    live_cat1 = Finding.objects.filter(system=system, counted=True, status=Finding.Status.OPEN, severity=1, accepted=False)
    cat1_rows = list(live_cat1.values("rule_id", "rule__vuln_num").annotate(n=Count("id"), assets=Count("asset", distinct=True)).order_by())
    controls_of = rule_controls(system, [r["rule_id"] for r in cat1_rows]) if cat1_rows else {}
    tracked = accepted_by_poam = 0
    for row in cat1_rows:
        mapped = controls_of.get(row["rule_id"], set())
        if poam_index.covers_rule(row["rule__vuln_num"], mapped):
            tracked += 1
        if poam_index.covers_rule(row["rule__vuln_num"], mapped, accepted_only=True):
            accepted_by_poam += row["n"]
    stig["cat1_rules"] = len(cat1_rows)
    stig["cat1_rules_tracked"] = tracked
    stig["cat1_accepted"] = accepted_by_poam
    stig["cat1_assets"] = live_cat1.values("asset").distinct().count()

    # ---- vulnerabilities ---------------------------------------------------------
    depth = max(1, min(12, int(cfg["vuln"].get("late_depth", 1) or 1)))
    all_open = VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, counted=True)      # (not those of a system a deployment is still bringing in)
    open_vulns = all_open.filter(accepted=False)
    v = open_vulns.aggregate(
        critical=Count("id", filter=Q(severity=4)),
        high=Count("id", filter=Q(severity=3)),
        medium=Count("id", filter=Q(severity=2)),
        low=Count("id", filter=Q(severity=1)),
        overdue1=Count("id", filter=_overdue_q(1, cfg, now)),
        overdue2=Count("id", filter=_overdue_q(2, cfg, now)),
        overdue3=Count("id", filter=_overdue_q(3, cfg, now)),
        exploitable=Count("id", filter=Q(plugin__exploit_available=True)),
        kev=Count("id", filter=Q(plugin__known_exploited=True)),
        # per category: the known exploited, and those with a public exploit that are not (each finding counted once)
        **{f"kev{cat}": Count("id", filter=Q(severity__in=CAT_TO_SEVERITIES[cat], plugin__known_exploited=True)) for cat in (1, 2, 3)},
        **{f"exploit{cat}": Count("id", filter=Q(severity__in=CAT_TO_SEVERITIES[cat], plugin__exploit_available=True)
                                  & ~Q(plugin__known_exploited=True)) for cat in (1, 2, 3)},
        # a late finding counts once for every full deadline it has outlived: one count per further deadline
        **{f"deeper{cat}_{times}": Count("id", filter=_overdue_q(cat, cfg, now, times)) for cat in (1, 2, 3) for times in range(2, depth + 1)},
    )
    # Not counted as open: findings under a risk acceptance, and the findings of whitelisted hosts (kept apart).
    va = all_open.filter(accepted=True, accepted_wl__isnull=True).aggregate(
        critical=Count("id", filter=Q(severity=4)),
        high=Count("id", filter=Q(severity=3)),
        medium=Count("id", filter=Q(severity=2)),
        low=Count("id", filter=Q(severity=1)),
        kev=Count("id", filter=Q(plugin__known_exploited=True)),
        hosts=Count("asset", distinct=True),
    )
    vd = all_open.filter(accepted_wl__isnull=True).filter(risk_services.documented_q(system)).aggregate(
        critical=Count("id", filter=Q(severity=4)),
        high=Count("id", filter=Q(severity=3)),
        medium=Count("id", filter=Q(severity=2)),
        low=Count("id", filter=Q(severity=1)),
        hosts=Count("asset", distinct=True),
    )
    vw = all_open.filter(accepted_wl__isnull=False).aggregate(
        critical=Count("id", filter=Q(severity=4)),
        high=Count("id", filter=Q(severity=3)),
        medium=Count("id", filter=Q(severity=2)),
        low=Count("id", filter=Q(severity=1)),
    )
    # A critical or high vulnerability inside its remediation window is ordinary patching. Once it has
    # outlived the window it is a known, unremediated weakness, and that is what belongs on the POA&M.
    cat1_plugins = set(open_vulns.filter(_overdue_q(1, cfg, now)).values_list("plugin__plugin_id", flat=True).distinct())
    vuln = {
        "critical": v["critical"], "high": v["high"], "medium": v["medium"], "low": v["low"],
        "cat1": {"open": v["critical"] + v["high"], "overdue": v["overdue1"], "accepted": va["critical"] + va["high"]},
        "cat2": {"open": v["medium"], "overdue": v["overdue2"], "accepted": va["medium"]},
        "cat3": {"open": v["low"], "overdue": v["overdue3"], "accepted": va["low"]},
        "late_depth": depth,
        "exploitable": v["exploitable"],
        "kev": v["kev"],
        "cat1_plugins": len(cat1_plugins),
        "cat1_plugins_tracked": len(cat1_plugins & poam_index.plugins),
        "cat1_assets": open_vulns.filter(severity__in=CAT_TO_SEVERITIES[1]).values("asset").distinct().count(),
        "accepted": {"critical": va["critical"], "high": va["high"], "medium": va["medium"], "low": va["low"], "kev": va["kev"],
                     "hosts": va["hosts"], "total": va["critical"] + va["high"] + va["medium"] + va["low"]},
        "whitelisted": {"critical": vw["critical"], "high": vw["high"], "medium": vw["medium"], "low": vw["low"],
                        "hosts": len(whitelisted), "total": vw["critical"] + vw["high"] + vw["medium"] + vw["low"]},
        # (5.4) of "accepted", what an ongoing POA&M item documents, and what is left: what is risk accepted
        "documented": {"critical": vd["critical"], "high": vd["high"], "medium": vd["medium"], "low": vd["low"], "hosts": vd["hosts"],
                       "total": vd["critical"] + vd["high"] + vd["medium"] + vd["low"]},
        "risk_accepted": {name: max(0, va[name] - vd[name]) for name in ("critical", "high", "medium", "low")},
    }
    vuln["risk_accepted"]["total"] = sum(vuln["risk_accepted"].values())
    # (5.4.1) the same figures counting each vulnerability (a scanner plugin) once, however many hosts have it: what the
    # pages show unless a person chooses to count every finding (vulns/counting.py). The score keeps counting findings.
    u = open_vulns.aggregate(
        u_critical=Count("plugin", filter=Q(severity=4), distinct=True), u_high=Count("plugin", filter=Q(severity=3), distinct=True),
        u_medium=Count("plugin", filter=Q(severity=2), distinct=True), u_low=Count("plugin", filter=Q(severity=1), distinct=True),
        u_overdue1=Count("plugin", filter=_overdue_q(1, cfg, now), distinct=True), u_overdue2=Count("plugin", filter=_overdue_q(2, cfg, now), distinct=True),
        u_overdue3=Count("plugin", filter=_overdue_q(3, cfg, now), distinct=True),
        u_kev=Count("plugin", filter=Q(plugin__known_exploited=True), distinct=True), u_exploitable=Count("plugin", filter=Q(plugin__exploit_available=True), distinct=True),
        h_critical=Count("asset", filter=Q(severity=4), distinct=True), h_high=Count("asset", filter=Q(severity=3), distinct=True),
        h_medium=Count("asset", filter=Q(severity=2), distinct=True), h_low=Count("asset", filter=Q(severity=1), distinct=True),
    )
    closed = all_open.filter(accepted=True, accepted_wl__isnull=True)
    vuln["unique"] = {
        **{name: u[f"u_{name}"] for name in ("critical", "high", "medium", "low", "overdue1", "overdue2", "overdue3", "kev", "exploitable")},
        "hosts": {name: u[f"h_{name}"] for name in ("critical", "high", "medium", "low")},
        "accepted": closed.values("plugin").distinct().count(),
        "documented": closed.filter(risk_services.documented_q(system)).values("plugin").distinct().count(),
        "risk_accepted": closed.exclude(risk_services.documented_q(system)).values("plugin").distinct().count(),
    }

    for cat in (1, 2, 3):
        vuln[f"cat{cat}"].update(
            kev=v[f"kev{cat}"], exploitable=v[f"exploit{cat}"],
            overdue_depth=v[f"overdue{cat}"] + sum(v[f"deeper{cat}_{times}"] for times in range(2, depth + 1)),
        )

    # ---- controls ----------------------------------------------------------------
    if cached and applied is None:
        controls = control_engine.evaluation_for(system, cfg).summary()
    else:
        controls = control_engine.evaluate(system, cfg, applied=applied).summary()

    # ---- POA&M ---------------------------------------------------------------------
    items = list(PoamItem.objects.filter(system=system).only(
        "status", "severity", "scheduled_completion", "office", "milestones", "completed_on"
    ))
    open_items = [i for i in items if i.status == PoamItem.Status.ONGOING]
    # The plan that is graded is what is ongoing together with what was completed recently: a completed item is a
    # commitment kept, and counting only what is still ongoing would make closing one lower the figures for the rest.
    lookback = int(cfg["poam"].get("lookback_days", 365) or 0)
    since = today - timedelta(days=lookback)
    done_items = [i for i in items if i.status == PoamItem.Status.COMPLETED
                  and i.completed_on is not None and i.completed_on >= since] if lookback else []
    horizon = today + timedelta(days=30)
    open_w = overdue_w = 0.0
    overdue = due_30 = quality_ok = 0
    for item in open_items:
        w = weights.get(f"cat{item.severity}", 1)
        open_w += w
        due = item.scheduled_completion
        if due and due < today:
            overdue += 1
            overdue_w += w
        elif due and due <= horizon:
            due_30 += 1
        if item.has_plan:
            quality_ok += 1
    poam = {
        "total": len(items),
        "open": len(open_items),
        "overdue": overdue,
        "open_w": open_w,
        "overdue_w": overdue_w,
        "due_30": due_30,
        "quality_ok": quality_ok,
        "accepted": sum(1 for i in items if i.status == PoamItem.Status.RISK_ACCEPTED),
        "completed": sum(1 for i in items if i.status == PoamItem.Status.COMPLETED),
        # Completed within the look-back: still part of the plan that is graded.
        "done": len(done_items), "done_w": float(sum(weights.get(f"cat{i.severity}", 1) for i in done_items)), "lookback_days": lookback,
        # What ought to be tracked, and how much of it is.
        "needed": stig["cat1_rules"] + vuln["cat1_plugins"] + controls["open"] + controls["poam"],
        "tracked": stig["cat1_rules_tracked"] + vuln["cat1_plugins_tracked"] + controls["poam"],
    }
    # Weaknesses that need a plan and have none: open CAT I rules, late critical and high plugins, controls not satisfied.
    poam["untracked"] = ((stig["cat1_rules"] - stig["cat1_rules_tracked"]) + (vuln["cat1_plugins"] - vuln["cat1_plugins_tracked"])
                         + controls["open"])
    # Plans on file: ongoing, risk accepted, or completed within the look-back.
    poam["planned"] = len(open_items) + poam["accepted"] + len(done_items)

    return {"assets": assets, "stig": stig, "vuln": vuln, "controls": controls, "poam": poam,
            "acceptance": risk_services.summary(system, cfg, today), "software": _plain(software_facts(system))}


def _plain(value):
    """Make a facts fragment storable as JSON (dates to text)."""
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value
