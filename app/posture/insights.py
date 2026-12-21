"""Ranked lists behind the dashboards: what is open, where, how old, and whether it is tracked."""
from __future__ import annotations

import re

from django.db.models import Count, Min, Q
from django.utils import timezone

from poam.models import PoamItem
from stigs.models import UNRESOLVED, Checklist, Finding
from vulns.models import CAT_TO_SEVERITIES, VulnFinding

from .facts import PoamIndex, rule_controls

AGE_BANDS = [(7, "0–7 d"), (30, "8–30 d"), (60, "31–60 d"), (90, "61–90 d"), (None, "Over 90 d")]


def _age(first_seen, now) -> int | None:
    return max(0, (now - first_seen).days) if first_seen else None


def poam_links(system) -> dict:
    """Active POA&M items by what they name, for linking a finding to its plan."""
    by_vuln: dict[str, int] = {}
    by_plugin: dict[int, int] = {}
    by_control: dict[str, int] = {}
    for pk, vuln_ids, plugin_ids, control_ids in PoamItem.objects.filter(system=system, status__in=PoamItem.ACTIVE).values_list(
        "pk", "vuln_ids", "plugin_ids", "control_ids"
    ):
        for vuln in vuln_ids or []:
            by_vuln.setdefault(vuln, pk)
        for plugin in plugin_ids or []:
            by_plugin.setdefault(int(plugin), pk)
        if not vuln_ids and not plugin_ids:
            for control in control_ids or []:
                by_control.setdefault(control, pk)
    return {"vuln": by_vuln, "plugin": by_plugin, "control": by_control}


def cat1_stig_rules(system, now=None) -> list[dict]:
    """Every STIG rule with an open CAT I finding: where it is open, since when, and its POA&M item."""
    now = now or timezone.now()
    rows = list(
        Finding.objects.filter(system=system, counted=True, status=Finding.Status.OPEN, severity=1, accepted=False)
        .values("rule_id", "rule__vuln_num", "rule__rule_ver", "rule__title", "rule__benchmark__title", "rule__benchmark_id")
        .annotate(findings=Count("id"), assets=Count("asset", distinct=True), oldest=Min("first_seen"))
        .order_by("-assets", "rule__vuln_num")
    )
    if not rows:
        return []
    links = poam_links(system)
    index = PoamIndex(system)
    controls_of = rule_controls(system, [r["rule_id"] for r in rows])
    out = []
    for r in rows:
        controls = sorted(controls_of.get(r["rule_id"], set()))
        poam = links["vuln"].get(r["rule__vuln_num"]) or next((links["control"][c] for c in controls if c in links["control"]), None)
        out.append({
            "kind": "stig",
            "rule_id": r["rule_id"],
            "ref": r["rule__rule_ver"] or r["rule__vuln_num"],
            "vuln_num": r["rule__vuln_num"],
            "title": r["rule__title"],
            "context": _short(r["rule__benchmark__title"]),
            "assets": r["assets"],
            "findings": r["findings"],
            "age": _age(r["oldest"], now),
            "controls": controls,
            "tracked": index.covers_rule(r["rule__vuln_num"], set(controls)),
            "poam": poam,
        })
    for item in out:
        item["needs_poam"] = not item["tracked"]  # an open CAT I finding is a known weakness from the day it is found
    return out


def cat1_plugins(system, cfg: dict, now=None) -> list[dict]:
    """Every plugin with an open critical or high finding."""
    now = now or timezone.now()
    sla = cfg["vuln"]["sla_days"]["cat1"]
    rows = list(
        VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, severity__in=CAT_TO_SEVERITIES[1], accepted=False, counted=True)
        .values("plugin_id", "plugin__plugin_id", "plugin__name", "plugin__exploit_available", "plugin__known_exploited",
                "plugin__patch_published", "severity")
        .annotate(findings=Count("id"), assets=Count("asset", distinct=True), oldest=Min("first_seen"))
        .order_by("-severity", "-assets", "plugin__plugin_id")
    )
    links = poam_links(system)
    use_patch_date = cfg["vuln"].get("age_basis") == "patch_published"
    out = []
    for r in rows:
        age = _age(r["oldest"], now)
        if use_patch_date and r["plugin__patch_published"]:
            age = max(0, (timezone.localdate(now) - r["plugin__patch_published"]).days)
        out.append({
            "kind": "vuln",
            "plugin_pk": r["plugin_id"],
            "ref": str(r["plugin__plugin_id"]),
            "title": r["plugin__name"],
            "severity": r["severity"],
            "assets": r["assets"],
            "findings": r["findings"],
            "age": age,
            "overdue": age is not None and age > sla,
            "exploit": r["plugin__exploit_available"],
            "kev": r["plugin__known_exploited"],
            "tracked": r["plugin__plugin_id"] in links["plugin"],
            "poam": links["plugin"].get(r["plugin__plugin_id"]),
        })
    for item in out:
        # inside its remediation window a vulnerability is ordinary patching; past it, it belongs on the POA&M
        item["needs_poam"] = item["overdue"] and not item["tracked"]
        item["due_in"] = None if item["age"] is None or item["overdue"] else sla - item["age"]
    return out


def _short(title: str) -> str:
    title = re.sub(r"\s*Security Technical Implementation Guide\s*$", "", title or "", flags=re.I)
    return re.sub(r"\s*\(?STIG\)?\s*$", "", title, flags=re.I).strip()


def compliance(rows, cfg: dict) -> float | None:
    """Severity-weighted compliance of the checklists behind one or more rows of `benchmark_rows`, taken together:
    passing checks over applicable ones, each weighted by its category. None where no check applies."""
    w = cfg["severity_weights"]
    nr_open = cfg["stig"]["not_reviewed_counts_open"]
    residual = float(cfg["risk_acceptance"]["residual_weight"])
    num = den = 0.0
    for row in rows:
        for cat in (1, 2, 3):
            applicable = row[f"nf{cat}"] + row[f"o{cat}"] + (row[f"nr{cat}"] if nr_open else 0)
            num += w[f"cat{cat}"] * row[f"nf{cat}"]
            den += w[f"cat{cat}"] * (applicable + residual * row[f"a{cat}"])
    return round(100.0 * num / den, 1) if den else None


def benchmark_rows(system, cfg: dict) -> list[dict]:
    """Per benchmark: checklists, open findings by category and severity-weighted compliance.

    Findings under a risk acceptance are counted in `accepted`, not in the open or not-reviewed figures.
    """
    w = cfg["severity_weights"]
    rows: dict[int, dict] = {}
    for c in Checklist.objects.filter(system=system, counted=True).select_related("benchmark"):
        row = rows.setdefault(c.benchmark_id, {
            "benchmark": c.benchmark, "checklists": 0, "outdated": 0, "unmapped": 0, "accepted": 0, "documented": 0, "a1": 0, "a2": 0, "a3": 0,
            **{name: 0 for name in Checklist.COUNT_FIELDS},
        })
        row["checklists"] += 1
        row["outdated"] += 1 if c.is_outdated else 0
        row["unmapped"] += c.unmapped
        for name in Checklist.COUNT_FIELDS:
            row[name] += getattr(c, name)
    for benchmark_id, severity, status, n in (
        Finding.objects.filter(system=system, counted=True, accepted=True, status__in=UNRESOLVED)
        .values_list("rule__benchmark_id", "severity", "status").annotate(n=Count("id")).order_by()
    ):
        row = rows.get(benchmark_id)
        if row is None:
            continue
        cat = severity if severity in (1, 2, 3) else 2
        name = f"{'o' if status == Finding.Status.OPEN else 'nr'}{cat}"
        row[name] = max(0, row[name] - n)
        row[f"a{cat}"] += n
        row["accepted"] += n
    # (5.4) of `accepted`, what an ongoing POA&M item documents: closed for the counts, and not risk accepted
    from risk.services import documented_q

    for benchmark_id, n in (Finding.objects.filter(system=system, counted=True, status__in=UNRESOLVED).filter(documented_q(system))
                            .values_list("rule__benchmark_id").annotate(n=Count("id")).order_by()):
        if benchmark_id in rows:
            rows[benchmark_id]["documented"] += n
    out = []
    for row in rows.values():
        row["weighted_pct"] = compliance([row], cfg)
        row["open"] = row["o1"] + row["o2"] + row["o3"]
        row["nr"] = row["nr1"] + row["nr2"] + row["nr3"]
        row["weighted_open"] = w["cat1"] * row["o1"] + w["cat2"] * row["o2"] + w["cat3"] * row["o3"]
        out.append(row)
    out.sort(key=lambda r: (-r["weighted_open"], r["benchmark"].title))
    return out


def top_rules(system, cfg: dict, limit: int = 15) -> list[dict]:
    """The rules whose open findings weigh most: one fix (a GPO, a package) often closes all of them."""
    w = cfg["severity_weights"]
    rows = (
        Finding.objects.filter(system=system, counted=True, status=Finding.Status.OPEN, accepted=False)
        .values("rule_id", "rule__vuln_num", "rule__rule_ver", "rule__title", "rule__benchmark__title", "severity")
        .annotate(assets=Count("asset", distinct=True), n=Count("id"))
        .order_by()
    )
    out = [
        {
            "rule_id": r["rule_id"], "ref": r["rule__rule_ver"] or r["rule__vuln_num"], "title": r["rule__title"],
            "context": _short(r["rule__benchmark__title"]), "cat": r["severity"], "assets": r["assets"], "findings": r["n"],
            "weight": w.get(f"cat{r['severity']}", 1) * r["n"],
        }
        for r in rows
    ]
    out.sort(key=lambda r: (-r["weight"], r["cat"], r["ref"]))
    return out[:limit]


def vuln_age_bands(system, now=None, unique: bool = False) -> list[dict]:
    """Open critical and high findings by how long they have been open; `unique`: each vulnerability once, as old as the
    oldest of its open findings."""
    now = now or timezone.now()
    rows = VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, severity__in=CAT_TO_SEVERITIES[1], accepted=False, counted=True)
    if unique:
        firsts = rows.values("plugin").annotate(first=Min("first_seen")).values_list("first", flat=True)
    else:
        firsts = rows.values_list("first_seen", flat=True)
    ages = [_age(first_seen, now) or 0 for first_seen in firsts]
    bands = []
    lower = -1
    for upper, label in AGE_BANDS:
        count = sum(1 for a in ages if a > lower and (upper is None or a <= upper))
        bands.append({"label": label, "count": count, "upper": upper})
        lower = upper if upper is not None else lower
    return bands


def stig_age_bands(system, now=None) -> list[dict]:
    """Open STIG findings by category and by how long they have been unresolved."""
    now = now or timezone.now()
    rows = Finding.objects.filter(system=system, counted=True, status=Finding.Status.OPEN, accepted=False).values_list("severity", "first_seen")
    bands = [{"label": label, "upper": upper, 1: 0, 2: 0, 3: 0} for upper, label in AGE_BANDS]
    for severity, first_seen in rows:
        age = _age(first_seen, now) or 0
        for band in bands:
            if band["upper"] is None or age <= band["upper"]:
                band[severity if severity in (1, 2, 3) else 2] += 1
                break
    return bands


def top_plugins(system, limit: int = 15) -> list[dict]:
    rows = (
        VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted=False, counted=True)
        .values("plugin_id", "plugin__plugin_id", "plugin__name", "plugin__family", "severity", "plugin__exploit_available",
                "plugin__known_exploited")
        .annotate(assets=Count("asset", distinct=True), oldest=Min("first_seen"))
        .order_by("-severity", "-assets")[:limit]
    )
    now = timezone.now()
    return [
        {"plugin_pk": r["plugin_id"], "plugin_id": r["plugin__plugin_id"], "name": r["plugin__name"], "family": r["plugin__family"],
         "severity": r["severity"], "assets": r["assets"], "age": _age(r["oldest"], now), "exploit": r["plugin__exploit_available"],
         "kev": r["plugin__known_exploited"]}
        for r in rows
    ]


def plugin_families(system, limit: int = 10, unique: bool = False) -> list[dict]:
    """Open findings by plugin family; `unique`: vulnerabilities (plugins), each once."""
    what = {"distinct": True} if unique else {}
    field = "plugin" if unique else "id"
    rows = (
        VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted=False, counted=True)
        .values("plugin__family")
        .annotate(n=Count(field, **what), serious=Count(field, filter=Q(severity__in=CAT_TO_SEVERITIES[1]), **what))
        .order_by("-n")[:limit]
    )
    return [{"family": r["plugin__family"] or "Unclassified", "n": r["n"], "serious": r["serious"]} for r in rows]
