"""Remediation work: what is open, bundled the way it is fixed.

A finding is one rule failing on one host, but nobody fixes findings one at a time. A STIG setting
is fixed once (a GPO, a kickstart, an Ansible role) and closes on every host that shares it; a
patch closes one plugin wherever it is missing. This module groups what is open accordingly:

  rules      every open STIG rule with the hosts it is open on, CAT I first, then the rule that
             closes the most findings
  controls   the same rules per control: what keeps each control from being satisfied
  packages   the same rules per STIG: one technology, one team, one change
  hosts      per endpoint, what is open on it (to hand a host to its administrator)
  plugins    scan findings per plugin, with the solution the scanner gives

Only what counts is listed: findings under a risk acceptance, on a whitelisted host or of a STIG
the ATO took out of its metrics are someone's decision already, not work.
"""
from __future__ import annotations

from collections import defaultdict

from django.db.models import Count, Max, Min, Q
from django.utils import timezone

from controls import engine as control_engine
from stigs.models import Checklist, Finding, Rule
from vulns.models import CAT_TO_SEVERITIES, VulnFinding

from . import insights

CAT_NAME = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
HOSTS_SHOWN = 400  # host names carried per rule on a page (the count is always exact)


def _age(first_seen, now) -> int | None:
    return max(0, (now - first_seen).days) if first_seen else None


def _open_findings(system, *, include_nr: bool = False, cats=None, benchmark: int | None = None, host: int | None = None):
    statuses = [Finding.Status.OPEN] + ([Finding.Status.NOT_REVIEWED] if include_nr else [])
    qs = Finding.objects.filter(system=system, counted=True, accepted=False, status__in=statuses)
    if cats:
        qs = qs.filter(severity__in=list(cats))
    if benchmark:
        qs = qs.filter(rule__benchmark_id=benchmark)
    if host:
        qs = qs.filter(asset_id=host)
    return qs


def summary(system, cfg: dict, *, include_nr: bool = False) -> dict:
    """The few numbers at the top of the page, and how much the first rules are worth."""
    qs = _open_findings(system, include_nr=include_nr)
    by_cat = {cat: {"findings": 0, "rules": 0, "hosts": 0} for cat in (1, 2, 3)}
    for severity, findings, rules, hosts in (qs.values_list("severity").annotate(n=Count("id"), r=Count("rule", distinct=True),
                                                                                 h=Count("asset", distinct=True)).order_by()):
        cat = severity if severity in (1, 2, 3) else 2
        by_cat[cat]["findings"] += findings
        by_cat[cat]["rules"] += rules
        by_cat[cat]["hosts"] += hosts
    totals = qs.aggregate(findings=Count("id"), rules=Count("rule", distinct=True), hosts=Count("asset", distinct=True))
    per_rule = sorted((n for _rule, n in qs.values_list("rule_id").annotate(n=Count("id")).order_by()), reverse=True)
    top = sum(per_rule[:10])
    return {
        "by_cat": by_cat, **totals,
        "top10": top, "top10_pct": round(100.0 * top / totals["findings"], 0) if totals["findings"] else None,
        "single_fix": sum(1 for n in per_rule if n >= 5),  # rules open on five or more hosts: one change, many closed
    }


def _rules_of_control(system, control_id: str):
    """The rules whose CCIs reach a control in the ATO's revision, as a subquery of rule ids."""
    cat = control_engine.catalog(system.revision)
    row = cat["controls"].get(control_id)
    ccis = [cci for cci, _item, _native in cat["refs"].get(row.pk, ())] if row is not None else []
    return Rule.cci_refs.through.objects.filter(cci_id__in=ccis).values("rule_id")


def rules(system, cfg: dict, *, include_nr: bool = False, cats=None, benchmark: int | None = None, host: int | None = None,
          query: str = "", tracked: str = "", control: str = "") -> list[dict]:
    """Every open rule, in the order to work it: CAT I first, then the rule open on the most hosts."""
    qs = _open_findings(system, include_nr=include_nr, cats=cats, benchmark=benchmark, host=host)
    if control:
        qs = qs.filter(rule_id__in=_rules_of_control(system, control))
    if query:
        qs = qs.filter(Q(rule__vuln_num__icontains=query) | Q(rule__rule_ver__icontains=query) | Q(rule__title__icontains=query)
                       | Q(rule__rule_id__icontains=query) | Q(asset__hostname__icontains=query) | Q(rule__benchmark__title__icontains=query))
    rows = list(qs.values("rule_id").annotate(findings=Count("id"), hosts=Count("asset", distinct=True), cat=Min("severity"),
                                               oldest=Min("first_seen"), not_reviewed=Count("id", filter=Q(status=Finding.Status.NOT_REVIEWED)))
                .order_by())
    if not rows:
        return []
    weights = cfg["severity_weights"]
    links = insights.poam_links(system)
    from risk.models import PoolItem

    pooled = set(PoolItem.objects.filter(system=system).values_list("rule_id", flat=True))
    meta = {r.pk: r for r in Rule.objects.filter(pk__in=[row["rule_id"] for row in rows]).select_related("benchmark")
            .only("vuln_num", "rule_id", "rule_ver", "title", "severity", "group_title", "benchmark__title", "benchmark__stig_id")}
    now = timezone.now()
    out = []
    for row in rows:
        rule = meta.get(row["rule_id"])
        if rule is None:
            continue
        cat = row["cat"] if row["cat"] in (1, 2, 3) else 2
        poam = links["vuln"].get(rule.vuln_num)
        if tracked == "yes" and not poam:
            continue
        if tracked == "no" and poam:
            continue
        if tracked == "pool" and rule.pk not in pooled:
            continue
        out.append({
            "rule": rule, "rule_id": rule.pk, "cat": cat, "findings": row["findings"], "hosts": row["hosts"],
            "not_reviewed": row["not_reviewed"], "age": _age(row["oldest"], now), "poam": poam, "pooled": rule.pk in pooled,
            "points": weights.get(f"cat{cat}", 1) * row["findings"], "stig": rule.benchmark.short_title, "benchmark_id": rule.benchmark_id,
        })
    out.sort(key=lambda r: (r["cat"], -r["hosts"], -r["findings"], r["stig"].lower(), r["rule"].ref))
    return out


def detail(system, page_rows: list[dict], *, include_nr: bool = False, host: int | None = None) -> None:
    """Fill in, for the rules on one page, the hosts they are open on, the controls they reach and their fix text."""
    ids = [row["rule_id"] for row in page_rows]
    if not ids:
        return
    hosts: dict[int, list] = defaultdict(list)
    qs = _open_findings(system, include_nr=include_nr, host=host).filter(rule_id__in=ids)
    for rule_id, name, asset_id, status in qs.values_list("rule_id", "asset__hostname", "asset_id", "status").order_by("asset__hostname"):
        if len(hosts[rule_id]) < HOSTS_SHOWN:
            hosts[rule_id].append({"name": name, "id": asset_id, "nr": status == Finding.Status.NOT_REVIEWED})
    by_cci = control_engine.catalog(system.revision)["cci_controls"]
    controls: dict[int, set[str]] = defaultdict(set)
    for rule_id, cci_id in Rule.cci_refs.through.objects.filter(rule_id__in=ids).values_list("rule_id", "cci_id"):
        controls[rule_id].update(by_cci.get(cci_id, ()))
    text = {pk: (fix, check) for pk, fix, check in Rule.objects.filter(pk__in=ids).values_list("pk", "fix_text", "check_text")}
    for row in page_rows:
        row["host_list"] = hosts.get(row["rule_id"], [])
        row["host_names"] = ", ".join(h["name"] for h in row["host_list"])
        row["controls"] = sorted(controls.get(row["rule_id"], ()), key=_control_order)
        row["fix"], row["check"] = text.get(row["rule_id"], ("", ""))


def _control_order(control_id: str) -> tuple:
    import re

    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", control_id)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0)) if m else (control_id, 0, 0)


def controls(system, cfg: dict, *, include_nr: bool = False, cats=None, benchmark: int | None = None, query: str = "") -> list[dict]:
    """Per control: the open rules that keep it from being satisfied. The controls with a CAT I rule come first.

    A rule counts under every control its CCIs reach, so a rule can appear under several controls: fixing it
    closes it under each of them.
    """
    qs = _open_findings(system, include_nr=include_nr, cats=cats, benchmark=benchmark)
    per_rule: dict[int, dict] = {}
    for rule_id, asset_id, severity in qs.values_list("rule_id", "asset_id", "severity").iterator(chunk_size=5000):
        row = per_rule.get(rule_id)
        if row is None:
            row = per_rule[rule_id] = {"cat": 3, "findings": 0, "hosts": set()}
        row["findings"] += 1
        row["hosts"].add(asset_id)
        row["cat"] = min(row["cat"], severity if severity in (1, 2, 3) else 2)
    if not per_rule:
        return []
    by_cci = control_engine.catalog(system.revision)["cci_controls"]
    rules_of: dict[str, set[int]] = defaultdict(set)
    for rule_id, cci_id in Rule.cci_refs.through.objects.filter(rule_id__in=qs.values("rule_id")).values_list("rule_id", "cci_id").distinct():
        if rule_id in per_rule:
            for control_id in by_cci.get(cci_id, ()):
                rules_of[control_id].add(rule_id)
    evaluation = control_engine.evaluation_for(system, cfg)
    catalog = control_engine.catalog(system.revision)["controls"]
    needle = query.strip().lower()
    refs = dict(Rule.objects.filter(pk__in=qs.values("rule_id")).values_list("pk", "rule_ver"))
    out = []
    for control_id, rule_ids in rules_of.items():
        control = catalog.get(control_id)
        title = control.title if control is not None else ""
        if needle and needle not in control_id.lower() and needle not in title.lower():
            continue
        state = evaluation.controls.get(control_id)
        cats_n = {1: 0, 2: 0, 3: 0}
        findings, hosts = 0, set()
        for rule_id in rule_ids:
            row = per_rule[rule_id]
            cats_n[row["cat"]] += 1
            findings += row["findings"]
            hosts |= row["hosts"]
        worst = sorted(rule_ids, key=lambda pk: (per_rule[pk]["cat"], -len(per_rule[pk]["hosts"])))
        out.append({
            "control_id": control_id, "title": title, "family": control.family if control is not None else control_id[:2],
            "status": state.status if state is not None else "", "label": state.label if state is not None else "",
            "tone": control_engine.STATUS_TONE.get(state.status, "muted") if state is not None else "muted",
            "in_scope": bool(state is not None and state.in_scope), "poam": bool(state is not None and state.poam),
            "r": cats_n, "rules": len(rule_ids), "findings": findings, "hosts": len(hosts),
            "top": [refs.get(pk) or "" for pk in worst[:4]], "more": max(0, len(rule_ids) - 4),
        })
    # in the control set first, then by CAT I rules, then by how much one would close
    out.sort(key=lambda r: (not r["in_scope"], -r["r"][1], -r["rules"], -r["findings"], _control_order(r["control_id"])))
    return out


def packages(system, cfg: dict, *, include_nr: bool = False) -> list[dict]:
    """Per STIG: how much is open, on how many hosts. A package is one technology and usually one team."""
    qs = _open_findings(system, include_nr=include_nr)
    rows: dict[int, dict] = {}
    for benchmark_id, title, severity, findings, rule_count in (
        qs.values_list("rule__benchmark_id", "rule__benchmark__title", "severity").annotate(n=Count("id"), r=Count("rule", distinct=True)).order_by()
    ):
        row = rows.setdefault(benchmark_id, {"benchmark_id": benchmark_id, "stig": insights._short(title), "f": {1: 0, 2: 0, 3: 0},
                                             "r": {1: 0, 2: 0, 3: 0}, "findings": 0, "rules": 0})
        cat = severity if severity in (1, 2, 3) else 2
        row["f"][cat] += findings
        row["r"][cat] += rule_count
        row["findings"] += findings
        row["rules"] += rule_count
    for benchmark_id, hosts in qs.values_list("rule__benchmark_id").annotate(h=Count("asset", distinct=True)).order_by():
        if benchmark_id in rows:
            rows[benchmark_id]["hosts"] = hosts
    weights = cfg["severity_weights"]
    outdated = defaultdict(int)
    for c in Checklist.objects.filter(system=system, counted=True, benchmark_id__in=list(rows)).select_related("benchmark").only(
            "version", "release", "benchmark__latest_version", "benchmark__latest_release", "benchmark_id"):
        if c.is_outdated:
            outdated[c.benchmark_id] += 1
    out = list(rows.values())
    for row in out:
        row["points"] = sum(weights.get(f"cat{cat}", 1) * row["f"][cat] for cat in (1, 2, 3))
        row["outdated"] = outdated.get(row["benchmark_id"], 0)
        row.setdefault("hosts", 0)
    out.sort(key=lambda r: (-r["f"][1], -r["points"], r["stig"].lower()))
    return out


def hosts(system, cfg: dict, *, include_nr: bool = False, cats=None, benchmark: int | None = None, query: str = "") -> list[dict]:
    """Per endpoint: the open rules on it, CAT I first. For handing a host to whoever administers it."""
    qs = _open_findings(system, include_nr=include_nr, cats=cats, benchmark=benchmark)
    if query:
        qs = qs.filter(Q(asset__hostname__icontains=query) | Q(asset__os_name__icontains=query) | Q(asset__ip_address__icontains=query))
    rows: dict[int, dict] = {}
    for asset_id, name, os_label, ip, severity, n, oldest in (
        qs.values_list("asset_id", "asset__hostname", "asset__os_label", "asset__ip_address", "severity").annotate(n=Count("id"), oldest=Min("first_seen")).order_by()
    ):
        row = rows.setdefault(asset_id, {"asset_id": asset_id, "name": name, "os": os_label, "ip": ip, "c": {1: 0, 2: 0, 3: 0}, "oldest": None})
        row["c"][severity if severity in (1, 2, 3) else 2] += n
        if oldest and (row["oldest"] is None or oldest < row["oldest"]):
            row["oldest"] = oldest
    weights = cfg["severity_weights"]
    now = timezone.now()
    out = list(rows.values())
    for row in out:
        row["open"] = sum(row["c"].values())
        row["points"] = sum(weights.get(f"cat{cat}", 1) * row["c"][cat] for cat in (1, 2, 3))
        row["age"] = _age(row["oldest"], now)
    out.sort(key=lambda r: (-r["c"][1], -r["points"], r["name"]))
    return out


def host_detail(system, page_rows: list[dict], *, include_nr: bool = False, cats=None, benchmark: int | None = None) -> None:
    """Fill in, for the hosts on one page, the rules open on each, grouped by STIG."""
    ids = [row["asset_id"] for row in page_rows]
    if not ids:
        return
    found: dict[int, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    qs = _open_findings(system, include_nr=include_nr, cats=cats, benchmark=benchmark).filter(asset_id__in=ids)
    for asset_id, rule_pk, ref, vuln, title, stig, severity in (
        qs.values_list("asset_id", "rule_id", "rule__rule_ver", "rule__vuln_num", "rule__title", "rule__benchmark__title", "severity")
        .order_by("severity", "rule__rule_ver")
    ):
        found[asset_id][insights._short(stig)].append({"rule_id": rule_pk, "ref": ref or vuln, "vuln": vuln, "title": title,
                                                       "cat": severity if severity in (1, 2, 3) else 2})
    for row in page_rows:
        row["stigs"] = [{"stig": stig, "rules": items, "cat1": sum(1 for i in items if i["cat"] == 1)} for stig, items in sorted(found[row["asset_id"]].items())]


def plugins(system, cfg: dict, *, severities=None, query: str = "") -> list[dict]:
    """Open scan findings per plugin: one patch or setting, the hosts that need it. Critical first, then the widest."""
    qs = VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted=False, counted=True)
    if severities:
        qs = qs.filter(severity__in=list(severities))
    if query:
        cond = Q(plugin__name__icontains=query) | Q(asset__hostname__icontains=query) | Q(plugin__cves__icontains=query) | Q(plugin__family__icontains=query)
        if query.isdigit():
            cond |= Q(plugin__plugin_id=int(query))
        qs = qs.filter(cond)
    rows = list(qs.values("plugin_id", "plugin__plugin_id", "plugin__name", "plugin__family", "plugin__known_exploited",
                          "plugin__exploit_available", "plugin__patch_published")
                .annotate(findings=Count("id"), hosts=Count("asset", distinct=True), sev=Max("severity"), oldest=Min("first_seen")).order_by())
    sla = cfg["vuln"]["sla_days"]
    links = insights.poam_links(system)
    now = timezone.now()
    out = []
    for r in rows:
        # a plugin's severity is the same on every host as a rule; where a scan policy differs, the worst is shown
        severity = r["sev"]
        cat = 1 if severity in CAT_TO_SEVERITIES[1] else (2 if severity == 2 else 3)
        age = _age(r["oldest"], now)
        out.append({
            "plugin_pk": r["plugin_id"], "plugin_id": r["plugin__plugin_id"], "name": r["plugin__name"], "family": r["plugin__family"],
            "severity": severity, "findings": r["findings"], "hosts": r["hosts"], "age": age, "kev": r["plugin__known_exploited"],
            "exploit": r["plugin__exploit_available"], "patch": r["plugin__patch_published"],
            "late": age is not None and age > sla[f"cat{cat}"], "poam": links["plugin"].get(r["plugin__plugin_id"]),
        })
    out.sort(key=lambda r: (-r["severity"], not r["kev"], -r["hosts"], r["name"]))
    return out


def plugin_detail(system, page_rows: list[dict]) -> None:
    """Fill in, for the plugins on one page, the hosts and the solution."""
    from vulns.models import Plugin

    ids = [row["plugin_pk"] for row in page_rows]
    if not ids:
        return
    hosts_of: dict[int, list] = defaultdict(list)
    seen: set[tuple[int, int]] = set()
    for plugin_pk, name, asset_id in (VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted=False, counted=True, plugin_id__in=ids)
                                      .values_list("plugin_id", "asset__hostname", "asset_id").order_by("asset__hostname")):
        if (plugin_pk, asset_id) in seen:
            continue
        seen.add((plugin_pk, asset_id))
        if len(hosts_of[plugin_pk]) < HOSTS_SHOWN:
            hosts_of[plugin_pk].append({"name": name, "id": asset_id})
    solution = {pk: (text, synopsis) for pk, text, synopsis in Plugin.objects.filter(pk__in=ids).values_list("pk", "solution", "synopsis")}
    for row in page_rows:
        row["host_list"] = hosts_of.get(row["plugin_pk"], [])
        row["host_names"] = ", ".join(h["name"] for h in row["host_list"])
        row["solution"], row["synopsis"] = solution.get(row["plugin_pk"], ("", ""))
