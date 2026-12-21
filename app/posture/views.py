from __future__ import annotations

from django.contrib import messages
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone

from controls import engine as control_engine
from core import charts, undo
from core.audit import audit
from core.models import System
from core.permissions import has_role
from core.scope import require_system
from core.util import csv_response, safe_next, stamp, xlsx_bytes, xlsx_response
from core.views import asset_rows

from . import glance, insights, method, scale, timeline, worklist
from .config import PILLARS, PROFILE_NOTE, get_config
from .engine import NO_DATA, RATING_ORDER, stig_totals
from .services import capability_lift, delta, headline, history, scorecard_for, series

PILLAR_TONES = {"stig": "1", "vuln": "2", "controls": "3", "poam": "4", "currency": "5"}
PILLAR_LINK = {"stig": "stigs", "vuln": "vulns", "controls": "controls", "poam": "poam", "currency": "assets"}
CONTROL_PARTS = [("satisfied", "Satisfied", "good-strong"), ("partial", "Partial", "good-soft"), ("accepted", "Risk accepted", "accent"),
                 ("poam", "On POA&M", "warning"), ("open", "Not satisfied", "critical"), ("none", "No evidence", "muted")]
# How many layers protect a control: an ordered scale, so one hue from light to dark.


def _control_segments(summary: dict) -> list[dict]:
    # (5.4) controls closed because the POA&M documents their findings are in "accepted": then the part says so
    both = bool(summary.get("documented_controls"))
    return [{"label": "Accepted" if key == "accepted" and both else label, "value": summary.get(key, 0), "tone": tone}
            for key, label, tone in CONTROL_PARTS]


def _focus_order(item: dict) -> tuple:
    """CAT I and critical items in the order they should be read: those that still need a POA&M item, then
    known-exploited and late ones, then CAT I STIG findings, critical, high; oldest first within each."""
    rank = 0 if item["kind"] == "stig" else (1 if item["severity"] == 4 else 2)
    return (not item["needs_poam"], not item.get("kev", False), not item.get("overdue", False), rank, -(item["age"] or 0), -item["assets"])


def _focus_shown(items: list[dict], limit: int = 8, stig_rows: int = 4) -> list[dict]:
    """The items the dashboard lists: the first `limit` in the order they should be read, and always some
    CAT I STIG rules among them when there are any. An ATO with many late vulnerabilities would otherwise show
    scan findings only, and the STIG rules are the ones that are selected there for the remediation checklist."""
    shown = items[:limit]
    stig = [i for i in shown if i["kind"] == "stig"]
    more = [i for i in items[limit:] if i["kind"] == "stig"][:max(0, stig_rows - len(stig))]
    if not more:
        return shown
    others = [i for i in shown if i["kind"] != "stig"][:limit - len(stig) - len(more)]
    return sorted(stig + others + more, key=_focus_order)


def rating_steps(cfg: dict, verdict: str = "") -> list[dict]:
    """The grading scale, worst first, with the range of scores of each band and where a posture stands on it."""
    return scale.steps(cfg, verdict)


def _passing_ref(cfg: dict) -> list[dict]:
    """The line a score chart draws: where Satisfactory, and with it passing, begins."""
    at = scale.passing_at(cfg)
    return [{"y": at, "label": f"Passing {at:g}"}]


def _axis_floor(values) -> int:
    """Where a score axis starts: a line chart shows change, so it need not start at zero, but it starts on a round number."""
    present = [v for v in values if v is not None]
    return max(0, int((min(present) - 8) // 10) * 10) if present else 0


# --------------------------------------------------------------------------- #
# Portfolio: every ATO side by side
# --------------------------------------------------------------------------- #
def portfolio(request):
    from vulns import counting

    cfg = get_config()
    how = counting.mode(request.user)                      # (5.4.1) vulnerabilities counted once each, or every finding
    systems = list(request.scope.systems)
    rows = []
    for system in systems:
        card = scorecard_for(system, cfg)
        head = counting.shown_head(headline(card), how)
        snaps = history(system, 90)
        rows.append({
            "system": system, "card": card, "head": head,
            "controls": card.facts["controls"], "control_segments": _control_segments(card.facts["controls"]),
            "pillars": [card.pillar(key) for key, _label in PILLARS],
            "spark": [s.score for s in snaps if s.score is not None],
            "delta30": delta(snaps, "score", 30),
            "snaps": snaps,
            "last_evidence": max(filter(None, [
                system.assets.order_by("-last_checklist_at").values_list("last_checklist_at", flat=True).first(),
                system.assets.order_by("-last_scan_at").values_list("last_scan_at", flat=True).first(),
            ]), default=None),
        })
    order = {rating: index for index, rating in enumerate(RATING_ORDER + [NO_DATA])}  # worst first
    rows.sort(key=lambda r: (order.get(r["card"].verdict, 9), r["card"].score if r["card"].score is not None else 999, r["system"].acronym))

    ratings = [{"label": rating, "n": sum(1 for r in rows if r["card"].verdict == rating), "tone": scale.band_of(rating).tone,
                "letter": scale.band_of(rating).letter} for rating in reversed(RATING_ORDER)]
    scored = [r for r in rows if r["card"].score is not None]
    verdicts = {"passing": sum(1 for r in scored if r["card"].passing), "below": sum(1 for r in scored if not r["card"].passing),
                "no_data": len(rows) - len(scored), "ratings": ratings,
                # passing, on all the evidence that is expected
                "ready": sum(1 for r in scored if r["card"].ready),
                "provisional": sum(1 for r in scored if r["card"].provisional), "scored": len(scored)}
    soon = [r for r in rows if r["system"].days_to_atd is not None and r["system"].days_to_atd <= 90]
    totals = {
        "atos": len(rows),
        "cat1": sum(r["head"]["cat1_stig"] for r in rows),
        "critical": sum(r["head"]["critical"] for r in rows),
        "high": sum(r["head"]["high"] for r in rows),
        "controls_open": sum(r["head"]["controls_open"] for r in rows),
        "poam_overdue": sum(r["head"]["poam_overdue"] for r in rows),
        "atd_soon": len(soon),
    }

    names = [r["system"].acronym for r in rows]
    spec = {}
    if len(rows) > 1:
        spec["stig"] = charts.bar(names, [
            {"name": "CAT I", "tone": "critical", "values": [r["head"]["cat1_stig"] for r in rows]},
            {"name": "CAT II", "tone": "serious", "values": [r["head"]["cat2_stig"] for r in rows]},
            {"name": "CAT III", "tone": "warning", "values": [r["head"]["cat3_stig"] for r in rows]},
        ], horizontal=True, label_width=110)
        spec["vuln"] = charts.bar(names, [
            {"name": "Critical", "tone": "critical", "values": [r["head"]["critical"] for r in rows]},
            {"name": "High", "tone": "serious", "values": [r["head"]["high"] for r in rows]},
            {"name": "Medium", "tone": "warning", "values": [r["head"]["medium"] for r in rows]},
            {"name": "Low", "tone": "muted", "values": [r["head"]["low"] for r in rows]},
        ], horizontal=True, label_width=110)
        spec["controls"] = charts.bar(names, [
            {"name": label, "tone": tone, "values": [r["controls"].get(key, 0) for r in rows]} for key, label, tone in CONTROL_PARTS
        ], horizontal=True, label_width=110)
        # Score over time: at most eight lines (the palette's ceiling); the rest stay in the table.
        days = sorted({s.day.isoformat() for r in rows for s in r["snaps"]})
        if len(days) > 1:
            lines = []
            for r in rows[:8]:
                by_day = {s.day.isoformat(): s.score for s in r["snaps"]}
                lines.append({"name": r["system"].acronym, "values": [by_day.get(d) for d in days]})
            spec["trend"] = charts.line(days, lines, y_min=_axis_floor(v for line in lines for v in line["values"]), y_max=100, decimals=1,
                                        refs=_passing_ref(cfg))
            spec["trend_note"] = len(rows) > 8

    from review import issm

    needs = issm.attention(systems) if len(systems) > 1 else []
    return render(request, "posture/portfolio.html", {
        "rows": rows, "totals": totals, "verdicts": verdicts, "soon": soon, "spec": spec, "cfg": cfg,
        "pillar_names": list(PILLARS),
        "inactive": System.objects.filter(is_active=False).count(),
        # (5.9) what needs somebody across the programs (it was a page of its own: ISSM › Posture)
        "attention": needs[:12], "attention_more": max(0, len(needs) - 12),
    })


# --------------------------------------------------------------------------- #
# Dashboard: one ATO
# --------------------------------------------------------------------------- #
@require_system
def overview(request):
    system = request.scope.system
    cfg = get_config()
    card = scorecard_for(system, cfg)
    f = card.facts
    snaps = history(system, 90)

    # what each area gives of the points it carries: its worth less what its measures lose (the ledger), so the
    # parts add up to the score to the tenth
    contributions = [
        {"label": p.label, "value": round(p.worth - p.lost, 1), "tone": PILLAR_TONES[p.key], "max": p.worth}
        for p in card.pillars if p.share
    ]
    pillars = [{
        "p": p, "share": round(100 * p.share) if p.share else None, "url": PILLAR_LINK[p.key],
        "spark": [(s.data.get("pillars") or {}).get(p.key) for s in snaps],
    } for p in card.pillars]

    stig_rules = insights.cat1_stig_rules(system)
    plugins = insights.cat1_plugins(system, cfg)
    listed = worklist.on_list(system)
    for rule in stig_rules:
        rule["listed"] = rule["rule_id"] in listed
    focus_items = sorted(stig_rules + plugins, key=_focus_order)
    from vulns import counting

    vc = counting.shown(f["vuln"], counting.mode(request.user))      # (5.4.1) each vulnerability once, or every finding
    focus = {
        "stig_open": f["stig"]["cat1"]["open"], "stig_rules": f["stig"]["cat1_rules"], "stig_assets": f["stig"]["cat1_assets"],
        "critical": vc["critical"], "high": vc["high"], "overdue": vc["overdue"], "kev": vc["kev"], "noun": vc["noun"],
        "untracked": sum(1 for i in focus_items if i["needs_poam"]), "total": len(focus_items), "items": _focus_shown(focus_items),
    }
    focus["pickable"] = sum(1 for i in focus["items"] if i["kind"] == "stig")

    totals = stig_totals(f, cfg)
    s = f["stig"]
    stig_status = [
        {"label": "Not a finding", "value": sum(s[f"cat{c}"]["nf"] for c in (1, 2, 3)), "tone": "good"},
        {"label": "Open", "value": sum(s[f"cat{c}"]["open"] for c in (1, 2, 3)), "tone": "critical"},
        {"label": "Not reviewed", "value": sum(s[f"cat{c}"]["nr"] for c in (1, 2, 3)), "tone": "warning"},
        {"label": "Not applicable", "value": sum(s[f"cat{c}"]["na"] for c in (1, 2, 3)), "tone": "muted"},
    ]
    stig_by_cat = [{
        "cat": c,
        "segments": [{"label": "Not a finding", "value": s[f"cat{c}"]["nf"], "tone": "good"},
                     {"label": "Open", "value": s[f"cat{c}"]["open"], "tone": "critical"},
                     {"label": "Not reviewed", "value": s[f"cat{c}"]["nr"], "tone": "warning"}],
        "open": s[f"cat{c}"]["open"], "nr": s[f"cat{c}"]["nr"],
        "applicable": s[f"cat{c}"]["nf"] + s[f"cat{c}"]["open"] + s[f"cat{c}"]["nr"],
    } for c in (1, 2, 3)]

    v = f["vuln"]
    spec = {
        "vuln": charts.bar(["Critical", "High", "Medium", "Low"], [{"name": "Open findings", "values": [v["critical"], v["high"], v["medium"], v["low"]]}],
                           horizontal=True, colours=["s-critical", "s-serious", "s-warning", "s-muted"], label_width=70),
    }
    if len(snaps) > 1:
        trend = series(snaps, "score")
        lines = [{"name": "Posture score", "values": trend["score"]}]
        spec["score"] = charts.line(trend["days"], lines, y_min=_axis_floor(trend["score"]), y_max=100, decimals=1, refs=_passing_ref(cfg))
    # (5.8) by the dates of the scans and checklists themselves: older ones show where they belong
    trend = timeline.of(system).series(["cat1_stig", "critical", "high"], {"cat1_stig": s["cat1"]["open"], "critical": v["critical"], "high": v["high"]})
    if trend:
        # CAT I STIG findings are a different kind of thing from scan findings (a categorical slot);
        # critical and high carry the severity colours they have everywhere else.
        spec["cat1"] = charts.line(trend["days"], [
            {"name": "CAT I STIG", "values": trend["cat1_stig"], "tone": "s-1"},
            {"name": "Critical", "values": trend["critical"], "tone": "critical"},
            {"name": "High", "values": trend["high"], "tone": "serious"},
        ], y_min=0)
        spec["cat1_since"] = trend["days"][0]
    benchmarks = sorted(insights.benchmark_rows(system, cfg), key=lambda b: -(b["o1"] + b["o2"] + b["o3"]))[:10]
    benchmarks = [b for b in benchmarks if b["o1"] + b["o2"] + b["o3"]]
    if benchmarks:
        spec["benchmarks"] = charts.bar(
            [b["benchmark"].short_title for b in benchmarks],
            [{"name": "CAT I", "tone": "critical", "values": [b["o1"] for b in benchmarks]},
             {"name": "CAT II", "tone": "serious", "values": [b["o2"] for b in benchmarks]},
             {"name": "CAT III", "tone": "warning", "values": [b["o3"] for b in benchmarks]}],
            horizontal=True, label_width=190,
        )

    assets = asset_rows(system, cfg)
    weakest = [{
        "label": r["asset"].hostname, "sub": r["asset"].os_name, "href": f"/assets/{r['asset'].pk}/", "value": r["risk"],
        "display": f"{r['risk']:g} pts",
        "parts": [
            {"label": "CAT I STIG, critical and high vulnerabilities", "tone": "s-critical", "value": cfg["severity_weights"]["cat1"] * r["cat1"]},
            {"label": "CAT II STIG and medium vulnerabilities", "tone": "s-serious", "value": cfg["severity_weights"]["cat2"] * (r["stig"][2] + r["vulns"][2])},
            {"label": "CAT III STIG and low vulnerabilities", "tone": "s-warning", "value": cfg["severity_weights"]["cat3"] * (r["stig"][3] + r["vulns"][1])},
        ],
    } for r in assets[:10] if r["risk"]]

    a = f["assets"]
    currency = [
        # (5.7) a short name, and what it counts beside it ({% info %}): the same as the review's (review/views.py _currency)
        {"label": "Recent scan", "about": "Hosts scanned in the last %d days." % cfg["currency"]["scan_max_age_days"],
         "value": a["scan_current"], "of": a.get("scan_base", a["total"]), "url": "assets", "query": "?flag=noscan"},
        {"label": "Recent checklist", "about": "Hosts with a checklist from the last %d days." % cfg["currency"]["checklist_max_age_days"],
         "value": a["checklist_current"], "of": a["total"], "url": "assets", "query": "?flag=nochecklist"},
        {"label": "Checks reviewed", "about": "STIG checks with a result: not left Not reviewed.",
         "value": totals["reviewed_base"] - totals["not_reviewed"], "of": totals["reviewed_base"], "url": "stig_findings", "query": "?status=NR"},
    ]
    for row in currency:
        row["pct"] = round(100.0 * row["value"] / row["of"], 1) if row["of"] else None

    controls = f["controls"]
    risk_vuln = f["vuln"].get("risk_accepted") or f["vuln"].get("accepted") or {}
    return render(request, "posture/overview.html", {
        "lift": capability_lift(system, cfg), "acceptance": f.get("acceptance") or {},
        # (5.4) what is risk accepted; what an ongoing POA&M item documents is said apart (both are left out of the counts)
        "accepted": {"vuln": risk_vuln.get("total", 0), "stig": f["stig"].get("risk_accepted", f["stig"].get("accepted", 0)),
                     "controls": max(0, controls.get("accepted", 0) - controls.get("documented_controls", 0)),
                     "cat1": f["stig"]["cat1"].get("risk_accepted", f["stig"]["cat1"].get("accepted", 0)) + risk_vuln.get("critical", 0) + risk_vuln.get("high", 0)},
        "documented": {"vuln": (f["vuln"].get("documented") or {}).get("total", 0), "stig": f["stig"].get("documented", 0)},
        "whitelisted": f["vuln"].get("whitelisted") or {}, "excluded_stigs": f["stig"].get("excluded") or {},
        "passing_at": scale.passing_at(cfg),
        "ledger": glance.ledger(card, lambda key: reverse(PILLAR_LINK[key])),
        "rating_steps": rating_steps(cfg, card.verdict),
        "system": system, "card": card, "cfg": cfg, "facts": f, "gates": card.gates, "pillars": pillars,
        "contributions": contributions, "focus": focus, "stig_status": stig_status, "stig_by_cat": stig_by_cat, "stig_totals": totals,
        "controls": controls, "control_segments": _control_segments(controls),
        "source_segments": control_engine.source_segments(controls),
        "spec": spec, "weakest": weakest, "top_rules": insights.top_rules(system, cfg, 8), "currency": currency,
        "delta7": delta(snaps, "score", 7), "delta30": delta(snaps, "score", 30),
        "baseline_note": control_engine.baseline_note(system),
        "today": timezone.localdate(), "checklist": worklist.summary(system),
        # the top of the page (posture/glance.py): the headline figures, the areas and the dates, drawn before the detail
        "kpis": glance.kpis(card, snaps, cfg) if card.score is not None else [], "glance_areas": glance.areas(card, snaps),
        "countdowns": glance.countdowns(system), "glance_trend": spec.get("score"),
        "failing": glance.failing(card),
    })


# --------------------------------------------------------------------------- #
# CAT I and critical: every item, one list
# --------------------------------------------------------------------------- #
@require_system
def cat1(request, side: str = "stig"):
    """The most severe of what is open, each kind on a page of its own (5.4): CAT I STIG rules under STIGs, critical and
    high vulnerabilities under Vulnerabilities. The two are never put in one list."""
    if side == "stig" and request.GET.get("kind") in ("critical", "high"):
        return redirect(reverse("critical_vulns") + "?" + request.GET.urlencode())      # an address of 5.3
    system = request.scope.system
    cfg = get_config()
    card = scorecard_for(system, cfg)
    stig_rules = insights.cat1_stig_rules(system)
    plugins = insights.cat1_plugins(system, cfg)
    listed = worklist.on_list(system)
    for rule in stig_rules:
        rule["listed"] = rule["rule_id"] in listed
    kind = request.GET.get("kind", "") if side == "vuln" else "stig"
    items = stig_rules if side == "stig" else plugins
    if kind == "critical":
        items = [p for p in plugins if p["severity"] == 4]
    elif kind == "high":
        items = [p for p in plugins if p["severity"] == 3]
    tracked = request.GET.get("tracked", "")
    if tracked == "yes":
        items = [i for i in items if i["tracked"]]
    elif tracked == "no":
        items = [i for i in items if i["needs_poam"]]
    if request.GET.get("overdue") == "1":
        items = [i for i in items if i.get("overdue")]
    if request.GET.get("kev") == "1":
        items = [i for i in items if i.get("kev")]
    items.sort(key=_focus_order)

    if request.GET.get("format") == "csv":
        audit(request, "export.cat1", system.acronym)
        return csv_response(
            f"{system.acronym}-{'cat1-stig' if side == 'stig' else 'critical-high-vulnerabilities'}-{stamp()}.csv",
            ["Type", "Reference", "Title", "Source", "Assets", "Age (days)", "Past deadline", "Known exploited", "On POA&M", "Controls"],
            ([("CAT I STIG" if i["kind"] == "stig" else ("Critical" if i["severity"] == 4 else "High")), i["ref"], i["title"],
              i.get("context", "Nessus"), i["assets"], i["age"], "yes" if i.get("overdue") else "", "yes" if i.get("kev") else "",
              "yes" if i["tracked"] else ("no" if i["needs_poam"] else "not needed yet"), ", ".join(i.get("controls", []))] for i in items),
        )

    f = card.facts
    by_benchmark: dict[str, int] = {}
    for rule in stig_rules:
        by_benchmark[rule["context"]] = by_benchmark.get(rule["context"], 0) + rule["findings"]
    ranked = sorted(by_benchmark.items(), key=lambda kv: -kv[1])[:10]
    from vulns import counting

    vc = counting.shown(f["vuln"], counting.mode(request.user))      # (5.4.1) each vulnerability once, or every finding
    bands = insights.vuln_age_bands(system, unique=vc["unique"])
    spec = {
        "benchmarks": charts.bar([name for name, _ in ranked], [{"name": "Open CAT I findings", "tone": "critical", "values": [n for _, n in ranked]}],
                                 horizontal=True, label_width=200),
        "ages": charts.bar([b["label"] for b in bands], [{"name": f"Critical and high {vc['noun']}", "values": [b["count"] for b in bands]}],
                           colours=charts.ORDINAL),
    }
    return render(request, "posture/cat1.html", {
        "system": system, "cfg": cfg, "card": card, "items": items, "kind": kind, "tracked": tracked, "side": side, "vc": vc,
        "overdue": request.GET.get("overdue") == "1", "kev": request.GET.get("kev") == "1",
        "counts": {
            "stig": f["stig"]["cat1"]["open"], "stig_rules": len(stig_rules), "critical": vc["critical"], "high": vc["high"],
            "overdue": vc["overdue"], "kev": vc["kev"], "hosts": vc["hosts"],
            "untracked": sum(1 for i in stig_rules + plugins if i["needs_poam"]), "total": len(stig_rules) + len(plugins),
            "accepted": f["stig"]["cat1_accepted"],
            "risk_accepted": f["stig"]["cat1"].get("accepted", 0) + (f["vuln"].get("accepted") or {}).get("critical", 0)
            + (f["vuln"].get("accepted") or {}).get("high", 0),
        },
        # each kind counted by itself (5.4)
        "stig_untracked": sum(1 for i in stig_rules if i["needs_poam"]), "vuln_untracked": sum(1 for i in plugins if i["needs_poam"]),
        "stig_closed": f["stig"]["cat1"].get("accepted", 0),
        "spec": spec, "checklist": worklist.summary(system), "pickable": sum(1 for i in items if i["kind"] == "stig"),
    })


# --------------------------------------------------------------------------- #
# How the score is worked out: the method, for anybody to read and nobody to change
# --------------------------------------------------------------------------- #
def scoring(request):
    cfg = get_config()
    return render(request, "posture/scoring.html", {
        "sections": method.sections(cfg), "note": PROFILE_NOTE,
        # the page in reading order: the method in short, one example scored now, what each part follows, the detail
        "account": method.account(cfg), "example": method.worked(cfg),
        "follows": method.follows(cfg), "sources": method.SOURCES, "not_checked": method.NOT_CHECKED,
    })


# --------------------------------------------------------------------------- #
# Remediate: what is open, bundled the way it is fixed
# --------------------------------------------------------------------------- #
REMEDIATE_VIEWS = [("rules", "By rule (SV)"), ("controls", "By control"), ("hosts", "By endpoint"), ("patches", "Patches")]


@require_system
def remediate(request):
    """Open findings grouped for the people who fix them: a rule with every host it is open on, CAT I first."""
    from core.util import paginate
    from stigs.models import Benchmark

    from . import remediation

    system = request.scope.system
    cfg = get_config()
    view = request.GET.get("view", "rules")
    if view not in dict(REMEDIATE_VIEWS):
        view = "rules"
    include_nr = request.GET.get("nr") == "1"
    cat = request.GET.get("cat", "")
    cats = {"1": (1,), "12": (1, 2), "2": (2,), "3": (3,)}.get(cat)
    benchmark = request.GET.get("stig", "")
    benchmark_id = int(benchmark) if benchmark.isdigit() else None
    host = request.GET.get("host", "")
    host_id = int(host) if host.isdigit() else None
    query = request.GET.get("q", "").strip()
    tracked = request.GET.get("tracked", "")
    control = request.GET.get("control", "").strip().upper()[:20] if view == "rules" else ""
    packages = remediation.packages(system, cfg, include_nr=include_nr)
    top = remediation.summary(system, cfg, include_nr=include_nr)

    if view == "hosts":
        rows = remediation.hosts(system, cfg, include_nr=include_nr, cats=cats, benchmark=benchmark_id, query=query)
    elif view == "controls":
        rows = remediation.controls(system, cfg, include_nr=include_nr, cats=cats, benchmark=benchmark_id, query=query)
    elif view == "patches":
        severities = {"1": (4, 3), "12": (4, 3, 2), "2": (2,), "3": (1,)}.get(cat)
        rows = remediation.plugins(system, cfg, severities=severities, query=query)
    else:
        rows = remediation.rules(system, cfg, include_nr=include_nr, cats=cats, benchmark=benchmark_id, host=host_id, query=query, tracked=tracked,
                                 control=control)

    if request.GET.get("format") == "csv":
        audit(request, "export.remediation", f"{system.acronym} {view}")
        if view == "controls":
            return csv_response(
                f"{system.acronym}-remediation-by-control-{stamp()}.csv",
                ["Control", "Title", "Status", "In the control set", "On POA&M", "Open rules", "CAT I rules", "CAT II rules", "CAT III rules",
                 "Findings", "Hosts", "Rules to start with"],
                ([r["control_id"], r["title"], r["label"], "yes" if r["in_scope"] else "", "yes" if r["poam"] else "", r["rules"], r["r"][1], r["r"][2],
                  r["r"][3], r["findings"], r["hosts"], ", ".join(t for t in r["top"] if t)] for r in rows),
            )
        if view == "hosts":
            remediation.host_detail(system, rows, include_nr=include_nr, cats=cats, benchmark=benchmark_id)
            lines = ([r["name"], r["ip"], r["os"], s["stig"], {1: "CAT I", 2: "CAT II", 3: "CAT III"}[i["cat"]], i["ref"], i["vuln"], " ".join((i["title"] or "").split())]
                     for r in rows for s in r["stigs"] for i in s["rules"])
            return csv_response(f"{system.acronym}-remediation-by-endpoint-{stamp()}.csv",
                                ["Host", "IP address", "Operating system", "STIG", "CAT", "STIG ID", "Vuln ID", "Requirement"], lines)
        if view == "patches":
            remediation.plugin_detail(system, rows)
            sev = {4: "Critical", 3: "High", 2: "Medium", 1: "Low"}
            return csv_response(
                f"{system.acronym}-remediation-patches-{stamp()}.csv",
                ["Severity", "Plugin ID", "Plugin", "Family", "Hosts", "Host names", "Oldest (days)", "Past deadline", "Known exploited", "Solution"],
                ([sev.get(r["severity"], ""), r["plugin_id"], r["name"], r["family"], r["hosts"], r["host_names"], r["age"], "yes" if r["late"] else "",
                  "yes" if r["kev"] else "", " ".join((r["solution"] or "").split())] for r in rows),
            )
        remediation.detail(system, rows, include_nr=include_nr, host=host_id)
        return csv_response(
            f"{system.acronym}-remediation-by-rule-{stamp()}.csv",
            ["CAT", "STIG", "STIG ID", "Rule ID (SV)", "Vuln ID", "Requirement", "Hosts", "Host names", "Findings", "Open for (days)", "Controls",
             "On POA&M", "Risk acceptance requested", "Fix"],
            ([{1: "CAT I", 2: "CAT II", 3: "CAT III"}[r["cat"]], r["stig"], r["rule"].rule_ver, r["rule"].sv_id, r["rule"].vuln_num,
              " ".join((r["rule"].title or "").split()), r["hosts"], r["host_names"], r["findings"], r["age"], ", ".join(r["controls"]),
              "yes" if r["poam"] else "", "yes" if r["pooled"] else "", " ".join((r["fix"] or "").split())] for r in rows),
        )

    page = paginate(request, rows, 60 if view in ("hosts", "controls") else 40)
    shown = list(page.object_list)
    if view == "hosts":
        remediation.host_detail(system, shown, include_nr=include_nr, cats=cats, benchmark=benchmark_id)
    elif view == "controls":
        pass  # the rows are complete as they are
    elif view == "patches":
        remediation.plugin_detail(system, shown)
    else:
        remediation.detail(system, shown, include_nr=include_nr, host=host_id)
    from core.models import Asset
    from risk.models import PoolItem

    if view == "rules":
        listed = worklist.on_list(system)
        for row in shown:
            row["listed"] = row["rule_id"] in listed
    return render(request, "posture/remediate.html", {
        "system": system, "cfg": cfg, "view": view, "views": REMEDIATE_VIEWS, "page": page, "rows": shown, "count": len(rows),
        "top": top, "packages": packages[:12], "package_count": len(packages), "cat": cat, "stig": benchmark, "host": host, "q": query,
        "nr": include_nr, "tracked": tracked, "control": control,
        "stig_obj": Benchmark.objects.filter(pk=benchmark_id).first() if benchmark_id else None,
        "host_obj": Asset.objects.filter(pk=host_id, system=system).first() if host_id else None,
        "stig_choices": [(p["benchmark_id"], p["stig"], p["rules"]) for p in sorted(packages, key=lambda p: p["stig"].lower())],
        "pool_count": PoolItem.objects.filter(system=system).count(),
        "filtered": bool(cat or benchmark or host or query or tracked or control),
        "patch_total": _open_plugin_count(system), "checklist": worklist.summary(system),
    })


def _open_plugin_count(system) -> int:
    """How many scanner plugins have a finding that still counts as open."""
    from vulns.models import VulnFinding

    return VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted=False, counted=True).values("plugin").distinct().count()


# --------------------------------------------------------------------------- #
# The remediation checklist: the STIG rules put aside to fix (a to-do list; it changes no finding and no score)
# --------------------------------------------------------------------------- #
class _Unchanged(Exception):
    """Raised inside undo.record to drop the history entry of a form that changed nothing."""


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


@require_system
def remediate_checklist(request):
    """The rules put aside to be fixed, with a note for whoever fixes each; exported as the work order."""
    system = request.scope.system
    if request.method == "POST":
        if not has_role(request.user, "analyst"):
            messages.error(request, "Changing the remediation checklist needs the analyst role.")
            return redirect("remediate_checklist")
        return _checklist_post(request, system)
    todo = worklist.rows(system)["todo"]
    return render(request, "posture/checklist.html", {
        "system": system, "todo": todo,
        "totals": {
            "rules": len(todo), "cat1": sum(1 for r in todo if r["cat"] == 1), "findings": sum(r["open"] for r in todo),
            "hosts": len({h for r in todo for h in r["hosts"]}), "nothing_open": sum(1 for r in todo if not r["open"]),
        },
    })


# Actions the checklist had until 5.6, when a rule could be recorded as remediated on an ISSO's word. A form kept open
# from before the update, or a script, may still post one: it is refused in words, and nothing is changed.
_REMOVED_ACTIONS = {"validate", "withdraw", "clear"}


def _checklist_post(request, system):
    action = request.POST.get("action", "")
    name = request.user.get_username()
    page = reverse("remediate_checklist")
    back = safe_next(request, page)
    try:
        if action == "add":
            ids = [v for v in request.POST.getlist("rule") if v.isdigit()]
            if not ids:
                messages.error(request, "Select at least one rule first.")
                return redirect(back)
            added, items = 0, []
            try:
                with undo.record(request, "remediation.add", f"Put STIG rules on the remediation checklist of {system.acronym}", system=system,
                                 groups=["remediation"]) as entry:
                    added, items = worklist.add(system, ids, name)
                    if not added:
                        raise _Unchanged()
                    entry.label = f"Put {_plural(added, 'STIG rule')} on the remediation checklist of {system.acronym}"[:300]
                    entry.save(update_fields=["label"])
            except _Unchanged:
                added = 0
            if added:
                audit(request, "remediation.added", system.acronym, rules=added)
            already = len(items) - added
            if added:
                messages.success(request, f"{_plural(added, 'rule')} put on the remediation checklist"
                                          + (f" ({already} {'was' if already == 1 else 'were'} on it already)" if already else "")
                                          + ". Export it for whoever fixes them. A newer checklist that reports a rule fixed closes it.")
            elif items:
                messages.info(request, "Already on the remediation checklist.")
            else:
                messages.error(request, f"None of those rules has a result in {system.acronym}.")
            return redirect(back)
        if action == "save":
            remove = {int(v) for v in request.POST.getlist("remove") if v.isdigit()}
            notes = {int(key[5:]): value for key, value in request.POST.items() if key.startswith("note-") and key[5:].isdigit()}
            with undo.record(request, "remediation.save", f"Changed the remediation checklist of {system.acronym}", system=system,
                             groups=["remediation"]):
                changed, removed = worklist.save_notes(system, notes, remove)
                if not changed and not removed:
                    raise _Unchanged()
            audit(request, "remediation.saved", system.acronym, notes=changed, removed=removed)
            messages.success(request, f"Checklist saved: {_plural(changed, 'note')} changed, {_plural(removed, 'rule')} taken off.")
            return redirect(page)
        if action in _REMOVED_ACTIONS:
            messages.error(request, "A rule can no longer be recorded as remediated here. A finding is closed by a newer checklist "
                                    "that reports it fixed: upload the checklist and the rule closes by itself.")
            return redirect(page)
    except _Unchanged:
        messages.info(request, "Nothing changed.")
        return redirect(back if action == "add" else page)
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(back if action == "add" else page)
    messages.error(request, "Nothing to do.")
    return redirect(page)


@require_system
def remediate_checklist_export(request):
    """The checklist as the work order that is handed over (CSV by rule or by host, or a workbook with both and a cover sheet)."""
    system = request.scope.system
    todo = worklist.rows(system)["todo"]
    layout = "hosts" if request.GET.get("layout") == "hosts" else "rules"
    as_workbook = request.GET.get("format") == "xlsx"
    audit(request, "export.remediation_checklist", system.acronym, rules=len(todo), layout="workbook" if as_workbook else layout)
    name = f"{system.acronym}-remediation-checklist-{stamp()}"
    if as_workbook:
        cats = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
        cover = [
            ["System", f"{system.acronym} · {system.name}"], ["eMASS ID", system.package_id],
            ["Control catalog", f"NIST SP 800-53 Revision {system.revision}"], ["Prepared on", timezone.localdate()],
            ["Prepared by", request.user.get_username()], ["ISSM", system.issm], ["ISSO", system.isso], ["", ""],
            ["STIG rules to fix", len(todo)],
        ] + [[f"  {label}", sum(1 for r in todo if r["cat"] == cat)] for cat, label in cats.items()] + [
            ["Findings they have open", sum(r["open"] for r in todo)], ["Hosts to fix", len({h for r in todo for h in r["hosts"]})], ["", ""],
            ["What to do", "Fix each rule on the hosts listed (sheet To fix, or host by host on sheet By host) and sign it off there."],
            ["", "Then run the STIG check again and upload the new checklist to RMF Ready: the checklist that reports a rule fixed is what closes it."],
            ["", ""], ["Fixed by (name)", ""], ["Date", ""],
        ]
        sheets = [("Checklist", ["Remediation checklist", ""], cover), ("To fix", worklist.RULE_COLUMNS, worklist.export_rules(system, todo)),
                  ("By host", worklist.HOST_COLUMNS, worklist.export_hosts(system, todo))]
        return xlsx_response(f"{name}.xlsx", xlsx_bytes(sheets))
    if layout == "hosts":
        return csv_response(f"{name}-by-host.csv", worklist.HOST_COLUMNS, worklist.export_hosts(system, todo))
    return csv_response(f"{name}.csv", worklist.RULE_COLUMNS, worklist.export_rules(system, todo))
