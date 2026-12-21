from __future__ import annotations

from pathlib import Path
from urllib.parse import urlencode

from django.contrib import messages
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse

from controls import engine as control_engine
from controls.models import Cci
from core import charts, undo
from core.audit import audit
from core.models import Asset
from core.permissions import has_role
from core.scope import require_system
from core.util import csv_response, paginate, stamp
from core.views import asset_rows
from poam.models import PoamItem
from posture import insights, timeline
from posture.config import get_config
from posture.engine import stig_totals
from posture.services import scorecard_for
from risk import services as risk_services
from risk.models import RiskAcceptance

from . import services
from .models import CAT_LABEL, Benchmark, Checklist, Finding, Rule

STATUS_PARTS = [("nf", "Not a finding", "good"), ("o", "Open", "critical"), ("nr", "Not reviewed", "warning"), ("na", "Not applicable", "muted")]
FACT_KEY = {"nf": "nf", "o": "open", "nr": "nr", "na": "na"}


@require_system
def stig_summary(request):
    system = request.scope.system
    cfg = get_config()
    card = scorecard_for(system, cfg)
    f = card.facts["stig"]
    totals = stig_totals(card.facts, cfg)
    benchmarks = insights.benchmark_rows(system, cfg)
    for row in benchmarks:
        row["segments"] = [
            {"label": label, "value": row[f"{key}1"] + row[f"{key}2"] + row[f"{key}3"], "tone": tone} for key, label, tone in STATUS_PARTS[:3]
        ]
    status = [{"label": label, "value": sum(f[f"cat{c}"][FACT_KEY[key]] for c in (1, 2, 3)), "tone": tone} for key, label, tone in STATUS_PARTS]

    by_cat = [{
        "cat": c,
        "segments": [{"label": label, "value": f[f"cat{c}"][FACT_KEY[key]], "tone": tone} for key, label, tone in STATUS_PARTS[:3]],
        "open": f[f"cat{c}"]["open"], "nr": f[f"cat{c}"]["nr"],
        "applicable": f[f"cat{c}"]["nf"] + f[f"cat{c}"]["open"] + f[f"cat{c}"]["nr"],
    } for c in (1, 2, 3)]
    for row in by_cat:
        row["pct"] = round(100.0 * row["segments"][0]["value"] / row["applicable"], 1) if row["applicable"] else None

    spec = {}
    # the chart shows counts, so its bars descend by count (the table above is ordered by weighted risk)
    top = [b for b in sorted(benchmarks, key=lambda b: -(b["o1"] + b["o2"] + b["o3"])) if b["o1"] + b["o2"] + b["o3"]][:12]
    if top:
        spec["benchmarks"] = charts.bar(
            [b["benchmark"].short_title for b in top],
            [{"name": "CAT I", "tone": "critical", "values": [b["o1"] for b in top]},
             {"name": "CAT II", "tone": "serious", "values": [b["o2"] for b in top]},
             {"name": "CAT III", "tone": "warning", "values": [b["o3"] for b in top]}],
            horizontal=True, label_width=200,
        )
    bands = insights.stig_age_bands(system)
    if any(b[1] + b[2] + b[3] for b in bands):
        spec["ages"] = charts.bar(
            [b["label"] for b in bands],
            [{"name": "CAT I", "tone": "critical", "values": [b[1] for b in bands]},
             {"name": "CAT II", "tone": "serious", "values": [b[2] for b in bands]},
             {"name": "CAT III", "tone": "warning", "values": [b[3] for b in bands]}],
        )
    w = cfg["severity_weights"]
    weakest = []
    for r in sorted(asset_rows(system, cfg), key=lambda r: -(w["cat1"] * r["stig"][1] + w["cat2"] * r["stig"][2] + w["cat3"] * r["stig"][3]))[:12]:
        weight = w["cat1"] * r["stig"][1] + w["cat2"] * r["stig"][2] + w["cat3"] * r["stig"][3]
        if not weight:
            continue
        weakest.append({
            "label": r["asset"].hostname, "sub": r["asset"].os_name, "href": f"/assets/{r['asset'].pk}/", "value": weight,
            "display": f"{r['stig'][1]} / {r['stig'][2]} / {r['stig'][3]}",
            "parts": [{"label": "CAT I", "tone": "s-critical", "value": w["cat1"] * r["stig"][1]},
                      {"label": "CAT II", "tone": "s-serious", "value": w["cat2"] * r["stig"][2]},
                      {"label": "CAT III", "tone": "s-warning", "value": w["cat3"] * r["stig"][3]}],
        })
    # (5.8) by the dates of the checklists themselves, whenever they were uploaded
    trend = timeline.of(system).series(timeline.STIG_KEYS, {key: f[f"cat{cat}"]["open"] for cat, key in timeline.STIG.items()})
    if trend:
        spec["trend"] = charts.line(trend["days"], [
            {"name": "CAT I", "tone": "critical", "values": trend["cat1_stig"]},
            {"name": "CAT II", "tone": "serious", "values": trend["cat2_stig"]},
            {"name": "CAT III", "tone": "warning", "values": trend["cat3_stig"]},
        ], y_min=0)
    return render(request, "stigs/summary.html", {
        "trend_since": trend["days"][0] if trend else "",
        "system": system, "card": card, "pillar": card.pillar("stig"), "facts": f, "totals": totals, "benchmarks": benchmarks,
        "status": status, "by_cat": by_cat, "spec": spec, "weakest": weakest, "top_rules": insights.top_rules(system, cfg, 12), "cfg": cfg,
        "assets_with": card.facts["assets"]["with_checklist"], "assets_total": card.facts["assets"]["total"],
        "excluded": f.get("excluded") or {},
    })


@require_system
def stig_findings(request):
    system = request.scope.system
    qs = Finding.objects.filter(system=system).select_related("rule", "rule__benchmark", "asset")
    # Open, Not reviewed and "open or not reviewed" mean what counts against the ATO: a finding under a risk
    # acceptance is listed under its own status.
    status = request.GET.get("status", "O")
    benchmark = request.GET.get("benchmark", "")
    left_out = services.excluded_benchmarks(system)
    # A STIG taken out of the metrics is listed only when it is asked for: by its own filter, or as "not counted".
    looking_at_excluded = benchmark.isdigit() and int(benchmark) in left_out
    # ... and so are the findings of a system that a deployment is still bringing in: listed when that system is asked
    # for by name (its page in the deployment leads here), and not under "not counted", which is about STIGs.
    pending = request.GET.get("asset", "")
    looking_at_pending = pending.isdigit() and Asset.objects.filter(pk=int(pending), system=system, lifecycle=Asset.Lifecycle.ONBOARDING).exists()
    if status == "excluded":
        qs = qs.filter(counted=False, asset__lifecycle=Asset.Lifecycle.ACTIVE, status__in=[Finding.Status.OPEN, Finding.Status.NOT_REVIEWED])
    elif not looking_at_excluded and not looking_at_pending:
        qs = qs.filter(counted=True)
    if status in (Finding.Status.OPEN, Finding.Status.NOT_REVIEWED):
        qs = qs.filter(status=status, accepted=False)
    elif status in dict(Finding.Status.choices):
        qs = qs.filter(status=status)
    elif status == "unresolved":
        qs = qs.filter(status__in=[Finding.Status.OPEN, Finding.Status.NOT_REVIEWED], accepted=False)
    elif status == "accepted":
        qs = qs.filter(accepted=True)
    elif status == "risk_accepted":       # (5.4) under a risk acceptance, not documented by an ongoing POA&M item
        qs = qs.filter(accepted=True).exclude(risk_services.documented_q(system))
    elif status == "poam":                # (5.4) documented by an ongoing POA&M item: closed for the counts
        qs = qs.filter(risk_services.documented_q(system))
    acceptance = request.GET.get("acceptance", "")
    if acceptance.isdigit():
        qs = qs.filter(accepted_ra=int(acceptance))
    cat = request.GET.get("cat", "")
    if cat in ("1", "2", "3"):
        qs = qs.filter(severity=int(cat))
    if benchmark.isdigit():
        qs = qs.filter(rule__benchmark_id=int(benchmark))
    asset = request.GET.get("asset", "")
    if asset.isdigit():
        qs = qs.filter(asset_id=int(asset))
    rule = request.GET.get("rule", "")      # (5.7) one rule, host by host: the hosts a CAT I rule is open on
    if rule.isdigit():
        qs = qs.filter(rule_id=int(rule))
    control = (request.GET.get("control", "") or "").strip().upper()
    if control:
        catalog = control_engine.catalog(system.revision)
        row = catalog["controls"].get(control)
        cci_pks = [cci for cci, _item, _native in catalog["refs"].get(row.pk, ())] if row else []
        qs = qs.filter(rule__cci_refs__in=cci_pks).distinct() if cci_pks else qs.none()
    cci = (request.GET.get("cci", "") or "").strip().upper()
    if cci:
        qs = qs.filter(rule__cci_refs__cci_id=cci)
    unmapped = request.GET.get("unmapped") == "1"
    if unmapped:
        qs = qs.filter(rule__cci_refs__isnull=True)
    query = request.GET.get("q", "").strip()
    if query:
        qs = qs.filter(Q(rule__vuln_num__icontains=query) | Q(rule__rule_ver__icontains=query) | Q(rule__title__icontains=query)
                       | Q(asset__hostname__icontains=query) | Q(rule__rule_id__icontains=query))
    qs = qs.order_by("severity", "rule__vuln_num", "asset__hostname")

    if request.GET.get("format") == "csv":
        audit(request, "export.stig_findings", system.acronym)
        return csv_response(
            f"{system.acronym}-stig-findings-{stamp()}.csv",
            ["Asset", "STIG", "STIG ID", "Vuln ID", "Rule ID", "CAT", "Status", "Risk accepted", "Counted", "Title",
             "CCIs", "Unresolved since", "Finding details", "Comments"],
            ([x.asset.hostname, x.rule.benchmark.short_title, x.rule.rule_ver, x.rule.vuln_num, x.rule.sv_id, CAT_LABEL.get(x.severity, ""),
              x.get_status_display(), "yes" if x.accepted else "",
              "yes" if x.counted else "no (STIG not in the metrics)", x.rule.title, x.rule.ccis, x.first_seen, x.finding_details, x.comments]
             for x in qs.iterator(chunk_size=2000)),
        )
    used = Benchmark.objects.filter(checklists__system=system).distinct().order_by("title")
    return render(request, "stigs/findings.html", {
        "system": system, "page": paginate(request, qs, 100), "status": status, "cat": cat, "benchmark": benchmark, "asset": asset, "rule": rule,
        "rule_obj": Rule.objects.filter(pk=int(rule)).first() if rule.isdigit() else None,
        # (5.7) open findings can be picked and risk accepted, host by host
        "pickable": has_role(request.user, "analyst") and status in ("O", "NR", "unresolved"),
        "control": control, "cci": cci, "q": query, "unmapped": unmapped, "benchmarks": used,
        "acceptance": RiskAcceptance.objects.filter(pk=int(acceptance), system=system).first() if acceptance.isdigit() else None,
        "asset_obj": Asset.objects.filter(pk=asset, system=system).first() if asset.isdigit() else None,
        "status_choices": [("O", "Open"), ("NR", "Not reviewed"), ("unresolved", "Open or not reviewed"), ("accepted", "Accepted or on POA&M"), ("risk_accepted", "Risk accepted"), ("poam", "On POA&M"),
                           ("NF", "Not a finding"), ("NA", "Not applicable"), ("all", "Any status")]
                          + ([("excluded", "Excluded STIGs")] if left_out else []),
        "looking_at_excluded": looking_at_excluded,
    })


@require_system
def stig_rule(request, pk: int):
    system = request.scope.system
    rule = get_object_or_404(Rule.objects.select_related("benchmark"), pk=pk)
    findings = list(Finding.objects.filter(system=system, rule=rule).select_related("asset").order_by("asset__hostname"))
    findings.sort(key=lambda x: ("O", "NR", "NF", "NA").index(x.status) if x.status in ("O", "NR", "NF", "NA") else 9)
    counts = {s: 0 for s in ("O", "NR", "NF", "NA")}
    counts["accepted"] = counts["documented"] = 0
    ongoing = set(PoamItem.objects.filter(system=system, status=PoamItem.Status.ONGOING).values_list("pk", flat=True))
    for finding in findings:
        # (5.4) what an ongoing POA&M item lists is set aside and said apart from what is risk accepted
        counts[("documented" if finding.accepted_poam in ongoing else "accepted") if finding.accepted else finding.status] += 1
    catalog = control_engine.catalog(system.revision)
    by_cci = catalog["cci_controls"]
    ccis = []
    for cci in Cci.objects.filter(rules=rule).order_by("cci_id"):
        control_ids = sorted(by_cci.get(cci.pk, ()))
        ccis.append({"cci": cci, "controls": [catalog["controls"][cid] for cid in control_ids if cid in catalog["controls"]]})
    missing = [c for c in (rule.ccis or []) if c not in {x["cci"].cci_id for x in ccis}]
    links = insights.poam_links(system)
    poam = links["vuln"].get(rule.vuln_num)
    from posture import worklist
    from risk.models import PoolItem

    return render(request, "stigs/rule.html", {
        "listed": worklist.on_list(system).get(rule.pk),
        "system": system, "rule": rule, "findings": findings, "counts": counts, "ccis": ccis, "missing_ccis": missing, "poam": poam,
        "open_findings": [x for x in findings if x.status in ("O", "NR")],
        "pooled": PoolItem.objects.filter(system=system, rule=rule).exists(),
        "excluded": rule.benchmark_id in services.excluded_benchmarks(system),
    })


EXPORT_LIMIT = 1500   # checklists in one archive: a larger set is exported STIG by STIG or host by host


def _checklist_filter(request, system):
    """The checklists of an ATO that the page's filters select (the same for the list and for an export of it)."""
    qs = Checklist.objects.filter(system=system).select_related("asset", "benchmark")
    source = request.POST if request.method == "POST" else request.GET
    benchmark = source.get("benchmark", "")
    if benchmark.isdigit():
        qs = qs.filter(benchmark_id=int(benchmark))
    asset = source.get("asset", "")
    if asset.isdigit():
        qs = qs.filter(asset_id=int(asset))
    query = (source.get("q", "") or "").strip()
    if query:
        qs = qs.filter(Q(asset__hostname__icontains=query) | Q(benchmark__title__icontains=query) | Q(source_filename__icontains=query))
    show = source.get("show", "")
    if show == "open":
        qs = qs.filter(Q(o1__gt=0) | Q(o2__gt=0) | Q(o3__gt=0))
    return qs.order_by("asset__hostname", "benchmark__title", "pk"), {"benchmark": benchmark, "asset": asset, "q": query, "show": show}


@require_system
def stig_checklists(request):
    """The checklist on file for each asset and STIG, and the place they are exported from as .ckl or .cklb."""
    from . import export

    system = request.scope.system
    qs, chosen = _checklist_filter(request, system)
    used = Benchmark.objects.filter(checklists__system=system).annotate(n=Count("checklists", filter=Q(checklists__system=system))).order_by("title")
    page = paginate(request, qs, 100)
    rows = list(page.object_list)
    ids = [c.pk for c in rows]
    kept = set(export.ChecklistSource.objects.filter(sha256__in=[c.file_sha256 for c in rows if c.file_sha256]).values_list("sha256", flat=True))
    for c in rows:
        c.file_kept = bool(c.file_sha256) and c.file_sha256 in kept
    everything = Checklist.objects.filter(system=system)
    return render(request, "stigs/checklists.html", {
        "system": system, "page": page, "rows": rows, "benchmarks": used, "shown": qs.count(), **chosen,
        "asset_obj": Asset.objects.filter(pk=chosen["asset"], system=system).first() if chosen["asset"].isdigit() else None,
        "totals": {
            "all": everything.count(),
            "rebuilt": everything.exclude(file_sha256__in=export.ChecklistSource.objects.values("sha256")).count(),
        },
        "formats": export.FORMATS, "limit": EXPORT_LIMIT,
        "filtered": bool(chosen["benchmark"] or chosen["asset"] or chosen["q"] or chosen["show"]),
    })


@require_system
def stig_checklist_export(request, pk: int):
    """One checklist as a .ckl or .cklb, with every status as the checklist reported it."""
    from django.http import HttpResponse

    from . import export

    system = request.scope.system
    checklist = get_object_or_404(Checklist.objects.select_related("asset", "benchmark"), pk=pk, system=system)
    fmt = request.GET.get("format", export.CKL)
    try:
        made = export.export(checklist, fmt)
    except export.ExportError as exc:
        messages.error(request, str(exc))
        return redirect("stig_checklists")
    audit(request, "export.checklist", f"{system.acronym}: {made.name}", source=made.origin)
    response = HttpResponse(made.data, content_type="application/xml" if fmt == export.CKL else "application/json")
    response["Content-Disposition"] = f'attachment; filename="{made.name}"'
    return response


@require_system
def stig_checklists_export(request):
    """Several checklists in one .zip: the selected ones, or every one the filters select."""
    import tempfile

    from django.conf import settings
    from django.http import FileResponse

    from . import export

    system = request.scope.system
    source = request.POST if request.method == "POST" else request.GET
    fmt = source.get("format", export.CKL)
    qs, chosen = _checklist_filter(request, system)
    back = reverse("stig_checklists") + ("?" + urlencode({k: v for k, v in chosen.items() if v}) if any(chosen.values()) else "")
    if fmt not in export.FORMATS:
        messages.error(request, "Choose .ckl or .cklb.")
        return redirect(back)
    ticked = [] if source.get("all") else [int(v) for v in source.getlist("checklist") if v.isdigit()]
    if ticked:
        qs = Checklist.objects.filter(system=system, pk__in=ticked).select_related("asset", "benchmark").order_by("asset__hostname", "benchmark__title", "pk")
    elif request.method == "POST" and not source.get("all"):
        # the button that exports the selected rows, with none selected: say so rather than hand out every checklist
        messages.error(request, "Select the checklists to export, or use the button that exports all that are listed.")
        return redirect(back)
    count = qs.count()
    if not count:
        messages.error(request, "No checklist to export: tick some, or change the filters.")
        return redirect(back)
    if count > EXPORT_LIMIT:
        messages.error(request, f"That is {count:,} checklists; one archive holds at most {EXPORT_LIMIT:,}. Choose a STIG or a host first and "
                                "export them in parts.")
        return redirect(back)
    folder = Path(settings.DATA_DIR) / "tmp"
    folder.mkdir(parents=True, exist_ok=True)
    out = tempfile.TemporaryFile(dir=folder)   # unlinked from the start: nothing is left behind whatever happens
    summary = export.export_archive(qs.iterator(chunk_size=200), fmt, out)
    if not summary["files"]:
        out.close()
        messages.error(request, "None of the checklists could be written: " + "; ".join(summary["failed"][:3]))
        return redirect(back)
    audit(request, "export.checklists", system.acronym, files=summary["files"], format=fmt,
          rebuilt=summary["rebuilt"], failed=len(summary["failed"]))
    out.seek(0)
    name = f"{system.acronym}-checklists-{fmt}-{stamp()}.zip"
    return FileResponse(out, as_attachment=True, filename=name, content_type="application/zip")


# --------------------------------------------------------------------------- #
# The STIG library: every benchmark this installation knows, DISA's and vendors'
# --------------------------------------------------------------------------- #
def _library_rows(benchmarks, system) -> list[dict]:
    """Per benchmark: its rules, how many reach a control through a CCI, and where it is in use."""
    ids = [b.pk for b in benchmarks]
    rules = dict(Rule.objects.filter(benchmark_id__in=ids).values_list("benchmark_id").annotate(n=Count("id")).order_by())
    mapped = dict(Rule.objects.filter(benchmark_id__in=ids, cci_refs__isnull=False).values_list("benchmark_id")
                  .annotate(n=Count("id", distinct=True)).order_by())
    derived = dict(Rule.objects.filter(benchmark_id__in=ids).exclude(cci_source="").values_list("benchmark_id").annotate(n=Count("id")).order_by())
    here = dict(Checklist.objects.filter(system=system, benchmark_id__in=ids).values_list("benchmark_id").annotate(n=Count("id")).order_by())
    everywhere = dict(Checklist.objects.filter(benchmark_id__in=ids).values_list("benchmark_id").annotate(n=Count("id")).order_by())
    by_cci = control_engine.catalog(system.revision)["cci_controls"]
    controls: dict[int, set[str]] = {pk: set() for pk in ids}
    for benchmark_id, cci in Rule.cci_refs.through.objects.filter(rule__benchmark_id__in=ids).values_list("rule__benchmark_id", "cci_id").distinct():
        controls[benchmark_id].update(by_cci.get(cci, ()))
    out = []
    for b in benchmarks:
        total = rules.get(b.pk, 0)
        out.append({
            "benchmark": b, "rules": total, "mapped": mapped.get(b.pk, 0), "derived": derived.get(b.pk, 0),
            "unmapped": total - mapped.get(b.pk, 0), "mapped_pct": round(100.0 * mapped.get(b.pk, 0) / total, 1) if total else None,
            "controls": len(controls[b.pk]), "here": here.get(b.pk, 0), "everywhere": everywhere.get(b.pk, 0),
        })
    return out


def _save_included(request, system):
    """The tick boxes of the STIG library: which STIGs count in this ATO's metrics."""
    shown = {int(v) for v in request.POST.getlist("shown") if v.isdigit()}
    wanted = {int(v) for v in request.POST.getlist("included") if v.isdigit()} & shown
    left_out = services.excluded_benchmarks(system)
    include = sorted((shown & left_out) & wanted)          # selected again
    exclude = sorted((shown - left_out) - wanted)          # tick cleared
    back = request.POST.get("next", "")
    target = back if back.startswith("/stigs/library/") else reverse("stig_library")
    if not include and not exclude:
        messages.info(request, "Nothing changed: the boxes are as they were.")
        return redirect(target)
    name = request.user.get_username()
    parts = ", ".join(part for part in (f"{len(include)} put back" if include else "", f"{len(exclude)} taken out" if exclude else "") if part)
    try:
        with undo.record(request, "stig.scope", f"STIGs in the metrics of {system.acronym}: {parts}"[:300], system=system, groups=["stig_scope"]):
            services.set_included(system, include, True, name)
            services.set_included(system, exclude, False, name)
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(target)
    audit(request, "stig.scope", system.acronym, included=len(include), excluded=len(exclude))
    checklists = Checklist.objects.filter(system=system, benchmark_id__in=exclude).count()
    messages.success(request, f"STIGs in the metrics of {system.acronym}: {parts}."
                     + (f" {checklists} checklist{'s' if checklists != 1 else ''} of the STIG{'s' if len(exclude) != 1 else ''} taken out "
                        "stay on file and no longer count anywhere." if exclude else "")
                     + " Every score and chart now reflects it; it can be undone from the history.")
    return redirect(target)


@require_system
def stig_library(request):
    """Every benchmark known here, with the proof that its rules map to controls, and whether it counts for this ATO.

    STIGs are added by uploading them (one STIG, or DISA's whole quarterly library); every STIG counts in the
    metrics until its box is cleared here.
    """
    from ingest.views import after_job, submit_files

    from . import library
    from .srg import srg_info

    system = request.scope.system
    if request.method == "POST":
        if not has_role(request.user, "analyst"):
            messages.error(request, "Changing the STIG library needs the analyst role.")
            return redirect("stig_library")
        if request.POST.get("action") == "include":
            return _save_included(request, system)
        job = submit_files(request, system, request.FILES.getlist("files"), "STIG library")
        return redirect("stig_library") if job is None else after_job(request, job, "stig_library")

    benchmarks = list(Benchmark.objects.all())
    in_use = dict(Checklist.objects.filter(system=system).values_list("benchmark_id").annotate(n=Count("id")).order_by())
    left_out = services.excluded_benchmarks(system)
    origin = request.GET.get("origin", "")
    if origin == "disa":
        benchmarks = [b for b in benchmarks if b.is_disa]
    elif origin == "other":
        benchmarks = [b for b in benchmarks if not b.is_disa]
    query = request.GET.get("q", "").strip().lower()
    if query:
        benchmarks = [b for b in benchmarks if query in (b.title or "").lower() or query in (b.stig_id or "").lower()]
    used = request.GET.get("used", "")
    if used == "here":
        benchmarks = [b for b in benchmarks if b.pk in in_use]
    elif used == "excluded":
        benchmarks = [b for b in benchmarks if b.pk in left_out]
    elif used == "outdated":
        behind = {c.benchmark_id for c in Checklist.objects.filter(system=system).select_related("benchmark") if c.is_outdated}
        benchmarks = [b for b in benchmarks if b.pk in behind]
    # the STIGs this ATO has checklists of come first: they are the ones the boxes matter for
    benchmarks.sort(key=lambda b: (b.pk not in in_use, b.short_title.lower(), b.pk))
    page = paginate(request, benchmarks, 60)
    rows = _library_rows(list(page.object_list), system)
    outdated = {}
    for c in Checklist.objects.filter(system=system, benchmark_id__in=[r["benchmark"].pk for r in rows]).select_related("benchmark"):
        if c.is_outdated:
            outdated[c.benchmark_id] = outdated.get(c.benchmark_id, 0) + 1
    for row in rows:
        row["included"] = row["benchmark"].pk not in left_out
        row["outdated"] = outdated.get(row["benchmark"].pk, 0)
    everything = Benchmark.objects.all()
    totals = {
        "benchmarks": everything.count(), "rules": Rule.objects.count(),
        "mapped": Rule.objects.filter(cci_refs__isnull=False).distinct().count(),
        "derived": Rule.objects.exclude(cci_source="").count(),
        "other": sum(1 for b in everything if not b.is_disa),
        "here": len(in_use), "excluded": len(left_out), "excluded_here": len(left_out & set(in_use)),
        "excluded_checklists": Checklist.objects.filter(system=system, counted=False).count(),
    }
    totals["unmapped"] = totals["rules"] - totals["mapped"]
    totals["mapped_pct"] = round(100.0 * totals["mapped"] / totals["rules"], 1) if totals["rules"] else None
    return render(request, "stigs/library.html", {
        "system": system, "page": page, "rows": rows, "totals": totals, "origin": origin, "q": request.GET.get("q", ""), "used": used,
        "shown": len(benchmarks), "srg": srg_info(), "library": library.status(),
        "outdated_here": sum(1 for c in Checklist.objects.filter(system=system).select_related("benchmark") if c.is_outdated),
    })


@require_system
def stig_benchmark(request, pk: int):
    """One benchmark: every rule, the CCIs it carries and the controls those reach in the ATO's revision."""
    system = request.scope.system
    benchmark = get_object_or_404(Benchmark, pk=pk)
    if request.method == "POST":
        if not has_role(request.user, "analyst"):
            messages.error(request, "Changing a benchmark needs the analyst role.")
            return redirect("stig_benchmark", pk=pk)
        if request.POST.get("action") in ("include", "exclude"):
            include = request.POST.get("action") == "include"
            verb = "Put back in" if include else "Took out of"
            try:
                with undo.record(request, "stig.scope", f"{verb} the metrics of {system.acronym}: {benchmark.short_title}"[:300], system=system,
                                 groups=["stig_scope"]):
                    services.set_included(system, [benchmark.pk], include, request.user.get_username())
            except undo.UndoError as exc:
                messages.error(request, str(exc))
                return redirect("stig_benchmark", pk=pk)
            audit(request, "stig.scope", f"{system.acronym}: {benchmark.short_title}", included=include)
            messages.success(request, f"{benchmark.short_title} {'counts again' if include else 'no longer counts'} in the metrics of {system.acronym}.")
            return redirect("stig_benchmark", pk=pk)
        return redirect("stig_benchmark", pk=pk)

    catalog = control_engine.catalog(system.revision)
    by_cci = catalog["cci_controls"]
    qs = Rule.objects.filter(benchmark=benchmark)
    show = request.GET.get("show", "")
    if show == "unmapped":
        qs = qs.filter(cci_refs__isnull=True)
    elif show == "derived":
        qs = qs.exclude(cci_source="")
    cat = request.GET.get("cat", "")
    if cat in ("1", "2", "3"):
        qs = qs.filter(severity=int(cat))
    query = request.GET.get("q", "").strip()
    if query:
        qs = qs.filter(Q(vuln_num__icontains=query) | Q(rule_ver__icontains=query) | Q(title__icontains=query) | Q(group_title__icontains=query))
    qs = qs.order_by("severity", "rule_ver", "vuln_num")

    def controls_of(rule_ids) -> dict[int, list[str]]:
        found: dict[int, set[str]] = {}
        for rule_id, cci in Rule.cci_refs.through.objects.filter(rule_id__in=list(rule_ids)).values_list("rule_id", "cci_id"):
            found.setdefault(rule_id, set()).update(by_cci.get(cci, ()))
        return {rule_id: sorted(ids, key=lambda c: catalog["controls"][c].sort_key if c in catalog["controls"] else c) for rule_id, ids in found.items()}

    if request.GET.get("format") == "csv":
        audit(request, "export.stig_mapping", benchmark.short_title)
        rules = list(qs)
        reach = {}
        for start in range(0, len(rules), 400):
            reach.update(controls_of([r.pk for r in rules[start:start + 400]]))
        return csv_response(
            f"{benchmark.stig_id[:60]}-cci-control-mapping-rev{system.revision}-{stamp()}.csv",
            ["STIG ID", "Vuln ID", "Rule ID", "CAT", "SRG requirement", "Title", "CCIs", f"Controls (SP 800-53 Rev {system.revision})", "CCIs came from"],
            ([r.rule_ver, r.vuln_num, r.sv_id, CAT_LABEL.get(r.severity, ""), r.group_title, r.title, r.ccis, reach.get(r.pk, []),
              Rule.CCI_SOURCE_LABEL.get(r.cci_source, r.cci_source) if r.ccis else "no CCI"] for r in rules),
        )

    page = paginate(request, qs, 100)
    reach = controls_of([r.pk for r in page.object_list])
    for rule in page.object_list:
        rule.controls = reach.get(rule.pk, [])
    row = _library_rows([benchmark], system)[0]
    all_controls: set[str] = set()
    for cci in Rule.cci_refs.through.objects.filter(rule__benchmark=benchmark).values_list("cci_id", flat=True).distinct():
        all_controls.update(by_cci.get(cci, ()))
    families: dict[str, int] = {}
    for control_id in all_controls:
        families[control_id.split("-")[0]] = families.get(control_id.split("-")[0], 0) + 1
    return render(request, "stigs/benchmark.html", {
        "system": system, "benchmark": benchmark, "row": row, "page": page, "show": show, "cat": cat, "q": query,
        "families": sorted(families.items(), key=lambda kv: (-kv[1], kv[0])), "control_count": len(all_controls),
        "checklists": Checklist.objects.filter(system=system, benchmark=benchmark).select_related("asset").order_by("asset__hostname")[:30],
        "source_label": Rule.CCI_SOURCE_LABEL, "included": benchmark.pk not in services.excluded_benchmarks(system),
    })
