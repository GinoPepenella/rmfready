from __future__ import annotations

from collections import Counter
from datetime import date, timedelta

from django.contrib import messages
from django.db.models import Count
from django.shortcuts import redirect, render
from django.utils import timezone

from controls import engine as control_engine
from core import charts
from core.audit import audit
from core.scope import owned_or_404, require_system
from core.util import csv_response, paginate, stamp
from ingest.views import after_job, submit_files
from posture.config import get_config
from posture.services import scorecard_for
from stigs.models import Finding, Rule
from vulns.models import Plugin, VulnFinding

from .models import PoamItem

CAT_LABEL = {1: "CAT I", 2: "CAT II", 3: "CAT III"}


@require_system
def poam_list(request):
    system = request.scope.system
    if request.method == "POST":
        if getattr(request.user, "role", "") not in ("analyst", "admin"):
            messages.error(request, "Uploading needs the analyst role.")
            return redirect("poam")
        job = submit_files(request, system, request.FILES.getlist("files"), "POA&M")
        return redirect("poam") if job is None else after_job(request, job, "poam")

    cfg = get_config()
    card = scorecard_for(system, cfg)
    today = timezone.localdate()
    items = list(PoamItem.objects.filter(system=system))
    qs = items
    status = request.GET.get("status", "")
    if status in dict(PoamItem.Status.choices):
        qs = [i for i in qs if i.status == status]
    elif status == "overdue":
        qs = [i for i in qs if i.is_overdue]
    cat = request.GET.get("cat", "")
    if cat in ("1", "2", "3"):
        qs = [i for i in qs if i.severity == int(cat)]
    control = (request.GET.get("control", "") or "").strip().upper()
    if control:
        qs = [i for i in qs if control in (i.control_ids or [])]
    query = request.GET.get("q", "").strip().lower()
    if query:
        qs = [i for i in qs if query in i.title.lower() or query in i.description.lower() or query in (i.emass_id or "").lower()
              or query in i.security_checks.lower()]

    if request.GET.get("format") == "csv":
        audit(request, "export.poam", system.acronym)
        return csv_response(
            f"{system.acronym}-poam-{stamp()}.csv",
            ["POA&M item ID", "Weakness", "Controls", "Security checks", "Raw severity", "Status", "Scheduled completion", "Office / POC",
             "Mitigations", "Milestones", "Comments"],
            ([i.emass_id, i.description, ", ".join(i.control_ids or []), i.security_checks, CAT_LABEL.get(i.severity, ""), i.get_status_display(),
              i.scheduled_completion, i.office, i.mitigations,
              "; ".join(f"{m.get('description', '')} ({m.get('due') or 'no date'})" for m in i.milestones or []), i.comments] for i in qs),
        )

    by_status = Counter(i.status for i in items)
    ongoing = [i for i in items if i.is_open]
    overdue = [i for i in ongoing if i.is_overdue]
    due_30 = [i for i in ongoing if i.scheduled_completion and today <= i.scheduled_completion <= today + timedelta(days=30)]
    # When the ongoing items come due, month by month, by severity (the overdue ones together at the start).
    undated = [i for i in ongoing if not i.scheduled_completion]
    months: dict[str, list] = {}
    for item in ongoing:
        if item.scheduled_completion and not item.is_overdue:
            months.setdefault(item.scheduled_completion.strftime("%Y-%m"), []).append(item)
    ordered = sorted(months.items())[:12]
    columns = ([("Overdue", overdue)] if overdue else []) + [(date(int(m[:4]), int(m[5:]), 1).strftime("%b %y"), rows) for m, rows in ordered]
    if undated:
        columns.append(("No date", undated))
    spec = {
        "schedule": charts.bar(
            [label for label, _ in columns],
            [{"name": CAT_LABEL[c], "tone": tone, "values": [sum(1 for i in rows if i.severity == c) for _, rows in columns]}
             for c, tone in ((1, "critical"), (2, "serious"), (3, "warning"))],
        ),
    }
    severity_segments = [{"label": CAT_LABEL[c], "value": sum(1 for i in ongoing if i.severity == c), "tone": tone}
                         for c, tone in ((1, "critical"), (2, "serious"), (3, "warning"))]
    evaluation = control_engine.evaluation_for(system, cfg)
    return render(request, "poam/list.html", {
        "system": system, "page": paginate(request, qs, 50), "shown": len(qs), "total": len(items),
        "status": status, "cat": cat, "control": control, "q": request.GET.get("q", ""),
        "counts": {"ongoing": len(ongoing), "overdue": len(overdue), "due_30": len(due_30), "accepted": by_status.get("accepted", 0),
                   "completed": by_status.get("completed", 0), "cat1": sum(1 for i in ongoing if i.severity == 1),
                   "no_plan": sum(1 for i in ongoing if not i.has_plan), "no_controls": sum(1 for i in items if not i.control_ids)},
        "segments": [
            {"label": "Ongoing", "value": len(ongoing) - len(overdue), "tone": "warning"},
            {"label": "Overdue", "value": len(overdue), "tone": "critical"},
            {"label": "Risk accepted", "value": by_status.get("accepted", 0), "tone": "muted"},
            {"label": "Completed", "value": by_status.get("completed", 0), "tone": "good"},
        ],
        "severity_segments": severity_segments,
        "spec": spec, "pillar": card.pillar("poam"), "facts": card.facts["poam"],
        "controls_on_poam": sum(1 for c in evaluation.in_scope if c.status == control_engine.POAM),
        "controls_untracked": sum(1 for c in evaluation.in_scope if c.status == control_engine.OPEN),
        "imported": max((i.imported_at for i in items), default=None),
        "status_choices": list(PoamItem.Status.choices) + [("overdue", "Overdue")],
    })


@require_system
def poam_detail(request, pk: int):
    item = owned_or_404(request, PoamItem, pk=pk)
    system = request.scope.system
    cfg = get_config()
    evaluation = control_engine.evaluation_for(system, cfg)
    controls = [evaluation.controls.get(cid) or {"control_id": cid, "missing": True} for cid in item.control_ids or []]
    rules = []
    if item.vuln_ids:
        open_by_rule = dict(
            Finding.objects.filter(system=system, status=Finding.Status.OPEN, rule__vuln_num__in=item.vuln_ids)
            .values_list("rule_id").annotate(n=Count("id"))
        )
        seen = set()
        for rule in Rule.objects.filter(vuln_num__in=item.vuln_ids, findings__system=system).select_related("benchmark").distinct():
            if rule.pk in seen:
                continue
            seen.add(rule.pk)
            rules.append({"rule": rule, "open": open_by_rule.get(rule.pk, 0)})
    plugins = []
    for plugin in Plugin.objects.filter(plugin_id__in=[int(p) for p in item.plugin_ids or []]):
        plugins.append({"plugin": plugin, "open": VulnFinding.objects.filter(system=system, plugin=plugin, state=VulnFinding.State.OPEN).count()})
    # Every check the item names is closed, and it still reads ongoing: say what keeps it open.
    checks_closed = bool(item.is_open and rules and not any(r["open"] for r in rules) and not any(p["open"] for p in plugins))
    blocking = [c.control_id for c in controls if not isinstance(c, dict) and c.status in (control_engine.OPEN, control_engine.POAM)
                and (c.open_total or c.not_reviewed)] if checks_closed else []
    return render(request, "poam/detail.html", {
        "checks_closed": checks_closed, "blocking": blocking,
        "system": system, "item": item, "controls": controls, "rules": rules, "plugins": plugins,
        "unmatched_vulns": [v for v in item.vuln_ids or [] if v not in {r["rule"].vuln_num for r in rules}],
    })
