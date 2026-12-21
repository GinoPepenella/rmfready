"""The pages of the ISSM review (review/issm.py works the figures out)."""
from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.shortcuts import redirect, render
from django.utils import timezone

from core import charts
from core.audit import audit
from core.permissions import require_role
from core.util import csv_response, stamp

from . import issm


def _page(request, template: str, name: str, context: dict):
    systems = list(request.scope.systems)
    return render(request, template, {"systems": systems, "today": timezone.localdate(), **context})


def program(request):
    """The sheet of every program, side by side (All programs › Programs offers it)."""
    from vulns import counting

    systems = list(request.scope.systems)
    sheet = request.GET.get("format") == "csv"
    # (5.4.1) the page counts vulnerabilities as the person chose; the sheet keeps its columns (findings), and gives the
    # unique figures in two columns at its end
    data = issm.program(systems, counting.CUMULATIVE if sheet else counting.mode(request.user))
    if sheet:
        audit(request, "export.issm_program", "", atos=len(systems))
        header = ["ATO", "Name", "Authorization", "ATD", "Days to ATD", "Posture score", "Grade", "Change in 30 days", "Open CAT I", "Critical", "High",
                  "Known exploited", "Past deadline", "POA&M open", "POA&M overdue", "Controls satisfied (%)", "Assets", "Newest scan (days)", "Newest checklist (days)",
                  "ISSM", "ISSO", "Control set", "Critical (unique)", "High (unique)"]
        rows = [[r["system"].acronym, r["system"].name, r["system"].get_auth_status_display(), r["system"].atd_date or "", "" if r["atd_days"] is None else r["atd_days"],
                 "" if r["score"] is None else r["score"], r["grade"] or "", "" if r["score_change"] is None else r["score_change"], r["head"]["cat1_stig"],
                 r["head"]["critical"], r["head"]["high"], r["head"]["kev"], r["head"]["overdue"], r["head"]["poam_open"], r["head"]["poam_overdue"],
                 "" if r["controls_share"] is None else r["controls_share"], r["head"]["assets"], "" if r["scan_age"] is None else r["scan_age"],
                 "" if r["checklist_age"] is None else r["checklist_age"], r["system"].issm, r["system"].isso, r["system"].baseline_label,
                 r["head"].get("critical_unique", ""), r["head"].get("high_unique", "")] for r in data["rows"]]
        return csv_response(f"program_{stamp()}.csv", header, rows)
    return redirect("portfolio")          # (5.9) the page itself is All programs › Programs


def trends(request):
    systems = list(request.scope.systems)
    period = request.GET.get("period", "month")
    if period not in issm.PERIODS:
        period = "month"
    data = issm.trends(systems, period)
    scans = issm.scan_history(systems, period)
    if request.GET.get("format") == "csv":
        audit(request, "export.issm_trends", period, atos=len(systems))
        header = ["Figure"] + data["labels"] + ["Change on the period before", "Change over the whole span"]
        rows = [[row["label"]] + ["" if v is None else v for v in row["values"]] + ["" if row["change"] is None else row["change"],
                                                                                    "" if row["since_first"] is None else row["since_first"]] for row in data["table"]]
        return csv_response(f"program_trends_by_{period}_{stamp()}.csv", header, rows)
    program = data["program"]
    spec = {}
    if data["points"]:
        lines = [{"name": "Program (average)", "values": program["score"]}]
        for row in data["per_ato"][:5]:
            if row["periods"] == len(data["labels"]):       # an ATO with a gap in its history is in the table below, not a broken line here
                lines.append({"name": row["system"].acronym, "values": row["scores"], "dashed": True})
        known = [v for line in lines for v in line["values"] if v is not None]
        spec["score"] = charts.line(data["labels"], lines if len(systems) > 1 else lines[:1], y_min=max(0, int(min(known) // 10) * 10 - 10) if known else 0, y_max=100, decimals=1)
        spec["findings"] = charts.line(data["labels"], [
            {"name": "CAT I STIG", "values": program["cat1_stig"], "tone": "s-1"},
            {"name": "Critical", "values": program["critical"], "tone": "critical"},
            {"name": "High", "values": program["high"], "tone": "serious"},
        ], y_min=0)
        spec["poam"] = charts.line(data["labels"], [
            {"name": "Open", "values": program["poam_open"], "tone": "s-1"},
            {"name": "Overdue", "values": program["poam_overdue"], "tone": "critical"},
        ], y_min=0)
        spec["controls"] = charts.line(data["labels"], [
            {"name": "Satisfied", "values": program["controls_satisfied"], "tone": "good"},
            {"name": "Not satisfied", "values": program["controls_open"], "tone": "critical"},
        ], y_min=0)
    if scans["points"]:
        spec["scans"] = charts.bar(scans["labels"], [
            {"name": "Critical", "tone": "critical", "values": [v or 0 for v in scans["critical"]]},
            {"name": "High", "tone": "serious", "values": [v or 0 for v in scans["high"]]},
        ])
    return _page(request, "review/issm_trends.html", "issm_trends", {
        "data": data, "scans": scans, "spec": spec, "period": period, "periods": [(key, label) for key, (label, _n) in issm.PERIODS.items()],
    })


def poam(request):
    systems = list(request.scope.systems)
    data = issm.poam(systems)
    spec = {}
    if any(data["scheduled"]) or any(data["completed"]):
        spec["flow"] = charts.bar(data["months"], [
            {"name": "Scheduled to finish", "tone": "s-1", "values": data["scheduled"]},
            {"name": "Completed", "tone": "good", "values": data["completed"]},
        ], stacked=False)
    return _page(request, "review/issm_poam.html", "issm_poam", {"data": data, "spec": spec, "acceptances": issm.acceptances(systems)})


def evidence(request):
    systems = list(request.scope.systems)
    return _page(request, "review/issm_evidence.html", "issm_evidence", {"data": issm.evidence(systems), "scan_age": issm.SCAN_AGE, "checklist_age": issm.CHECKLIST_AGE})


# --------------------------------------------------------------------------- #
# Bringing in a whole program from one folder
# --------------------------------------------------------------------------- #
BATCH = "program_import"                # in the session: the imports the person queued last, to follow them


def _batch(request) -> dict | None:
    from ingest.models import Job

    kept = request.session.get(BATCH)
    if not kept:
        return None
    jobs = list(Job.objects.filter(pk__in=kept.get("jobs", [])).select_related("system").order_by("id"))
    if not jobs:
        return None
    for job in jobs:
        job.said = _said(job)
    return {"path": kept.get("path", ""), "jobs": jobs, "running": sum(1 for job in jobs if not job.is_finished),
            "failed": sum(1 for job in jobs if job.status == Job.Status.FAILED)}


def _said(job) -> str:
    """What an import says of itself, without the folder it came from (which the line shows beside it)."""
    text = job.message or job.label or ""
    return text.replace(f" from {job.source_path}", "") if job.source_path else text


@require_role("analyst")
def bring(request):
    """Point at the folder a program's evidence was put in. Each folder (or archive) in it that is an ATO's is imported
    into that ATO, as an ISSO would have imported it; an ATO that does not exist yet can be made of its folder."""
    from core import undo
    from core.models import System
    from core.paths import PathProblem
    from ingest import program
    from ingest.models import Job, Source
    from ingest.views import submit_path

    allowed = bool(settings.IMPORT_ROOTS)
    preferences = dict(getattr(request.user, "preferences", None) or {})
    path = (request.POST.get("path") or request.GET.get("path") or "").strip()
    plan, choices = None, {}
    systems = list(System.objects.filter(is_active=True))
    if request.method == "POST" and allowed:
        try:
            plan = program.look(path, systems)
        except PathProblem as exc:
            messages.error(request, str(exc))
            plan = None
        if plan is not None and request.POST.get("action") == "import":
            by_pk = {str(s.pk): s for s in systems}
            taken_acronyms = {s.acronym.lower() for s in System.objects.all()}
            taken_names = {s.name.lower() for s in System.objects.all()}
            queued, made, problems = [], [], []
            reimport = request.POST.get("reimport") == "on"
            for number, entry in enumerate(plan.entries):
                if request.POST.get(f"name_{number}", "") != entry.name:        # the folder changed between the look and the go
                    continue
                choice = request.POST.get(f"to_{number}", program.SKIP)
                system = by_pk.get(choice)
                if choice == program.NEW and entry.kind != "loose":
                    acronym, name = program.suggestion(entry.name, taken_acronyms, taken_names)
                    system = System.objects.create(acronym=acronym, name=name)
                    taken_acronyms.add(acronym.lower())
                    taken_names.add(name.lower())
                    undo.record_created_system(request, system, f"Created ATO {acronym} from the folder {entry.name}")
                    audit(request, "ato.created", acronym, revision=system.revision, baseline=system.baseline, folder=entry.path)
                    made.append(system)
                if system is None:
                    continue
                try:
                    job = submit_path(system, entry.path, request.user.get_username(), recursive=entry.kind != "loose", reimport=reimport,
                                      loose_only=entry.kind == "loose")
                except PathProblem as exc:
                    problems.append(f"{entry.name or 'the files in the folder itself'}: {exc}")
                    continue
                queued.append(job)
                if request.POST.get("watch") == "on" and entry.kind == "folder" and not Source.objects.filter(system=system, path=job.source_path).exists():
                    name, count = entry.name[:100], 2
                    while Source.objects.filter(system=system, name=name).exists():
                        name, count = f"{entry.name[:94]} ({count})", count + 1
                    Source.objects.create(system=system, name=name, path=job.source_path, recursive=True, schedule=Source.Schedule.INTERVAL, every_minutes=1440,
                                          created_by=request.user.get_username())
                    audit(request, "source.created", name, path=job.source_path, schedule="interval", system=system.acronym)
            for text in problems:
                messages.error(request, text)
            if queued:
                request.session[BATCH] = {"path": plan.path, "jobs": [job.pk for job in queued], "at": timezone.now().isoformat()}
                if preferences.get("program_path") != plan.path:
                    from django.contrib.auth import get_user_model

                    preferences["program_path"] = plan.path
                    get_user_model().objects.filter(pk=request.user.pk).update(preferences=preferences)
                audit(request, "import.program", plan.path, imports=len(queued), atos_created=len(made))
                messages.success(request, f"{len(queued)} import{'' if len(queued) == 1 else 's'} queued from {plan.path}"
                                 + (f"; {len(made)} ATO{'' if len(made) == 1 else 's'} made of {'its folder' if len(made) == 1 else 'their folders'} "
                                    f"({', '.join(s.acronym for s in made[:6])}{'…' if len(made) > 6 else ''}): give each its authorization dates and control set" if made else "")
                                 + ". They are worked one after another.")
                return redirect("issm_import")
            if not problems:
                messages.error(request, "Nothing was chosen to import: say which ATO each folder belongs to.")
        if plan is not None:
            # what each line is set to: what was chosen (when the form comes back), else what its name says
            fresh = not systems
            for number, entry in enumerate(plan.entries):
                posted = request.POST.get(f"to_{number}") if request.POST.get(f"name_{number}", None) == entry.name else None
                choices[number] = posted or (str(entry.system.pk) if entry.system else (program.NEW if fresh and entry.kind != "loose" else program.SKIP))
    batch = _batch(request)
    recent = list(Job.objects.filter(kind=Job.Kind.IMPORT).exclude(status=Job.Status.STAGING).select_related("system").order_by("-id")[:12])
    for job in recent:
        job.said = (job.label or "").replace(f" from {job.source_path}", "") if job.source_path else job.label
    return _page(request, "review/issm_import.html", "issm_import", {
        "allowed": allowed, "import_roots": settings.IMPORT_ROOTS, "path": path or (plan.path if plan else preferences.get("program_path", "")),
        "plan": plan, "rows": [{"number": n, "entry": e, "choice": choices.get(n, program.SKIP)} for n, e in enumerate(plan.entries)] if plan else [],
        "all_systems": systems, "batch": batch, "without_atos": True, "NEW": program.NEW, "SKIP": program.SKIP,
        "recent": recent,
        "watching": Source.objects.exclude(schedule=Source.Schedule.MANUAL).filter(enabled=True).count(),
    })
