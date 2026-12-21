"""ISSM / SCA Review across the ATOs: the deficiencies on file, where each ATO stands, the evidence that waits for a
reviewer, and the assessor's determination on a control (review/oversight.py works the figures out)."""
from __future__ import annotations

from django.contrib import messages
from django.core.paginator import Paginator
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from controls import engine, refdata
from controls.models import ControlAssessment
from core.audit import audit
from core.permissions import can, require_ability
from core.scope import require_system
from core.util import csv_response, safe_next, stamp
from posture.config import get_config

from . import oversight


def _no_program(request):
    """The page of one program, asked for while there is none: it says so, as every page of one program does."""
    from core.models import System
    from core.scope import _tab_label

    return render(request, "core/no_ato.html", {"tab": _tab_label(request), "inactive": System.objects.filter(is_active=False).count()})


@require_safe
def findings(request, program: bool = False):
    """Findings & Deficiencies: every ATO's open STIG findings, vulnerabilities, POA&M items and controls that are not
    satisfied, in one place, narrowed by whatever the reviewer asks for. With `program`, those of the program chosen in
    the top bar and no other (5.5)."""
    only = request.scope.system if program else None
    if program and only is None:
        return _no_program(request)
    chosen = oversight.read(request, only=only)
    cfg = get_config()
    data = oversight.deficiencies(chosen, cfg)
    if request.GET.get("format") == "csv":
        audit(request, "export.review_findings", ", ".join(chosen.said) or "everything open", atos=len(chosen.systems))
        header = ["Kind", "ATO", "Severity", "Number", "Title", "Source", "Systems", "Open since", "Compliance status", "POA&M item", "POA&M due", "Assessment", "Assessed by",
                  "Assessed on"]
        rows = []
        for key, label in oversight.KINDS:
            if chosen.kind and chosen.kind != key:
                continue
            for row in data["rows"][key]:
                item = row.get("poam")
                assessment = row.get("assessment")
                state = "Overdue" if row["late"] else ("On POA&M (not counted)" if row.get("documented") else "Risk accepted" if row["accepted"]
                                                         else ("On a POA&M" if item is not None else row.get("source") if key == "control" else "Open"))
                rows.append([
                    label, row["system"].acronym, f"CAT {'I' * row['severity']}" if row["severity"] else "", row["number"], row["title"],
                    "" if key == "control" else row["source"], "" if row["hosts"] is None else row["hosts"], row["since"].date() if row.get("since") else "", state,
                    (item.emass_id or f"row {item.row}") if item is not None else "", (item.scheduled_completion or "") if item is not None else "",
                    assessment.get_determination_display() if assessment else ("Not assessed" if key == "control" else ""),
                    assessment.assessed_by if assessment else "", assessment.assessed_at.date() if assessment else "",
                ])
        return csv_response(f"findings_and_deficiencies_{stamp()}.csv", header, rows)
    return render(request, "review/findings.html", {
        "f": chosen, "sections": data["sections"], "answers": data["answers"], "systems": chosen.every, "families": oversight.families(chosen.systems or chosen.every),
        "statuses": oversight.STATUSES, "assessments": oversight.ASSESSMENTS, "severities": oversight.SEVERITIES, "kinds": oversight.KINDS,
        "today": timezone.localdate(), "links": {"all": chosen.query(kind=""), "overdue": chosen.query(status="overdue")},
        "here": request.path, "queue_url": reverse("review_queue") if program else reverse("review_evidence") + (f"?ato={chosen.ato.pk}" if chosen.ato else ""),
    })


@require_safe
def status(request):
    """ATO Review Status: where each ATO stands, and what stands in the way of an authorization."""
    systems = list(request.scope.systems)
    data = oversight.standing(systems, get_config())
    if request.GET.get("format") == "csv":
        audit(request, "export.review_status", "", atos=len(systems))
        header = ["ATO", "Name", "Authorization", "ATD", "Days to ATD", "Posture score", "Grade", "Stands in the way", "To fix", "Controls with evidence",
                  "Controls satisfied", "Controls not satisfied", "Controls assessed", "Assessed non-compliant", "Checklist items answered", "Answers not assessed",
                  "Assessor does not concur", "Evidence awaiting review", "POA&M items overdue", "Exceptions awaiting a decision", "Deployments not approved"]
        rows = [[r["system"].acronym, r["system"].name, r["system"].get_auth_status_display(), r["system"].atd_date or "", "" if r["atd_days"] is None else r["atd_days"],
                 "" if r["score"] is None else r["score"], r["grade"] or "", "; ".join(line["text"] for line in r["stops"]),
                 "; ".join(gate.fix for gate in r["cautions"]),
                 r["controls"]["evidenced"], r["controls"]["satisfied"], r["controls"]["open"], r["controls"]["assessed"], r["controls"]["noncompliant"],
                 r["checklist"]["answered"], r["checklist"]["unassessed"], r["checklist"]["nonconcur"], r["evidence_waiting"], r["poam_late"], r["exceptions_pending"],
                 len(r["deployments"])] for r in data["rows"]]
        return csv_response(f"ato_review_status_{stamp()}.csv", header, rows)
    from readiness.models import Signoff

    return render(request, "review/status.html", {"rows": data["rows"], "totals": data["totals"], "systems": systems, "today": timezone.localdate(),
                                                  "signoff_roles": Signoff.Role.choices})


@require_safe
def evidence_queue(request, program: bool = False):
    """Compliance Reviews: the evidence that waits for a reviewer. An artifact the application could not read (or read
    only in part) counts for nothing until somebody has looked at it and said so (artifacts/services.py `review`).
    With `program`, the evidence of the program chosen in the top bar and no other (5.5)."""
    systems = list(request.scope.systems)
    raw = request.GET.get("ato", "")
    ato = next((s for s in systems if raw.isdigit() and s.pk == int(raw)), None)
    if program:
        ato = next((s for s in systems if request.scope.system is not None and s.pk == request.scope.system.pk), None)
        if ato is None:
            return _no_program(request)
    show = "reviewed" if request.GET.get("show") == "reviewed" else "waiting"
    found = oversight.queue(systems, ato=ato, show=show)
    page = Paginator(found, 40).get_page(request.GET.get("page"))
    waiting = oversight.queue(systems, ato=ato).count() if show == "reviewed" else page.paginator.count
    return render(request, "review/evidence_queue.html", {
        "page": page, "artifacts": list(page.object_list), "systems": systems, "ato": ato, "show": show, "waiting": waiting,
        "can_review": can(request.user, "deploy_review"), "locked": program,
    })


@require_POST
@require_ability("assess_control")
@require_system
def control_assess(request, control_id: str):
    """Record what the assessor makes of one control of the ATO. Every assessment is a row of its own: the newest
    stands, the ones before it are its history, and none of them changes what the evidence itself adds up to."""
    system = request.scope.system
    asked = refdata.normalize_control_id(control_id) or control_id
    back = safe_next(request, reverse("control_detail", args=[asked]) + "#assessment")
    cfg = get_config()
    evaluation = engine.evaluation_for(system, cfg)
    control = evaluation.controls.get(asked)
    if control is None or not control.in_scope:
        messages.error(request, f"{asked} is not a control of {system.acronym}'s control set.")
        return redirect(back)
    determination = request.POST.get("determination", "")
    note = (request.POST.get("note") or "").strip()
    if determination not in ControlAssessment.Determination.values:
        messages.error(request, "Choose a determination: compliant, non-compliant or not applicable.")
        return redirect(back)
    # Saying that a control is met against what the evidence shows, or that it does not apply, is a judgement: it is
    # written down with its reason, so that whoever reads it later can follow it.
    against = (determination == "compliant" and control.status in (engine.OPEN, engine.PARTIAL, engine.POAM, engine.NONE)) or determination == "na" \
        or (determination == "noncompliant" and control.status == engine.SATISFIED)
    if against and len(note) < 12:
        messages.error(request, "Say why in a sentence: this determination differs from what the evidence on file shows, or sets the control aside.")
        return redirect(back)
    summary = f"{control.label}: {control.open_total} open, {control.passing} passing" + (f", {control.accepted} risk accepted or on the POA&M" if control.accepted else "")
    made = ControlAssessment.objects.create(
        system=system, control_id=asked, determination=determination, note=note, engine_status=control.status, engine_summary=summary[:300],
        assessed_by=request.user.get_username(), assessed_name=getattr(request.user, "label", ""), assessed_role=getattr(request.user, "role", ""),
    )
    audit(request, "control.assessed", f"{system.acronym} {asked}", determination=determination, engine=control.status, note_chars=len(note))
    messages.success(request, f"{asked} is assessed {made.get_determination_display().lower()}.")
    return redirect(back)
