"""New System Certification (System Deployment until 5.7): the pages.

Two pages are in the sidebar (Deployments, Approvals). A deployment is one page, worked from top to bottom: its systems,
the files uploaded, the short checklist of each system, and what is the ISSM's; each system also has a page with
everything about it. Every page reads where things stand from deployment/gate.py and none of them takes a status from a
form: what a form sends is an action (add these systems, hand this in, answer this line, accept this, authorize), and
each action is checked again where it is carried out (deployment/services.py, deployment/gate.py), by role and against
the records.
"""
from __future__ import annotations

import io
from datetime import date
from types import SimpleNamespace

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from artifacts import services as evidence
from artifacts.models import Artifact
from core import undo
from core.audit import audit
from core.models import Asset, System
from core.permissions import can, require_ability
from core.scope import owned_or_404, require_system, select
from core.util import csv_response, paginate, safe_next, stamp, xlsx_bytes, xlsx_response

from . import evaluate, gate, services
from .forms import DeploymentForm, NewAtoForm
from .models import CATEGORIES, Approval, Deployment, Disposition, Event, Member, Requirement

MAX_CSV_BYTES = 2 * 1024 * 1024


# The three parts a checklist reads in (deployment/models.py `Requirement.part`), as a record names them.
PART_LABEL = {"evidence": "The files", "answers": "The answers", "issm": "The ISSM's"}


def _abilities(user) -> dict:
    return {"can_manage": can(user, "deploy_manage"), "can_evidence": can(user, "deploy_evidence"), "can_review": can(user, "deploy_review"),
            "can_decide": can(user, "deploy_decide")}


def _one(request, pk: int) -> Deployment:
    """A deployment by its address. Opened while another ATO is selected, a page view follows it there."""
    return owned_or_404(request, Deployment.objects.select_related("system"), pk=pk)


def _date(text: str):
    try:
        return date.fromisoformat((text or "").strip()) if (text or "").strip() else None
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# The deployments
# --------------------------------------------------------------------------- #
def overview(request):
    """Every deployment, of this ATO or of all of them, with where each stands."""
    scope = request.scope
    which = request.GET.get("of", "ato" if scope.system is not None else "all")
    show = request.GET.get("show", "open")
    found = Deployment.objects.select_related("system").annotate(systems=Count("members"))
    if which == "ato" and scope.system is not None:
        found = found.filter(system=scope.system)
    else:
        which = "all"
        found = found.filter(system__is_active=True)
    rows = []
    for deployment in found[:300]:
        state = gate.status_of(deployment)
        closed = state.status in ("approved", "cancelled")
        if (show == "open" and closed) or (show == "closed" and not closed):
            continue
        lines = state.summary["lines"]
        rows.append({"deployment": deployment, "gate": state, "left": left_of(state.summary), "pct": round(100 * state.summary["lines_done"] / lines) if lines else None})
    totals = {"open": sum(1 for row in rows if row["gate"].status not in ("approved", "cancelled")),
              "ready": sum(1 for row in rows if row["gate"].status == "ready"), "blocked": sum(1 for row in rows if row["gate"].status == "blocked"),
              "waiting": sum(row["gate"].summary["outstanding_approvals"] for row in rows)}
    return render(request, "deployment/overview.html", {"rows": rows, "which": which, "show": show, "totals": totals, "system": scope.system, **_abilities(request.user),
                                                         "pending_records": Asset.objects.filter(system=scope.system, lifecycle=Asset.Lifecycle.ONBOARDING).count() if scope.system else 0})


# --------------------------------------------------------------------------- #
# New deployment
# --------------------------------------------------------------------------- #
@require_ability("deploy_manage")
def new(request):
    """Start a deployment. Nearly always it adds systems to the ATO that is selected, so that is the form the page
    opens on: a name, and it is made. The other way, a new ATO that joins a domain, is a link on it."""
    system = request.scope.system
    scenario = request.POST.get("scenario") or request.GET.get("scenario") or (Deployment.Scenario.EXISTING if system is not None else Deployment.Scenario.NEW_ATO)
    form = ato_form = None
    if scenario == Deployment.Scenario.EXISTING:
        if system is None:
            messages.info(request, "There is no ATO yet to add systems to: start with a new ATO.")
            return redirect(reverse("deployment_new") + "?scenario=new_ato")
        form = DeploymentForm(request.POST or None)
        if request.method == "POST" and form.is_valid():
            chosen = get_object_or_404(System, pk=request.POST.get("ato") or system.pk, is_active=True)
            try:
                deployment = services.create(request, chosen, name=form.cleaned_data["name"], scenario=scenario, reference=form.cleaned_data["reference"],
                                             description=form.cleaned_data["description"], expected=form.cleaned_data["expected_systems"],
                                             planned_for=form.cleaned_data["planned_for"])
            except services.Problem as exc:
                form.add_error("name", str(exc))
            else:
                if chosen.pk != system.pk:
                    select(request, chosen)
                messages.success(request, f"Deployment “{deployment.name}” made for {chosen.acronym}. Add the systems it brings in: each gets a checklist of its own.")
                return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#add")
    elif scenario == Deployment.Scenario.NEW_ATO:
        form = DeploymentForm(request.POST or None)
        ato_form = NewAtoForm(request.POST or None, prefix="ato", initial={"parent": system.pk if system is not None else None})
        if request.method == "POST" and form.is_valid() and ato_form.is_valid():
            try:
                created = ato_form.save()
                undo.record_created_system(request, created, f"Created ATO {created.acronym} (new deployment)")
                audit(request, "ato.created", created.acronym, revision=created.revision, baseline=created.baseline, by="deployment")
                deployment = services.create(request, created, name=form.cleaned_data["name"], scenario=scenario, reference=form.cleaned_data["reference"],
                                             description=form.cleaned_data["description"], expected=form.cleaned_data["expected_systems"],
                                             planned_for=form.cleaned_data["planned_for"])
            except (services.Problem, undo.UndoError) as exc:
                form.add_error(None, str(exc))
            else:
                select(request, created)
                messages.success(request, f"ATO {created.acronym} made (not yet authorized) inside {created.parent_ato.acronym if created.parent_ato else 'no domain'}, with the deployment "
                                          f"“{deployment.name}”. Add its systems: each gets a checklist of its own.")
                return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#add")
    return render(request, "deployment/new.html", {"scenario": scenario if form is not None else "", "form": form, "ato_form": ato_form, "system": system,
                                                    "systems": request.scope.systems, "scenarios": Deployment.Scenario})


# --------------------------------------------------------------------------- #
# One deployment
# --------------------------------------------------------------------------- #
@require_system
def detail(request, pk: int):
    """A deployment on one page, in the order it is worked: the systems, the files, the checklist of each system, and
    what is the ISSM's. Everything on it is read from the gate (deployment/gate.py): the page works nothing out."""
    deployment = _one(request, pk)
    state = gate.evaluate_gate(deployment)
    abilities = _abilities(request.user)
    simple = _simple(state)
    recent = list(Artifact.objects.filter(deployment=deployment).select_related("asset", "action").prefetch_related("subjects__asset")[:8])
    # (files that are still being read and are not among the ones shown: the page watches them too, and reads itself
    # again when the last is done, so that a line is selected without anybody reloading)
    reading = list(Artifact.objects.filter(deployment=deployment, status__in=[Artifact.Status.UPLOADED, Artifact.Status.QUEUED, Artifact.Status.PROCESSING])
                   .exclude(pk__in=[artifact.pk for artifact in recent]).values_list("pk", flat=True)[:100])
    _decorate(state.own, deployment=deployment)
    return render(request, "deployment/detail.html", {
        "deployment": deployment, "system": deployment.system, "gate": state, "systems": state.systems, **simple, **abilities,
        "scan": _scan_state(request, deployment, state),
        "types": Asset.SystemType.choices, "columns": services.COLUMNS, "max_rows": services.MAX_ROWS,
        "recent": recent, "reading": reading, "artifact_count": Artifact.objects.filter(deployment=deployment).count(), "events": Event.objects.filter(deployment=deployment).select_related("asset")[:10],
        "event_count": Event.objects.filter(deployment=deployment).count(), "dispositions": _dispositions(deployment, pending=True),
        "partial": state.policy["partial_approval"] and not state.eligible and bool(state.ready_members) and abilities["can_decide"],
        "statement": Approval.STATEMENT, "ao_choices": Deployment.AoDecision.choices, "kinds": _declared(),
        "two_person": state.policy["two_person"], "member": None, "asset": None,
        # (5.7) what "Approve anyway" may cover: every system not approved yet
        "live_members": [row.member for row in state.systems if row.status != gate.APPROVED], "min_override": gate.MIN_OVERRIDE,
        "foreman": _foreman_state(state),
    })


def _foreman_state(state) -> dict:
    """(5.7) Whether a checklist of the deployment asks for Foreman, and what may be read of it from here."""
    from foreman.models import Server

    asked = any(line.method == "host_fact" and (line.params or {}).get("check") == "foreman" for row in state.systems for line in row.requirements)
    if not asked:
        return {"asked": False}
    servers = list(Server.objects.filter(enabled=True))
    return {"asked": True, "servers": len(servers), "readable": any(not server.stand_in for server in servers),
            "read": max((server.synced_at for server in servers if server.synced_at), default=None)}


def _scan_state(request, deployment, state) -> dict:
    """(5.7) What a host scan has read of the systems of a deployment, and whether this person may launch one: the
    lines a machine can answer are read off it by a scan (Scans), set up from here with the systems' addresses."""
    from django.db.models import Max

    from collect.models import HostFacts
    from core.permissions import has_role

    assets = [row.asset.pk for row in state.systems]
    read = HostFacts.objects.filter(system=deployment.system, asset_id__in=assets)
    return {"total": len(assets), "read": read.values("asset_id").distinct().count(), "newest": read.aggregate(newest=Max("collected_at"))["newest"],
            "may": has_role(request.user, "analyst"), "url": reverse("collect_scope_new") + f"?deployment={deployment.pk}"}


def _simple(state) -> dict:
    """What the page of a deployment shows of the gate: each system's lines in the three parts of a checklist (what a
    file uploaded ticks, what is answered, what is the ISSM's), what may be done on each line, and across the systems
    what is the ISSM's to look at. Nothing is decided here: what a person may do is asked again where it is carried out
    (deployment/services.py)."""
    accepted: dict[int, Disposition] = {}
    for item in (Disposition.objects.filter(requirement__deployment=state.deployment, state=Disposition.State.APPROVED)
                 .select_related("requirement", "requirement__member", "requirement__member__asset").order_by("decided_at")):
        if item.in_force:
            accepted[item.requirement_id] = item
    to_accept, said_na = [], []
    # (a deployment of an earlier release may have requirements of its own, asked of the deployment as a whole: they are
    # lines like any other, in a card of their own)
    own = SimpleNamespace(member=None, asset=None, requirements=state.own, name="the deployment", anchor="own")
    for row in list(state.systems) + ([own] if state.own else []):
        row.parts = {"evidence": [], "answers": [], "issm": []}
        row.locked = row.member is not None and row.member.approved_at is not None
        if row.member is not None:
            row.name, row.anchor = row.asset.hostname, f"s{row.member.pk}"
        for line in row.requirements:
            if not line.required:
                continue
            line.accepted = accepted.get(line.pk)
            waits = "" if row.locked else line.waits_for
            # the records say so (5.7: or say the line does not apply, as of a Windows host Foreman does not know)
            settled = line.basis == Requirement.Basis.AUTO and line.status in (Requirement.Status.SATISFIED, Requirement.Status.FAILED, Requirement.Status.NA)
            carried = line.accepted is not None and line.basis == Requirement.Basis.DISPOSITION     # it stands by an acceptance: closed until that is taken back
            line.ask = line.answerable and not row.locked and not settled and not carried    # yes or no
            line.ask_na = (line.allow_na and not row.locked and not carried and line.part != "issm" and not (settled and line.met)
                           and (line.part == "answers" or not line.met or line.answer == "na"))
            line.hand_in = bool(waits) and line.part == "evidence"
            # known to be wrong: fixed, or accepted (5.7: a failed line the checklist says has to be met is accepted by override)
            line.to_issm = waits == "issm" or (not row.locked and line.status == Requirement.Status.FAILED and not line.allow_exception and not carried)
            # the ISSM may take a system without a file, or with CAT I rules nobody reviewed, under their name and with
            # a reason; a line that only waits for its file is not accepted by itself (the file's line is)
            line.acceptable = bool(waits) and line.allow_exception and not line.to_issm and (
                line.part == "evidence" or (line.part == "issm" and line.status == Requirement.Status.IN_PROGRESS))
            line.waits_on_file = waits == "other" and line.part == "issm" and line.status == Requirement.Status.NOT_STARTED
            line.unanswered = waits == "answer" and not line.answer
            row.parts[line.part].append(line)
            if line.status == Requirement.Status.NA and line.answer == "na":
                said_na.append((row, line))
            if line.to_issm:
                to_accept.append((row, line))
        row.lines = sum(len(found) for found in row.parts.values())
        row.done = sum(1 for found in row.parts.values() for line in found if line.met)
    # a question that several systems still wait for an answer to: asked once, answered for all of them
    waiting: dict[str, dict] = {}
    for row in state.systems:
        for line in row.parts["answers"]:
            if line.unanswered:
                found = waiting.setdefault(line.key, {"key": line.key, "title": line.title, "description": line.description, "n": 0})
                found["n"] += 1
    bulk = [found for found in waiting.values() if found["n"] > 1]
    summary = state.summary
    # what holds the deployment and is not a line of a checklist: a finding at the top severity that no line has said,
    # files still being read, a count of systems that does not match
    also = [item for item in state.outstanding if item.requirement is None]
    for row, line in to_accept:
        found = (line.trace or {}).get("findings") or []
        line.shown, line.shown_more = found[:5], max(0, int((line.trace or {}).get("findings_total") or len(found)) - 5)
    return {"to_accept": to_accept, "said_na": said_na, "lines": summary["lines"], "lines_done": summary["lines_done"], "lines_open": summary["lines"] - summary["lines_done"],
            "lines_pct": round(100 * summary["lines_done"] / summary["lines"]) if summary["lines"] else 0, "left": left_of(summary),
            # (the acceptances a line stands by: one of something that was fixed since is no longer what holds the line up)
            "accepted_all": [item for item in accepted.values() if item.requirement.basis == Requirement.Basis.DISPOSITION],
            "also": also, "own": own if state.own else None, "bulk": bulk}


def left_of(summary: dict) -> list[dict]:
    """What is left on a deployment, as the few words a page says it in: files to upload, lines to answer, what is the ISSM's."""
    return [{"n": count, "what": one if count == 1 else many, "href": href} for count, one, many, href in (
        (summary["files"], "file to upload", "files to upload", "#files"), (summary["answers"], "line to answer", "lines to answer", "#checklist"),
        (summary["for_issm"], "for the ISSM to look at", "for the ISSM to look at", "#issm")) if count]


def _decorate(rows: list, *, member: Member | None = None, deployment: Deployment | None = None) -> list:
    """Hang on each requirement what its row on the page shows: the artifacts tied to it, the requests made about it, the
    rules of its configuration and what failed it. Three queries, however many requirements."""
    from .models import ConfigResult, RequirementEvidence

    scope = {"requirement__member": member} if member is not None else {"requirement__deployment": deployment, "requirement__member__isnull": True}
    # what is in the repository already and could be tied to a requirement: the system's own artifacts, or the deployment's
    holder = member.deployment if member is not None else deployment
    on_file = Artifact.objects.filter(deployment=holder, withdrawn_at__isnull=True)
    on_file = list((on_file.filter(Q(asset=member.asset) | Q(subjects__asset=member.asset) | Q(asset__isnull=True)) if member is not None else on_file.filter(asset__isnull=True))
                   .distinct().order_by("-uploaded_at")[:60])
    links: dict[int, list] = {}
    for link in RequirementEvidence.objects.filter(**scope).select_related("artifact", "artifact__action"):
        links.setdefault(link.requirement_id, []).append(link)
    requests: dict[int, list] = {}
    for item in Disposition.objects.filter(**scope).order_by("-requested_at"):
        requests.setdefault(item.requirement_id, []).append(item)
    rules: dict[int, list] = {}
    for rule in ConfigResult.objects.filter(**scope).order_by("id"):
        rules.setdefault(rule.requirement_id, []).append(rule)
    from readiness import ties

    for row in rows:
        trace = row.trace or {}
        rested = set(trace.get("artifacts") or [])
        row.control_ids = ties.control_ids(row.baseline_ref)          # "RA-5, SI-2": each leads to the control's own page
        row.links = links.get(row.pk, [])
        tied = {link.artifact_id for link in row.links}
        row.attachable = [artifact for artifact in on_file if artifact.pk not in tied][:40]
        row.dispositions_all = requests.get(row.pk, [])
        row.pending = next((item for item in row.dispositions_all if item.state == Disposition.State.PENDING), None)
        row.rules = [rule for rule in rules.get(row.pk, []) if rule.artifact_id in rested]
        row.findings = [] if row.method == "config" else (trace.get("findings") or [])
        row.findings_more = max(0, int(trace.get("findings_total") or 0) - len(trace.get("findings") or [])) if row.findings else 0
    return rows


def _declared() -> list[tuple[str, str]]:
    return [(value, label) for value, label in Artifact.Kind.choices if value in Artifact.DECLARED] + [("network", "Device configuration (not recognised by itself)")]


def _domain(system: System) -> list[System]:
    out, seen, current = [], {system.pk}, system.parent_ato
    while current is not None and current.pk not in seen:
        out.append(current)
        seen.add(current.pk)
        current = current.parent_ato
    return out


def _dispositions(deployment: Deployment, *, pending: bool = False) -> list[Disposition]:
    found = Disposition.objects.filter(requirement__deployment=deployment).select_related("requirement", "requirement__member__asset")
    return list(found.filter(state=Disposition.State.PENDING) if pending else found)


@require_POST
@require_system
@require_ability("deploy_manage")
def add(request, pk: int):
    """Add systems: one, typed in; several, pasted; or a CSV file."""
    deployment = _one(request, pk)
    how = request.POST.get("how", "one")
    notes: list[str] = []
    if how == "one":
        rows = [services.Row(**{name: request.POST.get(name, "") for name in services.COLUMNS})]
    elif how == "file":
        upload = request.FILES.get("file")
        if upload is None:
            messages.error(request, "Choose the CSV file.")
            return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#add")
        if upload.size > MAX_CSV_BYTES:
            messages.error(request, "The file is larger than 2 MB: a list of systems is not.")
            return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#add")
        raw = upload.read()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("utf-16", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("latin-1")
        rows, notes = services.parse_rows(text)
    else:
        rows, notes = services.parse_rows(request.POST.get("rows", ""))
    if not rows:
        messages.error(request, "No system was named." + (" " + " ".join(notes) if notes else ""))
        return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#add")
    try:
        done = services.add_systems(request, deployment, rows, reference_existing=request.POST.get("existing", "1") == "1")
    except services.Problem as exc:
        messages.error(request, str(exc))
        return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#add")
    if done.members:
        parts = []
        if done.created:
            parts.append(f"{len(done.created)} new inventory record{'s' if len(done.created) != 1 else ''} (pending this deployment)")
        if done.referenced:
            parts.append(f"{len(done.referenced)} already on file in {deployment.system.acronym} and taken as {'they are' if len(done.referenced) != 1 else 'it is'}")
        messages.success(request, f"{len(done.members)} system{'s' if len(done.members) != 1 else ''} added: " + "; ".join(parts) + ". Each has a checklist of its own.")
    if done.already:
        messages.info(request, f"Already in this deployment, left as {'they are' if len(done.already) != 1 else 'it is'}: {', '.join(done.already[:10])}{'…' if len(done.already) > 10 else ''}.")
    if done.without_template:
        messages.warning(request, f"No checklist template fits {', '.join(done.without_template[:6])}{'…' if len(done.without_template) > 6 else ''}: "
                                  "give the system its type and operating system, or choose its template on its page.")
    for text in (notes + done.problems)[:12]:
        messages.error(request, text) if text in done.problems else messages.warning(request, text)
    if len(notes + done.problems) > 12:
        messages.warning(request, f"And {len(notes + done.problems) - 12} more lines that were not read.")
    return redirect(reverse("deployment_detail", args=[deployment.pk]) + ("#checklist" if done.members else "#add"))


@require_system
def csv_template(request, pk: int):
    """A CSV to fill in: the columns a list of systems has, and two lines that show what goes in them."""
    _one(request, pk)
    return csv_response("deployment-systems-template.csv", list(services.COLUMNS),
                        [["srv-app-01", "10.1.20.21", "Windows Server 2022", "21H2", "virtual", "moderate", "j.doe", "Production"],
                         ["esx-host-07", "10.1.10.17", "VMware ESXi", "8.0 U3", "hypervisor", "high", "j.doe", "Production"]])


# --------------------------------------------------------------------------- #
# One system of a deployment
# --------------------------------------------------------------------------- #
def _member(deployment: Deployment, member_pk: int) -> Member:
    return get_object_or_404(Member.objects.select_related("asset", "template_version", "template_version__template", "approval", "subnet"), pk=member_pk, deployment=deployment)


@require_system
def system(request, pk: int, member_pk: int):
    """One system: its own checklist, with how each requirement was determined; its evidence; its findings; its
    dispositions; its history."""
    from stigs.models import Checklist, Finding
    from vulns.models import ScanHost, VulnFinding

    deployment = _one(request, pk)
    member = _member(deployment, member_pk)
    state = gate.evaluate_gate(deployment)
    mine = next((row for row in state.systems if row.member.pk == member.pk), None)
    if mine is None:
        raise Http404
    asset = member.asset
    _decorate(mine.requirements, member=member)
    sections = []
    for key, label in CATEGORIES:
        rows = [row for row in mine.requirements if row.category == key]
        if rows:
            sections.append({"key": key, "label": label, "rows": rows, "met": sum(1 for row in rows if row.met and row.required), "required": sum(1 for row in rows if row.required)})
    artifacts = Artifact.objects.filter(Q(asset=asset) | Q(subjects__asset=asset), system=deployment.system).distinct().select_related("action")[:60]
    return render(request, "deployment/system.html", {
        "deployment": deployment, "system": deployment.system, "member": member, "asset": asset, "state": mine, "gate": state, "sections": sections, **_abilities(request.user),
        "templates": services.templates_for(member) if member.approved_at is None else [], "types": Asset.SystemType.choices, "criticalities": Asset.Criticality.choices,
        "artifacts": artifacts, "kinds": _declared(),
        "checklists": Checklist.objects.filter(asset=asset).select_related("benchmark").order_by("benchmark__title"),
        "scan": ScanHost.objects.filter(asset=asset, is_latest=True).select_related("scan").first(),
        "open_stig": Finding.objects.filter(asset=asset, status="O").values("severity").annotate(n=Count("id")).order_by("severity"),
        "open_vulns": VulnFinding.objects.filter(asset=asset, state=VulnFinding.State.OPEN).values("severity").annotate(n=Count("id")).order_by("-severity"),
        "events": Event.objects.filter(deployment=deployment, asset=asset)[:40], "newer": _newer(member), "two_person": state.policy["two_person"],
        "subnets": deployment.system.subnets.all(),
    })


def _newer(member: Member):
    """The published version of the system's template, when it is a later one than the system is held to."""
    version = member.template_version
    if version is None or member.approved_at is not None:
        return None
    published = version.template.published
    return published if published is not None and published.number > version.number else None


@require_POST
@require_system
@require_ability("deploy_manage")
def system_edit(request, pk: int, member_pk: int):
    deployment = _one(request, pk)
    member = _member(deployment, member_pk)
    try:
        changed = services.update_system(request, member, {name: request.POST.get(name, "") for name in ("ip_address", "operating_system", "os_version", "system_type",
                                                                                                           "criticality", "owner", "environment")})
    except services.Problem as exc:
        messages.error(request, str(exc))
    else:
        if changed:
            messages.success(request, f"{member.asset.hostname}: {', '.join(name.replace('_', ' ') for name in changed)} saved on its inventory record.")
            fits = services.template_for(member.asset.system_type, member.asset.os_text)
            if fits is not None and member.template_version is not None and fits.pk != member.template_version.template_id:
                messages.info(request, f"With what it is now, the checklist for it would be {fits.name}. It stays on {member.template_version.template.name} until you move it.")
    return redirect("deployment_system", pk=deployment.pk, member_pk=member.pk)


@require_POST
@require_system
@require_ability("deploy_manage")
def system_template(request, pk: int, member_pk: int):
    """Put a system on another template, or on the newer version of its own. What was done on a requirement that the new
    checklist still has is kept."""
    from .models import Template

    deployment = _one(request, pk)
    member = _member(deployment, member_pk)
    template = get_object_or_404(Template, pk=request.POST.get("template"), level=Template.Level.SYSTEM, enabled=True)
    if template.published is None:
        messages.error(request, f"{template.name} has no published version.")
    else:
        try:
            services.instantiate(member, template.published, by=request.user.get_username(), chosen=True)
        except services.Problem as exc:
            messages.error(request, str(exc))
        else:
            audit(request, "deployment.template_chosen", f"{deployment.system.acronym}: {member.asset.hostname}"[:255], template=template.key, version=template.published.number)
            messages.success(request, f"{member.asset.hostname} is held to {template.name} {template.published.label} now.")
    return redirect("deployment_system", pk=deployment.pk, member_pk=member.pk)


@require_POST
@require_system
@require_ability("deploy_manage")
def system_remove(request, pk: int, member_pk: int):
    deployment = _one(request, pk)
    member = _member(deployment, member_pk)
    try:
        name = services.remove_system(request, member, request.POST.get("reason", ""))
    except services.Problem as exc:
        messages.error(request, str(exc))
        return redirect("deployment_system", pk=deployment.pk, member_pk=member.pk)
    messages.success(request, f"{name} taken out of the deployment. Its inventory record is as it was: pending where this deployment made it, and in no deployment.")
    return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#checklist")


# --------------------------------------------------------------------------- #
# A requirement: the work, the review, the request
# --------------------------------------------------------------------------- #
@require_POST
@require_system
def requirement(request, pk: int, requirement_pk: int):
    """One action on one requirement. Which actions a person may take is asked where each is carried out."""
    deployment = _one(request, pk)
    row = get_object_or_404(Requirement.objects.select_related("deployment", "deployment__system", "member", "member__asset"), pk=requirement_pk, deployment=deployment)
    action = request.POST.get("action", "")
    back = reverse("deployment_system", args=[deployment.pk, row.member_id]) if row.member_id else reverse("deployment_detail", args=[deployment.pk])
    try:
        if action in ("note", "submit"):
            if not can(request.user, "deploy_manage") and not can(request.user, "deploy_evidence"):
                raise PermissionDenied("Your role does not work a checklist.")
            if action == "note":
                services.save_note(request, row, request.POST.get("note", ""))
                messages.success(request, f"{row.title}: note saved.")
            else:
                services.submit(request, row, request.POST.get("note", ""))
                messages.success(request, f"{row.title}: uploaded for review.")
        elif action == "evidence":
            if not can(request.user, "deploy_evidence"):
                raise PermissionDenied("Your role does not hand evidence in.")
            done = evidence.hand_in(request, request.FILES.getlist("files"), system=deployment.system, deployment=deployment, asset=row.member.asset if row.member_id else None,
                                    declared=request.POST.get("kind", ""), note=request.POST.get("evidence_note", "") or f"For: {row.title}",
                                    assume_host=request.POST.get("assume") == "1", wait=4)
            for artifact in done["kept"]:
                services.attach(request, row, artifact)
            _said(request, done)
        elif action == "attach":
            if not can(request.user, "deploy_evidence"):
                raise PermissionDenied("Your role does not hand evidence in.")
            artifact = get_object_or_404(Artifact, pk=request.POST.get("artifact"), system=deployment.system)
            services.attach(request, row, artifact)
            messages.success(request, f"{artifact.name} tied to “{row.title}”.")
        elif action == "assess":
            services.assess(request, row, request.POST.get("result", ""), request.POST.get("assessment", ""), override=request.POST.get("override_reason", ""))
            messages.success(request, f"{row.title}: your assessment is recorded.")
        elif action == "answer":
            services.answer(request, row, request.POST.get("answer", ""), request.POST.get("reason", ""))
            words = {"yes": "yes", "no": "no", "na": "not applicable"}.get(request.POST.get("answer", ""), "")
            messages.success(request, f"{row.title}: {'answered ' + words if words else 'answer taken back'}.")
        elif action == "accept":
            services.accept(request, row, request.POST.get("reason", ""), override=request.POST.get("override") == "1")
            messages.success(request, f"{row.title}: accepted under your name, with your reason.")
        elif action == "take_back":
            item = get_object_or_404(Disposition, pk=request.POST.get("disposition"), requirement=row)
            services.take_back_acceptance(request, item)
            messages.success(request, f"{row.title}: the acceptance was taken back.")
        elif action == "request":
            services.request_disposition(request, row, request.POST.get("kind", ""), request.POST.get("justification", ""), reference=request.POST.get("reference", ""),
                                         expires_on=_date(request.POST.get("expires_on", "")))
            messages.success(request, f"{row.title}: the request awaits a decision by somebody who may take it. Nothing changes until then.")
        else:
            messages.error(request, "That is not something that can be done to a requirement.")
    except (services.Problem, evidence.Problem) as exc:
        messages.error(request, str(exc))
    # (the checklist on the deployment's own page says where it wants the reader back: at the system, or at the ISSM's part)
    return redirect(safe_next(request, back + f"#r-{row.pk}"))


@require_POST
@require_system
def answer_all(request, pk: int):
    """One question, the same answer for every system of the deployment that still waits for it."""
    deployment = _one(request, pk)
    try:
        done = services.answer_all(request, deployment, request.POST.get("key", ""), request.POST.get("answer", ""))
    except services.Problem as exc:
        messages.error(request, str(exc))
    else:
        if done:
            messages.success(request, f"Answered {request.POST.get('answer')} for {len(done)} system{'s' if len(done) != 1 else ''}: {', '.join(done[:8])}{'…' if len(done) > 8 else ''}.")
        else:
            messages.info(request, "No system still waits for an answer to that.")
    return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#checklist")


def _said(request, done: dict) -> None:
    """Tell the person what became of the files they uploaded, as far as it is known already."""
    kept, refused = done["kept"], done["refused"]
    for name, why in refused[:8]:
        messages.error(request, f"{name}: not kept. {why}")
    if not kept:
        return
    for artifact in kept[:8]:
        artifact.refresh_from_db()
        text = f"{artifact.name}: {artifact.status_label.lower()}." + (f" {artifact.message}" if artifact.message and not artifact.in_flight else "")
        (messages.error if artifact.status == Artifact.Status.FAILED else messages.warning if artifact.status in (Artifact.Status.PARTIAL, Artifact.Status.MANUAL)
         else messages.info if artifact.in_flight else messages.success)(request, text[:600])
    if len(kept) > 8:
        messages.info(request, f"And {len(kept) - 8} more kept.")
    if any(artifact.in_flight for artifact in kept):
        messages.info(request, "The files are being read in the background: this page shows what became of each when it is done.")


@require_POST
@require_system
def disposition(request, pk: int, disposition_pk: int):
    deployment = _one(request, pk)
    item = get_object_or_404(Disposition.objects.select_related("requirement", "requirement__member"), pk=disposition_pk, requirement__deployment=deployment)
    action = request.POST.get("action", "")
    try:
        if action in ("approve", "reject"):
            services.decide_disposition(request, item, action == "approve", request.POST.get("note", ""), override=request.POST.get("override_reason", ""))
            messages.success(request, f"{item.requirement.title}: {item.get_kind_display().lower()} {'approved' if action == 'approve' else 'rejected'}.")
        elif action == "withdraw":
            services.withdraw_disposition(request, item)
            messages.success(request, "The request was withdrawn.")
    except services.Problem as exc:
        messages.error(request, str(exc))
    return redirect(safe_next(request, reverse("deployment_detail", args=[deployment.pk]) + "#issm"))


# --------------------------------------------------------------------------- #
# The decision
# --------------------------------------------------------------------------- #
@require_POST
@require_system
def authorize(request, pk: int):
    """Authorize the deployment, or the systems selected where the organization allows a part. Whether it may be is asked
    of the records again, now, where the decision is recorded (deployment/gate.py `authorize`): nothing the form says
    about readiness is listened to."""
    deployment = _one(request, pk)
    scope = request.POST.get("scope")
    wanted = request.POST.getlist("member") if scope in ("partial", "override") else None
    # (5.7) "Approve anyway": the systems ticked (all of them: the whole deployment) and the justification
    override = request.POST.get("justification", "") if scope == "override" else ""
    if scope == "override":
        if not override.strip():
            messages.error(request, "Not authorized. An approval by override is recorded with its justification: say why it is approved anyway.")
            return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#override")
        live = set(Member.objects.filter(deployment=deployment, approved_at__isnull=True).values_list("pk", flat=True))
        if {int(pk) for pk in wanted if str(pk).isdigit()} >= live:
            wanted = None                       # every system that is left: the deployment as a whole
    try:
        approval = gate.authorize(request, deployment, comments=request.POST.get("comments", ""), member_ids=wanted, override=override)
    except gate.Refused as exc:
        audit(request, "deployment.authorize_refused", f"{deployment.system.acronym}: {deployment.name}"[:255], reason=str(exc)[:400], outstanding=len(exc.outstanding))
        messages.error(request, f"Not authorized. {exc}")
        return redirect(reverse("deployment_detail", args=[deployment.pk]) + ("#override" if scope == "override" else "#issm"))
    count = len(approval.systems)
    messages.success(request, f"Approved{' by override' if approval.override else ''}: {count} system{'s' if count != 1 else ''} of “{deployment.name}” {'are' if count != 1 else 'is'} in the inventory of "
                              f"{deployment.system.acronym} from now on. This is RMF Ready's internal readiness approval; it is not the Authorizing Official's decision.")
    return redirect("deployment_approval", pk=approval.pk)


@require_POST
@require_system
def send_back(request, pk: int):
    deployment = _one(request, pk)
    try:
        gate.send_back(request, deployment, request.POST.get("comments", ""))
    except gate.Refused as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, "Returned for more work: your words are in the deployment's history.")
    return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#history")


@require_POST
@require_system
@require_ability("deploy_manage")
def cancel(request, pk: int):
    deployment = _one(request, pk)
    try:
        services.cancel(request, deployment, request.POST.get("reason", ""))
    except services.Problem as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"“{deployment.name}” cancelled. What it approved stays approved; what it had not is pending, in no deployment.")
    return redirect("deployment_detail", pk=deployment.pk)


@require_POST
@require_system
def ao(request, pk: int):
    deployment = _one(request, pk)
    try:
        services.record_ao(request, deployment, request.POST.get("decision", ""), request.POST.get("reference", ""), _date(request.POST.get("date", "")))
    except services.Problem as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, "The Authorizing Official's decision is recorded as you gave it.")
    return redirect(reverse("deployment_detail", args=[deployment.pk]) + "#ao")


def approval(request, pk: int):
    """One decision on a deployment, as it was recorded: what it covered, what it rested on, who took it."""
    found = get_object_or_404(Approval.objects.select_related("deployment", "deployment__system"), pk=pk)
    return render(request, "deployment/approval.html", {"approval": found, "deployment": found.deployment, "system": found.deployment.system,
                                                         "met": sum(1 for item in found.gate.get("conditions", []) if item.get("met"))})


@require_system
def history(request, pk: int):
    deployment = _one(request, pk)
    events = Event.objects.filter(deployment=deployment).select_related("asset", "artifact")
    host, kind = request.GET.get("system", ""), request.GET.get("kind", "")
    if host.isdigit():
        events = events.filter(asset_id=int(host))
    if kind:
        events = events.filter(kind__startswith=kind)
    if request.GET.get("format") == "csv":
        audit(request, "export.deployment_history", f"{deployment.system.acronym}: {deployment.name}"[:255])
        return csv_response(f"{deployment.system.acronym}_deployment_{deployment.pk}_history_{stamp()}.csv", ["When", "By", "System", "Requirement", "What", "Kind"],
                            ([event.at, event.by or "RMF Ready", event.system_label, event.requirement_key, event.text, event.kind] for event in events.iterator()))
    return render(request, "deployment/history.html", {"deployment": deployment, "system": deployment.system, "page": paginate(request, events, 100), "host": host, "kind": kind,
                                                        "members": Member.objects.filter(deployment=deployment).select_related("asset"),
                                                        "kinds": [("system", "Systems"), ("requirement", "Requirements"), ("evidence", "Evidence"), ("disposition", "Dispositions"),
                                                                  ("deployment", "Decisions")]})


@require_system
def export(request, pk: int):
    """The deployment as a workbook: every system, every requirement with how it was determined, the evidence, the
    dispositions, the decisions and the history. What a reviewer, or whoever asks afterwards, is handed."""
    deployment = _one(request, pk)
    state = gate.evaluate_gate(deployment)
    systems = [[row.asset.hostname, row.asset.ip_address, row.asset.os_text, row.asset.get_system_type_display() if row.asset.system_type else "",
                row.asset.get_criticality_display() if row.asset.criticality else "", row.asset.owner, row.member.environment,
                f"{row.member.template_version.template.name} {row.member.template_version.label}" if row.member.template_version else "", row.label,
                row.counts["satisfied"], row.counts["applies"], row.counts["exception"], row.counts["na"], row.counts["failed"],
                "; ".join(item.text for item in row.outstanding)[:1500], row.member.approved_at, row.member.approval.decided_by if row.member.approval_id else ""]
               for row in state.systems]
    requirements = []
    for row in state.systems:
        for item in row.requirements:
            requirements.append([row.asset.hostname, PART_LABEL[item.part], item.title, "Mandatory" if item.mandatory else "Required" if item.required else "Optional",
                                 item.severity.title(), item.get_status_display(), item.get_basis_display() if item.basis else "", item.explanation, item.get_answer_label,
                                 item.answered_by, item.answered_at, item.answer_note, item.method_label, item.baseline_ref, item.evidence, item.evaluated_at, item.assessed_by,
                                 item.assessed_at])
    for item in state.own:
        requirements.append(["(the deployment)", PART_LABEL[item.part], item.title, "Mandatory" if item.mandatory else "Required" if item.required else "Optional",
                             item.severity.title(), item.get_status_display(), item.get_basis_display() if item.basis else "", item.explanation, item.get_answer_label,
                             item.answered_by, item.answered_at, item.answer_note, item.method_label, item.baseline_ref, item.evidence, item.evaluated_at, item.assessed_by,
                             item.assessed_at])
    artifacts = [[row.name, row.get_kind_display(), row.asset.hostname if row.asset_id else "", row.status_label, row.message, row.get_review_display(), row.reviewed_by,
                  row.sha256, row.size, row.uploaded_by, row.uploaded_at, row.evidence_at] for row in Artifact.objects.filter(deployment=deployment).select_related("asset", "action")]
    dispositions = [[item.requirement.member.asset.hostname if item.requirement.member_id else "(the deployment)", item.requirement.title, item.get_kind_display(), item.justification,
                     item.reference, item.expires_on, item.requested_by, item.requested_at, item.get_state_display(), item.decided_by, item.decided_at, item.decision_note]
                    for item in _dispositions(deployment)]
    decisions = [[item.label, item.get_scope_display(), item.decided_name or item.decided_by, item.decided_role, item.decided_at, len(item.systems),
                  ", ".join(system["hostname"] for system in item.systems)[:1500], item.comments, "Yes" if item.override else "", item.override_reason,
                  "; ".join(f"{entry.get('system') or 'the deployment'}: {entry.get('text')}" for entry in item.overridden or [])[:3000], item.statement]
                 for item in state.approvals]
    events = [[event.at, event.by or "RMF Ready", event.system_label, event.requirement_key, event.text] for event in Event.objects.filter(deployment=deployment).order_by("at", "id")[:20000]]
    summary = [["Deployment", deployment.name], ["ATO", f"{deployment.system.acronym} ({deployment.system.name})"], ["Kind", deployment.get_scenario_display()],
               ["Change or work order", deployment.reference], ["Stands at", state.label], ["Systems", state.summary["total"]], ["Ready", state.summary["ready"]],
               ["Pending", state.summary["pending"]], ["Blocked", state.summary["blocked"]], ["Approved", state.summary["approved"]],
               ["Authorizing Official's decision", f"{deployment.get_ao_decision_display()} {deployment.ao_reference}".strip()],
               ["Note", Approval.STATEMENT]] + [[f"Gate: {condition.label}", ("Met. " if condition.met else "Not met. ") + condition.detail] for condition in state.conditions]
    sheets = [("Summary", ["", ""], summary),
              ("Systems", ["System", "IP address", "Operating system", "Type", "Criticality", "Owner", "Environment", "Checklist", "Stands at", "Satisfied", "Of (applicable)",
                           "Excepted", "Not applicable", "Failed", "Outstanding", "Approved", "Approved by"], systems),
              ("Checklist", ["System", "Part", "Line", "Kind", "Severity", "Stands at", "Determined by", "How", "Answer", "Answered by", "Answered", "Reason given",
                             "Validation method", "Baseline", "Evidence asked for", "Worked out", "Assessed by", "Assessed"], requirements),
              ("Evidence", ["File", "Kind", "System", "Processing", "What became of it", "Review", "Reviewed by", "SHA-256", "Bytes", "Uploaded by", "Uploaded", "Evidence dated"], artifacts),
              ("Dispositions", ["System", "Requirement", "Kind", "Justification", "Recorded in", "Good until", "Asked by", "Asked", "State", "Decided by", "Decided", "Decision note"], dispositions),
              ("Decisions", ["Decision", "Scope", "By", "Role", "When", "Systems", "Which", "Comments", "By override", "Justification", "Outstanding at the decision",
                             "What it is"], decisions),
              ("History", ["When", "By", "System", "Requirement", "What"], events)]
    audit(request, "export.deployment", f"{deployment.system.acronym}: {deployment.name}"[:255], systems=len(systems))
    return xlsx_response(f"{deployment.system.acronym}_deployment_{deployment.pk}_{stamp()}.xlsx", xlsx_bytes(sheets))


# --------------------------------------------------------------------------- #
# The pages that look across a deployment's files and its decisions
# --------------------------------------------------------------------------- #
@require_system
def checklists(request):
    """Until 5.2 a page of its own: every system of the ATO's deployments against the parts of its checklist. A
    deployment's own page shows each system's checklist whole now, so the address leads there (or to the list)."""
    chosen = request.GET.get("deployment", "")
    if chosen.isdigit() and Deployment.objects.filter(pk=int(chosen), system=request.scope.system).exists():
        return redirect(reverse("deployment_detail", args=[int(chosen)]) + "#checklist")
    return redirect("deployments")


@require_system
def evidence_page(request):
    """Evidence and artifact uploads: hand files in for a deployment or for one of its systems, and see what became of
    each."""
    system = request.scope.system
    deployments = list(Deployment.objects.filter(system=system).order_by("-created_at"))
    chosen = next((item for item in deployments if str(item.pk) == request.GET.get("deployment", "")), None)
    if chosen is None:
        chosen = next((item for item in deployments if not item.cancelled and gate.status_of(item).status != "approved"), deployments[0] if deployments else None)
    found = Artifact.objects.filter(system=system, deployment__isnull=False).select_related("asset", "deployment", "action").prefetch_related("subjects__asset")
    if chosen is not None:
        found = found.filter(deployment=chosen)
    status, host = request.GET.get("status", ""), request.GET.get("system", "")
    if status in Artifact.Status.values:
        found = found.filter(status=status)
    elif status == "review":
        found = found.filter(review="", withdrawn_at__isnull=True, status__in=[Artifact.Status.MANUAL, Artifact.Status.PARTIAL, Artifact.Status.FAILED])
    if host.isdigit():
        found = found.filter(Q(asset_id=int(host)) | Q(subjects__asset_id=int(host))).distinct()
    found = found.order_by("-uploaded_at", "-id")
    counts = dict(Artifact.objects.filter(deployment=chosen).values_list("status").annotate(n=Count("id"))) if chosen is not None else {}
    members = list(Member.objects.filter(deployment=chosen).select_related("asset")) if chosen is not None else []
    return render(request, "deployment/evidence.html", {
        "system": system, "deployments": deployments, "deployment": chosen, "page": paginate(request, found, 50), "status": status, "host": host, "members": members,
        "counts": counts, "statuses": Artifact.Status.choices, "kinds": _declared(), "preselect": request.GET.get("for", ""),
        "in_flight": Artifact.objects.filter(system=system, status__in=[Artifact.Status.UPLOADED, Artifact.Status.QUEUED, Artifact.Status.PROCESSING]).count(),
        "max_mb": evidence.store.max_bytes() // (1024 * 1024), "max_files": evidence.MAX_FILES, **_abilities(request.user),
    })


@require_POST
@require_system
@require_ability("deploy_evidence")
def evidence_upload(request):
    """Hand files in for a deployment (the application works out which system each is of) or for one system of it."""
    system = request.scope.system
    deployment = get_object_or_404(Deployment, pk=request.POST.get("deployment"), system=system)
    member = Member.objects.filter(pk=request.POST.get("member") or 0, deployment=deployment).select_related("asset").first()
    back = safe_next(request, reverse("deployment_evidence") + f"?deployment={deployment.pk}")
    if deployment.cancelled:
        messages.error(request, "The deployment was cancelled: nothing is uploaded for it.")
        return redirect(back)
    try:
        done = evidence.hand_in(request, request.FILES.getlist("files"), system=system, deployment=deployment, asset=member.asset if member is not None else None,
                                declared=request.POST.get("kind", ""), note=request.POST.get("note", ""), assume_host=request.POST.get("assume") == "1" and member is not None, wait=4)
    except evidence.Problem as exc:
        messages.error(request, str(exc))
        return redirect(back)
    for artifact in done["kept"]:
        services.note(deployment, "evidence.uploaded", f"{artifact.name} uploaded ({artifact.get_kind_display().lower()}, {artifact.size:,} bytes)"
                      + (f" for {member.asset.hostname}." if member is not None else "."), by=request.user.get_username(), member=member, artifact=artifact, sha256=artifact.sha256)
    _said(request, done)
    return redirect(back)


def approvals(request):
    """Approvals: what waits for the ISSM across the ATOs (a deployment that is ready to be authorized, or one with
    lines left open to accept or send back), and the decisions that were taken. What waits on the longer way (a request,
    a line uploaded for review, a file nobody has looked at) is listed only while there is any."""
    which = request.GET.get("of", "all")
    system = request.scope.system
    deployments = Deployment.objects.filter(system__is_active=True, cancelled_at__isnull=True).select_related("system")
    if which == "ato" and system is not None:
        deployments = deployments.filter(system=system)
    ready, partly, waiting = [], [], []
    for deployment in deployments[:300]:
        state = gate.status_of(deployment)
        if state.status == "ready":
            ready.append({"deployment": deployment, "gate": state})
        elif state.status not in ("approved", "empty"):
            (partly if state.ready_members and state.policy["partial_approval"] else waiting).append({"deployment": deployment, "gate": state})
    ids = [deployment.pk for deployment in deployments[:300]]
    requests = Disposition.objects.filter(requirement__deployment_id__in=ids, state=Disposition.State.PENDING).select_related(
        "requirement", "requirement__deployment", "requirement__deployment__system", "requirement__member__asset").order_by("requested_at")
    reviews = [row for row in Requirement.objects.filter(deployment_id__in=ids, submitted_at__isnull=False).exclude(status__in=Requirement.DONE).select_related(
        "deployment", "deployment__system", "member", "member__asset").order_by("submitted_at")[:400] if row.awaiting_review]
    unread = Artifact.objects.filter(deployment_id__in=ids, review="", withdrawn_at__isnull=True, status__in=[Artifact.Status.MANUAL, Artifact.Status.PARTIAL]).select_related(
        "deployment", "deployment__system", "asset").order_by("uploaded_at")[:200]
    decided = Approval.objects.filter(deployment__system__is_active=True).select_related("deployment", "deployment__system")
    if which == "ato" and system is not None:
        decided = decided.filter(deployment__system=system)
    to_look_at = [row for row in waiting if row["gate"].summary["for_issm"]]
    return render(request, "deployment/approvals.html", {
        "ready": ready, "partly": partly, "waiting": [row for row in waiting if not row["gate"].summary["for_issm"]], "to_look_at": to_look_at, "requests": requests,
        "reviews": reviews, "unread": unread, "page": paginate(request, decided, 25), "which": which,
        "system": system, "policy": gate.policy(), "statement": Approval.STATEMENT, **_abilities(request.user),
    })


@require_POST
@require_ability("templates")
def policy(request):
    """The organization's rules for deployments (Administration, Application settings)."""
    before = gate.policy()
    after = gate.set_policy({key: request.POST.get(key) == "on" for key in ("partial_approval", "two_person", "block_high")})
    changed = {key: after[key] for key in after if after[key] != before[key]}
    if changed:
        audit(request, "deployment.policy_changed", "Deployment policy", **{key: value for key, value in changed.items()})
        from core.models import DataVersion

        Deployment.objects.update(evaluated_version=0)
        DataVersion.bump()
        messages.success(request, "The deployment policy is saved, and every open deployment is worked out again under it.")
    else:
        messages.info(request, "Nothing changed.")
    return redirect(reverse("settings_page") + "#deployment")
