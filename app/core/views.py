from __future__ import annotations

import shutil
from collections import defaultdict
from datetime import timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_not_required
from django.db import connection
from django.db.models import Count, Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import Resolver404, resolve, reverse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from accounts import ldap
from accounts.forms import LocalUserForm
from accounts.models import LoginThrottle, User
from controls.models import AppliedCapability, Capability
from ingest import runner
from ingest.models import Job, RunnerLease
from posture.config import get_config
from stigs.models import Checklist, Finding
from vulns.models import ScanHost, VulnFinding

from . import banners, retention, undo
from .audit import audit
from .forms import AUTHORIZATION_FIELDS, CONTROL_FIELDS, SystemForm
from .models import Action, Asset, AuditEvent, DataVersion, Setting, System
from .permissions import require_role
from .scope import after_switch, owned_or_404, require_system, select
from .util import csv_response, paginate, safe_next, stamp


# --------------------------------------------------------------------------- #
# ATOs
# --------------------------------------------------------------------------- #
@require_POST
def set_scope(request):
    """Choose the ATO the pages are about, and stay on the page that was open as far as it exists for that ATO."""
    from .context import all_programs

    raw = (request.POST.get("system") or "").strip()
    system = System.objects.filter(pk=int(raw), is_active=True).first() if raw.isdigit() else None
    target = safe_next(request, reverse("home"))
    if system is not None:
        before = request.scope.system
        select(request, system)
        if before is None or before.pk != system.pk:
            target = after_switch(target, system)
    # Chosen on a page about every program side by side (All programs): open the one that was chosen.
    try:
        name = resolve(urlsplit(target).path).url_name or ""
    except Resolver404:
        name = ""
    if system is not None and all_programs(name):
        return redirect(reverse("overview"))
    return redirect(reverse("home") if target.split("?")[0].rstrip("/") == "" else target)


@require_safe
def find(request):
    """What the search box in the top bar shows for what was typed (core/find.py): places of the navigation with their
    whole path, and what is on file under that name or number. Read-only, and only what the person may open."""
    from . import find as finder
    text = (request.GET.get("q") or "")[:80]
    out = finder.answer(request, text)
    response = JsonResponse(out)
    response["Cache-Control"] = "no-store"
    return response


@require_role("analyst")
def system_edit(request, pk: int | None = None):
    system = get_object_or_404(System, pk=pk) if pk else None
    form = SystemForm(request.POST or None, instance=system, decides=getattr(request.user, "role", "") in ("issm", "admin"))
    if request.method == "POST" and form.is_valid():
        # what an ISSM or administrator decided, as it was and as it is now
        decided = {name: f"{form.initial.get(name) or 'none'} → {form.cleaned_data.get(name) or 'none'}"[:500]
                   for name in form.changed_data if name in AUTHORIZATION_FIELDS + CONTROL_FIELDS}
        try:
            if system is None:
                created = form.save()
                undo.record_created_system(request, created, f"Created ATO {created.acronym}")
                audit(request, "ato.created", created.acronym, revision=created.revision, baseline=created.baseline, decided=decided)
                select(request, created)
                messages.success(request, f"ATO {created.acronym} created. Upload its checklists and scans to see its posture.")
                return redirect("imports")
            with undo.record(request, "ato.edit", f"Edited ATO {system.acronym}", system=system, groups=["system"]):
                edited = form.save(commit=False)
                edited.updated_at = timezone.now()
                edited.save()
            audit(request, "ato.updated", edited.acronym, changed=sorted(form.changed_data), decided=decided)
            messages.success(request, f"ATO {edited.acronym} saved.")
            return redirect("portfolio")
        except undo.UndoError as exc:
            messages.error(request, str(exc))
    return render(request, "core/system_form.html", {"form": form, "system": system})


@require_role("analyst")
def system_delete(request, pk: int):
    system = get_object_or_404(System, pk=pk)
    counts = {
        "assets": system.assets.count(),
        "checklists": system.checklists.count(),
        "scans": system.scans.count(),
        "poam": system.poam_items.count(),
        "capabilities": system.capabilities.count(),
    }
    if request.method == "POST":
        label = system.acronym
        try:
            with undo.record(request, "ato.delete", f"Deleted ATO {label}", system=system, groups=["everything"], existence=True):
                system.delete()
        except undo.UndoError as exc:
            messages.error(request, str(exc))
            return redirect("portfolio")
        audit(request, "ato.deleted", label, **counts)
        if str(request.session.get("ato_id")) == str(pk):
            select(request, None)
        messages.success(request, f"ATO {label} and its data were deleted. Use Undo to bring it back.")
        return redirect("portfolio")
    return render(request, "core/system_delete.html", {"system": system, "counts": counts})


# --------------------------------------------------------------------------- #
# Assets
# --------------------------------------------------------------------------- #
def asset_rows(system, cfg: dict, lifecycle: str = Asset.Lifecycle.ACTIVE) -> list[dict]:
    """Every asset of an ATO with its open findings and how current its evidence is.

    Findings under a risk acceptance are counted per asset as `accepted`, those an ongoing POA&M item documents as
    `documented`, the scan findings of a whitelisted host as `listed`; none is in the open figures. Findings of a STIG the ATO took out of its metrics are
    counted nowhere.

    `lifecycle` says which systems: the ones that are in the inventory (what every figure of the ATO is measured
    over), or the ones a deployment is still bringing in. Those are shown with what is on file for them, which counts
    in none of the ATO's figures until their deployment is approved.
    """
    pending = lifecycle == Asset.Lifecycle.ONBOARDING
    of_these = {"asset__lifecycle": lifecycle} if pending else {"counted": True}
    now = timezone.now()
    scan_cutoff = now - timedelta(days=cfg["currency"]["scan_max_age_days"])
    checklist_cutoff = now - timedelta(days=cfg["currency"]["checklist_max_age_days"])
    weights = cfg["severity_weights"]
    stig: dict[int, dict] = defaultdict(lambda: {1: 0, 2: 0, 3: 0, "nr": 0})
    accepted: dict[int, int] = defaultdict(int)
    listed: dict[int, int] = defaultdict(int)
    for asset_id, status, severity, is_accepted, n in (
        Finding.objects.filter(system=system, status__in=[Finding.Status.OPEN, Finding.Status.NOT_REVIEWED], **of_these)
        .values_list("asset_id", "status", "severity", "accepted").annotate(n=Count("id")).order_by()
    ):
        if is_accepted:
            accepted[asset_id] += n
        elif status == Finding.Status.OPEN:
            stig[asset_id][severity if severity in (1, 2, 3) else 2] += n
        else:
            stig[asset_id]["nr"] += n
    vulns: dict[int, dict] = defaultdict(lambda: {4: 0, 3: 0, 2: 0, 1: 0})
    for asset_id, severity, is_accepted, entry, n in (
        VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, **of_these)
        .values_list("asset_id", "severity", "accepted", "accepted_wl").annotate(n=Count("id")).order_by()
    ):
        if entry is not None:
            listed[asset_id] += n
        elif is_accepted:
            accepted[asset_id] += n
        elif severity in vulns[asset_id]:
            vulns[asset_id][severity] += n
    # (5.4) of `accepted`, what an ongoing POA&M item documents: closed for the counts and said apart, as "on POA&M"
    from risk.services import documented_q, whitelisted_assets

    documented: dict[int, int] = defaultdict(int)
    for found in (Finding.objects.filter(system=system, status__in=[Finding.Status.OPEN, Finding.Status.NOT_REVIEWED], **of_these),
                  VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted_wl__isnull=True, **of_these)):
        for asset_id, n in found.filter(documented_q(system)).values_list("asset_id").annotate(n=Count("id")).order_by():
            documented[asset_id] += n
    checklists = dict(Checklist.objects.filter(system=system, **of_these).values_list("asset_id").annotate(n=Count("id")).order_by())

    on_whitelist = whitelisted_assets(system)
    rows = []
    for asset in Asset.objects.filter(system=system, lifecycle=lifecycle):
        s, v = stig[asset.pk], vulns[asset.pk]
        risk = (weights["cat1"] * (s[1] + v[4] + v[3]) + weights["cat2"] * (s[2] + v[2]) + weights["cat3"] * (s[3] + v[1]))
        rows.append({
            "asset": asset, "stig": s, "vulns": v, "checklists": checklists.get(asset.pk, 0), "risk": risk,
            "cat1": s[1] + v[4] + v[3], "accepted": max(0, accepted.get(asset.pk, 0) - documented.get(asset.pk, 0)),
            "documented": documented.get(asset.pk, 0), "listed": listed.get(asset.pk, 0),
            "whitelisted": asset.pk in on_whitelist,
            "scan_stale": bool(asset.last_scan_at and asset.last_scan_at < scan_cutoff),
            "checklist_stale": bool(asset.last_checklist_at and asset.last_checklist_at < checklist_cutoff),
        })
    rows.sort(key=lambda r: (-r["risk"], r["asset"].hostname))
    return rows


@require_system
def assets(request):
    system = request.scope.system
    cfg = get_config()
    flag = request.GET.get("flag", "")
    pending_count = Asset.objects.filter(system=system, lifecycle=Asset.Lifecycle.ONBOARDING).count()
    rows = asset_rows(system, cfg, Asset.Lifecycle.ONBOARDING if flag == "pending" else Asset.Lifecycle.ACTIVE)
    total = len(rows) if flag != "pending" else Asset.operational.filter(system=system).count()
    held = {}
    if flag == "pending":
        from deployment.models import Member

        for member in Member.objects.filter(asset__system=system, asset__lifecycle=Asset.Lifecycle.ONBOARDING, deployment__cancelled_at__isnull=True).select_related("deployment"):
            held[member.asset_id] = member
        for row in rows:
            row["member"] = held.get(row["asset"].pk)
    kind = request.GET.get("kind", "")
    if kind in dict(Asset.Kind.choices):
        rows = [r for r in rows if r["asset"].kind == kind]
    if flag == "noscan":
        rows = [r for r in rows if not r["asset"].last_scan_at or r["scan_stale"]]
    elif flag == "nochecklist":
        rows = [r for r in rows if not r["asset"].last_checklist_at or r["checklist_stale"]]
    elif flag == "whitelisted":
        rows = [r for r in rows if r["whitelisted"]]
    elif flag == "cat1":
        rows = [r for r in rows if r["cat1"]]
    elif flag == "accepted":
        rows = [r for r in rows if r["accepted"]]
    query = request.GET.get("q", "").strip().lower()
    if query:
        rows = [r for r in rows if query in r["asset"].hostname.lower() or query in r["asset"].ip_address or query in r["asset"].os_name.lower()
                or query in r["asset"].os_label.lower() or query in r["asset"].serial_number.lower() or query in r["asset"].hardware_id.lower()]
    if request.GET.get("format") == "csv":
        return csv_response(
            f"{system.acronym}-assets-{stamp()}.csv",
            ["Host", "IP address", "Operating system", "As reported", "Type", "Open CAT I", "Open CAT II", "Open CAT III", "Not reviewed",
             "Critical", "High", "Medium", "Low", "Risk accepted", "Whitelisted", "Last scan", "Last checklist", "Checklists", "System type", "Operating system version",
             "Criticality", "Assigned owner", "Inventory", "On POA&M", "Serial number", "Hardware ID"],
            ([r["asset"].hostname, r["asset"].ip_address, r["asset"].os_label, r["asset"].os_name, r["asset"].get_kind_display(), r["stig"][1],
              r["stig"][2], r["stig"][3], r["stig"]["nr"], r["vulns"][4], r["vulns"][3], r["vulns"][2], r["vulns"][1], r["accepted"],
              "yes" if r["whitelisted"] else "", r["asset"].last_scan_at, r["asset"].last_checklist_at, r["checklists"], r["asset"].get_system_type_display(),
              r["asset"].os_version, r["asset"].get_criticality_display(), r["asset"].owner, r["asset"].get_lifecycle_display(), r["documented"],
              r["asset"].serial_number, r["asset"].hardware_id]
             for r in rows),
        )
    kinds = asset_kinds(system)
    return render(request, "core/assets.html", {
        "page": paginate(request, rows, 100), "total": total, "shown": len(rows), "kind": kind, "flag": flag, "q": request.GET.get("q", ""),
        "kinds": kinds, "cfg": cfg, "pending_count": pending_count,
    })


def asset_kinds(system) -> list[dict]:
    labels = dict(Asset.Kind.choices)
    rows = Asset.operational.filter(system=system).values_list("kind").annotate(n=Count("id")).order_by("-n")
    return [{"key": kind, "label": labels.get(kind, kind), "n": n} for kind, n in rows]


@require_system
def asset_detail(request, pk: int):
    asset = owned_or_404(request, Asset, pk=pk)
    system = request.scope.system
    checklists = list(asset.checklists.select_related("benchmark").order_by("benchmark__title"))
    open_findings = (
        Finding.objects.filter(asset=asset, status__in=[Finding.Status.OPEN, Finding.Status.NOT_REVIEWED])
        .select_related("rule", "rule__benchmark").order_by("accepted", "-status", "severity", "rule__vuln_num")[:200]  # Open ("O") before Not Reviewed ("NR")
    )
    open_vulns = (
        VulnFinding.objects.filter(asset=asset, state=VulnFinding.State.OPEN).select_related("plugin").order_by("accepted", "-severity", "first_seen")[:200]
    )
    scans = ScanHost.objects.filter(asset=asset).select_related("scan").order_by("-ended_at")[:10]
    from deployment.models import Member
    from readiness import hosts
    from risk.services import documented_q

    standing = next((view for view in hosts.views(system) if view.asset.pk == asset.pk), None) if not asset.is_onboarding else hosts.of(system, [asset.pk]).get(asset.pk)
    memberships = list(Member.objects.filter(asset=asset).select_related("deployment", "approval").order_by("-added_at"))
    return render(request, "core/asset.html", {
        "asset": asset, "checklists": checklists, "open_findings": open_findings, "open_vulns": open_vulns, "scans": scans, "protection": _protection(system, asset),
        "standing": standing, "memberships": memberships, "types": Asset.SystemType.choices, "criticalities": Asset.Criticality.choices,
        "artifact_count": asset.artifacts.count() + asset.evidence_subjects.exclude(artifact__asset=asset).values("artifact").distinct().count(),
        "counts": {
            "stig_open": Finding.objects.filter(asset=asset, status=Finding.Status.OPEN, accepted=False, **({} if asset.is_onboarding else {"counted": True})).count(),
            "vuln_open": VulnFinding.objects.filter(asset=asset, state=VulnFinding.State.OPEN, accepted=False).count(),
            # (5.4) risk accepted, and apart from it what an ongoing POA&M item documents (closed for the counts)
            "accepted": Finding.objects.filter(asset=asset, accepted=True).exclude(documented_q(asset.system)).count()
            + VulnFinding.objects.filter(asset=asset, accepted=True, accepted_wl__isnull=True).exclude(documented_q(asset.system)).count(),
            "documented": Finding.objects.filter(asset=asset).filter(documented_q(asset.system)).count()
            + VulnFinding.objects.filter(asset=asset, accepted_wl__isnull=True).filter(documented_q(asset.system)).count(),
            "whitelisted": VulnFinding.objects.filter(asset=asset, state=VulnFinding.State.OPEN, accepted_wl__isnull=False).count(),
        },
        "whitelisted": _whitelisted_how(system, asset),
    })


@require_POST
@require_role("analyst")
def asset_edit(request, pk: int):
    """What a person says of a system, kept on its inventory record: what kind of infrastructure it is, the release of
    its operating system, how much depends on it and who answers for it. (What it is called, its address and what runs
    on it come from the evidence, and are not typed over here.)"""
    asset = owned_or_404(request, Asset, pk=pk)
    values = {"system_type": request.POST.get("system_type", ""), "criticality": request.POST.get("criticality", ""),
              "owner": " ".join(request.POST.get("owner", "").split())[:150], "os_version": " ".join(request.POST.get("os_version", "").split())[:80]}
    if values["system_type"] not in dict(Asset.SystemType.choices) and values["system_type"]:
        values["system_type"] = asset.system_type
    if values["criticality"] not in dict(Asset.Criticality.choices) and values["criticality"]:
        values["criticality"] = asset.criticality
    changed = [name for name, value in values.items() if getattr(asset, name) != value]
    if changed:
        for name in changed:
            setattr(asset, name, values[name])
        if "system_type" in changed and asset.system_type and asset.kind in (Asset.Kind.UNKNOWN, Asset.Kind.OTHER):
            asset.kind = Asset.KIND_OF_TYPE.get(asset.system_type, asset.kind)
            changed.append("kind")
        asset.save(update_fields=changed)
        DataVersion.bump()
        audit(request, "asset.edited", f"{asset.system.acronym}: {asset.hostname}"[:255], changed=changed)
        messages.success(request, f"{asset.hostname}: {', '.join(name.replace('_', ' ') for name in changed if name != 'kind')} saved.")
    return redirect("asset_detail", pk=asset.pk)


def _protection(system, asset) -> dict | None:
    """How the machine is protected, as its last scan read it, and which of its logs Splunk receives."""
    from collect import security
    from collect.models import HostFacts
    from conmon import compare

    record = HostFacts.objects.filter(system=system, asset=asset).order_by("-collected_at").first()
    arriving = compare.log_answers(system, only=asset)
    logs = arriving["by_asset"].get(asset.pk)
    found = security.answers(record) if record is not None else []
    if not any(answer.key == "firewall" for answer in found):
        # no scan has read its firewall: where the program's host firewall is Trellix's, ePO still says whether it is on it
        from epo.firewall import Reader

        listed = Reader(asset.system_id).unscanned(asset)
        if listed is not None:
            found = [*found, listed]
    if not found and logs is None:
        return None
    return {"record": record, "answers": found, "logs": logs, "log_rows": arriving["rows"].get(asset.pk, []), "splunk": arriving["has_readings"]}


def _whitelisted_how(system, asset) -> str:
    """'host' or 'os' when a whitelist entry covers the asset, else ''."""
    from risk.models import Whitelist

    kinds = dict(Whitelist.objects.filter(system=system).filter(
        Q(kind=Whitelist.Kind.HOST, value=asset.hostname) | Q(kind=Whitelist.Kind.OS, value=asset.os_label)).values_list("kind", "pk"))
    return "host" if Whitelist.Kind.HOST in kinds else ("os" if Whitelist.Kind.OS in kinds else "")


# --------------------------------------------------------------------------- #
# Changes: undo and redo
# --------------------------------------------------------------------------- #
# Changes only an ISSM or an administrator may make (an ATO's authorization, revision and categorization; its control
# set): only they may undo or redo them either.
DECISIONS = {"ato.edit", "ato.control_set"}


def _may_take_back(user, action) -> tuple[bool, str]:
    if action.kind in DECISIONS and getattr(user, "role", "") not in ("issm", "admin"):
        return False, "Only an ISSM or an administrator undoes or redoes a change to an ATO's authorization or control set."
    return True, ""


@require_role("analyst")
def history(request):
    qs = Action.objects.select_related("system")
    system_id = request.GET.get("ato", "")
    if system_id.isdigit():
        qs = qs.filter(system_id=int(system_id))
    page = paginate(request, qs, 50)
    for action in page.object_list:
        allowed = _may_take_back(request.user, action)
        action.undoable, action.undo_reason = (allowed if not allowed[0] else undo.can_undo(action)) if action.snapshot else (False, "Its saved state has been cleared.")
        action.redoable = allowed[0] and undo.can_redo(action)[0] if action.state == Action.State.UNDONE else False
    return render(request, "core/history.html", {
        "page": page, "ato": system_id, "keep": retention.value("undo_keep"),
        "used_mb": round(sum(Action.objects.exclude(snapshot="").values_list("snapshot_bytes", flat=True)) / 1048576, 1),
        "jobs": Job.objects.filter(kind__in=[Job.Kind.UNDO, Job.Kind.REDO]).order_by("-id")[:5],
    })


def _history_job(request, kind: str):
    action_id = request.POST.get("action")
    if action_id:
        action = get_object_or_404(Action, pk=action_id)
    else:
        action = undo.last_undoable() if kind == Job.Kind.UNDO else undo.last_redoable()
    target = safe_next(request, "/history/")
    if action is None:
        messages.info(request, "Nothing to undo." if kind == Job.Kind.UNDO else "Nothing to redo.")
        return redirect(target)
    ok, why = _may_take_back(request.user, action)
    if ok:
        ok, why = undo.can_undo(action) if kind == Job.Kind.UNDO else undo.can_redo(action)
    if not ok:
        messages.error(request, f"Cannot {kind}: {why}")
        return redirect(target)
    job = runner.wait(runner.submit_history(action, kind, request.user.get_username()), 12)
    if job.status == Job.Status.DONE:
        messages.success(request, job.message + ("  ·  Redo is on the Changes page." if kind == Job.Kind.UNDO else ""))
    elif job.status == Job.Status.FAILED:
        messages.error(request, f"Could not {kind}: {job.message}")
    else:
        messages.info(request, f"{job.label} is running; this page shows the result when it has finished.")
        return redirect("history")
    return redirect(target)


@require_POST
@require_role("analyst")
def undo_action(request):
    return _history_job(request, Job.Kind.UNDO)


@require_POST
@require_role("analyst")
def redo_action(request):
    return _history_job(request, Job.Kind.REDO)


# --------------------------------------------------------------------------- #
# Audit log
# --------------------------------------------------------------------------- #
@require_role("admin")
def audit_log(request):
    qs = AuditEvent.objects.all()
    action = request.GET.get("action", "")
    if action:
        qs = qs.filter(action__startswith=action)
    query = request.GET.get("q", "").strip()
    if query:
        qs = qs.filter(Q(username__icontains=query) | Q(target__icontains=query) | Q(ip__icontains=query) | Q(action__icontains=query))
    try:
        days = int(request.GET.get("days", "0"))
    except ValueError:
        days = 0
    if days > 0:
        qs = qs.filter(ts__gte=timezone.now() - timedelta(days=days))
    if request.GET.get("format") == "csv":
        audit(request, "export.audit_log", "audit log")
        return csv_response(
            f"audit-log-{stamp()}.csv",
            ["Time", "User", "IP", "Action", "Target", "Detail"],
            ([e.ts, e.username, e.ip, e.action, e.target, e.detail] for e in qs.iterator(chunk_size=2000)),
        )
    groups = sorted({a.split(".")[0] for a in AuditEvent.objects.values_list("action", flat=True).distinct()})
    return render(request, "core/audit.html", {"page": paginate(request, qs, 100), "action": action, "groups": groups, "q": query, "days": days,
                                               "total": AuditEvent.objects.count()})


@require_POST
@require_role("admin")
def audit_clear(request):
    """Empty the audit log: every event on file. That it was cleared, by whom and how much, is the first event of the log
    that follows."""
    removed = AuditEvent.objects.count()
    AuditEvent.objects.all().delete()
    audit(request, "audit.cleared", "audit log", events=removed)
    messages.success(request, f"The audit log was cleared: {removed:,} event{'s' if removed != 1 else ''} removed.")
    return redirect("audit_log")


# --------------------------------------------------------------------------- #
# Administration
# --------------------------------------------------------------------------- #
def _storage() -> dict:
    try:
        usage = shutil.disk_usage(settings.DATA_DIR)
        return {"total": usage.total, "used": usage.used, "free": usage.free, "pct": round(100.0 * usage.used / usage.total, 1)}
    except OSError:
        return {}


def runner_state() -> dict:
    lease = RunnerLease.objects.filter(pk=1).first()
    alive = runner.lease_is_live()
    return {
        "alive": alive,
        "owner": lease.owner if lease and alive else "",
        "queued": Job.objects.filter(status=Job.Status.QUEUED).count(),
        "running": Job.objects.filter(status=Job.Status.RUNNING).first(),
    }


def _cci_check() -> dict | None:
    """Whether the loaded CCI mapping still matches the bundled DISA list (controls/refdata.py), worked out once per data version."""
    from django.core.cache import cache

    from controls import refdata

    key = f"cci-check:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        try:
            found = refdata.verify_cci(limit=5)
        except Exception:
            return None
        cache.set(key, found, 3600)
    return found


def _scanning():
    from collect import options

    return options.current()


def _people() -> list:
    """Every account, with whether it is locked out just now."""
    locked = {t.key for t in LoginThrottle.objects.filter(locked_until__gt=timezone.now())}
    people = list(User.objects.order_by("source", "username"))
    for person in people:
        person.is_locked = person.username in locked
    return people


@require_role("admin")
def users(request):
    """User Management: every account, where it comes from, its role, and whether it can sign in."""
    people = _people()
    role = request.GET.get("role", "")
    role = role if role in User.Role.values else ""
    q = " ".join((request.GET.get("q") or "").split())[:80]
    shown = [p for p in people if (not role or p.role == role)
             and (not q or q.lower() in f"{p.username} {p.display_name} {p.email}".lower())]
    return render(request, "core/users.html", {
        "people": shown, "total": len(people), "role": role, "q": q, "roles": User.Role.choices, "ldap": ldap.get_config(),
        "counts": {"active": sum(1 for p in people if p.is_active), "locked": sum(1 for p in people if p.is_locked),
                   "disabled": sum(1 for p in people if not p.is_active), "admins": sum(1 for p in people if p.role == "admin" and p.is_active),
                   "local": sum(1 for p in people if p.source == User.Source.LOCAL)},
    })


@require_role("admin")
def roles(request):
    """Role Management: what each role may do, who holds it, and the role of a local account.

    The roles themselves are fixed: what each may do is enforced in the code of every page (core/permissions.py), so a
    role is not something to be redefined on a form. What an administrator manages here is who holds which."""
    from .permissions import role_matrix

    if request.method == "POST":
        target = get_object_or_404(User, pk=request.POST.get("user") or 0)
        wanted = request.POST.get("role", "")
        if wanted not in User.Role.values:
            messages.error(request, "Choose one of the roles.")
        elif target.source != User.Source.LOCAL:
            messages.error(request, f"{target.username} is a {target.get_source_display().lower()} account: its role is taken from there at every sign-in.")
        elif target.pk == request.user.pk and wanted != "admin":
            messages.error(request, "You cannot remove your own administrator access.")
        elif target.role == "admin" and wanted != "admin" and not User.objects.filter(role="admin", is_active=True).exclude(pk=target.pk).exists():
            messages.error(request, "This is the only active administrator: give somebody else the role first.")
        elif target.role != wanted:
            before = target.role
            target.role = wanted
            target.save()
            audit(request, "user.role_changed", target.username, before=before, role=wanted)
            messages.success(request, f"{target.username} is now {target.get_role_display()}.")
        return redirect("roles")
    people = _people()
    labels = dict(User.Role.choices)
    cfg = ldap.get_config()
    matrix = role_matrix()
    for row in matrix:
        row["label"] = labels[row["key"]]
        row["people"] = [p for p in people if p.role == row["key"]]
        row["active"] = sum(1 for p in row["people"] if p.is_active)
    return render(request, "core/roles.html", {"matrix": matrix, "choices": User.Role.choices, "ldap": cfg, "people": people})


def _inspection_switches() -> list[dict]:
    from readiness import options as checklist_options

    now = checklist_options.current()
    return [{"key": key, "label": checklist_options.LABEL[key], "about": checklist_options.ABOUT[key], "on": now[key]} for key in checklist_options.DEFAULTS]


@require_role("admin")
def settings_page(request):
    from deployment import gate as deployment_gate

    cfg = ldap.get_config()
    ldap_steps = request.session.pop("ldap_test_result", None)
    context = {
        "deployment_policy": deployment_gate.policy(),
        "accounts": {"total": User.objects.count(), "active": User.objects.filter(is_active=True).count()},
        "ldap": cfg,
        "ldap_problems": cfg.problems() if cfg.enabled else [],
        "ldap_steps": ldap_steps,
        "refdata": Setting.get("refdata", {}) or {},
        "banners": banners.current(), "markings": banners.MARKINGS, "marking_names": [name for name, _bg, _fg in banners.MARKINGS], "banner_colors": banners.COLORS.items(), "dod_notice": banners.DOD_NOTICE,
        "scanning": _scanning(),
        "runner": runner_state(),
        # (5.7) the two switches of the inspection checklist (readiness/options.py), each with its one line
        "inspection": _inspection_switches(),
        "cci_check": _cci_check(),
        "storage": _storage(),
        "db_vendor": connection.vendor,
        "data_version": DataVersion.current(),
        "stats": {
            "systems": System.objects.count(),
            "assets": Asset.objects.count(),
            "stig_findings": Finding.objects.count(),
            "vulns": VulnFinding.objects.count(),
            "capabilities": Capability.objects.count(),
            "custom_capabilities": Capability.objects.filter(builtin=False).count(),
            "applied": AppliedCapability.objects.count(),
            "jobs": Job.objects.count(),
            "audit": AuditEvent.objects.count(),
        },
        "policy": {
            "idle": settings.SESSION_IDLE_MINUTES,
            "absolute": settings.SESSION_ABSOLUTE_HOURS,
            "failures": settings.LOGIN_MAX_FAILURES,
            "lockout": settings.LOGIN_LOCKOUT_MINUTES,
            "min_length": settings.PASSWORD_MIN_LENGTH,
            "tls": settings.TLS_MODE,
            "max_upload": settings.MAX_UPLOAD_MB,
            "undo_keep": retention.value("undo_keep"),
            "undo_max": retention.value("undo_max_mb"),
            "time_zone": settings.TIME_ZONE,
        },
    }
    return render(request, "core/settings.html", context)


@require_POST
@require_role("admin")
def banner_settings(request):
    """Administration: the consent banner of the sign-in page and the classification marking of every page."""
    target = reverse("settings_page") + "#banners"
    action = request.POST.get("action", "save")
    if action == "reset":
        banners.reset()
        audit(request, "banners.reset", "banners")
        messages.success(request, "The banners are taken from the server's configuration file again.")
        return redirect(target)
    consent = banners.DOD_NOTICE if action == "dod" else request.POST.get("consent", "")
    marking = request.POST.get("classification", "")
    if marking == "~other":
        marking = request.POST.get("classification_other", "")
    values, errors = banners.clean(consent, marking, request.POST.get("color", ""))
    if errors:
        for line in errors:
            messages.error(request, line)
        return redirect("settings_page")        # the top of the page, where the messages are
    banners.save(values, request.user.get_username())
    audit(request, "banners.saved", "banners", classification=values["classification"], consent_chars=len(values["consent"]),
          dod_notice=values["consent"] == banners.DOD_NOTICE)
    messages.success(request, ("The standard DoD Notice and Consent Banner is now shown on the sign-in page. " if action == "dod" else "Banners saved. ")
                     + ("Every page is marked " + values["classification"] + "." if values["classification"] else "No classification marking is shown."))
    return redirect(target)


@require_role("admin")
def user_edit(request, pk: int | None = None):
    target = get_object_or_404(User, pk=pk) if pk else None
    form = LocalUserForm(request.POST or None, instance=target)
    if request.method == "POST" and form.is_valid():
        created = target is None
        if not created and target.pk == request.user.pk:
            if form.cleaned_data.get("role") != "admin" or not form.cleaned_data.get("is_active"):
                form.add_error(None, "You cannot remove your own administrator access or deactivate yourself.")
                return render(request, "core/user_form.html", {"form": form, "target": target})
        user = form.save()
        audit(request, "user.created" if created else "user.updated", user.username,
              role=user.role, active=user.is_active, password_set=bool(form.cleaned_data.get("password")))
        messages.success(request, f"User {user.username} {'created' if created else 'updated'}.")
        return redirect("users")
    return render(request, "core/user_form.html", {"form": form, "target": target})


@require_POST
@require_role("admin")
def user_unlock(request, pk: int):
    target = get_object_or_404(User, pk=pk)
    LoginThrottle.reset(target.username)
    audit(request, "user.unlocked", target.username)
    messages.success(request, f"{target.username} unlocked.")
    return redirect("users")


@require_POST
@require_role("admin")
def ldap_test(request):
    username = request.POST.get("username", "").strip()
    password = request.POST.get("password", "")
    steps = ldap.diagnose(ldap.get_config(), username, password)
    request.session["ldap_test_result"] = steps
    audit(request, "ldap.tested", username or "(connection only)", ok=all(s["ok"] is not False for s in steps))
    return redirect("settings_page")


# --------------------------------------------------------------------------- #
# Storage and retention
# --------------------------------------------------------------------------- #
@require_role("admin")
def settings_retention(request):
    """What is kept and for how long, one period per kind of record, and the button that applies it now."""
    policy = retention.get_policy()
    errors: dict[str, str] = {}
    previewing = False
    if request.method == "POST":
        action = request.POST.get("action", "save")
        if action == "clean":
            if Job.objects.filter(status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).exists():
                messages.error(request, "An import or undo is running. Clean up when it has finished.")
                return redirect("settings_retention")
            removed = retention.apply(username=request.user.get_username(), request=request)
            if removed:
                messages.success(request, "Cleaned up: " + ", ".join(f"{count:,} {_retention_label(key)}" for key, count in removed.items()) + ".")
            else:
                messages.info(request, "Nothing to clean up: everything on file is inside its period.")
            return redirect("settings_retention")
        candidate, errors = retention.clean(request.POST)
        if not errors and action == "save":
            changed = retention.save_policy(candidate)
            if changed:
                audit(request, "retention.saved", "retention policy", changed={key: candidate[key] for key in changed})
                messages.success(request, "Retention policy saved. It is applied once a day, and at once with Clean up now.")
            else:
                messages.info(request, "Nothing changed: the periods are as they were.")
            return redirect("settings_retention")
        if not errors:
            previewing = True
        policy = candidate
    lines = retention.report(policy)
    for line in lines:
        line["error"] = errors.get(line["kind"].key, "")
        if line["error"]:
            line["value"] = request.POST.get(line["kind"].key, line["value"])
    groups: dict[str, list] = {}
    for line in lines:
        groups.setdefault(line["kind"].group, []).append(line)
    saved = retention.get_policy()
    return render(request, "core/retention.html", {
        "groups": list(groups.items()), "storage": retention.storage(), "runs": retention.last_runs(), "last_run": retention.last_run(),
        "previewing": previewing, "errors": errors, "would_remove": sum(line["stale"] for line in lines),
        "tailored": sum(1 for key, shipped in retention.defaults().items() if saved[key] != shipped),
        "running": Job.objects.filter(status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).exists(), "db_vendor": connection.vendor,
    })


def _retention_label(key: str) -> str:
    """What a count in a clean-up report is a count of."""
    extra = {"uploads_never_started": "uploads that were never started", "sessions": "expired sessions", "temporary_files": "temporary files",
             "undo_keep": "saved states of the undo history"}
    if key in extra:
        return extra[key]
    kind = retention.KIND.get(key)
    return (f"{kind.group.lower()}: {kind.label.lower()}" if kind else key)


# --------------------------------------------------------------------------- #
# Health
# --------------------------------------------------------------------------- #
@login_not_required
def healthz(request):
    """Liveness / readiness probe. Deliberately reveals nothing but up-or-down (`manage.py health` has the detail)."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
    except Exception:
        return JsonResponse({"status": "unavailable"}, status=503)
    return JsonResponse({"status": "ok"})


# --------------------------------------------------------------------------- #
# Data packages (5.3)
# --------------------------------------------------------------------------- #
@require_system
def exports(request):
    """Export: one download for each role, made of the sheets the pages offer (core/exports.py)."""
    from django.http import Http404, HttpResponse

    from . import exports as packages

    system = request.scope.system
    key = request.GET.get("package", "")
    if key:
        if key not in packages.PACKAGES:
            raise Http404("There is no such package.")
        body, manifest = packages.build(request, key)
        audit(request, "export.package", system.acronym, package=key, files=sum(1 for entry in manifest["files"] if not entry.get("left_out")),
              left_out=sum(1 for entry in manifest["files"] if entry.get("left_out")))
        response = HttpResponse(body, content_type="application/zip")
        response["Content-Disposition"] = f'attachment; filename="{system.acronym}-{key}-package-{stamp()}.zip"'
        return response
    mine = packages.suggested(request.user)
    listed = [{"key": name, "label": spec["label"], "for": spec["for"], "mine": name == mine,
               "sheets": [{"file": sheet[0], "about": sheet[3]} for sheet in spec["sheets"]]} for name, spec in packages.PACKAGES.items()]
    listed.sort(key=lambda package: not package["mine"])          # the one for the person's role first
    return render(request, "core/exports.html", {"system": system, "packages": listed, "keys": packages.KEYS})
