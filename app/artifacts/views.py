"""The evidence repository: its pages.

Documentation and evidence (ISSO Operations) is the repository of one ATO: every artifact uploaded for it, for one of
its systems or for one of its deployments, with what became of each. An artifact has a page of its own that says what
it is, what was read out of it and what was not, which systems it speaks of, which requirements rest on it, and what a
reviewer made of it; and from which the original can be taken back out, by somebody who may, with a line in the audit
trail each time.
"""
from __future__ import annotations

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.audit import audit
from core.models import Asset
from core.permissions import can, has_role, require_ability
from core.scope import owned_or_404, require_system
from core.util import csv_response, paginate, safe_next, stamp

from . import services, store
from .models import Artifact


def _abilities(user) -> dict:
    return {"can_evidence": can(user, "deploy_evidence"), "can_review": can(user, "deploy_review"), "can_decide": can(user, "deploy_decide"),
            "can_download": has_role(user, "analyst") or can(user, "deploy_review")}


@require_system
def repository(request):
    """Every artifact of the ATO, newest first: what it is, whose it is, what became of it, what a reviewer made of it."""
    system = request.scope.system
    found = Artifact.objects.filter(system=system).select_related("asset", "deployment", "action").prefetch_related("subjects__asset")
    status, kind, scope, q = request.GET.get("status", ""), request.GET.get("kind", ""), request.GET.get("scope", ""), (request.GET.get("q") or "").strip()
    if status in Artifact.Status.values:
        found = found.filter(status=status, withdrawn_at__isnull=True)
    elif status == "review":
        found = found.filter(review="", withdrawn_at__isnull=True, status__in=[Artifact.Status.MANUAL, Artifact.Status.PARTIAL, Artifact.Status.FAILED])
    elif status == "withdrawn":
        found = found.filter(withdrawn_at__isnull=False)
    if kind in Artifact.Kind.values:
        found = found.filter(kind=kind)
    if scope == "ato":
        found = found.filter(deployment__isnull=True, asset__isnull=True)
    elif scope == "system":
        found = found.filter(asset__isnull=False)
    elif scope == "deployment":
        found = found.filter(deployment__isnull=False)
    host = request.GET.get("asset", "")
    if host.isdigit():
        found = found.filter(Q(asset_id=int(host)) | Q(subjects__asset_id=int(host))).distinct()
    if q:
        found = found.filter(Q(name__icontains=q) | Q(note__icontains=q) | Q(sha256__istartswith=q.lower()) | Q(asset__hostname__icontains=q) | Q(uploaded_by__icontains=q))
    found = found.order_by("-uploaded_at", "-id")
    if request.GET.get("format") == "csv":
        audit(request, "export.evidence", system.acronym)
        return csv_response(f"{system.acronym}_evidence_{stamp()}.csv",
                            ["File", "Kind", "System", "Deployment", "Processing", "What became of it", "Review", "Reviewed by", "SHA-256", "Bytes", "Uploaded by", "Uploaded",
                             "Evidence dated", "Withdrawn"],
                            ([row.name, row.get_kind_display(), row.asset.hostname if row.asset_id else "", row.deployment.name if row.deployment_id else "", row.status_label,
                              row.message, row.get_review_display(), row.reviewed_by, row.sha256, row.size, row.uploaded_by, row.uploaded_at, row.evidence_at,
                              row.withdrawn_at] for row in found.iterator(chunk_size=500)))
    everything = Artifact.objects.filter(system=system)
    counts = dict(everything.filter(withdrawn_at__isnull=True).values_list("status").annotate(n=Count("id")))
    files, size = None, None
    return render(request, "artifacts/repository.html", {
        "system": system, "page": paginate(request, found, 50), "status": status, "kind": kind, "within": scope, "q": q, "host": host, "counts": counts,
        "total": everything.count(), "awaiting": everything.filter(review="", withdrawn_at__isnull=True, status__in=[Artifact.Status.MANUAL, Artifact.Status.PARTIAL, Artifact.Status.FAILED]).count(),
        "in_flight": sum(counts.get(key, 0) for key in ("uploaded", "queued", "processing")), "kinds": Artifact.Kind.choices, "statuses": Artifact.Status.choices,
        "declared": [(value, label) for value, label in Artifact.Kind.choices if value in Artifact.DECLARED] + [("network", "Device configuration (not recognised by itself)")],
        "assets": Asset.objects.filter(system=system).order_by("hostname").only("pk", "hostname", "lifecycle")[:2000], "max_mb": store.max_bytes() // (1024 * 1024),
        "max_files": services.MAX_FILES, "files": files, "size": size, **_abilities(request.user),
    })


@require_POST
@require_system
@require_ability("deploy_evidence")
def upload(request):
    """Hand files in for the ATO, or for one of its systems (not for a deployment: that is done from the deployment, where
    what is read is held to the deployment's systems)."""
    system = request.scope.system
    asset = Asset.objects.filter(pk=request.POST.get("asset") or 0, system=system).first()
    try:
        done = services.hand_in(request, request.FILES.getlist("files"), system=system, asset=asset, declared=request.POST.get("kind", ""), note=request.POST.get("note", ""),
                                assume_host=request.POST.get("assume") == "1" and asset is not None, wait=4)
    except services.Problem as exc:
        messages.error(request, str(exc))
        return redirect("evidence")
    for name, why in done["refused"][:8]:
        messages.error(request, f"{name}: not kept. {why}")
    for artifact in done["kept"][:8]:
        artifact.refresh_from_db()
        text = f"{artifact.name}: {artifact.status_label.lower()}." + (f" {artifact.message}" if artifact.message and not artifact.in_flight else "")
        (messages.error if artifact.status == Artifact.Status.FAILED else messages.warning if artifact.status in (Artifact.Status.PARTIAL, Artifact.Status.MANUAL)
         else messages.info if artifact.in_flight else messages.success)(request, text[:600])
    if len(done["kept"]) > 8:
        messages.info(request, f"And {len(done['kept']) - 8} more kept.")
    if any(artifact.in_flight for artifact in done["kept"]):
        messages.info(request, "The files are being read in the background: this page shows what became of each when it is done.")
    return redirect("evidence")


@require_system
def detail(request, pk: int):
    from deployment.models import ConfigResult, RequirementEvidence

    artifact = owned_or_404(request, Artifact.objects.select_related("system", "asset", "deployment", "job", "action"), pk=pk)
    subjects = list(artifact.subjects.select_related("asset", "checklist", "checklist__benchmark", "scan_host", "scan_host__scan", "network_evidence"))
    links = RequirementEvidence.objects.filter(artifact=artifact).select_related("requirement", "requirement__deployment", "requirement__member__asset")
    rules: dict = {}
    for row in ConfigResult.objects.filter(artifact=artifact).select_related("requirement", "requirement__member__asset").order_by("requirement_id", "id"):
        rules.setdefault(row.requirement, []).append(row)
    same = Artifact.objects.filter(system=artifact.system, sha256=artifact.sha256).exclude(pk=artifact.pk)
    extracted = (artifact.detail or {}).get("extracted") or {}
    return render(request, "artifacts/detail.html", {
        "artifact": artifact, "system": artifact.system, "subjects": subjects, "links": links, "rules": list(rules.items()), "same": same,
        "extracted": [(key.replace("_", " ").capitalize(), value) for key, value in extracted.items() if key != "stigs" and value not in ("", None, [], {})],
        "stigs": extracted.get("stigs") or [], "not_read": (artifact.detail or {}).get("not_read") or [], "errors": (artifact.detail or {}).get("errors") or [],
        "warnings": (artifact.detail or {}).get("warnings") or [], "on_disk": store.path_of(artifact) is not None, **_abilities(request.user),
        "may_withdraw": can(request.user, "deploy_decide") or (artifact.uploaded_by == request.user.get_username() and can(request.user, "deploy_manage")),
    })


@require_system
def download(request, pk: int):
    """The original, as it was uploaded. Sent as a file to save, never as a page to show; every time is in the audit trail."""
    artifact = owned_or_404(request, Artifact.objects.select_related("system"), pk=pk)
    if not (has_role(request.user, "analyst") or can(request.user, "deploy_review")):
        raise PermissionDenied("Your role does not take evidence out of the repository.")
    if artifact.sealed and not (has_role(request.user, "analyst") or can(request.user, "deploy_decide") or can(request.user, "deploy_review")):
        raise PermissionDenied("A sealed artifact is taken out by somebody who works or reviews the evidence.")
    try:
        data = store.read(artifact)
    except FileNotFoundError as exc:
        raise Http404("The file is no longer in the repository.") from exc
    except Exception as exc:  # noqa: BLE001 - a file that cannot be unsealed here is said to be
        messages.error(request, f"The file could not be read back ({exc}).")
        return redirect("artifact", pk=artifact.pk)
    audit(request, "evidence.downloaded", f"{artifact.system.acronym}: {artifact.name}"[:255], artifact=artifact.pk, sha256=artifact.sha256, sealed=artifact.sealed)
    response = HttpResponse(data, content_type="application/octet-stream")
    safe = "".join(ch if ch.isalnum() or ch in "._- ()" else "_" for ch in artifact.name)[:150] or "artifact"
    response["Content-Disposition"] = f'attachment; filename="{safe}"'
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return response


@require_POST
@require_system
def review(request, pk: int):
    artifact = owned_or_404(request, Artifact.objects.select_related("system", "asset"), pk=pk)
    try:
        services.review(request, artifact, request.POST.get("verdict", ""), request.POST.get("note", ""))
    except services.Problem as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"{artifact.name}: your review is recorded.")
    return redirect(safe_next(request, reverse("artifact", args=[artifact.pk])))


@require_POST
@require_system
def withdraw(request, pk: int):
    artifact = owned_or_404(request, Artifact.objects.select_related("system", "asset"), pk=pk)
    try:
        services.withdraw(request, artifact, request.POST.get("reason", ""))
    except services.Problem as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"{artifact.name} taken back: the file is deleted, and the record that it was uploaded stays.")
    return redirect("artifact", pk=artifact.pk)


@require_POST
@require_system
@require_ability("deploy_evidence")
def retry(request, pk: int):
    """Have a file that failed, or was never read, read again (after whatever stood in the way was put right)."""
    artifact = owned_or_404(request, Artifact.objects.select_related("system", "asset", "deployment"), pk=pk)
    if artifact.withdrawn or artifact.in_flight or artifact.status in (Artifact.Status.PARSED,):
        messages.info(request, "There is nothing to read again.")
        return redirect("artifact", pk=artifact.pk)
    if not (artifact.is_parsed_kind and artifact.detected):
        messages.info(request, "Nothing here reads this kind of file: it waits for a reviewer.")
        return redirect("artifact", pk=artifact.pk)
    artifact.status, artifact.message = Artifact.Status.UPLOADED, ""
    artifact.save(update_fields=["status", "message"])
    services.submit([artifact], by=request.user.get_username(), assume_host=request.POST.get("assume") == "1", wait=4)
    artifact.refresh_from_db()
    audit(request, "evidence.read_again", f"{artifact.system.acronym}: {artifact.name}"[:255], artifact=artifact.pk)
    messages.info(request, f"{artifact.name}: {artifact.status_label.lower()}." + (f" {artifact.message}" if artifact.message and not artifact.in_flight else ""))
    return redirect("artifact", pk=artifact.pk)


@require_system
def status(request):
    """Where the artifacts named stand, for a page that shows files being read: asked while one of them still is."""
    ids = [int(value) for value in request.GET.get("ids", "").split(",") if value.isdigit()][:200]
    rows = Artifact.objects.filter(system=request.scope.system, pk__in=ids).select_related("action")
    return JsonResponse({"artifacts": [{"id": row.pk, "status": row.status, "label": row.status_label, "tone": row.tone, "message": row.message[:300], "busy": row.in_flight}
                                       for row in rows]})
