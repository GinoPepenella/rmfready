"""Handing evidence in, having it read, and what became of it.

A file that is uploaded goes four steps, and says at each where it is (`Artifact.status`):

    accept     the file is looked at (artifacts/store.py `inspect`), kept as it is under the name of its own SHA-256, and
               gets its row: Uploaded.
    submit     the files the application can read are queued as one import of the ATO (ingest.Job), the same queue and
               the same readers as Import, worked by the background worker: Queued, then Processing. The page that
               sent them is answered at once. A file nothing here reads goes straight to "requires manual review".
    read       the import reads each file (`ingest/pipeline.py`). The findings go where findings live: one record of a
               finding, whatever uploaded it, and a scan that is read again closes and reopens what it should and
               duplicates nothing.
    settle     `after_job` writes down what became of each file: parsed, parsed in part (and what of it was not read),
               or failed (and why), and what it said of each system it speaks of (`Subject`).

The import of a deployment's evidence writes to that deployment's systems and to no other: a checklist or a
configuration of a machine that is not one of them is refused, by name, and a scan is read for its hosts that are
(`options["assets"]`).

Nothing here says a system is compliant. That is worked out afterwards, from the records this leaves, by
deployment/evaluate.py.
"""
from __future__ import annotations

import logging

from django.db import transaction
from django.utils import timezone

from core.audit import audit
from core.models import DataVersion

from . import store
from .models import Artifact, Subject

log = logging.getLogger("rmfready.artifacts")
MAX_FILES = 200
SNIFF_BYTES = 64 * 1024
# What the application says of a file it keeps and does not read.
MANUAL = {
    "": "Kept. Nothing here reads this kind of file: a reviewer looks at it and records what it shows.",
    "network": "Kept, sealed. The file was uploaded as a device's configuration, and it is not in a form the readers know (Cisco IOS, IOS XE, NX-OS and ASA, "
               "Juniper Junos, Palo Alto PAN-OS, Fortinet FortiOS, Check Point Gaia): a reviewer reads it and records what it shows.",
}


class Problem(ValueError):
    """Something that is not done, with the reason in words."""


def accept(upload, *, system, by: str, deployment=None, asset=None, declared: str = "", note: str = "") -> Artifact:
    """Look at one file and keep it. Raises store.Refused for what is not evidence."""
    name = store.display_name(getattr(upload, "name", "") or "upload")
    head = upload.read(SNIFF_BYTES)
    upload.seek(0)
    looked = store.inspect(head, name, getattr(upload, "size", len(head)))
    kind = looked.kind or (declared if declared in Artifact.DECLARED or declared == "network" else "other")
    # a configuration holds secrets of its own; so may a firewall's rule export
    relative, size, digest, sealed = store.put(upload, seal=kind in ("network", "firewall"))
    return Artifact.objects.create(system=system, deployment=deployment, asset=asset, name=name, kind=kind, detected=looked.detected, note=(note or "").strip(), size=size,
                                   sha256=digest, stored_path=relative, sealed=sealed, uploaded_by=by[:150])


def hand_in(request, uploads, *, system, deployment=None, asset=None, declared: str = "", note: str = "", assume_host: bool = False, wait: float = 0.0) -> dict:
    """Take the files of one form post: keep each, queue what can be read. Returns {"kept": [Artifact], "refused": [(name, why)], "job": Job | None}."""
    uploads = [upload for upload in uploads if upload]
    if not uploads:
        raise Problem("Choose at least one file.")
    if len(uploads) > MAX_FILES:
        raise Problem(f"That is {len(uploads)} files: upload at most {MAX_FILES} at a time.")
    by = request.user.get_username()
    kept, refused = [], []
    for upload in uploads:
        try:
            kept.append(accept(upload, system=system, by=by, deployment=deployment, asset=asset, declared=declared, note=note))
        except store.Refused as exc:
            refused.append((store.display_name(getattr(upload, "name", "")), str(exc)))
        except Exception as exc:  # noqa: BLE001 - one file that cannot be kept does not lose the others
            log.exception("could not keep %s", getattr(upload, "name", "?"))
            refused.append((store.display_name(getattr(upload, "name", "")), f"could not be kept ({exc.__class__.__name__})"))
    for artifact in kept:
        audit(request, "evidence.uploaded", f"{system.acronym}: {artifact.name}"[:255], artifact=artifact.pk, kind=artifact.kind, sha256=artifact.sha256, size=artifact.size,
              deployment=deployment.pk if deployment is not None else None, system_record=asset.hostname if asset is not None else "", sealed=artifact.sealed)
    for name, why in refused:
        audit(request, "evidence.refused", f"{system.acronym}: {name}"[:255], reason=why[:300])
    job = submit(kept, by=by, assume_host=assume_host, wait=wait) if kept else None
    if kept:
        DataVersion.bump()
    return {"kept": kept, "refused": refused, "job": job}


def submit(artifacts: list[Artifact], *, by: str = "", assume_host: bool = False, wait: float = 0.0):
    """Queue the artifacts the application can read as one import; say of the others that they wait for a person.
    Returns the job, or None when none of them is read by the application."""
    from django.conf import settings

    from ingest import pipeline
    from ingest.models import ImportFile, Job
    from ingest.views import start_job

    readable = [artifact for artifact in artifacts if artifact.is_parsed_kind and artifact.detected and artifact.stored_path]
    for artifact in artifacts:
        if artifact not in readable:
            artifact.status, artifact.message, artifact.processed_at = Artifact.Status.MANUAL, MANUAL.get(artifact.kind if artifact.kind == "network" else "", MANUAL[""]), timezone.now()
            artifact.save(update_fields=["status", "message", "processed_at"])
    if not readable:
        return None
    first = readable[0]
    system, deployment = first.system, first.deployment
    options: dict = {"evidence": True}
    if deployment is not None:
        # the import of a deployment's evidence writes to that deployment's systems and to no other
        members = list(deployment.members.select_related("asset"))
        options["deployment"] = deployment.pk
        options["assets"] = [member.asset_id for member in members]
        named = sorted({value for member in members for value in (member.asset.hostname, member.asset.fqdn, member.asset.ip_address) if value})
        options["hosts"] = "\n".join(named)
    if first.asset_id is not None:
        options["assets"] = [first.asset_id]
        options["hosts"] = "\n".join(value for value in (first.asset.hostname, first.asset.fqdn, first.asset.ip_address) if value)
        if assume_host:
            options["bind"] = first.asset_id       # the person says the file is of this system, whatever name it gives the host
    where = f"{deployment.name}: " if deployment is not None else ""
    label = f"Evidence for {system.acronym}: {where}" + (first.name if len(readable) == 1 else f"{len(readable)} files")
    with transaction.atomic():
        job = Job.objects.create(kind=Job.Kind.IMPORT, status=Job.Status.STAGING, system=system, label=label[:300], username=by[:150], options=options)
        for artifact in readable:
            row = ImportFile.objects.create(job=job, name=artifact.name[:255])
            relative = f"job-{job.pk}/{row.pk}__{pipeline.safe_name(artifact.name)}"
            try:
                store.copy_to(artifact, settings.UPLOAD_DIR / relative)
            except Exception as exc:  # noqa: BLE001 - the original cannot be read back: said of this file, the others go on
                row.delete()
                artifact.status, artifact.message, artifact.processed_at = Artifact.Status.FAILED, f"The file could not be read back from the repository ({exc.__class__.__name__}).", timezone.now()
                artifact.save(update_fields=["status", "message", "processed_at"])
                continue
            row.stored_path, row.size, row.sha256 = relative, artifact.size, artifact.sha256
            row.save(update_fields=["stored_path", "size", "sha256"])
            artifact.status, artifact.job, artifact.import_file, artifact.message = Artifact.Status.QUEUED, job, row.pk, ""
            artifact.save(update_fields=["status", "job", "import_file", "message"])
        if not job.files.exists():
            job.delete()
            return None
    return start_job(job, wait_seconds=wait)


def started(job) -> None:
    """The import that reads these artifacts has begun (ingest/runner.py)."""
    Artifact.objects.filter(job=job, status=Artifact.Status.QUEUED).update(status=Artifact.Status.PROCESSING)


# --------------------------------------------------------------------------- #
# What became of each file
# --------------------------------------------------------------------------- #
def _checklist_subjects(artifact: Artifact, system) -> tuple[list[Subject], dict, object]:
    """The checklists on file that came out of this very file: what it said of each system, as it stands now."""
    from stigs.models import Checklist

    out, totals, newest = [], {"checklists": 0, "open": 0, "cat1_open": 0, "not_reviewed": 0, "rules": 0}, None
    for row in Checklist.objects.filter(system=system, file_sha256=artifact.sha256).select_related("benchmark", "asset"):
        when = row.evidence_date
        newest = when if newest is None or (when and when > newest) else newest
        summary = {"benchmark": row.benchmark.short_title, "version": row.version_label, "total": row.total, "open": {"1": row.o1, "2": row.o2, "3": row.o3},
                   "not_reviewed": {"1": row.nr1, "2": row.nr2, "3": row.nr3}, "not_a_finding": row.nf_total, "not_applicable": row.na_total,
                   "compliance": row.compliance_pct, "evaluated": when.isoformat() if when else "", "tool": row.tool}
        out.append(Subject(artifact=artifact, asset=row.asset, what=Subject.What.CHECKLIST, label=f"{row.benchmark.short_title} {row.version_label}".strip()[:300], checklist=row,
                           summary=summary))
        totals["checklists"] += 1
        totals["rules"] += row.total
        totals["open"] += row.open_total
        totals["cat1_open"] += row.o1
        totals["not_reviewed"] += row.nr_total
    return out, totals, newest


def _scan_subjects(artifact: Artifact, scan_id: int, only: set | None) -> tuple[list[Subject], object]:
    from vulns.models import ScanHost

    out, newest = [], None
    for row in ScanHost.objects.filter(scan_id=scan_id).select_related("asset", "scan"):
        if only is not None and row.asset_id not in only:
            continue
        newest = row.ended_at if newest is None or (row.ended_at and row.ended_at > newest) else newest
        out.append(Subject(artifact=artifact, asset=row.asset, what=Subject.What.SCAN, label=(row.scan.name or row.scan.source_filename or "scan")[:300], scan_host=row,
                           summary={"scan": row.scan.name, "critical": row.critical, "high": row.high, "medium": row.medium, "low": row.low, "credentialed": row.credentialed,
                                    "ended": row.ended_at.isoformat() if row.ended_at else "", "plugin_feed": row.plugin_feed, "applied": row.applied, "note": row.note}))
    return out, newest


def settle_one(artifact: Artifact, row, job) -> None:
    """Write down what the import made of one file (`row` is its ingest.ImportFile)."""
    from ingest.models import ImportFile

    system = job.system
    summary = row.summary or {}
    kind = summary.get("type") or ""
    detail: dict = {"extracted": {}, "not_read": [], "errors": [], "warnings": list(summary.get("warnings") or [])[:20]}
    subjects: list[Subject] = []
    evidence_at = None
    options = job.options or {}
    only = set(options["assets"]) if options.get("assets") is not None else None
    status, message = Artifact.Status.PARSED, ""

    if row.status == ImportFile.Status.FAILED:
        status, message = Artifact.Status.FAILED, row.message or "The file could not be read."
        detail["errors"].append(message)
    elif kind == "checklist" or row.kind in ("ckl", "cklb", "xccdf", "inspec"):
        subjects, totals, evidence_at = _checklist_subjects(artifact, system)
        # (5.8) a checklist older than the one on file went into the timeline: the system's record is what it was
        stigs = [{**entry, "skipped": "older than the checklist on file, so it was added to the timeline"} if entry.get("history") else entry for entry in summary.get("stigs") or []]
        skipped = [entry for entry in stigs if entry.get("skipped")]
        detail["extracted"] = {**totals, "system": summary.get("asset", ""), "format": summary.get("format", ""), "tool": summary.get("tool", ""),
                               "stigs": [{"stig": entry.get("stig"), "version": entry.get("version"), "rules": entry.get("rules"), "open": entry.get("open"),
                                          "cat1_open": entry.get("cat1_open"), "not_reviewed": entry.get("not_reviewed"), "newly_open": entry.get("newly_open"),
                                          "newly_closed": entry.get("newly_closed"), "skipped": entry.get("skipped", "")} for entry in stigs][:40]}
        if summary.get("type") == "library" or (not stigs and not subjects):
            status = Artifact.Status.MANUAL
            message = ("The file is a STIG itself, not the results of one: it was added to the STIG library and says nothing of any system." if summary.get("type") == "library" or summary.get("benchmarks")
                       else "The file was read and holds no results of a system.")
        elif skipped and len(skipped) == len(stigs):
            reasons = "; ".join(dict.fromkeys(str(entry["skipped"]) for entry in skipped))
            if subjects:
                message = f"Read. It changed nothing: {reasons}. What is on file for the system is what this file says."
            else:
                status = Artifact.Status.PARTIAL
                message = f"Read, and not applied: {reasons}. What is on file for the system came from another file."
                detail["not_read"].append(f"Its results were not applied to the system's record: {reasons}.")
        else:
            parts = [f"{entry.get('stig')} {entry.get('version') or ''}".strip() + f": {entry.get('open', 0)} open ({entry.get('cat1_open', 0)} CAT I), {entry.get('not_reviewed', 0)} not reviewed"
                     for entry in stigs if not entry.get("skipped")]
            message = f"{summary.get('asset', 'The system')}: " + "; ".join(parts[:4]) + ("…" if len(parts) > 4 else "") + "."
            if skipped:
                status = Artifact.Status.PARTIAL
                detail["not_read"].append(f"{len(skipped)} of the {len(stigs)} STIGs in the file were not applied: "
                                          + "; ".join(f"{entry.get('stig')} ({entry['skipped']})" for entry in skipped[:6]) + ".")
        if summary.get("warnings") and status == Artifact.Status.PARSED and any("No host name" in text for text in summary["warnings"]):
            status = Artifact.Status.PARTIAL
            detail["not_read"].append("The file names no host: the system it is of was taken from the file's name.")
    elif kind == "nessus":
        if summary.get("skipped"):
            from vulns.models import Scan

            scan = Scan.objects.filter(system=system, file_sha256__in=_scan_digests(artifact, options)).order_by("-id").first()
            if scan is not None:
                subjects, evidence_at = _scan_subjects(artifact, scan.pk, only)
            message = f"Read. It changed nothing: {summary['skipped']}. What is on file is what this scan says."
        else:
            subjects, evidence_at = _scan_subjects(artifact, summary.get("scan_id") or 0, only)
            detail["extracted"] = {key: summary.get(key, 0) for key in ("hosts", "critical", "high", "medium", "low", "new_findings", "reopened", "still_open", "fixed", "new_assets")}
            detail["extracted"]["scan"] = summary.get("scan", "")
            message = (f"{summary.get('hosts', 0)} host{'s' if summary.get('hosts', 0) != 1 else ''}: {summary.get('critical', 0)} critical, {summary.get('high', 0)} high, "
                       f"{summary.get('medium', 0)} medium, {summary.get('low', 0)} low. {summary.get('new_findings', 0)} new, {summary.get('fixed', 0)} fixed since the scan before, "
                       f"{summary.get('reopened', 0)} reopened, {summary.get('still_open', 0)} still open.")
            if summary.get("hosts_left_out"):
                status = Artifact.Status.PARTIAL
                detail["not_read"].append(f"{summary['hosts_left_out']} host{'s' if summary['hosts_left_out'] != 1 else ''} of the scan {'is' if summary['hosts_left_out'] == 1 else 'are'} "
                                          "not among the systems this evidence was uploaded for, and were not read.")
            if summary.get("compliance_items_skipped"):
                status = Artifact.Status.PARTIAL
                detail["not_read"].append(f"{summary['compliance_items_skipped']:,} compliance (audit file) results in the scan are not read: a system's STIG results come "
                                          "from its checklist or its SCAP results.")
            if summary.get("info_items_skipped"):
                detail["extracted"]["informational_not_kept"] = summary["info_items_skipped"]
            stale = [subject for subject in subjects if not subject.summary.get("applied", True)]
            if stale:
                status = Artifact.Status.PARTIAL
                detail["not_read"].append(f"{len(stale)} host{'s' if len(stale) != 1 else ''} already had a newer scan on file: for {'it' if len(stale) == 1 else 'them'} this scan "
                                          "is kept as history and changed no finding.")
            if summary.get("format") == "csv":
                detail["warnings"].append("An export of results, not a scan file: its findings were added and refreshed, and none was closed for being absent from it.")
    elif kind == "network":
        from validation.models import Evidence

        evidence = Evidence.objects.filter(pk=summary.get("evidence") or 0).select_related("asset").first()
        counts = summary.get("counts") or {}
        detail["extracted"] = {"device": summary.get("device", ""), "platform": summary.get("platform", ""), **counts, "subnets": summary.get("subnets") or []}
        message = summary.get("message") or "Read."
        if evidence is not None:
            evidence_at = evidence.captured_at
            if evidence.asset_id is not None and (only is None or evidence.asset_id in only):
                device = (evidence.facts or {}).get("device") or {}
                subjects.append(Subject(artifact=artifact, asset=evidence.asset, what=Subject.What.CONFIG, label=(summary.get("platform") or "device output")[:300],
                                        network_evidence=evidence, summary={"platform": evidence.platform, "model": device.get("model", ""), "version": device.get("version", ""),
                                                                            "interfaces": counts.get("interfaces", 0), "captured": evidence.captured_at.isoformat()}))
            if evidence.kind != Evidence.Kind.DEVICE:
                detail["warnings"].append("A scan of a network, not a device's output: it says what answered, and is evidence of no one system.")
            if not evidence.captured_known:
                detail["warnings"].append("The output does not say when it was made: the day it was uploaded is taken.")
        if summary.get("status") == "same":
            message = f"Read. It changed nothing: {summary.get('message', 'already on file')}"
        elif summary.get("status") == "older":
            status = Artifact.Status.PARTIAL
            detail["not_read"].append("A newer reading of the same device is on file: this one is kept for the record.")
    elif row.status == ImportFile.Status.SKIPPED:
        status, message = Artifact.Status.MANUAL, row.message or "The file was not read."
    else:
        status = Artifact.Status.MANUAL
        message = "The file was read as something that is not evidence of a system (" + (kind or row.kind or "unrecognised") + "): a reviewer looks at it."

    with transaction.atomic():
        artifact.subjects.all().delete()
        Subject.objects.bulk_create(subjects)
        artifact.status, artifact.message, artifact.detail, artifact.processed_at = status, message[:2000], detail, timezone.now()
        artifact.action_id = job.action_id
        artifact.evidence_at = evidence_at or artifact.evidence_at
        artifact.save(update_fields=["status", "message", "detail", "processed_at", "action", "evidence_at"])


def _scan_digests(artifact: Artifact, options: dict) -> list[str]:
    """The names a scan of this file may be on file under: its own hash, and the hash of it read for named hosts only."""
    import hashlib

    wanted = (options.get("hosts") or "").strip()
    return [artifact.sha256] + ([hashlib.sha256(f"{artifact.sha256}|{wanted}".encode("utf-8")).hexdigest()] if wanted else [])


def after_job(job) -> int:
    """The import that read these artifacts has ended, whichever way: write down what became of each (ingest/runner.py
    calls this for every import, and it does nothing for one that read no artifact). Returns how many were settled."""
    from ingest.models import ImportFile, Job

    artifacts = list(Artifact.objects.filter(job=job, status__in=[Artifact.Status.QUEUED, Artifact.Status.PROCESSING]).select_related("system", "deployment"))
    if not artifacts:
        return 0
    rows = {row.pk: row for row in ImportFile.objects.filter(job=job)}
    for artifact in artifacts:
        row = rows.get(artifact.import_file)
        try:
            if row is None or job.status == Job.Status.FAILED and row.status == ImportFile.Status.QUEUED:
                artifact.status, artifact.message, artifact.processed_at = Artifact.Status.FAILED, job.message or "The import did not get to this file.", timezone.now()
                artifact.detail = {"extracted": {}, "not_read": [], "errors": [artifact.message], "warnings": []}
                artifact.save(update_fields=["status", "message", "processed_at", "detail"])
            else:
                settle_one(artifact, row, job)
        except Exception as exc:  # noqa: BLE001 - one artifact whose outcome cannot be written down does not leave the others in the queue
            log.exception("could not settle artifact %s of job %s", artifact.pk, job.pk)
            Artifact.objects.filter(pk=artifact.pk).update(status=Artifact.Status.FAILED, processed_at=timezone.now(),
                                                           message=f"The file was read, and what became of it could not be written down ({exc.__class__.__name__}): upload it again.")
        audit(None, "evidence.processed", f"{artifact.system.acronym}: {artifact.name}"[:255], username=job.username, artifact=artifact.pk, status=artifact.status, job=job.pk)
    # the deployments whose evidence this was are worked out again, and their history says what the files did
    try:
        from deployment import hooks

        hooks.after_evidence(job, artifacts)
    except Exception:  # noqa: BLE001
        log.exception("the deployments of job %s could not be worked out after its evidence was read", job.pk)
    DataVersion.bump()
    return len(artifacts)


# --------------------------------------------------------------------------- #
# A person's part: reviewing an artifact, taking one back
# --------------------------------------------------------------------------- #
@transaction.atomic
def review(request, artifact: Artifact, verdict: str, text: str) -> None:
    """Record what an authorised person made of an artifact: validated (it is what it says and shows what it is said to
    show) or rejected. It is how a file the application cannot read comes to stand as evidence."""
    from core.permissions import can

    if not can(request.user, "deploy_review"):
        raise Problem("Your role does not review evidence.")
    if artifact.withdrawn:
        raise Problem("The artifact was withdrawn.")
    if verdict not in (Artifact.Review.VALIDATED, Artifact.Review.REJECTED):
        raise Problem("A review validates the artifact or rejects it.")
    text = (text or "").strip()
    if len(text) < 10:
        raise Problem("Say what the artifact shows, or why it is rejected.")
    by = request.user.get_username()
    from deployment.gate import policy

    if policy()["two_person"] and artifact.uploaded_by == by and verdict == Artifact.Review.VALIDATED:
        raise Problem("You handed this artifact in: somebody else validates it (the organization's policy asks for a second person).")
    artifact.review, artifact.reviewed_by, artifact.reviewed_at, artifact.review_note = verdict, by, timezone.now(), text
    artifact.save(update_fields=["review", "reviewed_by", "reviewed_at", "review_note"])
    audit(request, "evidence.reviewed", f"{artifact.system.acronym}: {artifact.name}"[:255], artifact=artifact.pk, verdict=verdict)
    _tell_deployment(artifact, "evidence.reviewed", f"{artifact.name}: {verdict} by {by}.", by, verdict=verdict, note=text[:600])
    DataVersion.bump()


@transaction.atomic
def approvals_resting_on(artifact: Artifact) -> list:
    """The approvals of a deployment that were taken with this artifact among their evidence (deployment/gate.py keeps
    the list with each approval). The file of such an artifact is the record of a decision: it is not deleted."""
    if artifact.deployment_id is None:
        return []
    from deployment.models import Approval

    return [approval for approval in Approval.objects.filter(deployment_id=artifact.deployment_id, decision=Approval.Decision.APPROVED).select_related("deployment")
            if any(entry.get("artifact") == artifact.pk for entry in (approval.evidence or []))]


def withdraw(request, artifact: Artifact, reason: str) -> None:
    """Take an artifact back: the file is deleted, the row stays and says that it was uploaded, by whom, and why it was
    taken back. What was read out of it stays in the findings (a newer file, or Undo, changes those)."""
    from core.permissions import can

    by = request.user.get_username()
    if not (can(request.user, "deploy_decide") or (artifact.uploaded_by == by and can(request.user, "deploy_manage"))):
        raise Problem("Whoever handed the artifact in takes it back, or somebody who may decide.")
    if artifact.withdrawn:
        return
    reason = (reason or "").strip()
    if len(reason) < 5:
        raise Problem("Say why it is taken back.")
    if artifact.in_flight:
        raise Problem("The file is still being read: take it back when that has finished.")
    rested = approvals_resting_on(artifact)
    if rested:
        first = rested[0]
        raise Problem(f"An approval rests on this artifact ({first.deployment.name}, approved by {first.decided_by} on {first.decided_at:%d %b %Y}): "
                      "it is part of the record of that decision and is kept. Upload what replaces it; the newer file supersedes this one without removing it.")
    gone = store.remove(artifact)
    artifact.withdrawn_at, artifact.withdrawn_by, artifact.withdrawn_reason = timezone.now(), by, reason[:300]
    if gone:
        artifact.stored_path = ""
    artifact.save(update_fields=["withdrawn_at", "withdrawn_by", "withdrawn_reason", "stored_path"])
    audit(request, "evidence.withdrawn", f"{artifact.system.acronym}: {artifact.name}"[:255], artifact=artifact.pk, sha256=artifact.sha256, reason=reason[:300], file_deleted=gone)
    _tell_deployment(artifact, "evidence.withdrawn", f"{artifact.name} taken back by {by}: {reason[:300]}", by)
    DataVersion.bump()


def _tell_deployment(artifact: Artifact, kind: str, text: str, by: str, **detail) -> None:
    if artifact.deployment_id is None:
        return
    from deployment.models import Deployment, Event

    Event.objects.create(deployment_id=artifact.deployment_id, asset_id=artifact.asset_id, system_label=artifact.asset.hostname if artifact.asset_id else "", artifact=artifact,
                         by=by, kind=kind, text=text[:600], detail=detail)
    Deployment.objects.filter(pk=artifact.deployment_id).update(evaluated_version=0)
