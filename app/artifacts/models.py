"""The evidence repository: every file that was handed in as evidence, kept as it was handed in.

Until version 5 a file was read and thrown away: what it said went into the findings, and the file itself was gone (a
checklist's bytes apart, which the export needs). An artifact is the file kept: the original, unchanged, under the name
of its own SHA-256, with who handed it in and when, what it was found to be, what became of it when it was read, and
what a reviewer made of it. It belongs to an ATO, and may be of one system of it, of a deployment, or of the ATO as a
whole.

Keeping a file is not reading it, and reading it is not finding the system compliant. The three are kept apart:

    status         what became of the file: uploaded, queued, processing, parsed, partly parsed, failed, or needing a
                   person because nothing here can read it
    subjects       what it said of each system it speaks of (`Subject`): which checklist or which host of a scan came out
                   of it, with the figures as they stood. The findings themselves are where they always were
                   (stigs.Finding, vulns.VulnFinding): one record of a finding, whatever handed it in.
    review         what an authorised person made of it: validated, or rejected, with their words

A requirement is satisfied by an evaluation that names the artifact it rests on, or by a reviewer's validation of it
(deployment/evaluate.py). Nothing in this module marks anything compliant.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Artifact(models.Model):
    class Kind(models.TextChoices):
        # what the application reads (the same readers as Import: ingest/pipeline.py)
        CKL = "ckl", "STIG checklist (.ckl)"
        CKLB = "cklb", "STIG checklist (.cklb)"
        XCCDF = "xccdf", "SCAP / XCCDF results"
        INSPEC = "inspec", "CINC Auditor / InSpec results"
        NESSUS = "nessus", "Nessus / Tenable scan"
        NESSUS_CSV = "nessuscsv", "Scan results (CSV export)"
        NETWORK = "network", "Device configuration or output"
        # what a person reads: kept, shown, reviewed by hand
        ESXI = "esxi", "ESXi configuration or compliance report"
        WINDOWS = "windows", "Windows security configuration report"
        LINUX = "linux", "Linux security configuration report"
        DIAGRAM = "diagram", "Security architecture or network diagram"
        FIREWALL = "firewall", "Firewall rule review"
        ENCRYPTION = "encryption", "Encryption verification"
        APPROVAL = "approval", "Approval, waiver or change record"
        DOCUMENT = "document", "RMF documentation"
        OTHER = "other", "Other supporting evidence"

    # The kinds the application reads by itself. Every other kind is kept and waits for a person.
    PARSED = ("ckl", "cklb", "xccdf", "inspec", "nessus", "nessuscsv", "network")
    # What a person may say a file is when the application cannot tell (the kinds it reads are told by the file itself).
    DECLARED = ("esxi", "windows", "linux", "diagram", "firewall", "encryption", "approval", "document", "other")

    class Status(models.TextChoices):
        UPLOADED = "uploaded", "Uploaded"
        QUEUED = "queued", "Queued for processing"
        PROCESSING = "processing", "Processing"
        PARSED = "parsed", "Successfully parsed"
        PARTIAL = "partial", "Partially parsed"
        FAILED = "failed", "Processing failed"
        MANUAL = "manual", "Requires manual review"

    class Review(models.TextChoices):
        NONE = "", "Not reviewed"
        VALIDATED = "validated", "Validated"
        REJECTED = "rejected", "Rejected"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="artifacts")
    # The scope it was handed in for, beyond the ATO: a deployment, a system, both, or neither.
    deployment = models.ForeignKey("deployment.Deployment", null=True, blank=True, on_delete=models.SET_NULL, related_name="artifacts")
    asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.SET_NULL, related_name="artifacts")
    name = models.CharField(max_length=255)                       # the file's name as it was handed in (shown, never used as a path)
    kind = models.CharField(max_length=12, choices=Kind.choices, default=Kind.OTHER)
    detected = models.BooleanField(default=False)                 # the kind was told by the file's content, not by the person
    note = models.TextField(blank=True)                           # what the person handing it in says it is evidence of
    size = models.BigIntegerField(default=0)
    sha256 = models.CharField(max_length=64, db_index=True)
    stored_path = models.CharField(max_length=200, blank=True)    # under settings.EVIDENCE_DIR; '' once the file was withdrawn
    sealed = models.BooleanField(default=False)                   # encrypted where it lies (a configuration holds secrets of its own)
    uploaded_by = models.CharField(max_length=150, blank=True)
    uploaded_at = models.DateTimeField(default=timezone.now, db_index=True)

    status = models.CharField(max_length=12, choices=Status.choices, default=Status.UPLOADED, db_index=True)
    message = models.TextField(blank=True)                        # what became of it, in a sentence
    # {"extracted": {...figures...}, "not_read": [what the file held that was not taken from it], "errors": [...], "warnings": [...]}
    detail = models.JSONField(default=dict, blank=True)
    processed_at = models.DateTimeField(null=True, blank=True)
    # The import that read it (ingest.Job), the row of that import that stands for it, and the history entry the import
    # made (core.Action): an import that is undone takes what the file said back out of the findings, and the artifact
    # says so (`effective`).
    job = models.ForeignKey("ingest.Job", null=True, blank=True, on_delete=models.SET_NULL, related_name="artifacts")
    import_file = models.PositiveBigIntegerField(null=True, blank=True)
    action = models.ForeignKey("core.Action", null=True, blank=True, on_delete=models.SET_NULL, related_name="artifacts")
    # When the evidence itself was made, as it says (a checklist's evaluation, a scan's end, a device's clock); the day it
    # was handed in where it does not say. What "still fresh" is measured from.
    evidence_at = models.DateTimeField(null=True, blank=True)

    review = models.CharField(max_length=10, choices=Review.choices, blank=True, default="")
    reviewed_by = models.CharField(max_length=150, blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    review_note = models.TextField(blank=True)

    # Taken back: the row stays (that it was handed in and by whom is part of the record), the file is deleted.
    withdrawn_at = models.DateTimeField(null=True, blank=True)
    withdrawn_by = models.CharField(max_length=150, blank=True)
    withdrawn_reason = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["-uploaded_at", "-id"]
        indexes = [models.Index(fields=["system", "status"]), models.Index(fields=["deployment", "status"])]

    def __str__(self) -> str:
        return self.name

    # ---- what it is ---------------------------------------------------------------------------------------------
    @property
    def is_parsed_kind(self) -> bool:
        return self.kind in self.PARSED

    @property
    def withdrawn(self) -> bool:
        return self.withdrawn_at is not None

    @property
    def speaks_of(self) -> list:
        """The systems that what was read out of it is about, each once, by name (a list that shows it prefetches
        `subjects__asset`). A scan of five systems is one file that speaks of five."""
        seen: dict = {}
        for subject in self.subjects.all():
            if subject.asset_id not in seen:
                seen[subject.asset_id] = subject.asset
        return sorted(seen.values(), key=lambda asset: asset.hostname)

    @property
    def in_flight(self) -> bool:
        return self.status in (self.Status.UPLOADED, self.Status.QUEUED, self.Status.PROCESSING)

    @property
    def undone(self) -> bool:
        """The import that read it was undone since (History): what it said is no longer in the findings."""
        return bool(self.action_id and self.action is not None and self.action.state == "undone")

    @property
    def effective(self) -> bool:
        """Does it stand as evidence that was read: parsed (wholly or in part), not withdrawn, its import not undone."""
        return self.status in (self.Status.PARSED, self.Status.PARTIAL) and not self.withdrawn and not self.undone

    @property
    def usable(self) -> bool:
        """Does it stand as evidence at all: read by the application, or validated by a reviewer."""
        if self.withdrawn or self.review == self.Review.REJECTED:
            return False
        return self.effective or self.review == self.Review.VALIDATED

    @property
    def tone(self) -> str:
        if self.withdrawn:
            return "muted"
        return {"parsed": "good", "partial": "warning", "failed": "critical", "manual": "accent", "queued": "muted", "processing": "muted", "uploaded": "muted"}[self.status]

    @property
    def status_label(self) -> str:
        if self.withdrawn:
            return "Withdrawn"
        if self.undone:
            return "Parsed; its import was undone"
        return self.get_status_display()

    @property
    def age_days(self) -> int | None:
        when = self.evidence_at or self.uploaded_at
        return max(0, (timezone.now() - when).days) if when else None

    @property
    def needs_review(self) -> bool:
        """Is it waiting for a person: it cannot be read here, or was read only in part, and nobody has looked at it yet."""
        return not self.withdrawn and self.review == self.Review.NONE and self.status in (self.Status.MANUAL, self.Status.PARTIAL, self.Status.FAILED)


class Subject(models.Model):
    """What one artifact said of one system: the link from the file to what was read out of it.

    A checklist file gives a row for each STIG it holds of the system; a scan a row for each host of it that is a system
    of the ATO; a device's output one row. The row points at the record the importer made (the checklist, the host of the
    scan, the network evidence) and keeps the figures as they stood when the file was read, because that record is
    replaced when a newer file arrives: the pointer then reads "superseded", and the figures still say what this file
    said.
    """

    class What(models.TextChoices):
        CHECKLIST = "checklist", "STIG checklist"
        SCAN = "scan", "Vulnerability scan"
        CONFIG = "config", "Device configuration"
        DOCUMENT = "document", "Document"

    artifact = models.ForeignKey(Artifact, on_delete=models.CASCADE, related_name="subjects")
    asset = models.ForeignKey("core.Asset", on_delete=models.CASCADE, related_name="evidence_subjects")
    what = models.CharField(max_length=10, choices=What.choices)
    label = models.CharField(max_length=300, blank=True)          # the STIG and its release, the scan's name, the device's platform
    checklist = models.ForeignKey("stigs.Checklist", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    scan_host = models.ForeignKey("vulns.ScanHost", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    network_evidence = models.ForeignKey("validation.Evidence", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    # checklist: {benchmark, version, total, open: {1,2,3}, not_reviewed: {1,2,3}, not_a_finding, not_applicable, compliance, evaluated}
    # scan:      {scan, critical, high, medium, low, credentialed, ended, plugin_feed}
    # config:    {platform, model, version, interfaces, rules: {passed, failed}}
    summary = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["asset__hostname", "id"]
        indexes = [models.Index(fields=["asset", "what"])]

    def __str__(self) -> str:
        return f"{self.artifact_id}: {self.asset_id} {self.what}"

    @property
    def current(self) -> bool:
        """Is what this file said still what is on file for the system (or has a newer file replaced it)?"""
        if self.what == self.What.CHECKLIST:
            return self.checklist_id is not None
        if self.what == self.What.SCAN:
            return self.scan_host_id is not None and bool(self.scan_host.is_latest)
        if self.what == self.What.CONFIG:
            return self.network_evidence_id is not None and not self.network_evidence.superseded
        return True
