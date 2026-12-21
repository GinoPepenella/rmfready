"""New System Certification (System Deployment until 5.7): bringing new infrastructure into a boundary, and holding it to what it has to meet first.

A deployment is a piece of work, not an inventory. The systems it brings in are the ATO's own asset records
(core.Asset), made or found when they are added to it, and each one is held on its own:

    Deployment     the piece of work: which ATO, which of the two ways in (systems into an ATO that exists, or a new ATO
                   joining a domain), and the decisions taken about it. It stores no status: where it stands is worked
                   out from its systems every time it is asked (deployment/gate.py).
    Member         one system of a deployment: the asset, and the checklist template version it is held to
    Requirement    one requirement of one system (or of the deployment as a whole), copied from the template version
                   when the system was added, with where it stands, how that was determined and what it rests on
    Disposition    a request to set a requirement Not Applicable, or to accept the risk of not meeting it: the
                   justification, who asked, who decided
    Approval       a decision on the deployment by somebody who may take it, with everything it rested on as it stood
    Event          the history: who did what, to which system and which requirement, and when. Only ever added to.

and what the requirements come from:

    Template             a reusable checklist for a kind of system (Windows Server 2022, RHEL 9, VMware ESXi, Cisco IOS)
    TemplateVersion      a version of it. A published version is never changed: a change is a new version, and a
                         system that was added under an older one stays on it until somebody moves it.
    TemplateRequirement  a requirement of a version

Nothing here is a second copy of what is kept elsewhere. A system's findings are its STIG findings and its scan
findings (stigs.Finding, vulns.VulnFinding); its evidence is in the evidence repository (artifacts.Artifact); what was
read off the machine is where host scans keep it. The requirements point at those and say what they add up to.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone

# --------------------------------------------------------------------------- #
# The words every part of the module uses
# --------------------------------------------------------------------------- #
CATEGORIES = [
    ("hardware", "Hardware and firmware"),
    ("encryption", "Encryption"),
    ("os", "Operating system security"),
    ("network", "Network security"),
    ("identity", "Identity and access management"),
    ("vulnerability", "Vulnerability management"),
    ("boundary", "Boundary and authorization"),
    ("issm", "ISSM review"),
    ("other", "Other"),
]
# Since 5.2 a checklist is short and reads in three parts (deployment/library.py): what a file handed in shows by
# itself, what whoever works the checklist answers, and what is the ISSM's to look at before authorizing.
EVIDENCE_METHODS = ("stig", "vuln_scan")                # ticked by handing the file in
FINDING_METHODS = ("stig_findings", "vuln_findings")    # settled by what the file shows open: fixed, or the ISSM's to accept
ISSM_CATEGORY = "issm"
ANSWERS = [("yes", "Yes"), ("no", "No"), ("na", "Not applicable")]
CATEGORY_LABEL = dict(CATEGORIES)
SEVERITIES = [("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")]
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# How a requirement is validated. Every method but "manual" is worked out from records on file (deployment/evaluate.py)
# and says which; "manual" is a reviewer's recorded assessment of evidence somebody handed in.
METHODS = [
    ("manual", "Answered by whoever works the checklist, or assessed by a reviewer"),
    ("stig", "A STIG checklist of the system is on file"),
    ("stig_findings", "No open STIG finding of the stated category is left without a disposition"),
    ("vuln_scan", "A vulnerability scan of the system is on file and current"),
    ("vuln_findings", "No critical or high vulnerability is left without a disposition"),
    ("config", "The device's configuration passes the rules given"),
    ("host_fact", "What was read off the machine itself (host scan, ePO, its own checklist)"),
    ("record", "The ATO's own record says so"),
]
METHOD_LABEL = dict(METHODS)
SCENARIOS = [("any", "Either kind of deployment"), ("existing", "Systems added to an existing ATO"), ("new_ato", "A new ATO joining a domain")]


class Template(models.Model):
    """A reusable checklist for one kind of system, or for the deployment as a whole."""

    class Level(models.TextChoices):
        SYSTEM = "system", "Each system"
        DEPLOYMENT = "deployment", "The deployment as a whole"

    key = models.SlugField(max_length=60, unique=True)
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True)
    level = models.CharField(max_length=10, choices=Level.choices, default=Level.SYSTEM)
    # Which systems it is for. `system_types` is a list of core.Asset.SystemType values (empty: any); `os_patterns` a
    # list of regular expressions tried against the system's operating system and release as one phrase, without regard
    # to case (empty: any operating system, which is what a template for a kind of device rather than a product is).
    system_types = models.JSONField(default=list, blank=True)
    os_patterns = models.JSONField(default=list, blank=True)
    # A template for the deployment as a whole says which of the two ways in it is for.
    scenario = models.CharField(max_length=10, choices=SCENARIOS, default="any")
    # Among the templates that fit a system, the one with the highest number is taken: a product before a family.
    priority = models.PositiveSmallIntegerField(default=50)
    builtin = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["level", "name"]

    def __str__(self) -> str:
        return self.name

    @property
    def published(self):
        """The version new systems are held to: the newest one that was published."""
        return self.versions.filter(status=TemplateVersion.Status.PUBLISHED).order_by("-number").first()

    @property
    def draft(self):
        return self.versions.filter(status=TemplateVersion.Status.DRAFT).order_by("-number").first()


class TemplateVersion(models.Model):
    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        PUBLISHED = "published", "Published"
        RETIRED = "retired", "Superseded"

    template = models.ForeignKey(Template, on_delete=models.CASCADE, related_name="versions")
    number = models.PositiveIntegerField(default=1)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.DRAFT)
    notes = models.TextField(blank=True)                          # what changed in it, in the editor's words
    changes = models.JSONField(default=dict, blank=True)          # {added: [keys], removed: [keys], changed: {key: [fields]}} against the version before
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    published_by = models.CharField(max_length=150, blank=True)
    published_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["template", "-number"]
        constraints = [models.UniqueConstraint(fields=["template", "number"], name="uniq_template_version")]

    def __str__(self) -> str:
        return f"{self.template.name} v{self.number}"

    @property
    def label(self) -> str:
        return f"v{self.number}"

    @property
    def editable(self) -> bool:
        return self.status == self.Status.DRAFT


class RequirementFields(models.Model):
    """What a requirement says, wherever it stands: in a template version, and copied onto a system."""

    key = models.SlugField(max_length=60)                         # what tells it apart, the same from one version to the next
    order = models.PositiveIntegerField(default=0)
    category = models.CharField(max_length=14, choices=CATEGORIES, default="other")
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    required = models.BooleanField(default=True)                  # a required check, or an optional one (recommended, not held against the system)
    mandatory = models.BooleanField(default=True)                 # the deployment cannot be authorized while it is not met
    severity = models.CharField(max_length=8, choices=SEVERITIES, default="medium")
    evidence = models.CharField("Evidence required", max_length=300, blank=True)
    evidence_kinds = models.JSONField(default=list, blank=True)   # the kinds of artifact that count as that evidence (artifacts.Artifact.Kind); empty: none is required
    method = models.CharField("Validation method", max_length=14, choices=METHODS, default="manual")
    params = models.JSONField(default=dict, blank=True)           # what the method is told (deployment/evaluate.py says what each takes)
    baseline_ref = models.CharField("Baseline reference", max_length=200, blank=True)
    allow_na = models.BooleanField("May be set Not Applicable (with approval)", default=True)
    allow_exception = models.BooleanField("An exception may be requested (with approval)", default=True)
    # The system types it is asked of (empty: every type its template is for), and the kind of deployment.
    system_types = models.JSONField(default=list, blank=True)
    scenario = models.CharField(max_length=10, choices=SCENARIOS, default="any")
    # How long the evidence it rests on stays good, in days (empty: it does not go stale).
    freshness_days = models.PositiveIntegerField(null=True, blank=True)

    COPIED = ("key", "order", "category", "title", "description", "required", "mandatory", "severity", "evidence", "evidence_kinds", "method", "params",
              "baseline_ref", "allow_na", "allow_exception", "system_types", "scenario", "freshness_days")

    class Meta:
        abstract = True

    @property
    def category_label(self) -> str:
        return CATEGORY_LABEL.get(self.category, self.category)

    @property
    def method_label(self) -> str:
        return METHOD_LABEL.get(self.method, self.method)

    @property
    def automatic(self) -> bool:
        return self.method != "manual"


class TemplateRequirement(RequirementFields):
    version = models.ForeignKey(TemplateVersion, on_delete=models.CASCADE, related_name="requirements")

    class Meta:
        ordering = ["version", "order", "id"]
        constraints = [models.UniqueConstraint(fields=["version", "key"], name="uniq_template_requirement")]

    def __str__(self) -> str:
        return self.title


# --------------------------------------------------------------------------- #
# A deployment and its systems
# --------------------------------------------------------------------------- #
class Deployment(models.Model):
    class Scenario(models.TextChoices):
        EXISTING = "existing", "Systems added to an existing ATO"
        NEW_ATO = "new_ato", "A new ATO joining an existing domain"

    class AoDecision(models.TextChoices):
        NONE = "", "Not recorded"
        AUTHORIZED = "authorized", "Authorized"
        DENIED = "denied", "Denied"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="deployments")
    scenario = models.CharField(max_length=10, choices=Scenario.choices, default=Scenario.EXISTING)
    name = models.CharField(max_length=160)
    reference = models.CharField("Change or work order", max_length=120, blank=True)
    description = models.TextField(blank=True)
    # How many systems it is to bring in, where that is known beforehand: the inventory is then complete at that count
    # and not before. Empty: complete with whatever was added.
    expected_systems = models.PositiveIntegerField("Systems expected", null=True, blank=True)
    planned_for = models.DateField("Planned for", null=True, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    # Given up: the systems it had not brought in stay pending and in no other state (see Member).
    cancelled_at = models.DateTimeField(null=True, blank=True)
    cancelled_by = models.CharField(max_length=150, blank=True)
    cancelled_reason = models.CharField(max_length=300, blank=True)
    # The Authorizing Official's own decision, where there is one: copied from the signed document by the ISSM. It is a
    # record of what somebody else decided. Nothing in the application grants it, and the approval below is not it.
    ao_decision = models.CharField("Authorizing Official's decision", max_length=10, choices=AoDecision.choices, blank=True, default="")
    ao_reference = models.CharField("Document it is in", max_length=200, blank=True)
    ao_date = models.DateField("Date of the decision", null=True, blank=True)
    ao_recorded_by = models.CharField(max_length=150, blank=True)
    ao_recorded_at = models.DateTimeField(null=True, blank=True)
    # The data version (core.DataVersion) the requirements were last worked out for: asked again when it has moved on.
    evaluated_version = models.PositiveBigIntegerField(default=0)
    evaluated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [models.UniqueConstraint(fields=["system", "name"], name="uniq_deployment_name_per_ato")]

    def __str__(self) -> str:
        return self.name

    @property
    def cancelled(self) -> bool:
        return self.cancelled_at is not None

    @property
    def is_new_ato(self) -> bool:
        return self.scenario == self.Scenario.NEW_ATO


class Member(models.Model):
    """One system of a deployment. The system itself is `asset`: the ATO's own record of it, and the only one."""

    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="members")
    # RESTRICT: the record of a system that a deployment holds is not deleted from under it (an undo of an older import
    # would otherwise take the system, and with it its place in the deployment, without saying so). Deleting the ATO, or
    # the deployment, takes the membership with it.
    asset = models.ForeignKey("core.Asset", on_delete=models.RESTRICT, related_name="memberships")
    introduced = models.BooleanField(default=False)               # this deployment made the record (False: it referenced one that was on file)
    template_version = models.ForeignKey(TemplateVersion, null=True, blank=True, on_delete=models.PROTECT, related_name="members")
    template_chosen_by = models.CharField(max_length=150, blank=True)       # '' = chosen by the system's type and operating system
    environment = models.CharField("Environment / enclave", max_length=80, blank=True)
    subnet = models.ForeignKey("validation.Subnet", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    added_by = models.CharField(max_length=150, blank=True)
    added_at = models.DateTimeField(default=timezone.now)
    # Set by an approval that includes the system, and by nothing else.
    approval = models.ForeignKey("Approval", null=True, blank=True, on_delete=models.SET_NULL, related_name="members")
    approved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["asset__hostname", "id"]
        constraints = [models.UniqueConstraint(fields=["deployment", "asset"], name="uniq_deployment_member")]

    def __str__(self) -> str:
        return f"{self.deployment_id}: {self.asset_id}"

    @property
    def approved(self) -> bool:
        return self.approved_at is not None


class Requirement(RequirementFields):
    """One requirement of one system of a deployment (`member`), or of the deployment as a whole (no member), as the
    template version said it when the system was added. Later versions of the template do not change it."""

    class Status(models.TextChoices):
        NOT_STARTED = "not_started", "Not started"
        IN_PROGRESS = "in_progress", "In progress"
        SATISFIED = "satisfied", "Satisfied"
        FAILED = "failed", "Failed"
        NA = "na", "Not applicable"
        EXCEPTION = "exception", "Exception / risk accepted"

    class Basis(models.TextChoices):
        NONE = "", "Not determined"
        AUTO = "auto", "Worked out from the records on file"
        MANUAL = "manual", "A person's answer or assessment"
        DISPOSITION = "disposition", "An approved disposition"

    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="requirements")
    member = models.ForeignKey(Member, null=True, blank=True, on_delete=models.CASCADE, related_name="requirements")
    template_version = models.ForeignKey(TemplateVersion, on_delete=models.PROTECT, related_name="+")
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.NOT_STARTED)
    basis = models.CharField(max_length=12, choices=Basis.choices, blank=True, default="")
    # How the status was determined, in a sentence a person can check, and what it was determined from:
    # {"rule": the method, "facts": {...}, "artifacts": [ids], "findings": [...], "expired": bool, "awaiting": "review" | "approval" | ""}
    explanation = models.TextField(blank=True)
    trace = models.JSONField(default=dict, blank=True)
    evaluated_at = models.DateTimeField(null=True, blank=True)
    # The work on it: what whoever is doing it notes, and that it was handed to a reviewer.
    note = models.TextField(blank=True)
    submitted_by = models.CharField(max_length=150, blank=True)
    submitted_at = models.DateTimeField(null=True, blank=True)
    # The plain answer of whoever works the checklist (5.2): yes, no, or not applicable with the reason. It stands where
    # the records on file do not settle the line by themselves; what was read off the machine is never answered over.
    answer = models.CharField(max_length=3, blank=True, default="")          # '' | yes | no | na
    answered_by = models.CharField(max_length=150, blank=True)
    answered_at = models.DateTimeField(null=True, blank=True)
    answer_note = models.TextField(blank=True)
    # A reviewer's own assessment (the longer way to the same end: evidence for the line, and somebody who may review
    # says what it shows).
    assessed = models.CharField(max_length=10, blank=True, default="")       # '' | satisfied | failed
    assessed_by = models.CharField(max_length=150, blank=True)
    assessed_at = models.DateTimeField(null=True, blank=True)
    assessment_note = models.TextField(blank=True)

    DONE = (Status.SATISFIED, Status.NA, Status.EXCEPTION)

    class Meta:
        ordering = ["deployment", "member", "order", "id"]
        constraints = [
            models.UniqueConstraint(fields=["member", "key"], name="uniq_requirement_per_member"),
            models.UniqueConstraint(fields=["deployment", "key"], condition=models.Q(member__isnull=True), name="uniq_requirement_per_deployment"),
        ]
        indexes = [models.Index(fields=["deployment", "status"])]

    def __str__(self) -> str:
        return self.title

    @property
    def met(self) -> bool:
        return self.status in self.DONE

    @property
    def part(self) -> str:
        """Which of the three parts of a checklist a line belongs to: evidence | answers | issm.

        What is settled by the findings themselves (open CAT I rules, critical and high vulnerabilities) is the ISSM's
        whatever category a checklist files it under, so that a checklist of an earlier release reads the same way."""
        if self.category == ISSM_CATEGORY or self.method in FINDING_METHODS:
            return "issm"
        params = self.params or {}
        if self.method in EVIDENCE_METHODS or (self.method == "config" and params.get("on_file") and not params.get("rules")):
            return "evidence"                              # a checklist, a scan, a device's configuration: on file, or not
        return "answers"

    @property
    def answerable(self) -> bool:
        """May it be answered yes or no by hand: a line no file settles (a file is handed in, not answered for)."""
        return self.part == "answers"

    @property
    def get_answer_label(self) -> str:
        return dict(ANSWERS).get(self.answer, "")

    @property
    def waits_for(self) -> str:
        """What an open line waits for, in a word, so that a page can say what is left and whose it is:

            issm     something is known to be wrong (an open CAT I finding, a "no", a scan that did not log in): it is
                     fixed, or it is the ISSM's to accept with a reason
            file     the checklist or the scan has not been handed in
            answer   nobody has answered it, and nothing on file has read it off the machine
            other    it follows from one of the above (what a file shows is not known until the file is there)
            ''       it is met
        """
        if self.met:
            return ""
        if self.status == self.Status.FAILED:
            return "issm" if self.allow_exception else "other"
        if self.part == "evidence":
            return "file"
        if self.part == "answers" and self.basis != self.Basis.AUTO:
            return "answer"
        return "other"

    @property
    def awaiting_review(self) -> bool:
        """Handed to a reviewer and not yet assessed."""
        return bool(self.submitted_at and not self.met and self.status != self.Status.FAILED
                    and (not self.assessed_at or self.assessed_at < self.submitted_at))

    @property
    def tone(self) -> str:
        return {"satisfied": "good", "failed": "critical", "na": "muted", "exception": "accent", "in_progress": "warning", "not_started": "muted"}[self.status]


class RequirementEvidence(models.Model):
    """An artifact a requirement rests on: tied to it by the evaluation that used it, or by a person."""

    requirement = models.ForeignKey(Requirement, on_delete=models.CASCADE, related_name="evidence_links")
    artifact = models.ForeignKey("artifacts.Artifact", on_delete=models.CASCADE, related_name="requirement_links")
    automatic = models.BooleanField(default=False)                # tied by an evaluation (it is untied again when the evaluation no longer rests on it)
    linked_by = models.CharField(max_length=150, blank=True)
    linked_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["requirement", "artifact"], name="uniq_requirement_artifact")]


class ConfigResult(models.Model):
    """What one rule of a configuration requirement found in one device's configuration (deployment/configrules.py).

    The lines that decided it are kept by their numbers, never by their text: a line that is a finding (a password in
    clear, a community string) is the very thing that must not be copied about. The file itself is in the evidence
    repository, sealed.
    """

    artifact = models.ForeignKey("artifacts.Artifact", on_delete=models.CASCADE, related_name="config_results")
    requirement = models.ForeignKey(Requirement, on_delete=models.CASCADE, related_name="config_results")
    rule = models.CharField(max_length=60)
    title = models.CharField(max_length=200)
    passed = models.BooleanField(default=False)
    detail = models.CharField(max_length=300, blank=True)         # "found on line 212" / "no line matches" / "forbidden on lines 40, 41"
    lines = models.JSONField(default=list, blank=True)
    evaluated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["requirement", "id"]
        constraints = [models.UniqueConstraint(fields=["artifact", "requirement", "rule"], name="uniq_config_result")]


class Disposition(models.Model):
    """A request to set a requirement Not Applicable, or to accept the risk of not meeting it, and what was decided.

    Asking is one person's part and deciding another's: the request changes nothing by itself, and the requirement
    stands as it stood until somebody who may decide has approved it. A rejected or withdrawn request is kept.
    """

    class Kind(models.TextChoices):
        NA = "na", "Not applicable"
        EXCEPTION = "exception", "Exception / risk accepted"

    class State(models.TextChoices):
        PENDING = "pending", "Awaiting a decision"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"
        WITHDRAWN = "withdrawn", "Withdrawn"

    requirement = models.ForeignKey(Requirement, on_delete=models.CASCADE, related_name="dispositions")
    kind = models.CharField(max_length=10, choices=Kind.choices)
    justification = models.TextField()
    reference = models.CharField("POA&M item, waiver or risk acceptance it is recorded in", max_length=200, blank=True)
    expires_on = models.DateField("Good until", null=True, blank=True)
    # What it covers, as it stood when it was asked for: the open findings by their identifiers, for a requirement that
    # is about findings. A finding that turns up later is not covered by it.
    covers = models.JSONField(default=dict, blank=True)
    requested_by = models.CharField(max_length=150)
    requested_at = models.DateTimeField(default=timezone.now)
    state = models.CharField(max_length=10, choices=State.choices, default=State.PENDING)
    decided_by = models.CharField(max_length=150, blank=True)
    decided_at = models.DateTimeField(null=True, blank=True)
    decision_note = models.TextField(blank=True)

    class Meta:
        ordering = ["-requested_at", "-id"]

    @property
    def expired(self) -> bool:
        return bool(self.expires_on and self.expires_on < timezone.localdate())

    @property
    def in_force(self) -> bool:
        return self.state == self.State.APPROVED and not self.expired


class Approval(models.Model):
    """A decision on a deployment, with what it rested on as it stood. Never changed afterwards.

    It is RMF Ready's own record that the systems named met the requirements they were held to. It is not an
    authorization to operate and not a permission to connect: those are an Authorizing Official's, and are recorded
    where they belong (the ATO's own record; the deployment's `ao_decision`).
    """

    class Decision(models.TextChoices):
        APPROVED = "approved", "Approved"
        RETURNED = "returned", "Returned for more work"

    class Scope(models.TextChoices):
        FULL = "full", "Every system of the deployment"
        PARTIAL = "partial", "The systems named, and no others"

    STATEMENT = ("Internal readiness approval. The systems named met the pre-deployment requirements they were held to in RMF Ready, on the evidence "
                 "listed. This is not an authorization to operate, not an approval to connect, and not a decision of the Authorizing Official.")

    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="approvals")
    decision = models.CharField(max_length=10, choices=Decision.choices)
    scope = models.CharField(max_length=8, choices=Scope.choices, default=Scope.FULL)
    decided_by = models.CharField(max_length=150)
    decided_name = models.CharField(max_length=200, blank=True)
    decided_role = models.CharField(max_length=20, blank=True)
    decided_at = models.DateTimeField(default=timezone.now)
    comments = models.TextField(blank=True)
    statement = models.TextField(default=STATEMENT)
    # As it stood: [{asset, hostname, ip, os, type, template, version, satisfied, total, exceptions}]
    systems = models.JSONField(default=list)
    # [{artifact, name, sha256, kind, status, review, uploaded_by, uploaded_at}]
    evidence = models.JSONField(default=list)
    # [{system, requirement, kind, justification, reference, expires, requested_by, decided_by, decided_at}]
    exceptions = models.JSONField(default=list)
    # The gate as it was evaluated at the moment of the decision: every condition, met or not, and the summary.
    gate = models.JSONField(default=dict)
    # (5.7) An approval the gate did not allow, taken anyway by whoever may decide, with their justification: what was
    # outstanding on the systems it covers, at that moment, is kept beside it ([{system, kind, text}]). It passes the
    # gate and nothing else: no score, grade or finding is changed by it.
    override = models.BooleanField(default=False)
    override_reason = models.TextField(blank=True)
    overridden = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-decided_at", "-id"]

    def __str__(self) -> str:
        return f"{self.get_decision_display()} by {self.decided_by}"

    @property
    def label(self) -> str:
        """The decision in a few words: "Approved", "Approved by override", "Returned for more work"."""
        return "Approved by override" if self.override else self.get_decision_display()


class Event(models.Model):
    """The history of a deployment. A row is added for everything that happens to it and none is ever changed."""

    deployment = models.ForeignKey(Deployment, on_delete=models.CASCADE, related_name="events")
    asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    system_label = models.CharField(max_length=255, blank=True)   # the system by name, so that the line still reads after the system is gone
    requirement_key = models.CharField(max_length=60, blank=True)
    artifact = models.ForeignKey("artifacts.Artifact", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    at = models.DateTimeField(default=timezone.now, db_index=True)
    by = models.CharField(max_length=150, blank=True)             # '' = the application itself (an evaluation, a file that was read)
    kind = models.CharField(max_length=40)
    text = models.CharField(max_length=600)
    detail = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-at", "-id"]
        indexes = [models.Index(fields=["deployment", "at"])]

    def __str__(self) -> str:
        return self.text
