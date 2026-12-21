from __future__ import annotations

import re

from django.db import models
from django.utils import timezone

CAT_LABEL = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
SEVERITY_TO_CAT = {"high": 1, "medium": 2, "low": 3}


class Benchmark(models.Model):
    """A STIG or any checklist benchmark, DISA's or a vendor's. Rules are keyed by Vuln ID within it."""

    stig_id = models.CharField(max_length=200, unique=True)
    title = models.CharField(max_length=300)
    latest_version = models.PositiveIntegerField(default=0)
    latest_release = models.PositiveIntegerField(default=0)
    latest_release_info = models.CharField(max_length=200, blank=True)
    # True while the ID was only inferred from a file that does not state it (an XCCDF result names the
    # benchmark by its content file); the first checklist that states the real ID replaces it.
    provisional_id = models.BooleanField(default=False)
    # Who published it, as the file says ("DISA" for DISA's STIGs and SRGs; empty when the file does not say,
    # which is how a vendor's guide usually arrives).
    publisher = models.CharField(max_length=120, blank=True)
    # The defense-in-depth layer its results speak for (controls/layers.py). Empty: worked out from the title.
    layer = models.CharField(max_length=12, blank=True)

    class Meta:
        ordering = ["title"]

    def __str__(self) -> str:
        return self.short_title

    @property
    def short_title(self) -> str:
        return short_title(self.title) or self.stig_id

    @property
    def is_disa(self) -> bool:
        """Published by DISA, as far as the file and its identifier show."""
        if "disa" in (self.publisher or "").lower() or "stig.dod.mil" in (self.publisher or "").lower():
            return True
        return bool(re.search(r"_(STIG|SRG)$", self.stig_id or "", flags=re.I)) and "readiness" not in (self.title or "").lower()

    @property
    def origin_label(self) -> str:
        """Who published it, in a word or two: DISA, the vendor where the file or the bundled library names one, else just that
        it is not DISA's."""
        if self.is_disa:
            return "DISA"
        said = (self.publisher or "").strip()
        return said if said and len(said) <= 24 and "numbering" not in said else "Vendor or other"

    @property
    def latest_label(self) -> str:
        return version_label(self.latest_version, self.latest_release)


def short_title(title: str | None) -> str:
    """A benchmark title without the words every title ends in."""
    text = re.sub(r"\s*Security Technical Implementation Guide\s*$", "", title or "", flags=re.I)
    text = re.sub(r"\s*Security Requirements Guide\s*$", " SRG", text, flags=re.I)
    text = re.sub(r"\s*\(?STIG\)?\s+Readiness Guide\s*$", "", text, flags=re.I)
    text = re.sub(r"\s*\(?STIG\)?\s*$", "", text, flags=re.I)
    return text.strip(" -–:")


def version_label(version: int, release: int) -> str:
    if not version and not release:
        return ""
    return f"V{version}R{release}"


class Rule(models.Model):
    benchmark = models.ForeignKey(Benchmark, on_delete=models.CASCADE, related_name="rules")
    vuln_num = models.CharField("Vuln ID", max_length=40)  # V-230221
    rule_id = models.CharField(max_length=120, blank=True)  # SV-230221r858734_rule
    rule_ver = models.CharField("STIG ID", max_length=160, blank=True)  # RHEL-08-010000
    group_title = models.CharField(max_length=300, blank=True)
    title = models.TextField()
    severity = models.PositiveSmallIntegerField(default=2)  # CAT 1..3
    discussion = models.TextField(blank=True)
    check_text = models.TextField(blank=True)
    fix_text = models.TextField(blank=True)
    # The CCIs the rule cites, as text (kept even when a CCI is not in the loaded CCI list) ...
    ccis = models.JSONField(default=list, blank=True)
    # ... and as rows, which is what joins a finding to the controls of either catalog revision.
    cci_refs = models.ManyToManyField("controls.Cci", related_name="rules", blank=True)
    # Where `ccis` came from: "" the file cites them; "srg" the file cites none and they were taken from the
    # DISA SRG requirement the rule names; "control" taken from an SP 800-53 control the rule names.
    cci_source = models.CharField(max_length=8, blank=True)
    # True once a newer release of the benchmark no longer has the rule (set when the STIG itself is loaded into the library,
    # never from a checklist, which may hold only part of it). The rule stays: older checklists still report on it.
    retired = models.BooleanField(default=False)

    CCI_SOURCE_LABEL = {"": "cited by the benchmark", "srg": "from the SRG requirement it names", "control": "from the control it names"}

    class Meta:
        constraints = [models.UniqueConstraint(fields=["benchmark", "vuln_num"], name="uniq_rule_per_benchmark")]
        ordering = ["severity", "vuln_num"]

    def __str__(self) -> str:
        return f"{self.vuln_num} {self.title[:60]}"

    @property
    def cat_label(self) -> str:
        return CAT_LABEL.get(self.severity, "")

    @property
    def sv_id(self) -> str:
        """'SV-257777r1155676_rule' -> 'SV-257777r1155676': the identifier an assessor quotes."""
        return re.sub(r"_rule$", "", (self.rule_id or "").strip(), flags=re.I)

    @property
    def ref(self) -> str:
        return self.rule_ver or self.vuln_num


class Checklist(models.Model):
    """One benchmark evaluated on one asset: the current evidence. A newer file replaces it."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="checklists")
    asset = models.ForeignKey("core.Asset", on_delete=models.CASCADE, related_name="checklists")
    benchmark = models.ForeignKey(Benchmark, on_delete=models.CASCADE, related_name="checklists")
    qualifier = models.CharField(max_length=200, blank=True, help_text="Web site / database instance, if any.")
    version = models.PositiveIntegerField(default=0)
    release = models.PositiveIntegerField(default=0)
    release_info = models.CharField(max_length=200, blank=True)
    source_format = models.CharField(max_length=8, default="ckl")
    source_filename = models.CharField(max_length=255, blank=True)
    file_sha256 = models.CharField(max_length=64, blank=True)
    evaluated_at = models.DateTimeField(null=True, blank=True, help_text="When the checks ran, as the tool recorded it.")
    tool = models.CharField(max_length=120, blank=True)
    imported_at = models.DateTimeField(default=timezone.now)
    # (5.8) When the file was last changed: what dates a checklist that does not say when its checks ran (one kept by hand).
    dated_at = models.DateTimeField(null=True, blank=True)

    # Status counts by CAT (o=open, nr=not reviewed, nf=not a finding, na=not applicable).
    total = models.PositiveIntegerField(default=0)
    o1 = models.PositiveIntegerField(default=0)
    o2 = models.PositiveIntegerField(default=0)
    o3 = models.PositiveIntegerField(default=0)
    nr1 = models.PositiveIntegerField(default=0)
    nr2 = models.PositiveIntegerField(default=0)
    nr3 = models.PositiveIntegerField(default=0)
    nf1 = models.PositiveIntegerField(default=0)
    nf2 = models.PositiveIntegerField(default=0)
    nf3 = models.PositiveIntegerField(default=0)
    na1 = models.PositiveIntegerField(default=0)
    na2 = models.PositiveIntegerField(default=0)
    na3 = models.PositiveIntegerField(default=0)
    # Rules in this checklist that cite no CCI, so they cannot be read against a control.
    unmapped = models.PositiveIntegerField(default=0)
    # False while the ATO has taken this checklist's STIG out of its metrics (ExcludedBenchmark). Kept in step by
    # stigs/services.py apply_exclusions: derived data, like the risk-acceptance marks.
    counted = models.BooleanField(default=True)

    COUNT_FIELDS = ("o1", "o2", "o3", "nr1", "nr2", "nr3", "nf1", "nf2", "nf3", "na1", "na2", "na3")

    class Meta:
        ordering = ["-imported_at"]
        indexes = [models.Index(fields=["system", "benchmark"]), models.Index(fields=["asset", "benchmark"])]

    def __str__(self) -> str:
        return f"{self.asset} / {self.benchmark}"

    @property
    def version_label(self) -> str:
        return version_label(self.version, self.release)

    @property
    def dated(self):
        """When its checks ran, or when its file was last saved, whichever is known (5.8): what orders one against another."""
        return self.evaluated_at or self.dated_at

    @property
    def evidence_date(self):
        return self.evaluated_at or self.imported_at

    @property
    def is_outdated(self) -> bool:
        b = self.benchmark
        return (self.version, self.release) < (b.latest_version, b.latest_release)

    @property
    def open_total(self) -> int:
        return self.o1 + self.o2 + self.o3

    @property
    def nr_total(self) -> int:
        return self.nr1 + self.nr2 + self.nr3

    @property
    def nf_total(self) -> int:
        return self.nf1 + self.nf2 + self.nf3

    @property
    def na_total(self) -> int:
        return self.na1 + self.na2 + self.na3

    @property
    def applicable(self) -> int:
        return self.total - self.na_total

    @property
    def compliance_pct(self) -> float | None:
        return round(100.0 * self.nf_total / self.applicable, 1) if self.applicable else None


class ChecklistRun(models.Model):
    """What an earlier checklist said of one benchmark on one asset (5.8): kept when a newer one takes its place, or when
    a checklist older than the one on file is imported. It is no evidence of what is open now and counts in no score: it
    is what the timeline of the ATO is drawn from (posture/timeline.py)."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="checklist_runs")
    asset = models.ForeignKey("core.Asset", on_delete=models.CASCADE, related_name="checklist_runs")
    benchmark = models.ForeignKey(Benchmark, on_delete=models.CASCADE, related_name="runs")
    qualifier = models.CharField(max_length=200, blank=True)
    ran_at = models.DateTimeField()
    version = models.PositiveIntegerField(default=0)
    release = models.PositiveIntegerField(default=0)
    source_filename = models.CharField(max_length=255, blank=True)
    file_sha256 = models.CharField(max_length=64, blank=True)
    imported_at = models.DateTimeField(default=timezone.now)
    counts = models.JSONField(default=dict, blank=True)          # Checklist.COUNT_FIELDS, as it counted them
    open_rules = models.JSONField(default=dict, blank=True)      # {"1": [rule ids], "2": [...], "3": [...]}: what it reported open, by CAT

    class Meta:
        ordering = ["ran_at"]
        indexes = [models.Index(fields=["system", "ran_at"], name="stigs_run_system_idx"), models.Index(fields=["asset", "benchmark"], name="stigs_run_asset_idx")]

    def __str__(self) -> str:
        return f"{self.asset} / {self.benchmark} {self.ran_at:%Y-%m-%d}"


class ChecklistSource(models.Model):
    """A checklist file exactly as it was uploaded, kept so that the checklist can be handed back whole (stigs/export.py).

    The findings on file keep the reviewer's text for unresolved checks only, and a rule's text is cut to a
    length; an exported checklist has to carry every check as the tool or the reviewer wrote it. The file is
    stored once per content (by its SHA-256), compressed, and found through `Checklist.file_sha256`. A row
    never changes, so it is not part of the undo images: an undo that brings an older checklist back finds
    its file here by the same hash.
    """

    sha256 = models.CharField(max_length=64, unique=True)
    fmt = models.CharField(max_length=8)             # ckl | cklb | xccdf | arf | inspec
    filename = models.CharField(max_length=255, blank=True)
    size = models.PositiveBigIntegerField(default=0)   # bytes, before compression
    data = models.BinaryField()                        # gzip
    stored_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-stored_at"]

    def __str__(self) -> str:
        return f"{self.filename or self.sha256[:12]} ({self.fmt})"


class Finding(models.Model):
    """The result of one rule on one asset."""

    class Status(models.TextChoices):
        OPEN = "O", "Open"
        NOT_A_FINDING = "NF", "Not a finding"
        NOT_APPLICABLE = "NA", "Not applicable"
        NOT_REVIEWED = "NR", "Not reviewed"

    checklist = models.ForeignKey(Checklist, on_delete=models.CASCADE, related_name="findings")
    rule = models.ForeignKey(Rule, on_delete=models.CASCADE, related_name="findings")
    asset = models.ForeignKey("core.Asset", on_delete=models.CASCADE, related_name="stig_findings")
    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="stig_findings")
    status = models.CharField(max_length=2, choices=Status.choices, default=Status.NOT_REVIEWED)
    severity = models.PositiveSmallIntegerField(default=2)  # effective CAT, after any override in the file
    severity_override = models.CharField(max_length=20, blank=True)
    # Kept for unresolved findings only: why it is open is what a reviewer needs to read.
    finding_details = models.TextField(blank=True)
    comments = models.TextField(blank=True)
    first_seen = models.DateTimeField(null=True, blank=True, help_text="When this rule was first reported unresolved on this asset.")
    # Risk acceptance, maintained by risk/services.py (derived data: recomputed whenever findings, acceptances
    # or the POA&M change). `accepted` is what the counts filter on; the other two say which decision covers
    # the finding: the pk of a risk.RiskAcceptance, or of a POA&M item in status Risk Accepted.
    accepted = models.BooleanField(default=False)
    accepted_ra = models.PositiveIntegerField(null=True, blank=True)
    accepted_poam = models.PositiveIntegerField(null=True, blank=True)
    # False while the ATO has taken the finding's STIG out of its metrics (see Checklist.counted).
    counted = models.BooleanField(default=True)
    # Not used since 5.6. Until then it was set while a fix validated on an ISSO's word closed the finding (the pk of
    # the posture.RemediationItem): the checklist reported the rule Open and `status` read Not a finding. Nothing sets
    # it any more: posture/worklist.reapply takes any such mark off and puts `status` back to Open. The column and its
    # index stay so that the update needs no schema change.
    remediated = models.PositiveIntegerField(null=True, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=["system", "status", "severity"]),
            models.Index(fields=["rule", "status"]),
            models.Index(fields=["asset", "status"]),
            models.Index(fields=["system", "accepted"], name="stigs_find_accepted_idx"),
            # few findings carry the mark: an index of only those keeps rebuilding the marks cheap on a large ATO
            models.Index(fields=["system"], condition=models.Q(remediated__isnull=False), name="stigs_find_remediated_idx"),
        ]

    @property
    def cat_label(self) -> str:
        return CAT_LABEL.get(self.severity, "")

    @property
    def age_days(self) -> int | None:
        if not self.first_seen or self.status not in UNRESOLVED:
            return None
        return max(0, (timezone.now() - self.first_seen).days)


UNRESOLVED = (Finding.Status.OPEN, Finding.Status.NOT_REVIEWED)


class ExcludedBenchmark(models.Model):
    """A STIG an ATO has taken out of its metrics (the checkbox in the STIG library).

    Every STIG is included until it is unchecked there. While one is excluded, its checklists and
    their findings stay on file and stay visible, but count in nothing: not in STIG compliance, not
    against a control, not in the CAT I figures. Checking it again brings them back as they are.

    No `auto_now` fields: an undo must bring back the stored values exactly (core/undo.py).
    """

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="excluded_benchmarks")
    benchmark = models.ForeignKey(Benchmark, on_delete=models.CASCADE, related_name="exclusions")
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["system", "benchmark"], name="uniq_excluded_benchmark")]

    def __str__(self) -> str:
        return f"{self.system}: {self.benchmark}"
