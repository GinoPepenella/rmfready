from __future__ import annotations

from django.db import models
from django.utils import timezone


class SoftwareReport(models.Model):
    """One software baseline report from the eMASS software baseline tool (a workbook or its CSV files).

    The tool writes a report per set of hosts and, since version 3.3, a Linux and a Windows report for a
    set that has both. A new upload replaces the report of the same program and platform; the others stay.
    """

    class Platform(models.TextChoices):
        LINUX = "linux", "Linux"
        WINDOWS = "windows", "Windows"
        MIXED = "mixed", "Linux and Windows"
        UNKNOWN = "unknown", "Not stated"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="software_reports")
    program = models.CharField(max_length=120, blank=True, help_text="The program / scope label the report was built for.")
    platform = models.CharField(max_length=8, choices=Platform.choices, default=Platform.UNKNOWN)
    title = models.CharField(max_length=200, blank=True)
    source_filename = models.CharField(max_length=255, blank=True)
    file_sha256 = models.CharField(max_length=64, blank=True)
    generated_at = models.DateTimeField(null=True, blank=True, help_text="When the tool built the report.")
    imported_at = models.DateTimeField(default=timezone.now)
    hosts = models.PositiveIntegerField(null=True, blank=True)
    # Key metrics, scan coverage, OS distribution and change counts from the Summary tab, as written.
    summary = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["program", "platform"]
        constraints = [models.UniqueConstraint(fields=["system", "program", "platform"], name="uniq_software_report")]

    def __str__(self) -> str:
        return " ".join(part for part in (self.program, self.get_platform_display()) if part)

    @property
    def report_date(self):
        return self.generated_at or self.imported_at


class SoftwareTitle(models.Model):
    """One line of the software baseline: a title with the versions seen across the hosts."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="software_titles")
    report = models.ForeignKey(SoftwareReport, on_delete=models.CASCADE, related_name="titles")
    name = models.CharField(max_length=200)
    vendor = models.CharField(max_length=200, blank=True)
    versions = models.TextField(blank=True)
    software_type = models.CharField(max_length=60, blank=True)
    host_count = models.PositiveIntegerField(null=True, blank=True)
    host_share = models.FloatField(null=True, blank=True)  # 0..1
    version_drift = models.BooleanField(default=False)
    on_all_hosts = models.BooleanField(default=False)
    os_versions = models.TextField(blank=True)
    license = models.CharField(max_length=200, blank=True)
    in_service = models.DateField(null=True, blank=True)
    approval_status = models.CharField(max_length=80, blank=True)
    end_of_life = models.DateField(null=True, blank=True)
    purpose = models.TextField(blank=True)
    hostnames = models.TextField(blank=True)

    class Meta:
        ordering = ["vendor", "name"]
        indexes = [models.Index(fields=["system", "name"])]

    def __str__(self) -> str:
        return self.name

    @property
    def version_list(self) -> list[str]:
        return [v.strip() for v in (self.versions or "").replace("\n", ";").split(";") if v.strip()]

    @property
    def is_os(self) -> bool:
        return self.software_type.strip().lower() == "operating system"


class SoftwareFlag(models.Model):
    """An installed package the tool flagged: not approved, or not signed by the repositories."""

    class Kind(models.TextChoices):
        UNAPPROVED = "unapproved", "Unapproved software"
        UNSIGNED = "unsigned", "Not signed by the repositories"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="software_flags")
    report = models.ForeignKey(SoftwareReport, on_delete=models.CASCADE, related_name="flags")
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.UNAPPROVED)
    host = models.CharField(max_length=255, blank=True)
    ip = models.CharField(max_length=255, blank=True)
    name = models.CharField(max_length=200)
    version = models.CharField(max_length=120, blank=True)
    arch = models.CharField(max_length=20, blank=True)
    vendor = models.CharField(max_length=200, blank=True)
    signature = models.CharField(max_length=120, blank=True)
    detail = models.TextField(blank=True)

    class Meta:
        ordering = ["name", "host"]


class SoftwareChange(models.Model):
    """A change against the previous scan, as the tool reported it."""

    class Change(models.TextChoices):
        ADDED = "added", "Added"
        UPDATED = "updated", "Updated"
        REMOVED = "removed", "Removed"
        NEW_HOST = "new_host", "Added (new host)"
        HOST_MISSING = "host_missing", "Host not in this scan"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="software_changes")
    report = models.ForeignKey(SoftwareReport, on_delete=models.CASCADE, related_name="changes")
    change = models.CharField(max_length=12, choices=Change.choices)
    hosts = models.CharField(max_length=255, blank=True)
    name = models.CharField(max_length=200, blank=True)
    version = models.CharField(max_length=120, blank=True)
    previous_version = models.CharField(max_length=120, blank=True)
    vendor = models.CharField(max_length=200, blank=True)
    os_name = models.CharField(max_length=200, blank=True)

    class Meta:
        ordering = ["change", "name"]


class SoftwareWhitelist(models.Model):
    """A software title an ATO has whitelisted: reviewed, and not to be reported as a problem.

    It names the title, not a row of a report, so it keeps applying when a newer baseline report
    replaces the one on file. A whitelisted title is marked in the baseline, and the packages of
    that name are left out of the unapproved and unsigned counts.

    No `auto_now` fields: an undo must bring back the stored values exactly (core/undo.py).
    """

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="software_whitelist")
    name = models.CharField(max_length=200)
    name_key = models.CharField(max_length=200)  # how titles are matched: lower case, single spaces
    vendor = models.CharField(max_length=200, blank=True)
    note = models.CharField(max_length=300, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["name_key"]
        constraints = [models.UniqueConstraint(fields=["system", "name_key"], name="uniq_software_whitelist")]

    def __str__(self) -> str:
        return self.name

    @staticmethod
    def key(name: str | None) -> str:
        return " ".join(str(name or "").lower().split())[:200]
