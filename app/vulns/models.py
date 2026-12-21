from __future__ import annotations

from django.db import models
from django.utils import timezone

SEVERITY_LABEL = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
# DoD convention: Critical + High = CAT I, Medium = CAT II, Low = CAT III.
SEVERITY_TO_CAT = {4: 1, 3: 1, 2: 2, 1: 3}
CAT_TO_SEVERITIES = {1: (3, 4), 2: (2,), 3: (1,)}


class Plugin(models.Model):
    """A Nessus plugin (vulnerability definition), shared by every finding of it."""

    plugin_id = models.PositiveIntegerField(unique=True)
    name = models.CharField(max_length=400)
    family = models.CharField(max_length=160, blank=True)
    severity = models.PositiveSmallIntegerField(default=0)
    synopsis = models.TextField(blank=True)
    description = models.TextField(blank=True)
    solution = models.TextField(blank=True)
    see_also = models.TextField(blank=True)
    cvss_base = models.FloatField(null=True, blank=True)
    cvss3_base = models.FloatField(null=True, blank=True)
    cves = models.JSONField(default=list, blank=True)
    iavm = models.JSONField(default=list, blank=True)
    stig_severity = models.CharField(max_length=4, blank=True)
    exploit_available = models.BooleanField(default=False)
    known_exploited = models.BooleanField(default=False, help_text="Listed in the CISA KEV catalog.")
    patch_published = models.DateField(null=True, blank=True)
    vuln_published = models.DateField(null=True, blank=True)
    plugin_modified = models.DateField(null=True, blank=True)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-severity", "name"]

    def __str__(self) -> str:
        return f"{self.plugin_id} {self.name[:60]}"

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABEL.get(self.severity, "")

    @property
    def cat(self) -> int | None:
        return SEVERITY_TO_CAT.get(self.severity)

    @property
    def cvss(self) -> float | None:
        return self.cvss3_base if self.cvss3_base is not None else self.cvss_base


class Scan(models.Model):
    """One imported .nessus file."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="scans")
    name = models.CharField(max_length=255, blank=True)
    policy = models.CharField(max_length=255, blank=True)
    source_filename = models.CharField(max_length=255, blank=True)
    file_sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    imported_at = models.DateTimeField(default=timezone.now)
    host_count = models.PositiveIntegerField(default=0)
    credentialed_count = models.PositiveIntegerField(default=0)
    critical = models.PositiveIntegerField(default=0)
    high = models.PositiveIntegerField(default=0)
    medium = models.PositiveIntegerField(default=0)
    low = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["-imported_at"]

    def __str__(self) -> str:
        return self.name or self.source_filename or f"Scan {self.pk}"


class ScanHost(models.Model):
    """What one scan saw on one host: the evidence-quality record."""

    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="hosts")
    asset = models.ForeignKey("core.Asset", on_delete=models.CASCADE, related_name="scan_hosts")
    name = models.CharField(max_length=255, blank=True)
    ip = models.CharField(max_length=64, blank=True)
    os_name = models.CharField(max_length=255, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    credentialed = models.BooleanField(null=True, blank=True)
    plugin_feed = models.CharField(max_length=40, blank=True)
    scanner_version = models.CharField(max_length=40, blank=True)
    critical = models.PositiveIntegerField(default=0)
    high = models.PositiveIntegerField(default=0)
    medium = models.PositiveIntegerField(default=0)
    low = models.PositiveIntegerField(default=0)
    is_latest = models.BooleanField(default=False, db_index=True)
    applied = models.BooleanField(default=True, help_text="False when the scan was older than data already on file.")
    note = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ["-ended_at"]
        indexes = [models.Index(fields=["asset", "is_latest"])]

    @property
    def plugin_feed_date(self):
        from datetime import datetime

        try:
            return datetime.strptime(self.plugin_feed[:8], "%Y%m%d").date()
        except (ValueError, TypeError):
            return None

    @property
    def feed_age_at_scan(self) -> int | None:
        feed = self.plugin_feed_date
        if not feed or not self.ended_at:
            return None
        return (self.ended_at.date() - feed).days


class VulnFinding(models.Model):
    """A plugin firing on a host/port. Lives across scans: opened, seen again, fixed."""

    class State(models.TextChoices):
        OPEN = "open", "Open"
        FIXED = "fixed", "Fixed"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="vuln_findings")
    asset = models.ForeignKey("core.Asset", on_delete=models.CASCADE, related_name="vulns")
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="findings")
    port = models.PositiveIntegerField(default=0)
    protocol = models.CharField(max_length=10, blank=True)
    svc_name = models.CharField(max_length=80, blank=True)
    severity = models.PositiveSmallIntegerField(default=1)
    state = models.CharField(max_length=8, choices=State.choices, default=State.OPEN)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    fixed_at = models.DateTimeField(null=True, blank=True)
    last_scan = models.ForeignKey(Scan, null=True, blank=True, on_delete=models.SET_NULL)
    plugin_output = models.TextField(blank=True)
    # (5.8) The times it was open before: [[opened, fixed], ...], oldest first, for a finding that was fixed and came back.
    # With `first_seen` and `fixed_at` this says on which days it was open, whichever order its scans were imported in
    # (vulns/history.py); the timeline of an ATO is counted from it (posture/timeline.py).
    earlier = models.JSONField(default=list, blank=True)
    # Risk acceptance, maintained by risk/services.py (see stigs.Finding for what the three fields mean).
    # `accepted_wl` is the pk of the risk.Whitelist entry (a whitelisted host or operating system) that takes the
    # finding out of the counts; a whitelisted finding is not open and is reported apart from the risk-accepted ones.
    accepted = models.BooleanField(default=False)
    accepted_ra = models.PositiveIntegerField(null=True, blank=True)
    accepted_poam = models.PositiveIntegerField(null=True, blank=True)
    accepted_wl = models.PositiveIntegerField(null=True, blank=True)
    # False while the finding's system is still being onboarded by a deployment (core.Asset.lifecycle): the finding is on
    # file and shown with the system, and counts in none of the ATO's figures until the deployment is approved. Derived
    # data like the marks above, kept in step by core/derived.py (the same idea as stigs.Finding.counted).
    counted = models.BooleanField(default=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["asset", "plugin", "port", "protocol"], name="uniq_vuln_per_asset_port")
        ]
        indexes = [
            models.Index(fields=["system", "state", "severity"]),
            models.Index(fields=["plugin", "state"]),
            models.Index(fields=["asset", "state"]),
            models.Index(fields=["system", "accepted"], name="vulns_find_accepted_idx"),
            # few findings carry the mark: an index of only those keeps rebuilding the marks cheap on a large ATO
            models.Index(fields=["system"], condition=models.Q(counted=False), name="vulns_find_uncounted_idx"),
        ]

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABEL.get(self.severity, "")

    @property
    def cat(self) -> int | None:
        return SEVERITY_TO_CAT.get(self.severity)

    @property
    def age_days(self) -> int:
        end = self.fixed_at if self.state == self.State.FIXED and self.fixed_at else timezone.now()
        return max(0, (end - self.first_seen).days)


# --------------------------------------------------------------------------- #
# Tenable.sc (vulns/tenable.py): what it lists, what was pulled from it, and where that went
# --------------------------------------------------------------------------- #
class ScConnection(models.Model):
    """The Tenable.sc this installation pulls scan results from. It belongs to the installation, not to an ATO: one
    Tenable.sc serves many programs."""

    name = models.CharField(max_length=120, default="Tenable.sc")
    base_url = models.CharField("Address", max_length=300, help_text="The address of Tenable.sc's web page: https://acas.example.mil")
    access_key = models.CharField("Access key", max_length=200, blank=True)
    # The secret key, protected by the operating system for the person who saved it (core/secrets.py); never shown again.
    secret = models.TextField(blank=True)
    verify_tls = models.BooleanField("Check the server's certificate", default=True)      # not read any more: it is always checked (core/outgoing.py)
    ca_file = models.CharField("Certificate authority file", max_length=500, blank=True,
                               help_text="A .pem file with the authority that issued the server's certificate, when this computer does not already trust it.")
    timeout = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)
    every_hours = models.PositiveIntegerField("Look for new results", default=0)       # 0: only when asked
    days_back = models.PositiveIntegerField("Results of the last (days)", default=30)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)
    listed_at = models.DateTimeField(null=True, blank=True)       # when its scans and results were last listed
    next_run_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=8, blank=True)          # ok | failed | ""
    message = models.TextField(blank=True)
    info = models.JSONField(default=dict, blank=True)            # the server and the user of the keys, as last seen

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    @property
    def has_secret(self) -> bool:
        return bool(self.secret and self.access_key)

    @property
    def schedule_label(self) -> str:
        return {0: "Only when asked", 1: "Every hour", 6: "Every 6 hours", 24: "Every day", 168: "Every week"}.get(self.every_hours, f"Every {self.every_hours} hours")


class ScScan(models.Model):
    """An active scan as Tenable.sc lists it: a scan somebody set up there, with its schedule. A scan that is followed
    (`hold`, or a route to an ATO) has its newest result pulled whenever new results are looked for."""

    connection = models.ForeignKey(ScConnection, on_delete=models.CASCADE, related_name="scans")
    remote_id = models.CharField(max_length=40)
    name = models.CharField(max_length=255, blank=True)
    description = models.TextField(blank=True)
    repository = models.CharField(max_length=200, blank=True)
    policy = models.CharField(max_length=200, blank=True)
    owner = models.CharField(max_length=150, blank=True)
    schedule = models.CharField(max_length=120, blank=True)
    targets = models.TextField(blank=True)
    hold = models.BooleanField(default=False)        # its results are pulled and kept for an ATO that is named later
    gone = models.BooleanField(default=False)        # Tenable.sc no longer lists it
    seen_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["name", "remote_id"]
        constraints = [models.UniqueConstraint(fields=["connection", "remote_id"], name="uniq_sc_scan")]

    def __str__(self) -> str:
        return self.name or self.remote_id


class ScRoute(models.Model):
    """Where the results of an active scan go: an ATO, and which of the scan's hosts are that ATO's (all of them when
    none is named). A scan of a whole network has a route for each ATO it covers."""

    scan = models.ForeignKey(ScScan, on_delete=models.CASCADE, related_name="routes")
    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="sc_routes")
    hosts = models.TextField("Only these hosts", blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = ["system__acronym"]
        constraints = [models.UniqueConstraint(fields=["scan", "system"], name="uniq_sc_route")]


class ScResult(models.Model):
    """A scan result as Tenable.sc lists it and, once it was pulled, its .nessus file in the data folder."""

    connection = models.ForeignKey(ScConnection, on_delete=models.CASCADE, related_name="results")
    scan = models.ForeignKey(ScScan, null=True, blank=True, on_delete=models.SET_NULL, related_name="results")
    remote_id = models.CharField(max_length=40)
    name = models.CharField(max_length=255, blank=True)
    scan_name = models.CharField(max_length=255, blank=True)
    repository = models.CharField(max_length=200, blank=True)
    owner = models.CharField(max_length=150, blank=True)
    status = models.CharField(max_length=40, blank=True)             # as Tenable.sc words it: Completed, Running, Partial, Error...
    import_status = models.CharField(max_length=40, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    total_ips = models.PositiveIntegerField(null=True, blank=True)
    scanned_ips = models.PositiveIntegerField(null=True, blank=True)
    downloadable = models.BooleanField(default=True)
    seen_at = models.DateTimeField(default=timezone.now)
    file = models.CharField(max_length=300, blank=True)              # under the data folder, once pulled
    sha256 = models.CharField(max_length=64, blank=True)
    size = models.BigIntegerField(null=True, blank=True)
    hosts = models.PositiveIntegerField(null=True, blank=True)       # hosts in the file
    pulled_at = models.DateTimeField(null=True, blank=True)
    pull_error = models.TextField(blank=True)

    class Meta:
        ordering = ["-finished_at", "-started_at", "-id"]
        constraints = [models.UniqueConstraint(fields=["connection", "remote_id"], name="uniq_sc_result")]

    def __str__(self) -> str:
        return self.name or self.remote_id

    @property
    def finished(self) -> bool:
        return self.status.lower() in ("completed", "partial") and self.finished_at is not None

    @property
    def pulled(self) -> bool:
        return bool(self.file)


class ScApplied(models.Model):
    """A pulled result that was imported into an ATO, and the import that did it."""

    result = models.ForeignKey(ScResult, on_delete=models.CASCADE, related_name="applied")
    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="sc_applied")
    job = models.ForeignKey("ingest.Job", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    hosts = models.TextField(blank=True)
    applied_at = models.DateTimeField(default=timezone.now)
    by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = ["-applied_at"]
        constraints = [models.UniqueConstraint(fields=["result", "system"], name="uniq_sc_applied")]


class ScRepository(models.Model):
    """A repository of Tenable.sc as its records in Splunk name it (vulns/scsplunk.py), and the ATO it is. One that has
    no ATO waits for a person, or is held for an ATO that is made later; nothing of it is imported until it has one."""

    connection = models.ForeignKey("conmon.Connection", on_delete=models.CASCADE, related_name="sc_repositories")
    name = models.CharField(max_length=200)
    key = models.CharField(max_length=200)                           # the name as it is compared: lower case, no punctuation
    system = models.ForeignKey("core.System", null=True, blank=True, on_delete=models.SET_NULL, related_name="sc_repositories")
    hold = models.BooleanField(default=False)                        # kept for an ATO that is made later: not asked about again
    matched = models.BooleanField(default=False)                     # its ATO was found by its name; nobody chose it
    gone = models.BooleanField(default=False)                        # Splunk holds no record of it in the days looked at
    hosts = models.PositiveIntegerField(default=0)
    records = models.BigIntegerField(default=0)
    last_event_at = models.DateTimeField(null=True, blank=True)      # the newest record Splunk holds of it
    seen_at = models.DateTimeField(default=timezone.now)
    pulled_at = models.DateTimeField(null=True, blank=True)
    pulled_event_at = models.DateTimeField(null=True, blank=True)    # ... and the newest record there was when it was last pulled
    job = models.ForeignKey("ingest.Job", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    message = models.TextField(blank=True)

    class Meta:
        ordering = ["name"]
        constraints = [models.UniqueConstraint(fields=["connection", "key"], name="uniq_sc_repository")]

    def __str__(self) -> str:
        return self.name

    @property
    def state(self) -> str:
        return "assigned" if self.system_id else "held" if self.hold else "waiting"

