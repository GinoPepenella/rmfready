"""Continuous monitoring: what a monitoring platform says, kept beside the evidence.

The platform this is written for is Qmulos (Q-Compliance, Q-Audit, Q-BA2), which runs as applications on Splunk: what
it knows lies in Splunk's KV store (the systems, the controls and their assessments), in indexes behind data models
(the audit events), and in saved searches that fire alerts. All of it is reached through Splunk's REST interface, so
that is what a `Connection` is. Nothing here is particular to one version of Qmulos: what a connection holds is
*discovered* (conmon/discover.py), each thing worth reading becomes a `Feed`, and a person can add any search of their
own. An export saved to a file feeds the same tables without a connection (conmon/files.py).

What a feed returns is kept twice: as it came (`Snapshot`, so that every figure can be opened as the rows behind it),
and, for the two kinds this application can hold against its own evidence, read into `ControlReading` (what the
platform says of a control) and `HostReading` (which hosts send it their audit records).

Nothing here changes a score. The evidence on file answers the controls; the monitoring says whether it still holds.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Connection(models.Model):
    """A monitoring platform this installation reads from: the Splunk a Qmulos deployment runs on."""

    class Auth(models.TextChoices):
        TOKEN = "token", "Authentication token"
        BASIC = "basic", "User name and password"

    name = models.CharField(max_length=120, unique=True)
    base_url = models.CharField("Management address", max_length=300,
                                help_text="Splunk's management port, not the web interface: https://splunk.example.mil:8089")
    auth = models.CharField(max_length=8, choices=Auth.choices, default=Auth.TOKEN)
    username = models.CharField(max_length=150, blank=True)
    # Protected by the operating system for the person who saved it (core/secrets.py); never shown again.
    secret = models.TextField(blank=True)
    verify_tls = models.BooleanField("Check the server's certificate", default=True)      # not read any more: it is always checked (core/outgoing.py)
    ca_file = models.CharField("Certificate authority file", max_length=500, blank=True,
                               help_text="A .pem file with the authority that issued the server's certificate, when Windows does not already trust it.")
    timeout = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=8, blank=True)          # ok | failed | ""
    message = models.TextField(blank=True)
    info = models.JSONField(default=dict, blank=True)            # the server and the account, as last seen
    discovered = models.JSONField(default=dict, blank=True)      # what the platform holds, as last looked (discover.py)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    @property
    def has_secret(self) -> bool:
        return bool(self.secret)


class SystemLink(models.Model):
    """Which ATO a system of the monitoring platform is. Q-Compliance knows every system by a name of its own; rows that
    name a system are read into the ATO it is linked to, and rows of a system that is linked to none are left out."""

    remote = models.CharField("Name on the platform", max_length=200)
    remote_key = models.CharField(max_length=200, unique=True)   # the name as it is compared: lower case, no punctuation
    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="monitoring_links")

    class Meta:
        ordering = ["remote"]

    def __str__(self) -> str:
        return f"{self.remote} = {self.system_id}"


class Feed(models.Model):
    """One thing read again and again: a KV store collection, a search, the alerts that fired, the hosts that report."""

    class Kind(models.TextChoices):
        QMULOS = "qmulos", "Q-Compliance"
        KVSTORE = "kvstore", "KV store collection"
        SEARCH = "search", "Search"
        SAVED = "saved", "Saved search"
        ALERTS = "alerts", "Alerts that fired"
        HOSTS = "hosts", "Hosts that report"
        INDEXES = "indexes", "Splunk indexes"
        FILE = "file", "Exported files"

    class Role(models.TextChoices):
        CONTROLS = "controls", "Control status"
        HOSTS = "hosts", "Audit coverage (hosts that report)"
        LOGS = "logs", "Logs each host sends"
        ALERTS = "alerts", "Alerts"
        FINDINGS = "findings", "Findings"
        POAM = "poam", "POA&M"
        SYSTEMS = "systems", "Systems"
        EVENTS = "events", "Audit activity"
        DATASET = "dataset", "Other data"

    connection = models.ForeignKey(Connection, null=True, blank=True, on_delete=models.CASCADE, related_name="feeds")
    name = models.CharField(max_length=160)
    # What a feed this program makes by itself is for ("q.controls", "s.logs", ...: conmon/sync.py): the pages find
    # their figures by it. Empty for a feed a person added.
    purpose = models.CharField(max_length=24, blank=True, db_index=True)
    kind = models.CharField(max_length=8, choices=Kind.choices)
    product = models.CharField(max_length=40, blank=True)        # "Q-Compliance", "Q-Audit", ... where discovery could tell
    app = models.CharField("Splunk app", max_length=120, blank=True)
    source = models.TextField(blank=True, help_text="The collection's name, the saved search's name, or the search itself.")
    earliest = models.CharField("Look back", max_length=40, blank=True, default="-24h", help_text="For a search: -24h, -7d, -30d@d.")
    role = models.CharField(max_length=10, choices=Role.choices, default=Role.DATASET)
    # Which column holds what: {"control": "control_id", "status": "state", "system": "system_name", ...} (mapping.py).
    mapping = models.JSONField(default=dict, blank=True)
    # The ATO the rows belong to when they do not name a system themselves.
    system = models.ForeignKey("core.System", null=True, blank=True, on_delete=models.SET_NULL, related_name="monitoring_feeds")
    file_pattern = models.CharField(max_length=200, blank=True, help_text="For exported files: the names this feed takes, e.g. *control*status*.csv")
    every_minutes = models.PositiveIntegerField(default=60)
    max_rows = models.PositiveIntegerField(default=50000)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_status = models.CharField(max_length=8, blank=True)
    last_message = models.TextField(blank=True)
    last_rows = models.PositiveIntegerField(default=0)
    next_run_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["role", "name"]

    def __str__(self) -> str:
        return self.name

    @property
    def schedule_label(self) -> str:
        if self.kind == self.Kind.FILE:
            return "When a file arrives"
        minutes = self.every_minutes
        if minutes % 1440 == 0:
            return "Every day" if minutes == 1440 else f"Every {minutes // 1440} days"
        if minutes % 60 == 0:
            return "Every hour" if minutes == 60 else f"Every {minutes // 60} hours"
        return f"Every {minutes} minutes"


class Snapshot(models.Model):
    """What a feed returned at one moment: the rows as they came, compressed. The newest few of each feed are kept."""

    feed = models.ForeignKey(Feed, on_delete=models.CASCADE, related_name="snapshots")
    fetched_at = models.DateTimeField(default=timezone.now, db_index=True)
    rows = models.PositiveIntegerField(default=0)
    columns = models.JSONField(default=list, blank=True)
    data = models.BinaryField(default=b"")                       # gzip of one JSON object per line
    sha256 = models.CharField(max_length=64, blank=True)
    origin = models.CharField(max_length=255, blank=True)        # the file it came from, for a feed fed by files
    truncated = models.BooleanField(default=False)

    class Meta:
        ordering = ["-fetched_at", "-id"]


class ControlReading(models.Model):
    """What the monitoring platform says of one control of one ATO, as last read."""

    class Status(models.TextChoices):
        COMPLIANT = "compliant", "Compliant"
        PARTIAL = "partial", "Partially compliant"
        NONCOMPLIANT = "noncompliant", "Not compliant"
        NOT_ASSESSED = "unassessed", "Not assessed"
        NOT_APPLICABLE = "na", "Not applicable"
        INHERITED = "inherited", "Inherited"
        UNKNOWN = "unknown", "Not recognised"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="control_readings")
    feed = models.ForeignKey(Feed, on_delete=models.CASCADE, related_name="control_readings")
    control_id = models.CharField(max_length=20, db_index=True)   # as this application writes it: AC-2(1)
    status = models.CharField(max_length=12, choices=Status.choices)
    raw_status = models.CharField(max_length=200, blank=True)     # as the platform wrote it
    score = models.FloatField(null=True, blank=True)
    assessed_at = models.DateTimeField(null=True, blank=True)
    detail = models.JSONField(default=dict, blank=True)
    observed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["system", "feed", "control_id"], name="uniq_control_reading")]


class HostReading(models.Model):
    """A host the monitoring platform receives records from, and when it last did."""

    feed = models.ForeignKey(Feed, on_delete=models.CASCADE, related_name="host_readings")
    host = models.CharField(max_length=255)
    host_key = models.CharField(max_length=255, db_index=True)   # lower case, without a domain
    last_event_at = models.DateTimeField(null=True, blank=True)
    events = models.BigIntegerField(null=True, blank=True)
    detail = models.JSONField(default=dict, blank=True)
    observed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["feed", "host_key"], name="uniq_host_reading")]


class LogReading(models.Model):
    """One log of one host, as Splunk last received it: a Windows host's Security log, a Linux host's audit log."""

    feed = models.ForeignKey(Feed, on_delete=models.CASCADE, related_name="log_readings")
    host = models.CharField(max_length=255)
    host_key = models.CharField(max_length=255, db_index=True)   # lower case, without a domain
    log = models.CharField(max_length=20)                         # win_security, win_application, win_system, messages, secure, audit, journal
    last_event_at = models.DateTimeField(null=True, blank=True)
    events = models.BigIntegerField(null=True, blank=True)
    sourcetypes = models.CharField(max_length=255, blank=True)
    observed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["feed", "host_key", "log"], name="uniq_log_reading")]


class Metric(models.Model):
    """One figure a day, for the trend lines: how many controls the platform calls compliant, how many hosts report."""

    system = models.ForeignKey("core.System", null=True, blank=True, on_delete=models.CASCADE, related_name="monitoring_metrics")
    key = models.CharField(max_length=60)
    day = models.DateField()
    value = models.FloatField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["system", "key", "day"], name="uniq_metric_per_day")]
        ordering = ["day"]
