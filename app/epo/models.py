"""What Trellix ePolicy Orchestrator says of the endpoints: which it manages, when each last reported, what runs on each.

ePO is the record of endpoint protection for a site. RMF Ready reads it (epo/client.py), keeps what it said of every
system (`Endpoint`), and ties each to the asset it is (epo/sync.py), so that an asset's page, the readiness checklist and
System validation can say: managed by ePO or not, reporting or silent, which Trellix products at which versions, how old
the signatures are, whether the drive is encrypted. Nothing is written to ePO.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Server(models.Model):
    """A connection to an ePO server. Its password (or client secret) and API key are kept protected (core/secrets.py)."""

    class Kind(models.TextChoices):
        ONPREM = "onprem", "ePO on-premises (remote commands, user name and password)"
        CLOUD = "cloud", "Trellix ePO SaaS (API, client credentials)"

    name = models.CharField(max_length=120, unique=True, default="Trellix ePO")
    kind = models.CharField("Kind of server", max_length=8, choices=Kind.choices, default=Kind.ONPREM)
    base_url = models.CharField("Address", max_length=300,
                                help_text="On-premises: the address of ePO's console, https://epo.example.mil:8443. SaaS: https://api.manage.trellix.com")
    username = models.CharField("User name / client ID", max_length=200, blank=True,
                                help_text="On-premises: an ePO user with a read-only permission set. SaaS: the client ID.")
    secret = models.TextField(blank=True)                        # the password, or the client secret
    api_key = models.TextField(blank=True)                       # SaaS only: the x-api-key
    token_url = models.CharField("Token address", max_length=300, blank=True, help_text="SaaS only. Empty: https://iam.cloud.trellix.com/iam/v1.1/token")
    scope = models.CharField("Scopes", max_length=300, blank=True, help_text="SaaS only. Empty: epo.device.r epo.tags.r")
    verify_tls = models.BooleanField("Check the server's certificate", default=True)      # not read any more: it is always checked (core/outgoing.py)
    ca_file = models.CharField("Certificate authority file", max_length=500, blank=True,
                               help_text="The authority that issued ePO's certificate (PEM), where this computer does not trust it already. "
                                         "ePO installs with a certificate of its own authority.")
    timeout = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)
    every_hours = models.PositiveIntegerField("Read again every (hours)", default=0, help_text="0: only when asked.")
    # A stand-in: its systems were loaded (a lab, a demonstration), and nothing answers at its address. It is shown as
    # what it is and never contacted: not on a schedule, not when "Read now" is pressed, not by the installation's checks.
    stand_in = models.BooleanField("Stand-in (loaded data; never contacted)", default=False)
    stale_days = models.PositiveIntegerField("Not communicating after (days)", default=30,
                                             help_text="An agent that has not reached ePO for longer than this is not being managed.")
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)
    synced_at = models.DateTimeField(null=True, blank=True)
    next_run_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=8, blank=True)          # ok | failed | ""
    message = models.TextField(blank=True)
    info = models.JSONField(default=dict, blank=True)            # the server's version, the tables it offers, what the last reading held

    class Meta:
        ordering = ["name"]
        verbose_name = "ePO server"

    def __str__(self) -> str:
        return self.name

    @property
    def has_secret(self) -> bool:
        return bool(self.secret)

    @property
    def schedule_label(self) -> str:
        return "only when asked" if not self.every_hours else f"every {self.every_hours} hour{'s' if self.every_hours != 1 else ''}"


class Endpoint(models.Model):
    """One system as ePO holds it, at the last reading."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="endpoints")
    key = models.CharField(max_length=255)                       # the agent's GUID, else the name: how it is known from reading to reading
    name = models.CharField(max_length=255)
    host_key = models.CharField(max_length=255, db_index=True)   # lower case, without a domain: what an asset is matched by
    domain = models.CharField(max_length=255, blank=True)
    fqdn = models.CharField(max_length=255, blank=True)
    ip_address = models.CharField(max_length=64, blank=True)
    mac_address = models.CharField(max_length=64, blank=True)
    os_type = models.CharField(max_length=120, blank=True)
    os_version = models.CharField(max_length=120, blank=True)
    platform = models.CharField(max_length=8, blank=True)        # windows, linux, mac, ''
    user_name = models.CharField(max_length=255, blank=True)
    group_path = models.CharField(max_length=500, blank=True)    # where it sits in ePO's System Tree
    tags = models.CharField(max_length=500, blank=True)
    agent_guid = models.CharField(max_length=80, blank=True)
    agent_version = models.CharField(max_length=40, blank=True)
    managed = models.BooleanField(null=True, blank=True)         # ePO's own "managed state"
    last_update = models.DateTimeField(null=True, blank=True)    # the agent's last communication with the server
    # {"Endpoint Security Threat Prevention": "10.7.0.5786", ...}: the Trellix products ePO lists on it
    products = models.JSONField(default=dict, blank=True)
    dat_version = models.CharField(max_length=40, blank=True)    # AMCore content (or the V2 DAT)
    dat_date = models.DateTimeField(null=True, blank=True)
    engine_version = models.CharField(max_length=40, blank=True)
    # What ePO says of the drive: "encrypted", "not encrypted", "" when it holds no encryption product's report of it.
    encryption = models.CharField(max_length=20, blank=True)
    encryption_detail = models.CharField(max_length=300, blank=True)
    raw = models.JSONField(default=dict, blank=True)
    seen_at = models.DateTimeField(default=timezone.now)
    gone = models.BooleanField(default=False)                    # ePO no longer lists it
    # the asset it is, and the ATO of that asset (epo/sync.py correlate)
    asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.SET_NULL, related_name="epo_endpoints")
    system = models.ForeignKey("core.System", null=True, blank=True, on_delete=models.SET_NULL, related_name="epo_endpoints")
    matched_by = models.CharField(max_length=10, blank=True)     # name, fqdn, ip, mac

    class Meta:
        ordering = ["name"]
        constraints = [models.UniqueConstraint(fields=["server", "key"], name="uniq_epo_endpoint")]

    def __str__(self) -> str:
        return self.name

    def age_days(self, now=None) -> int | None:
        """Days since the agent last reached ePO (None when ePO does not say)."""
        if self.last_update is None:
            return None
        return max(0, ((now or timezone.now()) - self.last_update).days)

    def communicating(self, now=None) -> bool | None:
        """Whether the agent is reaching ePO: None when ePO holds no time for it."""
        age = self.age_days(now)
        if age is None:
            return None
        return age <= (self.server.stale_days or 30)


class Sync(models.Model):
    """One reading of an ePO server."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="syncs")
    started_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=8, blank=True)          # ok | failed | running
    endpoints = models.PositiveIntegerField(default=0)
    matched = models.PositiveIntegerField(default=0)
    message = models.TextField(blank=True)
    by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = ["-id"]
