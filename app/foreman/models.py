"""What Foreman (or Red Hat Satellite, which is Foreman with Katello) says of the systems: which it knows, when each
last checked in, which content it is given.

A new system is brought in on its own checklist (deployment/): one of its lines asks that it be a content host of the
organization's Foreman, so that it takes its packages from there and is patched with the rest. RMF Ready reads Foreman
(foreman/client.py: read-only GETs of its API), keeps what it said of every host (`Host`) and ties each to the asset it
is (foreman/sync.py), as it does for Trellix ePO. Nothing is written to Foreman.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Server(models.Model):
    """A connection to a Foreman or Satellite server. Its password (or personal access token) is kept protected."""

    name = models.CharField(max_length=120, unique=True, default="Foreman")
    base_url = models.CharField("Address", max_length=300, help_text="The address of Foreman's web interface, https://foreman.example.mil")
    username = models.CharField("User name", max_length=200, help_text="A Foreman user with the Viewer role (read-only) over the organizations and locations of the hosts.")
    secret = models.TextField(blank=True)                        # the password, or a personal access token
    verify_tls = models.BooleanField("Check the server's certificate", default=True)      # not read any more: it is always checked (core/outgoing.py)
    ca_file = models.CharField("Certificate authority file", max_length=500, blank=True,
                               help_text="The authority that issued Foreman's certificate (PEM), where this computer does not trust it already: "
                                         "on the Foreman server, /etc/pki/katello/certs/katello-server-ca.crt (Satellite) or the CA the installer was given.")
    timeout = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)
    every_hours = models.PositiveIntegerField("Read again every (hours)", default=0, help_text="0: only when asked.")
    checkin_days = models.PositiveIntegerField("Not checking in after (days)", default=7,
                                               help_text="A host that has not checked in to Foreman for longer than this is not taking its content from it.")
    # A stand-in: its hosts were loaded (a demonstration), and nothing answers at its address. It is never contacted.
    stand_in = models.BooleanField("Stand-in (loaded data; never contacted)", default=False)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)
    synced_at = models.DateTimeField(null=True, blank=True)
    next_run_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=8, blank=True)          # ok | failed | ""
    message = models.TextField(blank=True)
    info = models.JSONField(default=dict, blank=True)            # the version, Katello or not, what the last reading held

    class Meta:
        ordering = ["name"]
        verbose_name = "Foreman server"

    def __str__(self) -> str:
        return self.name

    @property
    def has_secret(self) -> bool:
        return bool(self.secret)

    @property
    def hostname(self) -> str:
        from urllib.parse import urlsplit

        return (urlsplit(self.base_url).hostname or "").lower()

    @property
    def schedule_label(self) -> str:
        return "only when asked" if not self.every_hours else f"every {self.every_hours} hour{'s' if self.every_hours != 1 else ''}"


class Host(models.Model):
    """One host as Foreman holds it, at the last reading."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="hosts")
    foreman_id = models.PositiveBigIntegerField()
    name = models.CharField(max_length=255)                      # as Foreman names it (usually the full name)
    host_key = models.CharField(max_length=255, db_index=True)   # lower case, without a domain: what an asset is matched by
    ip_address = models.CharField(max_length=64, blank=True)
    mac_address = models.CharField(max_length=64, blank=True)
    os = models.CharField("Operating system", max_length=160, blank=True)
    organization = models.CharField(max_length=160, blank=True)
    location = models.CharField(max_length=160, blank=True)
    hostgroup = models.CharField(max_length=300, blank=True)
    lifecycle_environment = models.CharField(max_length=160, blank=True)
    content_view = models.CharField(max_length=300, blank=True)
    content_source = models.CharField(max_length=255, blank=True)   # the smart proxy (capsule) that serves its content
    registered = models.BooleanField(default=False)              # a content host (subscription-manager registered it)
    registered_at = models.DateTimeField(null=True, blank=True)
    last_checkin = models.DateTimeField(null=True, blank=True)   # its last check-in (Katello's subscription facet)
    last_report = models.DateTimeField(null=True, blank=True)    # its last configuration report (Puppet, Ansible)
    subscription_status = models.CharField(max_length=80, blank=True)
    global_status = models.CharField(max_length=40, blank=True)
    errata = models.JSONField(default=dict, blank=True)          # {"security": n, "bugfix": n, "enhancement": n} applicable to it
    upgradable = models.PositiveIntegerField(null=True, blank=True)
    raw = models.JSONField(default=dict, blank=True)
    seen_at = models.DateTimeField(default=timezone.now)
    gone = models.BooleanField(default=False)                    # Foreman no longer lists it
    asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.SET_NULL, related_name="foreman_hosts")
    system = models.ForeignKey("core.System", null=True, blank=True, on_delete=models.SET_NULL, related_name="foreman_hosts")
    matched_by = models.CharField(max_length=10, blank=True)     # name, fqdn, mac, ip

    class Meta:
        ordering = ["name"]
        constraints = [models.UniqueConstraint(fields=["server", "foreman_id"], name="uniq_foreman_host")]

    def __str__(self) -> str:
        return self.name

    def checkin_age(self, now=None) -> int | None:
        """Days since the host last checked in (its configuration report where it has no check-in), None when Foreman holds neither."""
        moment = self.last_checkin or self.last_report
        if moment is None:
            return None
        return max(0, ((now or timezone.now()) - moment).days)

    def checking_in(self, now=None) -> bool | None:
        age = self.checkin_age(now)
        if age is None:
            return None
        return age <= (self.server.checkin_days or 7)


class Sync(models.Model):
    """One reading of a Foreman server."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="syncs")
    started_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=8, blank=True)          # ok | failed | running
    hosts = models.PositiveIntegerField(default=0)
    matched = models.PositiveIntegerField(default=0)
    message = models.TextField(blank=True)
    by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = ["-id"]
