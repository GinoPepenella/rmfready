"""System validation: is a system ready to deploy, and what does the enclave it joins look like.

An ATO is a boundary. Inside it the machines sit on subnets, and it may itself sit inside another ATO (the Domain ATO
whose directory, ePO, Splunk and scanner it leans on: `core.System.parent`). This app keeps

    Subnet       the subnets of an ATO, by which its systems are grouped, filtered and scanned
    Link         a connection between two things in the picture of the enclave that the data on file does not show
                 by itself (which switch a firewall hangs off, a service one boundary uses from another)
    Run          a validation scan: a host scan (collect/) of one subnet or of chosen systems, started from here, with
                 what it found as it stood
    Evidence     what the network says of itself: the output of a device (a Cisco "show tech-support", the configuration
                 of a Juniper, Palo Alto or Fortinet firewall), and what answered when a network was asked (nmap, or the
                 discovery built in). Kept as the facts read from it (validation/netparse/), never as the text itself:
                 a configuration holds password hashes and keys, and none of that is stored.
    Discovery    one run of asking a network what is on it

Everything shown beside them (CAT I findings, the readiness checks, the ePO agent, disk encryption, the versions of
the security software, the software and firmware of the network devices) is read from where it already lives.
"""
from __future__ import annotations

import ipaddress

from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone


def parse_network(text: str):
    """'10.1.2.0/24' (or an address with a mask, '10.1.2.17/24') as a network; raises ValueError for anything else."""
    return ipaddress.ip_network((text or "").strip(), strict=False)


class Subnet(models.Model):
    class Zone(models.TextChoices):
        USER = "user", "Workstations"
        SERVER = "server", "Servers"
        MGMT = "mgmt", "Management"
        DMZ = "dmz", "DMZ / boundary"
        OTHER = "other", "Other"

    class Origin(models.TextChoices):
        PERSON = "person", "Entered by a person"
        DEVICES = "devices", "From the devices' own configuration"
        DISCOVERY = "discovery", "From what answered on the network"
        CHECKLISTS = "checklists", "From what the checklists say"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="subnets")
    name = models.CharField(max_length=80)
    cidr = models.CharField("Network", max_length=50, help_text="The subnet as it is written for a router: 10.1.20.0/24.")
    vlan = models.PositiveIntegerField("VLAN", null=True, blank=True)
    zone = models.CharField(max_length=8, choices=Zone.choices, default=Zone.USER)
    gateway = models.CharField(max_length=64, blank=True, help_text="The address of its gateway, where the picture should hang it off that device.")
    description = models.CharField(max_length=300, blank=True)
    # Shared: other ATOs use what is on it (the Domain ATO's server subnet). Drawn as such, and never scanned from a child.
    shared = models.BooleanField("Shared with the ATOs under this one", default=False)
    # Where the row comes from. What a person entered is never changed by a reading; what was read from a lesser source is
    # put right by a better one (a device's configuration before what answered, that before a checklist's comment).
    origin = models.CharField(max_length=10, choices=Origin.choices, default=Origin.PERSON)
    device = models.CharField("Routed on", max_length=255, blank=True)      # the device whose interface is its gateway, as its configuration says
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["system_id", "name"]
        constraints = [models.UniqueConstraint(fields=["system", "cidr"], name="uniq_validation_subnet")]

    def __str__(self) -> str:
        return f"{self.name} ({self.cidr})"

    def clean(self):
        try:
            network = parse_network(self.cidr)
        except ValueError as exc:
            raise ValidationError({"cidr": f"{self.cidr} is not a subnet: write it as 10.1.20.0/24."}) from exc
        if network.num_addresses > 65536:
            raise ValidationError({"cidr": "A subnet larger than a /16 is not scanned from here: name the subnets inside it."})
        self.cidr = str(network)

    @property
    def network(self):
        try:
            return parse_network(self.cidr)
        except ValueError:
            return None

    def holds(self, address: str) -> bool:
        network = self.network
        if network is None or not address:
            return False
        try:
            return ipaddress.ip_address(address.strip()) in network
        except ValueError:
            return False


class Link(models.Model):
    """A connection drawn in the picture of the enclave that somebody stated (the rest is worked out from the data).

    Either end is an asset, or a name where the thing is no asset of any ATO on file (an upstream router, a cross
    domain solution). A link between assets of two ATOs is a cross-boundary dependency.
    """

    class Kind(models.TextChoices):
        UPLINK = "uplink", "Network link"
        TRUNK = "trunk", "Trunk between switches"
        DEPENDS = "depends", "Depends on (a service)"
        MANAGES = "manages", "Manages"
        EXTERNAL = "external", "External connection (ATC / MOU / ISA)"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="links")
    a_asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.CASCADE, related_name="links_from")
    a_label = models.CharField(max_length=120, blank=True)
    b_asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.CASCADE, related_name="links_to")
    b_label = models.CharField(max_length=120, blank=True)
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.UPLINK)
    service = models.CharField(max_length=80, blank=True, help_text="What passes over it: LDAP, syslog, the ePO agent's port.")
    note = models.CharField(max_length=300, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["id"]

    def clean(self):
        if not (self.a_asset_id or self.a_label.strip()) or not (self.b_asset_id or self.b_label.strip()):
            raise ValidationError("A link has two ends: choose an asset or give a name for each.")
        if self.a_asset_id and self.a_asset_id == self.b_asset_id:
            raise ValidationError("A link has two different ends.")


class Run(models.Model):
    """A validation scan started from System validation: which systems, by whom, and what it came to."""

    class Target(models.TextChoices):
        ATO = "ato", "Every system of the ATO"
        SUBNET = "subnet", "A subnet"
        HOSTS = "hosts", "Chosen systems"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="validation_runs")
    target = models.CharField(max_length=8, choices=Target.choices, default=Target.ATO)
    subnet = models.ForeignKey(Subnet, null=True, blank=True, on_delete=models.SET_NULL, related_name="runs")
    hosts = models.TextField(blank=True)                         # one per line, for chosen systems
    label = models.CharField(max_length=160, blank=True)
    pull = models.ForeignKey("collect.Pull", null=True, blank=True, on_delete=models.SET_NULL, related_name="validation_runs")
    started_by = models.CharField(max_length=150, blank=True)
    started_at = models.DateTimeField(default=timezone.now)
    # What System validation showed when the scan had finished: {ready, blocked, checks: {key: [good, bad, unknown]}, cat1, critical}
    result = models.JSONField(default=dict, blank=True)
    note = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["-id"]


class Evidence(models.Model):
    """What the network says of itself, once: one device's output, or one asking of a network.

    `facts` holds what was read (validation/netparse/ says in which shape); the text it was read from is not kept.
    A newer reading of the same device, or of the same network with the same tool, takes the place of the older one
    in the picture: the older is kept, marked `superseded`, for whoever wants to see what changed.
    """

    class Kind(models.TextChoices):
        DEVICE = "device", "Device output"
        NMAP = "nmap", "nmap"
        SWEEP = "sweep", "Discovery (built in)"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="evidence")
    kind = models.CharField(max_length=8, choices=Kind.choices)
    name = models.CharField(max_length=255)                      # the file it came from, or what was asked
    platform = models.CharField(max_length=40, blank=True)       # cisco-ios, cisco-nxos, cisco-asa, junos, panos, fortios, gaia, eos ('' for a scan)
    device = models.CharField(max_length=255, blank=True)        # the device's own name for itself
    asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.SET_NULL, related_name="evidence")
    networks = models.TextField(blank=True)                      # a scan: the networks asked, one per line
    captured_at = models.DateTimeField(default=timezone.now)     # when the device printed it, or the network was asked
    captured_known = models.BooleanField(default=True)           # False: the output does not say when; the day it was brought in is taken
    imported_at = models.DateTimeField(default=timezone.now)
    imported_by = models.CharField(max_length=150, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    facts = models.JSONField(default=dict, blank=True)
    summary = models.JSONField(default=dict, blank=True)         # the counts shown in lists: interfaces, neighbours, hosts that answered
    superseded = models.BooleanField(default=False)

    class Meta:
        ordering = ["-captured_at", "-id"]
        verbose_name_plural = "evidence"

    def __str__(self) -> str:
        return f"{self.get_kind_display()}: {self.device or self.name}"

    @property
    def is_scan(self) -> bool:
        return self.kind in (self.Kind.NMAP, self.Kind.SWEEP)

    @property
    def age_days(self) -> int:
        return max(0, (timezone.now() - self.captured_at).days)


class Discovery(models.Model):
    """One run of asking a network what is on it: by nmap where it is installed, else by the questions RMF Ready asks
    itself (collect/probe.py). No login is made to anything."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Waiting"
        RUNNING = "running", "Running"
        DONE = "done", "Finished"
        STOPPED = "stopped", "Stopped"
        FAILED = "failed", "Failed"

    class Depth(models.TextChoices):
        QUICK = "quick", "Which addresses answer"
        PORTS = "ports", "What answers, and what it is (ports and services)"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="discoveries")
    networks = models.TextField()                                # what is asked: subnets, ranges, addresses
    depth = models.CharField(max_length=8, choices=Depth.choices, default=Depth.PORTS)
    tool = models.CharField(max_length=12, blank=True)           # nmap, builtin
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.QUEUED)
    started_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    heartbeat_at = models.DateTimeField(null=True, blank=True)
    total = models.PositiveIntegerField(default=0)               # addresses asked
    done = models.PositiveIntegerField(default=0)
    found = models.PositiveIntegerField(default=0)               # of them, that answered
    message = models.CharField(max_length=400, blank=True)
    log = models.TextField(blank=True)
    stop_requested = models.BooleanField(default=False)
    evidence = models.ForeignKey(Evidence, null=True, blank=True, on_delete=models.SET_NULL, related_name="runs")

    class Meta:
        ordering = ["-id"]
        verbose_name_plural = "discoveries"

    @property
    def finished(self) -> bool:
        return self.status in (self.Status.DONE, self.Status.STOPPED, self.Status.FAILED)

    @property
    def percent(self) -> int:
        return int(100 * self.done / self.total) if self.total else (100 if self.finished else 0)
