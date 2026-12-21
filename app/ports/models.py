"""Ports and the PPSM: which ports are open on a program's hosts, and whether each is registered in its PPSM.

Three ways a port is known, kept apart because they are three kinds of evidence:

    read on the host    the listening sockets a host scan read in its login (`ss`/`netstat` on Linux, Get-NetTCPConnection
                        and Get-NetUDPEndpoint where a Windows host is read with PowerShell): every port the host listens
                        on, TCP and UDP, with the address it is bound to and, where the account may see it, the process.
                        One `Observation` per host, protocol and port; replaced by the next scan that reads the host.
    a port scan         RMF Ready connecting to each port of a list from where it runs (TCP only, a plain connection
                        closed at once, or nmap -sT where it is installed): what the network lets through. A `PortScan`
                        with its `Observation` rows; a host scanned again has its rows replaced.
    network evidence    an nmap result brought in, or a discovery (validation.Evidence): read where it is, not copied.

The PPSM is the program's registration of the ports, protocols and services it uses (`Ppsm`, one version per upload,
with its `PpsmEntry` rows). What is open is held against it (ports/compare.py). Nothing here is part of the score.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class PortScan(models.Model):
    """One run of asking hosts, over the network, which ports accept a connection."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Waiting"
        RUNNING = "running", "Running"
        DONE = "done", "Finished"
        STOPPED = "stopped", "Stopped"
        FAILED = "failed", "Failed"

    class PortSet(models.TextChoices):
        COMMON = "common", "Common ports (about 100)"
        LOW = "low", "1–1024 and the usual higher ports"
        ALL = "all", "Every port (1–65535)"
        LIST = "list", "These ports"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="port_scans")
    name = models.CharField(max_length=160)                      # what was asked, in words: "The systems of PRGM2", a host scan's name
    targets = models.TextField()                                 # one per line: "address" or "address name"
    port_set = models.CharField(max_length=8, choices=PortSet.choices, default=PortSet.COMMON)
    port_list = models.CharField(max_length=500, blank=True)     # for "These ports": 22, 80, 8000-8100
    tool = models.CharField(max_length=12, blank=True)           # nmap, builtin
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.QUEUED)
    started_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    heartbeat_at = models.DateTimeField(null=True, blank=True)
    total = models.PositiveIntegerField(default=0)               # hosts asked
    done = models.PositiveIntegerField(default=0)
    found = models.PositiveIntegerField(default=0)               # of them, with at least one port open
    ports = models.PositiveIntegerField(default=0)               # ports asked of each host
    message = models.CharField(max_length=400, blank=True)
    log = models.TextField(blank=True)
    stop_requested = models.BooleanField(default=False)

    class Meta:
        ordering = ["-id"]

    def __str__(self) -> str:
        return f"{self.name} ({self.get_status_display()})"

    @property
    def finished(self) -> bool:
        return self.status in (self.Status.DONE, self.Status.STOPPED, self.Status.FAILED)

    @property
    def percent(self) -> int:
        return int(100 * self.done / self.total) if self.total else (100 if self.finished else 0)


class Observation(models.Model):
    """One port open on one host, as one source saw it."""

    class Source(models.TextChoices):
        HOST = "host", "Read on the host"
        SCAN = "scan", "Port scan"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="port_observations")
    source = models.CharField(max_length=6, choices=Source.choices)
    host = models.CharField(max_length=255)                      # the host as it is known: its HostFacts key (read on it), its address (a port scan)
    name = models.CharField(max_length=255, blank=True)          # what to call it on a page
    address = models.CharField(max_length=64, blank=True)
    asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.SET_NULL, related_name="port_observations")
    facts = models.ForeignKey("collect.HostFacts", null=True, blank=True, on_delete=models.CASCADE, related_name="port_observations")
    scan = models.ForeignKey(PortScan, null=True, blank=True, on_delete=models.SET_NULL, related_name="observations")
    protocol = models.CharField(max_length=3)                    # tcp, udp
    port = models.PositiveIntegerField()
    bound = models.CharField(max_length=300, blank=True)         # the addresses it listens on (read on the host); '' from a port scan
    exposed = models.BooleanField(default=True)                  # False: it listens on the loopback address only, and nothing else can reach it
    process = models.CharField(max_length=200, blank=True)
    service = models.CharField(max_length=120, blank=True)       # what the port usually is, or what nmap called it
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["name", "protocol", "port"]
        constraints = [models.UniqueConstraint(fields=["system", "source", "host", "protocol", "port"], name="uniq_port_observation")]
        indexes = [models.Index(fields=["system", "protocol", "port"])]

    def __str__(self) -> str:
        return f"{self.name or self.host} {self.port}/{self.protocol}"


class Ppsm(models.Model):
    """One version of a program's PPSM registration, as it was uploaded. The newest that is not a draft is the one held."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="ppsm_versions")
    filename = models.CharField(max_length=255)
    sha256 = models.CharField(max_length=64, blank=True)
    uploaded_by = models.CharField(max_length=150, blank=True)
    uploaded_at = models.DateTimeField(default=timezone.now)
    draft = models.BooleanField(default=True)                    # uploaded, columns not yet confirmed
    current = models.BooleanField(default=False)                 # the version held against what is open
    sheet = models.CharField(max_length=120, blank=True)
    header_row = models.PositiveIntegerField(default=0)          # (counted from 0) the row that names the columns
    raw = models.JSONField(default=list, blank=True)             # a draft: the rows of the sheet as read (the header and what is below it)
    columns = models.JSONField(default=dict, blank=True)         # field -> column index, as confirmed
    entries_count = models.PositiveIntegerField(default=0)
    skipped = models.JSONField(default=list, blank=True)         # [{row, why}] rows that named no port

    class Meta:
        ordering = ["-uploaded_at", "-id"]
        verbose_name = "PPSM version"

    def __str__(self) -> str:
        return f"{self.system_id}: {self.filename}"


class PpsmEntry(models.Model):
    """One line of a PPSM: a port or a range of ports, its protocol and its service."""

    ppsm = models.ForeignKey(Ppsm, on_delete=models.CASCADE, related_name="entries")
    row = models.PositiveIntegerField(default=0)                 # the row of the file it came from (counted from 1)
    port_low = models.PositiveIntegerField()
    port_high = models.PositiveIntegerField()
    protocol = models.CharField(max_length=4)                    # tcp, udp, both
    service = models.CharField(max_length=200, blank=True)
    direction = models.CharField(max_length=120, blank=True)
    boundary = models.CharField(max_length=300, blank=True)
    data_service = models.CharField(max_length=200, blank=True)
    approved = models.BooleanField(null=True)                    # None: the file does not say
    note = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["port_low", "protocol"]

    def __str__(self) -> str:
        return f"{self.ports} {self.protocol}"

    @property
    def ports(self) -> str:
        return str(self.port_low) if self.port_low == self.port_high else f"{self.port_low}–{self.port_high}"

    @property
    def protocol_label(self) -> str:
        return {"tcp": "TCP", "udp": "UDP", "both": "TCP/UDP"}.get(self.protocol, self.protocol.upper())

    @property
    def outbound(self) -> bool:
        """A line for what the hosts send out, not for what they serve: no host listens for it."""
        words = "".join(ch for ch in self.direction.lower() if ch.isalpha())
        return (words.startswith(("outbound", "egress")) or words == "out") and not words.startswith(("outboundinbound", "outboundandinbound"))

    def covers(self, protocol: str, port: int) -> bool:
        return self.port_low <= port <= self.port_high and self.protocol in (protocol, "both")
