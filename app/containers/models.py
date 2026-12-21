"""Which hosts run containers, and what the containers are called. Nothing here is part of the score.

    Reading           what the last host scan of a Linux host read: the engines and the names (containers/hostscan.py)
    NessusSighting    a Nessus scan saw Docker or Podman on a host (containers/nessus.py)
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Reading(models.Model):
    """What the last host scan read of containers on one host."""

    facts = models.OneToOneField("collect.HostFacts", on_delete=models.CASCADE, related_name="container_reading")
    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="container_readings")
    read_at = models.DateTimeField(default=timezone.now)
    account = models.CharField(max_length=150, blank=True)      # the account the scan logged in as
    as_root = models.BooleanField(default=False)                # what only root can read was read
    engines = models.JSONField(default=list, blank=True)        # [{engine, version}]
    containers = models.JSONField(default=list, blank=True)     # [{name, engine, owner}]
    unread = models.JSONField(default=list, blank=True)         # what was not read, in plain words

    class Meta:
        ordering = ["facts__name"]

    def __str__(self) -> str:
        return f"containers of {self.facts_id}"


class NessusSighting(models.Model):
    """A Nessus scan says a container engine is on a host: one row per host and plugin, as the newest scan of that host
    said it. The plugin's own output is kept as it was written; nothing is read out of it."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="container_sightings")
    asset = models.ForeignKey("core.Asset", on_delete=models.CASCADE, related_name="container_sightings")
    plugin_id = models.PositiveIntegerField()
    plugin_name = models.CharField(max_length=400, blank=True)
    engine = models.CharField(max_length=12, blank=True)         # docker, podman, containerd, cri-o
    output = models.TextField(blank=True)
    seen_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["asset_id", "plugin_id"]
        constraints = [models.UniqueConstraint(fields=["asset", "plugin_id"], name="uniq_container_sighting")]
