from __future__ import annotations

from django.db import models
from django.utils import timezone


class PoamItem(models.Model):
    """One row of an ATO's Plan of Action and Milestones, as exported from eMASS."""

    class Status(models.TextChoices):
        ONGOING = "ongoing", "Ongoing"
        COMPLETED = "completed", "Completed"
        RISK_ACCEPTED = "accepted", "Risk accepted"
        CANCELLED = "cancelled", "Not applicable"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="poam_items")
    row = models.PositiveIntegerField(default=0, help_text="Position in the uploaded POA&M.")
    emass_id = models.CharField("POA&M item ID", max_length=40, blank=True)
    title = models.CharField(max_length=300)
    description = models.TextField("Weakness description", blank=True)
    # The "Controls / APs" cell as written, and the control ids found in it.
    controls_text = models.CharField(max_length=500, blank=True)
    control_ids = models.JSONField(default=list, blank=True)
    # "Security Checks" as written, and the STIG Vuln IDs and plugin IDs found in it.
    security_checks = models.TextField(blank=True)
    vuln_ids = models.JSONField(default=list, blank=True)
    plugin_ids = models.JSONField(default=list, blank=True)
    source = models.TextField("Source identifying vulnerability", blank=True)
    severity = models.PositiveSmallIntegerField("Raw severity (CAT)", default=2)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.ONGOING)
    scheduled_completion = models.DateField(null=True, blank=True)
    completed_on = models.DateField(null=True, blank=True)
    risk_accepted_until = models.DateField(null=True, blank=True)
    office = models.CharField("Office / POC", max_length=200, blank=True)
    resources = models.TextField("Resources required", blank=True)
    mitigations = models.TextField(blank=True)
    comments = models.TextField(blank=True)
    affected = models.TextField("Devices affected", blank=True)
    residual_risk = models.CharField(max_length=20, blank=True)
    # [{"description", "due" (ISO date or ""), "completed" (bool), "changes"}]
    milestones = models.JSONField(default=list, blank=True)
    extra = models.JSONField(default=dict, blank=True)
    imported_at = models.DateTimeField(default=timezone.now)
    # Not used since 5.6. Until then it was set while the item read Completed because every check it names had been
    # recorded as remediated on an ISSO's word (the pk of the posture.RemediationItem). Nothing sets it any more and
    # nothing reads it: posture/worklist.reapply clears it and puts the item back to Ongoing, as eMASS lists it. The
    # column stays so that the update needs no schema change.
    closed_by = models.PositiveIntegerField(null=True, blank=True)

    ACTIVE = (Status.ONGOING, Status.RISK_ACCEPTED)

    class Meta:
        ordering = ["system", "row", "id"]
        indexes = [models.Index(fields=["system", "status"])]
        verbose_name = "POA&M item"

    def __str__(self) -> str:
        return f"{self.emass_id or self.pk} {self.title[:60]}"

    @property
    def is_open(self) -> bool:
        return self.status == self.Status.ONGOING

    @property
    def is_active(self) -> bool:
        return self.status in self.ACTIVE

    @property
    def is_overdue(self) -> bool:
        return bool(self.is_open and self.scheduled_completion and self.scheduled_completion < timezone.localdate())

    @property
    def days_to_due(self) -> int | None:
        if not self.scheduled_completion:
            return None
        return (self.scheduled_completion - timezone.localdate()).days

    @property
    def has_plan(self) -> bool:
        """A scheduled completion date, a responsible office and at least one milestone: what the DAAPM asks a POA&M to identify."""
        return bool(self.scheduled_completion and self.office and self.milestones)
