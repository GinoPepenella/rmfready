from __future__ import annotations

from django.db import models
from django.utils import timezone


class Snapshot(models.Model):
    """The posture of one ATO on one day: the score and the counts behind it, kept for trend lines.

    One row per ATO per day, rewritten whenever that ATO's data changes during the day (including
    by an undo), so the last row of a day is the posture the day ended with.
    """

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="snapshots")
    day = models.DateField(db_index=True)
    taken_at = models.DateTimeField(default=timezone.now)
    score = models.FloatField(null=True, blank=True)
    raw_score = models.FloatField(null=True, blank=True)   # the same as `score` since 5.6: nothing caps the score any more
    verdict = models.CharField(max_length=24, blank=True)  # the rating: Superior ... Unsatisfactory (posture/scale.py)
    # Pillar scores and every count the scoring engine used (posture/facts.py).
    data = models.JSONField(default=dict)

    class Meta:
        ordering = ["day"]
        constraints = [models.UniqueConstraint(fields=["system", "day"], name="uniq_snapshot_per_day")]

    def __str__(self) -> str:
        return f"{self.system} {self.day}"


class RemediationItem(models.Model):
    """A STIG rule on an ATO's remediation checklist: work to do (posture/worklist.py).

    Rules that are open are put on the checklist, noted, and the checklist is exported for the people
    who fix them. It is a to-do list: it changes no finding and no score. A rule is closed by the
    evidence, a newer checklist that reports it fixed.

    NOT USED SINCE 5.6, KEPT IN THE DATABASE: the state "validated" and the fields `validated_by`,
    `validated_on`, `validated_at`, `recorded_by`, `evidence` and `assets`. Until 5.6 a rule on the list
    could be recorded as remediated on an ISSO's word, which closed its open findings until newer
    evidence said otherwise. That let a program change its own numbers, and it was taken out. Rows in
    that state stay where they are (nothing lists, counts or reads them, and nothing deletes them), and
    the columns stay so that the update needs no schema change. The choice label below is left as it was
    for the same reason: changing it would make a migration.

    No `auto_now` fields: an undo must bring back the stored values exactly (core/undo.py).
    """

    class State(models.TextChoices):
        TODO = "todo", "To fix"
        VALIDATED = "validated", "Remediated (validated)"   # not used since 5.6 (see above)

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="remediation_items")
    rule = models.ForeignKey("stigs.Rule", on_delete=models.CASCADE, related_name="remediation_items")
    state = models.CharField(max_length=10, choices=State.choices, default=State.TODO)
    # What the people who fix it need to know; goes into the export.
    note = models.TextField(blank=True)
    added_by = models.CharField(max_length=150, blank=True)
    added_at = models.DateTimeField(default=timezone.now)

    # Not used since 5.6 (see the class docstring): what was recorded when a fix was validated on an ISSO's word.
    validated_by = models.CharField(max_length=200, blank=True)
    validated_on = models.DateField(null=True, blank=True)
    validated_at = models.DateTimeField(null=True, blank=True)
    recorded_by = models.CharField(max_length=150, blank=True)
    evidence = models.TextField(blank=True)
    # Not used since 5.6: the assets (core.Asset ids) the rule was open on when the fix was validated.
    assets = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["rule__severity", "rule__benchmark__title", "rule__vuln_num", "id"]
        constraints = [
            models.UniqueConstraint(fields=["system", "rule"], condition=models.Q(state="todo"), name="uniq_remediation_todo"),
        ]
        indexes = [models.Index(fields=["system", "state"], name="posture_rem_state_idx")]
        verbose_name = "remediation checklist item"

    def __str__(self) -> str:
        return f"{self.system}: {self.rule.vuln_num} ({self.get_state_display()})"
