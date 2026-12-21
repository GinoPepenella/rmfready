from django.db import models
from django.utils import timezone


class Report(models.Model):
    """A report somebody tailored and kept: a base template, the chapters chosen from it, and what the cover says.

    Nothing of a report's content is stored: it is written from the data on file each time it is opened, so a saved
    report is always of today. What is kept is the choice."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="reports")
    name = models.CharField(max_length=160)
    template = models.CharField(max_length=40)
    sections = models.JSONField(default=list, blank=True)
    title = models.CharField(max_length=200, blank=True)
    prepared_by = models.CharField(max_length=200, blank=True)
    prepared_for = models.CharField(max_length=200, blank=True)
    cover = models.BooleanField(default=True)
    contents = models.BooleanField(default=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["name", "pk"]

    def __str__(self) -> str:
        return self.name
