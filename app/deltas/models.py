"""Deltas (5.7): a program's own hardware or software list, held against what the scans read.

The team keeps a list of its machines or of its software, in a spreadsheet of its own making. A comparison is one such
file, read as it comes: its header and its rows are kept, the person says which of its columns holds what (the page
offers its own guess), and the rows are held against the machines and the software RMF Ready knows of the program.

    Comparison   one file, its columns as they were matched, and what holding it against the scans found. Kept so that
                 the History lists it and the matching can be changed and the comparison made again.
    Ignored      a row the person said not to show again: a machine on the list that no scan is expected to see, or one
                 the scans see and the list will not hold. Kept per program and kind of list, for every later comparison.

Nothing here is part of the score, and nothing here changes the inventory: a delta is a fact to look at.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Comparison(models.Model):
    class Kind(models.TextChoices):
        HARDWARE = "hardware", "Hardware list"
        SOFTWARE = "software", "Software list"

    class Status(models.TextChoices):
        DRAFT = "draft", "Columns to match"
        DONE = "done", "Compared"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="delta_comparisons")
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.HARDWARE)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.DRAFT)
    filename = models.CharField(max_length=255, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    sheet = models.CharField(max_length=120, blank=True)          # the worksheet read, for a workbook
    header_row = models.PositiveIntegerField(default=1)           # where the header was found (1 = the first row)
    headers = models.JSONField(default=list, blank=True)           # the file's column names, as written
    rows = models.JSONField(default=list, blank=True)              # its rows below the header, as text
    notes = models.JSONField(default=list, blank=True)             # what was left out when the file was read, in words
    mapping = models.JSONField(default=dict, blank=True)           # {field: column index}; a field left out is N/A
    extras = models.JSONField(default=list, blank=True)            # columns left unmatched that are shown with the results
    counts = models.JSONField(default=dict, blank=True)            # {list_only, found_only, different, same, rows}
    result = models.JSONField(default=dict, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    compared_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"{self.get_kind_display()}: {self.filename or 'file'}"

    @property
    def done(self) -> bool:
        return self.status == self.Status.DONE


class Ignored(models.Model):
    """A row not to show again in the deltas of one program's lists of one kind."""

    class Side(models.TextChoices):
        LIST = "list", "On the list, not seen by any scan"
        FOUND = "found", "Seen by scans, not on the list"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="delta_ignored")
    kind = models.CharField(max_length=10, choices=Comparison.Kind.choices)
    side = models.CharField(max_length=6, choices=Side.choices)
    key = models.CharField(max_length=255)
    label = models.CharField(max_length=255, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["label", "key"]
        constraints = [models.UniqueConstraint(fields=["system", "kind", "side", "key"], name="uniq_delta_ignored")]

    def __str__(self) -> str:
        return self.label or self.key
