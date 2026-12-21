from __future__ import annotations

from pathlib import Path

from django.conf import settings
from django.db import models
from django.utils import timezone


class Job(models.Model):
    """A unit of background work: one upload (any number of files), or an undo / redo.

    Jobs run one at a time, in order, so an import never interleaves with an undo of the same data.
    """

    class Kind(models.TextChoices):
        IMPORT = "import", "Import"
        UNDO = "undo", "Undo"
        REDO = "redo", "Redo"

    class Status(models.TextChoices):
        STAGING = "staging", "Uploading"  # files are still arriving; the runner leaves it alone
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        DONE = "done", "Done"
        FAILED = "failed", "Failed"

    kind = models.CharField(max_length=8, choices=Kind.choices, default=Kind.IMPORT)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.QUEUED, db_index=True)
    # Ties the files of one browser upload together until it is started.
    token = models.CharField(max_length=40, blank=True, db_index=True)
    system = models.ForeignKey("core.System", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    label = models.CharField(max_length=300, blank=True)
    username = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    total = models.PositiveIntegerField(default=0)
    done = models.PositiveIntegerField(default=0)
    message = models.TextField(blank=True)
    summary = models.JSONField(default=dict, blank=True)
    # The undo-history entry this job produced (an import) or acts on (an undo / redo).
    action = models.ForeignKey("core.Action", null=True, blank=True, on_delete=models.SET_NULL, related_name="jobs")
    # An import from a folder: where the files are taken from (as the person named it), the watched folder it was
    # started for, and how it is to be read ({"recursive": bool, "reimport": bool}). Empty for an upload.
    source_path = models.TextField(blank=True)
    source = models.ForeignKey("ingest.Source", null=True, blank=True, on_delete=models.SET_NULL, related_name="jobs")
    options = models.JSONField(default=dict, blank=True)
    # What a running job is doing ("scanning", "copying", "importing") and how many files it has come across so far.
    phase = models.CharField(max_length=12, blank=True)
    found = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["-id"]

    def __str__(self) -> str:
        return self.label or f"{self.get_kind_display()} {self.pk}"

    PHASES = {"scanning": "Looking through the folder", "copying": "Reading the files", "importing": "Importing"}

    @property
    def phase_label(self) -> str:
        return self.PHASES.get(self.phase, "")

    @property
    def is_finished(self) -> bool:
        return self.status in (self.Status.DONE, self.Status.FAILED)

    @property
    def percent(self) -> int:
        if self.status == self.Status.DONE:
            return 100
        return int(100 * self.done / self.total) if self.total else 0

    @property
    def seconds(self) -> float | None:
        if not self.started_at:
            return None
        return ((self.finished_at or timezone.now()) - self.started_at).total_seconds()


class ImportFile(models.Model):
    """One file of an upload (or one member of an uploaded .zip) and what became of it."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        DONE = "done", "Imported"
        SKIPPED = "skipped", "Skipped"
        FAILED = "failed", "Failed"

    job = models.ForeignKey(Job, on_delete=models.CASCADE, related_name="files")
    name = models.CharField(max_length=255)
    archive = models.CharField(max_length=255, blank=True, help_text="The archive this file came out of, if any.")
    # Where the file lay under the folder it was imported from ("2026-11/acas/core.nessus"); empty for an upload.
    origin = models.TextField(blank=True)
    stored_path = models.CharField(max_length=500, blank=True)
    size = models.BigIntegerField(default=0)
    sha256 = models.CharField(max_length=64, blank=True)
    kind = models.CharField(max_length=12, blank=True)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.QUEUED)
    message = models.TextField(blank=True)
    summary = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return self.name

    @property
    def absolute_path(self) -> Path:
        return Path(settings.UPLOAD_DIR) / self.stored_path


class RunnerLease(models.Model):
    """Which process is working the job queue right now (one row, id 1).

    A runner renews its heartbeat while it works; another process may take over only when the
    heartbeat has gone stale, which is what makes one-job-at-a-time hold across processes.
    """

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    owner = models.CharField(max_length=120, blank=True)
    heartbeat = models.DateTimeField(null=True, blank=True)


class Source(models.Model):
    """A folder evidence is taken from again and again: a share the scanners write to, a drop folder, an export directory.

    Importing from it again leaves alone every file that has not changed since it was read (`SeenFile`), so a watched
    folder costs nothing while nothing new arrives, and what arrives is on file without anybody uploading it.
    """

    class Schedule(models.TextChoices):
        MANUAL = "manual", "Only when asked"
        START = "start", "Each time the program starts"
        INTERVAL = "interval", "At an interval"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="sources")
    name = models.CharField(max_length=120)
    path = models.TextField(help_text="A folder on this computer or on a share: D:\\Evidence, \\\\server\\share\\scans, /mnt/evidence.")
    recursive = models.BooleanField("Include the folders inside it", default=True)
    schedule = models.CharField(max_length=10, choices=Schedule.choices, default=Schedule.MANUAL)
    every_minutes = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150, blank=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_status = models.CharField(max_length=8, blank=True)
    last_message = models.TextField(blank=True)
    next_run_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["system__acronym", "name"]
        constraints = [models.UniqueConstraint(fields=["system", "name"], name="uniq_source_name_per_ato")]

    def __str__(self) -> str:
        return self.name

    @property
    def schedule_label(self) -> str:
        if self.schedule == self.Schedule.INTERVAL:
            minutes = self.every_minutes
            if minutes % 1440 == 0:
                return f"Every {minutes // 1440} day{'s' if minutes != 1440 else ''}" if minutes != 1440 else "Every day"
            if minutes % 60 == 0:
                return f"Every {minutes // 60} hours" if minutes != 60 else "Every hour"
            return f"Every {minutes} minutes"
        return self.get_schedule_display()


class SeenFile(models.Model):
    """What an import from a folder made of one file there.

    The next import of the same folder compares a file's size and time of change with this record and leaves the file
    alone when both are as they were: it is neither copied nor read again. The record names the history entry of the
    import that read the file, so that a file whose import was undone is read again, and the version of the program,
    so that a newer version looks again at what an older one did not recognise.
    """

    class Outcome(models.TextChoices):
        DONE = "done", "Imported"
        SKIPPED = "skipped", "Skipped"
        FAILED = "failed", "Failed"
        IGNORED = "ignored", "Not evidence"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="+")
    path_key = models.CharField(max_length=64)   # SHA-256 of the full path, lower-cased where the file system ignores case
    path = models.TextField()
    size = models.BigIntegerField(default=0)
    mtime_ns = models.BigIntegerField(default=0)
    sha256 = models.CharField(max_length=64, blank=True)
    outcome = models.CharField(max_length=8, choices=Outcome.choices)
    kind = models.CharField(max_length=12, blank=True)
    action_id = models.PositiveBigIntegerField(null=True, blank=True)
    version = models.CharField(max_length=20, blank=True)
    seen_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["system", "path_key"], name="uniq_seen_file_per_ato")]
