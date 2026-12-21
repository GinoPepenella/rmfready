import time
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from core.models import System
from ingest import pipeline, runner
from ingest.models import ImportFile, Job
from ingest.views import start_job

MAX_FILES = 5000


class Command(BaseCommand):
    help = ("Import evidence files from the server's file system as one upload (sudo ./deploy.sh manage import_files … runs it). "
            "Folders are walked; every file is recognised by its content, exactly as on the Import page.")

    def add_arguments(self, parser):
        parser.add_argument("paths", nargs="+", help="files or folders")
        parser.add_argument("--system", required=True, help="acronym of the ATO to import into")
        parser.add_argument("--user", default="cli", help="name recorded in the history")
        parser.add_argument("--timeout", type=int, default=240, help="minutes to wait for the import to finish (default 240)")

    def handle(self, *args, **options):
        system = System.objects.filter(acronym__iexact=options["system"]).first()
        if system is None:
            known = ", ".join(System.objects.values_list("acronym", flat=True)) or "none yet"
            raise CommandError(f"No ATO with the acronym '{options['system']}' (there are: {known}). Create it in the web interface first.")
        files: list[Path] = []
        for raw in options["paths"]:
            path = Path(raw)
            if path.is_dir():
                # from a folder, only what could be evidence (a named file is always tried and reported)
                files.extend(p for p in sorted(path.rglob("*"))
                             if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in pipeline.IMPORTABLE_EXTENSIONS)
            elif path.is_file():
                files.append(path)
            else:
                raise CommandError(f"No such file or folder: {raw}")
        if not files:
            raise CommandError("Nothing to import.")
        if len(files) > MAX_FILES:
            raise CommandError(f"{len(files)} files: put them in a .zip (the limit per upload is {MAX_FILES}).")

        label = f"Upload to {system.acronym}: " + (files[0].name if len(files) == 1 else f"{len(files)} files")
        # Staged first (the queue leaves a job alone while its files are arriving), then queued like an upload
        # from the browser: the worker service runs it, in turn with everything else, or this process does
        # when no worker is running. Either way exactly one runner touches it.
        job = Job.objects.create(kind=Job.Kind.IMPORT, status=Job.Status.STAGING, system=system, label=label[:300], username=options["user"][:150])
        for path in files:
            with open(path, "rb") as fh:
                pipeline.store(job, fh, path.name)
        start_job(job, wait_seconds=0)
        deadline = time.monotonic() + options["timeout"] * 60
        while True:
            job = runner.wait(job, 5)
            if job.is_finished:
                break
            if time.monotonic() > deadline:
                raise CommandError(f"Still importing after {options['timeout']} minutes; it carries on in the background (job {job.pk}: see the Import page).")
            runner.kick()  # if the runner that had it went away, take over

        for row in job.files.exclude(kind=pipeline.ZIP).order_by("id"):
            mark = {ImportFile.Status.DONE: " ok ", ImportFile.Status.SKIPPED: "skip", ImportFile.Status.FAILED: "FAIL"}.get(row.status, "    ")
            self.stdout.write(f"  [{mark}] {row.name}" + (f": {row.message}" if row.message else ""))
        counts = (job.summary or {}).get("files", {})
        self.stdout.write(f"{job.label or label}: {counts.get('done', 0)} imported, {counts.get('skipped', 0)} skipped, {counts.get('failed', 0)} failed")
        if job.status == Job.Status.FAILED:
            raise CommandError(job.message or "The import failed.")
