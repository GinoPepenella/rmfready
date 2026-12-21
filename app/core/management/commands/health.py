"""Operational health for the container health check (local, authenticated by file-system access, not HTTP)."""
import json

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone


def health() -> dict:
    out = {"version": settings.VERSION, "database": "ok", "migrations_pending": None, "worker_heartbeat_age": None, "jobs_waiting": None}
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        executor = MigrationExecutor(connection)
        out["migrations_pending"] = len(executor.migration_plan(executor.loader.graph.leaf_nodes()))
        out["database_engine"] = connection.vendor
        if not out["migrations_pending"]:
            from ingest.models import Job, RunnerLease

            lease = RunnerLease.objects.filter(pk=1).first()
            if lease and lease.owner and lease.heartbeat:
                out["worker_heartbeat_age"] = int((timezone.now() - lease.heartbeat).total_seconds())
            out["jobs_waiting"] = Job.objects.filter(status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).count()
    except Exception as exc:  # noqa: BLE001 - report, do not crash the CLI
        out["database"] = f"error: {exc}"
    return out


class Command(BaseCommand):
    help = "Print version, database state, pending migrations and the worker heartbeat age (JSON with --json)."

    def add_arguments(self, parser):
        parser.add_argument("--json", action="store_true")

    def handle(self, *args, **options):
        info = health()
        if options["json"]:
            self.stdout.write(json.dumps(info))
            return
        for key, value in info.items():
            self.stdout.write(f"{key}: {value}")
        if info["database"] != "ok" or (info["migrations_pending"] or 0) > 0:
            raise SystemExit(1)
