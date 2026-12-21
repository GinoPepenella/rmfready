from django.core.management.base import BaseCommand

from ingest import runner


class Command(BaseCommand):
    help = "Work the job queue (uploads, undo, redo) until stopped. This is what the rmfready-worker service runs."

    def handle(self, *args, **options):
        runner.serve_forever()
