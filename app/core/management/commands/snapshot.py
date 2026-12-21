from django.core.management.base import BaseCommand

from posture.services import refresh_snapshots


class Command(BaseCommand):
    help = "Write today's posture snapshot for every ATO (the worker does this once a day by itself)."

    def handle(self, *args, **options):
        self.stdout.write(f"snapshots written: {refresh_snapshots()}")
