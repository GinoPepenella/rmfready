"""The retention policy from the command line (what Administration → Storage and retention shows and does).

    manage.py retention                 what is on file, each period, and what the policy would remove now
    manage.py retention --apply         remove it (the worker does this once a day)
    manage.py retention --value imports one period, as a bare number (for scripts)
"""
from django.core.management.base import BaseCommand, CommandError

from core import retention


class Command(BaseCommand):
    help = "Show or apply the retention policy."

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="remove what the policy no longer keeps")
        parser.add_argument("--value", metavar="KEY", help="print one period as a bare number")
        parser.add_argument("--user", default="", help="who is asking (for the audit log)")

    def handle(self, *args, **options):
        if options["value"]:
            if options["value"] not in retention.KIND:
                raise CommandError(f"unknown kind {options['value']!r}: one of {', '.join(sorted(retention.KIND))}")
            self.stdout.write(str(retention.value(options["value"])))
            return
        if options["apply"]:
            removed = retention.apply(username=options["user"] or "retention")
            if not removed:
                self.stdout.write("nothing to clean up: everything on file is inside its period")
            for key, count in removed.items():
                self.stdout.write(f"removed {count:>9,}  {key}")
            return
        self.stdout.write(f"{'kind':<16} {'on file':>10}  {'oldest':<12} {'keep':>8}  {'would remove now':>17}")
        for line in retention.report():
            kind = line["kind"]
            keep = f"{line['value']} {kind.unit}" if line["value"] else "everything"
            oldest = line["oldest"].strftime("%Y-%m-%d") if line["oldest"] else "-"
            count = "-" if line["count"] is None else f"{line['count']:,}"
            self.stdout.write(f"{kind.key:<16} {count:>10}  {oldest:<12} {keep:>12}  {line['stale']:>13,}  {line['note']}")
