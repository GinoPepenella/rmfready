import os

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone


class Command(BaseCommand):
    help = ("Create or update a credential that scans log in to the hosts with (what the setup does with the answers it was given). The password is read "
            "from the environment (RMFREADY_SCAN_PASSWORD), never from an argument. --try ADDRESS logs in to one host once and says how it went.")

    def add_arguments(self, parser):
        parser.add_argument("--name", required=True)
        parser.add_argument("--username", required=True)
        parser.add_argument("--kind", choices=["windows", "linux", "both"], default="both")
        parser.add_argument("--domain", default="")
        # (5.7) how the credential runs as root on a Linux host: sudo unless told otherwise
        parser.add_argument("--sudo", dest="elevation", action="store_const", const="root",
                            help="Linux: read what only root can through sudo (the default; a credential on file that uses su keeps it)")
        parser.add_argument("--no-sudo", dest="elevation", action="store_const", const="none", help="Linux: neither sudo nor su is used")
        parser.add_argument("--elevation", dest="elevation", choices=["none", "sudo", "sudo_su"],
                            help="Linux: how root is reached (su, which asks for another password, is set on the page Scans > Credentials)")
        parser.add_argument("--try", dest="try_host", default="", metavar="ADDRESS", help="Log in to this host once with the credential")

    def handle(self, *args, **options):
        from collect import engine
        from collect.models import Account
        from core import secrets

        password = os.environ.get("RMFREADY_SCAN_PASSWORD", "")
        account = Account.objects.filter(name=options["name"]).first() or Account(name=options["name"])
        if not password and not account.secret:
            raise CommandError("Give the password in RMFREADY_SCAN_PASSWORD.")
        account.username, account.kind, account.domain = options["username"], options["kind"], options["domain"]
        wanted = options.get("elevation") or "root"
        if wanted == "root":                # some way to root: sudo, unless the credential already has one (su, set on the page)
            wanted = account.elevation if account.pk and account.elevation != Account.Elevation.NONE else "sudo"
        if wanted != account.elevation or not account.pk:
            account.elevation, account.elevation_user, account.elevation_secret = wanted, "", ""
            account.elevation_changed_at = timezone.now()
        if password:
            account.secret = secrets.protect(password)
            account.secret_changed_at, account.failures, account.stopped = timezone.now(), 0, ""
        account.updated_at = timezone.now()
        account.save()
        self.stdout.write(f"{account.name}: saved (for {account.get_kind_display()}; root with {account.get_elevation_display()}; password {secrets.scheme()})")
        if options["try_host"]:
            steps = engine.try_host(options["try_host"], account)
            ok = True
            for step in steps:
                state = "ok" if step.get("ok") else "FAILED" if step.get("ok") is False else "--"
                ok = ok and step.get("ok") is not False
                self.stdout.write(f"  [{state}] {step.get('what', '')}" + (f": {step['detail']}" if step.get("detail") else ""))
            if not ok:
                raise CommandError(f"{options['try_host']} could not be logged in to with {account.name}.")
