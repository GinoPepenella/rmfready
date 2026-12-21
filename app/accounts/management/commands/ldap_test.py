import getpass

from django.core.management.base import BaseCommand

from accounts import ldap


class Command(BaseCommand):
    help = "Check the LDAP / Active Directory configuration step by step."

    def add_arguments(self, parser):
        parser.add_argument("username", nargs="?", default="", help="Directory user to look up (optional).")
        parser.add_argument("--ask-password", action="store_true", help="Also verify that user's password (prompted).")

    def handle(self, *args, **options):
        cfg = ldap.get_config()
        password = ""
        if options["ask_password"] and options["username"]:
            password = getpass.getpass(f"Password for {options['username']}: ")
        failed = False
        for step in ldap.diagnose(cfg, options["username"], password):
            mark = {True: self.style.SUCCESS("PASS"), False: self.style.ERROR("FAIL"), None: self.style.WARNING("SKIP")}[step["ok"]]
            self.stdout.write(f"[{mark}] {step['step']}" + (f": {step['detail']}" if step["detail"] else ""))
            failed = failed or step["ok"] is False
        if failed:
            raise SystemExit(1)
