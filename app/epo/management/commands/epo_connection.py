import os

from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = ("Create or update a connection to ePO from the command line (what the setup does with the answers it was given). The password and the API key are "
            "read from the environment (RMFREADY_EPO_PASSWORD, RMFREADY_EPO_API_KEY), never from an argument, so they are in no process list or history.")

    def add_arguments(self, parser):
        parser.add_argument("--name", default="Trellix ePO")
        parser.add_argument("--kind", choices=["onprem", "cloud"], default="onprem")
        parser.add_argument("--url", required=True, help="https://epo.example.mil:8443 (on-premises) or https://api.manage.trellix.com (SaaS)")
        parser.add_argument("--username", required=True, help="The ePO user (on-premises) or the client ID (SaaS)")
        parser.add_argument("--ca-file", default="", help="The authority that issued the server's certificate (PEM), as the container sees the file")
        parser.add_argument("--every-hours", type=int, default=0, help="Read again every N hours (0: only when asked)")
        parser.add_argument("--stale-days", type=int, default=30)
        parser.add_argument("--check", action="store_true", help="Log in once and say what answered")
        parser.add_argument("--read", action="store_true", help="Read the systems now")

    def handle(self, *args, **options):
        from core import secrets
        from epo import client, sync
        from epo.models import Server

        password, api_key = os.environ.get("RMFREADY_EPO_PASSWORD", ""), os.environ.get("RMFREADY_EPO_API_KEY", "")
        try:
            url = client.clean_url(options["url"], 8443 if options["kind"] == "onprem" else None)
        except client.EpoError as exc:
            raise CommandError(str(exc)) from exc
        server = Server.objects.filter(name=options["name"]).first() or Server(name=options["name"], created_by="setup")
        if not password and not server.secret:
            raise CommandError("Give the password in RMFREADY_EPO_PASSWORD.")
        server.kind, server.base_url, server.username = options["kind"], url, options["username"]
        server.ca_file = options["ca_file"]
        server.every_hours, server.stale_days, server.enabled = max(0, options["every_hours"]), max(1, options["stale_days"]), True
        if password:
            server.secret = secrets.protect(password)
        if api_key:
            server.api_key = secrets.protect(api_key)
        server.save()
        self.stdout.write(f"{server.name}: saved ({server.get_kind_display()}, {server.base_url}, read {server.schedule_label}; credentials {secrets.scheme()})")
        if options["check"] or options["read"]:
            try:
                found = sync.check(server)
            except Exception as exc:  # noqa: BLE001 - in words, for whoever ran the setup
                raise CommandError(f"{server.name} does not answer: {exc}") from exc
            self.stdout.write(f"{server.name}: answers ({', '.join(f'{key} {value}' for key, value in found.items() if value not in (None, ''))})")
        if options["read"]:
            record = sync.run(server, by="setup")
            if record.status != "ok":
                raise CommandError(f"{server.name} could not be read: {record.message}")
            self.stdout.write(f"{server.name}: {record.endpoints} systems read, {record.matched} tied to an asset")
