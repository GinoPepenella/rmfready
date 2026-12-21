from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Read the ePO servers on file now (all that are enabled, or the one named) and tie their systems to the assets."

    def add_arguments(self, parser):
        parser.add_argument("name", nargs="?", help="The name of one connection.")
        parser.add_argument("--check", action="store_true", help="Only log in and say what answered.")

    def handle(self, *args, **options):
        from epo import sync
        from epo.models import Server

        servers = Server.objects.filter(enabled=True)
        if options["name"]:
            servers = servers.filter(name=options["name"])
        if not servers:
            raise CommandError("No ePO connection is on file" + (f" under the name {options['name']}." if options["name"] else "."))
        failed = 0
        for server in servers:
            if options["check"]:
                try:
                    found = sync.check(server)
                    self.stdout.write(f"{server.name}: ok ({', '.join(f'{k} {v}' for k, v in found.items())})")
                except Exception as exc:  # noqa: BLE001
                    failed += 1
                    self.stderr.write(f"{server.name}: {exc}")
                continue
            record = sync.run(server, by="command line")
            if record.status == "ok":
                self.stdout.write(f"{server.name}: {record.endpoints} systems read, {record.matched} tied to an asset" + (f". {record.message}" if record.message else ""))
            else:
                failed += 1
                self.stderr.write(f"{server.name}: {record.message}")
        if failed:
            raise CommandError(f"{failed} of {len(servers)} could not be read.")
