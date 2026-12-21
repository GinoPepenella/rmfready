from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = ("Bring every stored credential (scan accounts, the Splunk, Tenable.sc, ePO, Active Directory and Foreman connections) into the form this installation protects them with now: "
            "sealed with RMFREADY_SECRETS_KEY where one is configured. Run at every start; changes nothing when all are sealed already.")

    def handle(self, *args, **options):
        from collect.models import Account
        from conmon.models import Connection
        from core import secrets
        from directory.models import Connection as DirectoryConnection
        from epo.models import Server
        from foreman.models import Server as ForemanServer
        from vulns.models import ScConnection

        how = secrets.scheme()
        changed = failed = 0
        stored_secrets = ((Account, ("secret", "elevation_secret")), (Connection, ("secret",)), (ScConnection, ("secret",)),
                          (Server, ("secret", "api_key")), (DirectoryConnection, ("secret",)), (ForemanServer, ("secret",)))
        for model, fields in stored_secrets:
            for row in model.objects.all():
                touched = []
                for name in fields:
                    stored = getattr(row, name)
                    if not stored or stored.partition(":")[0] == how:
                        continue
                    try:
                        setattr(row, name, secrets.reseal(stored))
                        touched.append(name)
                    except secrets.SecretError as exc:
                        failed += 1
                        self.stderr.write(f"{model.__name__} {row}: {exc}")
                if touched:
                    row.save(update_fields=touched)
                    changed += 1
        if how == secrets.PLAIN:
            self.stdout.write("stored credentials: no key is configured (RMFREADY_SECRETS_KEY); they are only kept out of plain sight")
        else:
            self.stdout.write(f"stored credentials: sealed ({how}); {changed} brought up to it now" + (f", {failed} could not be read and have to be entered again" if failed else ""))
