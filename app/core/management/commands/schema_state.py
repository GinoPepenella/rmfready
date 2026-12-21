from django.core.management.base import BaseCommand
from django.db import connection

# Applications of RMF Ready 1.x that 2.0 no longer has; a database that recorded migrations for
# any of them (or 1.x's later migrations of the applications that remain) holds the old data model.
LEGACY_APPS = {"scoring", "rmf", "evalstig", "reports", "admin"}
LEGACY_MIGRATIONS = {("core", "0002_package_integration"), ("accounts", "0002_package_integration"), ("ingest", "0002_apitoken")}


def schema_state() -> str:
    tables = set(connection.introspection.table_names())
    if "django_migrations" not in tables:
        return "fresh"
    with connection.cursor() as cursor:
        cursor.execute("SELECT app, name FROM django_migrations")
        rows = {(app, name) for app, name in cursor.fetchall()}
    if not rows:
        return "fresh"
    if {app for app, _ in rows} & LEGACY_APPS or rows & LEGACY_MIGRATIONS:
        return "legacy"
    return "current"


class Command(BaseCommand):
    help = ("Print what the configured database holds: 'fresh' (nothing yet), 'current' (this version's data model) "
            "or 'legacy' (RMF Ready 1.x). install.sh uses it to set a 1.x database aside before 2.0 starts on a new one.")

    def handle(self, *args, **options):
        self.stdout.write(schema_state())
