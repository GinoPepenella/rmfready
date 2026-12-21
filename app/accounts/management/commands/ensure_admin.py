import os
import secrets
import string

from django.contrib.auth import password_validation
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from accounts.models import LoginThrottle, User
from core.audit import audit


def generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#%^*-_=+"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in candidate)
            and any(c.isupper() for c in candidate)
            and any(c.isdigit() for c in candidate)
            and any(c in "!@#%^*-_=+" for c in candidate)
        ):
            return candidate


class Command(BaseCommand):
    help = (
        "Create a local administrator, or reset an existing local account's password. "
        "The password is read from the environment variable named by --password-env; "
        "if that is unset a strong one is generated and printed once."
    )

    def add_arguments(self, parser):
        parser.add_argument("--username", default="admin")
        parser.add_argument("--password-env", default="RMFREADY_ADMIN_PASSWORD")
        parser.add_argument("--role", default="admin", choices=[c for c, _ in User.Role.choices])
        parser.add_argument("--reset", action="store_true", help="Reset the password if the account already exists.")
        parser.add_argument("--no-force-change", action="store_true", help="Do not require a password change at first sign-in.")

    def handle(self, *args, **options):
        username = options["username"].strip().lower()
        user = User.objects.filter(username=username).first()
        if user is not None and not options["reset"]:
            self.stdout.write(f"account '{username}' already exists; left unchanged (use --reset to set a new password)")
            return
        if user is not None and user.source != User.Source.LOCAL:
            raise CommandError(f"'{username}' is a directory account; its password is managed by LDAP/AD.")

        supplied = os.environ.get(options["password_env"], "")
        password = supplied or generate_password()
        candidate = user or User(username=username)
        if supplied:
            try:
                password_validation.validate_password(password, candidate)
            except ValidationError as exc:
                raise CommandError("Password rejected: " + " ".join(exc.messages)) from exc

        created = user is None
        if created:
            user = User(username=username, source=User.Source.LOCAL, display_name="Local administrator")
        user.role = options["role"]
        user.is_active = True
        user.must_change_password = not options["no_force_change"]
        user.set_password(password)
        user.save()
        LoginThrottle.reset(username)
        audit(None, "user.created" if created else "user.password_reset", username, username="cli", role=user.role)

        verb = "created" if created else "password reset for"
        self.stdout.write(self.style.SUCCESS(f"{verb} local account '{username}' (role: {user.role})"))
        if not supplied:
            # Printed exactly once, for whoever runs this by hand (the start of the container hides it: deploy.sh chose the password).
            self.stdout.write(f"GENERATED_PASSWORD={password}")
