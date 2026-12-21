from __future__ import annotations

import re
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.db import models, transaction
from django.utils import timezone

# Plain ASCII without spaces. A directory takes "jdoe " and "jd\u00f6e" for jdoe as well: each such spelling would have a count
# of failed sign-ins, and an account, of its own.
USERNAME = re.compile(r"[a-z0-9!#$%&'()+\-.^_`{}~]{1,64}")
# A domain usually locks an account at three wrong passwords: one less is passed on to it.
DIRECTORY_ATTEMPTS = 2


def canonical_username(raw: str | None) -> str:
    """'CORP\\JSmith', 'jsmith@corp.example.com', ' JSmith ' -> 'jsmith'; '' for what is not a user name."""
    name = (raw or "").strip()
    if "\\" in name:
        name = name.rsplit("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    name = name.strip().lower()
    return name if USERNAME.fullmatch(name) else ""


class User(AbstractUser):
    class Role(models.TextChoices):
        # What each may do is in core/permissions.py.
        ADMIN = "admin", "Administrator"
        ISSM = "issm", "ISSM"
        ANALYST = "analyst", "Analyst (ISSO)"
        VALIDATOR = "validator", "Validator"
        SCA = "sca", "SCA (assessor)"
        VIEWER = "viewer", "Viewer (read-only)"

    class Source(models.TextChoices):
        LOCAL = "local", "Local account"
        LDAP = "ldap", "Directory (LDAP / AD)"

    role = models.CharField(max_length=10, choices=Role.choices, default=Role.VIEWER)
    source = models.CharField(max_length=10, choices=Source.choices, default=Source.LOCAL)
    display_name = models.CharField(max_length=200, blank=True)
    ldap_dn = models.CharField("Directory DN", max_length=512, blank=True)
    must_change_password = models.BooleanField(default=False)
    password_changed_at = models.DateTimeField(null=True, blank=True)
    # Per-user interface choices (dashboard layout); never security-relevant.
    preferences = models.JSONField(default=dict, blank=True)

    def save(self, *args, **kwargs):
        # Django's own permission flags mirror the role.
        is_admin = self.role == self.Role.ADMIN
        self.is_staff = is_admin
        self.is_superuser = is_admin
        if self.username:
            self.username = self.username.strip().lower()
        super().save(*args, **kwargs)

    @property
    def label(self) -> str:
        return self.display_name or self.get_full_name() or self.username

    @property
    def is_local(self) -> bool:
        return self.source == self.Source.LOCAL

    def set_password(self, raw_password):
        super().set_password(raw_password)
        if raw_password is not None:
            self.password_changed_at = timezone.now()


class LoginThrottle(models.Model):
    """Failed sign-in counter per user name (AC-7 style lockout).

    Keyed by the name that was typed, whether or not such an account exists,
    so lockout behaviour does not reveal which user names are valid.
    """

    key = models.CharField(max_length=150, unique=True)
    failures = models.PositiveIntegerField(default=0)
    window_started_at = models.DateTimeField(null=True, blank=True)
    locked_until = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return self.key

    @classmethod
    def seconds_locked(cls, key: str) -> int:
        row = cls.objects.filter(key=key[:150]).first()
        if row and row.locked_until and row.locked_until > timezone.now():
            return int((row.locked_until - timezone.now()).total_seconds()) + 1
        return 0

    @classmethod
    def count_attempt(cls, key: str, most: int | None = None) -> bool:
        """Count an attempt before its password is tried: of many sent at the same moment only the first few are tried.

        False when the name has to wait. The attempt that reaches the limit locks the name; `reset`, after a right
        password, takes the count and the lock away again."""
        most = min(most or settings.LOGIN_MAX_FAILURES, settings.LOGIN_MAX_FAILURES)
        now = timezone.now()
        with transaction.atomic():
            row, _ = cls.objects.select_for_update().get_or_create(key=key[:150])      # (the next attempt waits here for this one)
            if row.locked_until and row.locked_until > now:
                return False
            if not row.window_started_at or now - row.window_started_at > timedelta(minutes=settings.LOGIN_FAILURE_WINDOW_MINUTES):
                row.window_started_at, row.failures = now, 0
            row.failures += 1
            row.locked_until = None
            if row.failures >= most:
                row.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
                row.window_started_at, row.failures = None, 0
            row.save()
        return True

    @classmethod
    def reset(cls, key: str) -> None:
        cls.objects.filter(key=key[:150]).delete()
