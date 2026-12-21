"""Users and group policy (5.7): what Active Directory says of the accounts, the groups and the Group Policy Objects.

Active Directory is read over LDAP with a read-only account (directory/ldapread.py) and what it said is kept here, a
reading replacing the one before. What the hosts themselves say of their accounts (local users and groups, who logged on
and when, the GPOs a Windows host applies) is read by the host scans and kept with the rest of what a scan read of a
host (collect.HostFacts.security): directory/hostscan.py reads it there. Nothing is ever written to the directory or
to a host. None of this is part of the score.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Connection(models.Model):
    """The directory read for accounts, groups and GPOs. Its password is kept protected (core/secrets.py)."""

    name = models.CharField(max_length=120, unique=True, default="Active Directory")
    uris = models.CharField("Domain controllers", max_length=500,
                            help_text="One or more, separated by spaces: ldaps://dc01.example.mil ldaps://dc02.example.mil. Plain ldap:// only with StartTLS or in a lab.")
    base_dn = models.CharField("Domain", max_length=300, help_text="The naming context of the domain: DC=example,DC=mil.")
    bind_dn = models.CharField("Read-only account", max_length=300,
                               help_text="An account that may read the directory and nothing more: CN=svc-rmf-read,OU=Service Accounts,DC=example,DC=mil, or svc-rmf-read@example.mil.")
    secret = models.TextField(blank=True)
    start_tls = models.BooleanField("Use StartTLS (ldap:// addresses)", default=False)
    verify_tls = models.BooleanField("Check the domain controller's certificate", default=True)      # not read any more: it is always checked (core/outgoing.py)
    ca_file = models.CharField("Certificate authority file", max_length=500, blank=True,
                               help_text="The authority that issued the domain controllers' certificates (PEM), where this computer does not trust it already.")
    timeout = models.PositiveIntegerField(default=15)
    enabled = models.BooleanField(default=True)
    every_hours = models.PositiveIntegerField("Read again every (hours)", default=24, help_text="0: only when asked.")
    # A stand-in: what it holds was loaded (a demonstration) and nothing answers at its address. Never contacted.
    stand_in = models.BooleanField("Stand-in (loaded data; never contacted)", default=False)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)
    synced_at = models.DateTimeField(null=True, blank=True)       # when what is kept was read
    next_run_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=8, blank=True)            # ok | failed | ""
    message = models.TextField(blank=True)
    info = models.JSONField(default=dict, blank=True)              # the domain's name, how many of each were read, what was left out

    @property
    def read_by_scan(self) -> str:
        """(5.7) For a directory the scans keep (directory/hostread.py): which scan read it, from where."""
        info = self.info or {}
        if info.get("via") != "scan" or self.uris:
            return ""
        return " ".join(part for part in ("by the scan", str(info.get("scan") or ""), "from", str(info.get("dc") or info.get("host") or "")) if part).strip()

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    @property
    def has_secret(self) -> bool:
        return bool(self.secret)

    @property
    def domain(self) -> str:
        """DC=example,DC=mil -> example.mil"""
        parts = [part.split("=", 1)[1] for part in self.base_dn.split(",") if part.strip().lower().startswith("dc=") and "=" in part]
        return ".".join(part.strip() for part in parts)


class DirAccount(models.Model):
    """A user account of the directory, as it was last read."""

    connection = models.ForeignKey(Connection, on_delete=models.CASCADE, related_name="accounts")
    dn = models.TextField()
    sam = models.CharField(max_length=150)                         # sAMAccountName
    upn = models.CharField(max_length=300, blank=True)
    display = models.CharField(max_length=300, blank=True)
    sid = models.CharField(max_length=100, blank=True)
    enabled = models.BooleanField(default=True)
    never_expires = models.BooleanField(default=False)             # the password never expires (DONT_EXPIRE_PASSWORD)
    smartcard = models.BooleanField(default=False)                 # a smart card is required to log on
    no_password = models.BooleanField(default=False)               # PASSWD_NOTREQD
    locked = models.BooleanField(default=False)
    last_logon = models.DateTimeField(null=True, blank=True)       # lastLogonTimestamp: replicated, up to about 14 days behind
    password_set = models.DateTimeField(null=True, blank=True)
    expires = models.DateTimeField(null=True, blank=True)
    created = models.DateTimeField(null=True, blank=True)
    description = models.CharField(max_length=300, blank=True)
    groups = models.JSONField(default=list, blank=True)            # the DNs of its groups, direct and through other groups
    direct = models.JSONField(default=list, blank=True)            # the DNs of the groups it is a member of itself
    privileged = models.JSONField(default=list, blank=True)        # the names of the privileged groups among them

    class Meta:
        ordering = ["sam"]
        indexes = [models.Index(fields=["connection", "sam"])]

    def __str__(self) -> str:
        return self.sam

    @property
    def ou(self) -> str:
        """The container it is in: the DN without its own name."""
        from .ldapread import parent_dn

        return parent_dn(self.dn)


class DirGroup(models.Model):
    """A group of the directory, as it was last read."""

    connection = models.ForeignKey(Connection, on_delete=models.CASCADE, related_name="groups")
    dn = models.TextField()
    name = models.CharField(max_length=300)
    sid = models.CharField(max_length=100, blank=True)
    kind = models.CharField(max_length=40, blank=True)             # "Security, global" / "Distribution, universal" ...
    description = models.CharField(max_length=300, blank=True)
    members = models.JSONField(default=list, blank=True)           # the DNs of its direct members
    privileged = models.BooleanField(default=False)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class Gpo(models.Model):
    """A Group Policy Object of the domain, as it was last read, with where it is linked."""

    connection = models.ForeignKey(Connection, on_delete=models.CASCADE, related_name="gpos")
    guid = models.CharField(max_length=40)                         # {31B2F340-016D-11D2-945F-00C04FB984F9}
    name = models.CharField(max_length=300)
    dn = models.TextField(blank=True)
    flags = models.PositiveSmallIntegerField(default=0)            # 0 enabled, 1 user settings off, 2 computer settings off, 3 all off
    version = models.PositiveIntegerField(default=0)               # versionNumber: user version in the high 16 bits, computer in the low
    changed = models.DateTimeField(null=True, blank=True)
    created = models.DateTimeField(null=True, blank=True)
    wmi_filter = models.CharField(max_length=300, blank=True)
    path = models.CharField(max_length=500, blank=True)            # gPCFileSysPath
    links = models.JSONField(default=list, blank=True)             # [{"dn", "enforced", "disabled", "order"}]

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    @property
    def computer_version(self) -> int:
        return self.version & 0xFFFF

    @property
    def user_version(self) -> int:
        return self.version >> 16

    @property
    def status(self) -> str:
        return {0: "Enabled", 1: "User settings off", 2: "Computer settings off", 3: "All settings off"}.get(self.flags, "Enabled")
