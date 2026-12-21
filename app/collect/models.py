"""Scanning the hosts themselves: what software is installed on each, and what hardware it is.

A *pull* logs in to the hosts of an ATO with an account kept here (never with a person's own), reads, and logs off:

    Linux     over SSH: one login, which reads the machine's own description of itself (maker, model, firmware,
              Secure Boot) and runs one `rpm -qa` (or `dpkg-query`).
    Windows   over SMB (port 445), as a credentialed ACAS scan does: the Remote Registry service is asked for the keys
              that list the installed software and describe the machine. No command runs on the host.

Nothing is written to, copied to or installed on a host. How a host is spoken to is the Software Baseline
Tool's own (collect/swb/); what is here is what RMF Ready keeps of it.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Account(models.Model):
    """A credential scans log in with. Its password is kept sealed with the installation's key (core/secrets.py).
    Whether a host is spoken to over SSH or SMB is worked out during the scan, from what answers:
    a credential only says which kind of host it is for."""

    class Kind(models.TextChoices):
        WINDOWS = "windows", "Windows"
        LINUX = "linux", "Linux"
        BOTH = "both", "Windows and Linux"

    name = models.CharField(max_length=80, unique=True, help_text="What the scans and the results call it.")
    username = models.CharField("User name", max_length=150)
    domain = models.CharField("Windows domain", max_length=120, blank=True, help_text="Only for a domain account given without its domain.")
    secret = models.TextField(blank=True)                # the password (or a key's passphrase), protected
    key_file = models.CharField("SSH private key file", max_length=500, blank=True,
                                help_text="Instead of a password, for Linux hosts. The password is then the key's passphrase.")
    kind = models.CharField("For", max_length=8, choices=Kind.choices, default=Kind.BOTH)
    # (5.7) Linux: how what only root can read (the GRUB password, the firmware password, the audit rules, the package
    # history of a RHEL 7 host) is read. sudo unless somebody says otherwise: with this credential's password where sudo
    # asks for one. su asks for the password of the account it changes to (root's, or another account's that then uses
    # sudo), which is kept here as the password is. None: neither sudo nor su is touched on any host.
    class Elevation(models.TextChoices):
        NONE = "none", "None"
        SUDO = "sudo", "sudo"
        SUDO_SU = "sudo_su", "sudo su -"
        SU = "su", "su - (root's password)"
        SU_SUDO = "su_sudo", "su to another account, then sudo"

    elevation = models.CharField("Run as root with", max_length=8, choices=Elevation.choices, default=Elevation.SUDO)
    elevation_user = models.CharField("Account to su to", max_length=32, blank=True,
                                      help_text="Its password is asked by su, and then by sudo.")
    elevation_secret = models.TextField(blank=True)      # the password su asks for (root's, or that account's), protected as `secret` is
    elevation_changed_at = models.DateTimeField(null=True, blank=True)  # when how root is reached (or its password) last changed
    failures = models.PositiveSmallIntegerField(default=0)       # failed logins in a row, as far as this program made them
    stopped = models.CharField(max_length=300, blank=True)       # why logins with it are stopped until somebody looks
    last_ok_at = models.DateTimeField(null=True, blank=True)
    last_failed_at = models.DateTimeField(null=True, blank=True)
    secret_changed_at = models.DateTimeField(null=True, blank=True)     # when the password (or the user name, or the key) last changed
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    def serves(self, kind: str) -> bool:
        return self.kind in (self.Kind.BOTH, kind)

    # (5.7) what "Use sudo" was until the choice above: on is sudo, off is none. Read and set by older code and tests.
    @property
    def sudo(self) -> bool:
        return self.elevation != self.Elevation.NONE

    @sudo.setter
    def sudo(self, on: bool) -> None:
        self.elevation = self.Elevation.SUDO if on else self.Elevation.NONE

    @property
    def uses_su(self) -> bool:
        return self.elevation in (self.Elevation.SU, self.Elevation.SU_SUDO)

    @property
    def elevation_label(self) -> str:
        if self.elevation == self.Elevation.SU_SUDO and self.elevation_user:
            return f"su to {self.elevation_user}, then sudo"
        return self.get_elevation_display()

    @property
    def elevation_ready(self) -> bool:
        """Has the credential what its way to root needs? su needs the password it asks for (and the account to change to)."""
        if self.elevation == self.Elevation.SU:
            return bool(self.elevation_secret)
        if self.elevation == self.Elevation.SU_SUDO:
            return bool(self.elevation_secret and self.elevation_user)
        return True

    @property
    def has_secret(self) -> bool:
        return bool(self.secret)

    @property
    def ready(self) -> bool:
        """Is there something to log in with?"""
        return bool(self.secret or self.key_file)

    @property
    def usable(self) -> bool:
        """May a login still be made with this credential? Not once lockout protection has stopped it."""
        from . import options

        now = options.current()
        return not self.stopped and (not now.lockout or self.failures < now.stop_after)


class HostList(models.Model):
    """A list of hosts kept under a name, typed in or loaded from a file (a plain list, a CSV, an Ansible inventory):
    what a scan can be pointed at, and pointed at again."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="host_lists")
    name = models.CharField(max_length=120)
    filename = models.CharField(max_length=255, blank=True)      # the file it was loaded from, when it was
    hosts = models.TextField(blank=True)                         # one per line, as targets.parse reads them
    count = models.PositiveIntegerField(default=0)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["system_id", "name"]
        constraints = [models.UniqueConstraint(fields=["system", "name"], name="uniq_collect_host_list")]

    def __str__(self) -> str:
        return self.name


class Scope(models.Model):
    """A scan: which hosts of an ATO are logged in to, with which credentials, and what is read from them."""

    class Targets(models.TextChoices):
        ASSETS = "assets", "Assets of this ATO"
        HOSTS = "hosts", "IP addresses / DNS names"
        LISTS = "lists", "Host lists"
        MIXED = "mixed", "Mixed"

    class Schedule(models.TextChoices):
        MANUAL = "manual", "On demand"
        DAILY = "daily", "Daily"
        WEEKLY = "weekly", "Weekly"

    class Store(models.TextChoices):
        APPS = "apps", "Apps"
        ALL = "all", "Apps, their runtimes and the apps that are part of Windows"
        NO = "no", "Not listed"

    class WindowsSsh(models.TextChoices):
        FALLBACK = "fallback", "SMB, and SSH only where SMB cannot read the host"
        PREFER = "prefer", "SSH wherever the host offers it (it says more: BitLocker on every drive, the TPM, the serial number)"
        NEVER = "never", "SMB only"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="collect_scopes")
    name = models.CharField(max_length=120)
    targets = models.CharField("Targets", max_length=8, choices=Targets.choices, default=Targets.ASSETS)
    hosts = models.TextField("IP addresses / DNS names", blank=True,
                             help_text="Addresses, names, subnets (10.1.2.0/24) and ranges (10.1.2.10-40), one per line or separated by commas.")
    host_lists = models.ManyToManyField(HostList, blank=True, related_name="scopes", verbose_name="Host lists")
    exclude = models.TextField("Exclude", blank=True, help_text="Addresses, names, subnets or ranges that are never logged in to.")
    credentials = models.ManyToManyField(Account, blank=True, related_name="scopes", verbose_name="Credentials")
    ssh_port = models.PositiveIntegerField("SSH port", default=22)
    timeout = models.PositiveSmallIntegerField("Network timeout (seconds)", null=True, blank=True,
                                               help_text="Empty: the one set under Settings.")
    software = models.BooleanField("Installed software", default=True)
    hardware = models.BooleanField("Hardware and firmware", default=True)
    security = models.BooleanField("Security settings", default=True)
    # (5.7) Active Directory's users, groups and GPOs, read once per scan through a Windows host read over SSH (directory/hostread.py)
    directory = models.BooleanField("Active Directory users", default=True,
                                    help_text="Read the users, groups and GPOs of the domain, as the scan's account, from a domain controller of the "
                                              "domain the Windows hosts are in.")
    directory_server = models.CharField("Domain controller", max_length=300, blank=True,
                                        help_text="Optional: its name or address. Found by the domain's name when left empty.")
    store_apps = models.CharField("Windows Store apps", max_length=4, choices=Store.choices, default=Store.APPS)
    user_installs = models.BooleanField("Software installed for one user only", default=True)
    # A Windows host that runs the OpenSSH Server Windows carries can be read over it with PowerShell (collect/winssh.py).
    windows_ssh = models.CharField("Read Windows hosts over SSH", max_length=8, choices=WindowsSsh.choices, default=WindowsSsh.FALLBACK,
                                   help_text="Over SSH one PowerShell reads the host. Over SMB no command runs on it, and less can be read.")
    schedule = models.CharField("Schedule", max_length=8, choices=Schedule.choices, default=Schedule.MANUAL)
    next_run_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["system_id", "name"]
        constraints = [models.UniqueConstraint(fields=["system", "name"], name="uniq_collect_scope")]

    @property
    def period(self):
        """How far apart this scan's runs are when they are made by themselves (None: only on demand)."""
        from datetime import timedelta

        return {self.Schedule.DAILY: timedelta(days=1), self.Schedule.WEEKLY: timedelta(days=7)}.get(self.schedule)

    @property
    def use_assets(self) -> bool:
        return self.targets in (self.Targets.ASSETS, self.Targets.MIXED)

    @property
    def use_hosts(self) -> bool:
        return self.targets in (self.Targets.HOSTS, self.Targets.MIXED)

    @property
    def use_lists(self) -> bool:
        return self.targets in (self.Targets.LISTS, self.Targets.MIXED)

    def __str__(self) -> str:
        return self.name


class Pull(models.Model):
    """One run over a scope."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Waiting"
        RUNNING = "running", "Running"
        DONE = "done", "Finished"
        STOPPED = "stopped", "Stopped"
        FAILED = "failed", "Failed"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="collect_pulls")
    scope = models.ForeignKey(Scope, null=True, on_delete=models.SET_NULL, related_name="pulls")
    scope_name = models.CharField(max_length=120, blank=True)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.QUEUED)
    username = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    heartbeat_at = models.DateTimeField(null=True, blank=True)
    total = models.PositiveIntegerField(default=0)
    done = models.PositiveIntegerField(default=0)
    collected = models.PositiveIntegerField(default=0)
    message = models.CharField(max_length=400, blank=True)
    log = models.TextField(blank=True)
    stop_requested = models.BooleanField(default=False)
    summary = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-id"]

    @property
    def finished(self) -> bool:
        return self.status in (self.Status.DONE, self.Status.STOPPED, self.Status.FAILED)

    @property
    def percent(self) -> int:
        return int(100 * self.done / self.total) if self.total else (100 if self.finished else 0)


class PullHost(models.Model):
    """What became of one host in one pull."""

    class Status(models.TextChoices):
        COLLECTED = "collected", "Scanned"
        PARTIAL = "partial", "Partly scanned"
        REFUSED = "refused", "Login refused"
        UNREACHABLE = "unreachable", "No answer"
        CLOSED = "closed", "There, not readable"      # it answers (a ping, other ports) and offers neither SSH nor SMB
        DEVICE = "device", "Not logged in to"         # a network device or an appliance: read from its own output, not by a login
        SKIPPED = "skipped", "Skipped"
        NO_ACCOUNT = "no_account", "No credential"
        ERROR = "error", "Not scanned"

    pull = models.ForeignKey(Pull, on_delete=models.CASCADE, related_name="hosts")
    address = models.CharField(max_length=255)
    name = models.CharField(max_length=255, blank=True)
    kind = models.CharField(max_length=8, blank=True)            # linux, windows, or '' when nothing answered
    via = models.CharField(max_length=12, blank=True)            # how it was read: ssh, smb, winssh ('' when it was not)
    moved_to = models.CharField(max_length=64, blank=True)       # the address it was found at, when not the one it was listed with
    status = models.CharField(max_length=12, choices=Status.choices)
    detail = models.CharField(max_length=500, blank=True)
    account = models.CharField(max_length=80, blank=True)
    software = models.PositiveIntegerField(null=True, blank=True)
    hardware = models.BooleanField(default=False)
    root = models.CharField(max_length=300, blank=True)          # (5.7) how reading as root went on a Linux host: "sudo: read", "su -: password refused (…)"
    seconds = models.FloatField(default=0)
    facts = models.ForeignKey("collect.HostFacts", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")    # what it read, for the link to it

    class Meta:
        ordering = ["id"]

    @property
    def via_label(self) -> str:
        return {"ssh": "SSH", "smb": "SMB (registry)", "winssh": "SSH (PowerShell)"}.get(self.via, "")


class HostFacts(models.Model):
    """What a host said of itself the last time it was pulled: the machine, its firmware, its operating system."""

    class SecureBoot(models.TextChoices):
        ON = "on", "Enabled"
        OFF = "off", "Disabled"
        UNSUPPORTED = "unsupported", "Not possible (legacy BIOS boot)"
        UNKNOWN = "unknown", "Not reported"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="host_facts")
    key = models.CharField(max_length=255)                       # how a host is known from one pull to the next: its short name, else its address
    asset = models.ForeignKey("core.Asset", null=True, blank=True, on_delete=models.SET_NULL, related_name="facts")
    account = models.ForeignKey(Account, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")    # the credential it last accepted
    name = models.CharField("Name", max_length=255, blank=True)                 # Windows: CsName. Linux: the host name
    fqdn = models.CharField("Full name", max_length=255, blank=True)
    address = models.CharField(max_length=64, blank=True)
    platform = models.CharField(max_length=8, blank=True)        # linux, windows
    manufacturer = models.CharField(max_length=200, blank=True)  # CsManufacturer / sys_vendor
    model = models.CharField(max_length=200, blank=True)         # CsModel / product_name
    model_version = models.CharField(max_length=200, blank=True)
    serial = models.CharField("Serial number", max_length=120, blank=True)
    hardware_id = models.CharField("Hardware ID (HWID)", max_length=80, blank=True)     # the UUID its firmware gives the machine (collect/smbios.py)
    chassis = models.CharField(max_length=60, blank=True)
    bios_vendor = models.CharField("Firmware vendor", max_length=200, blank=True)
    bios_version = models.CharField("Firmware version", max_length=200, blank=True)
    bios_date = models.CharField("Firmware date", max_length=40, blank=True)
    firmware = models.CharField(max_length=8, blank=True)        # uefi, bios, '' when not reported
    secure_boot = models.CharField(max_length=12, choices=SecureBoot.choices, default=SecureBoot.UNKNOWN)
    os_name = models.CharField("Operating system", max_length=255, blank=True)
    os_version = models.CharField(max_length=120, blank=True)
    os_build = models.CharField(max_length=120, blank=True)
    arch = models.CharField(max_length=20, blank=True)
    machine_id = models.CharField(max_length=80, blank=True)
    software_count = models.PositiveIntegerField(null=True, blank=True)
    source = models.CharField(max_length=40, blank=True)         # ssh, smb-registry, ssh-powershell
    collected_at = models.DateTimeField(default=timezone.now)
    software_at = models.DateTimeField(null=True, blank=True)
    hardware_at = models.DateTimeField(null=True, blank=True)
    # How the machine is protected, as it was last read: plain facts, which collect/security.py turns into answers.
    security = models.JSONField(default=dict, blank=True)
    security_at = models.DateTimeField(null=True, blank=True)
    # What the machine says of its own place on the network: [{name, mac, addresses: ["10.1.2.3/24"], gateways, dns}]. The
    # picture of the enclave takes a host's subnet, gateway and MAC address from here before any other source.
    network = models.JSONField(default=list, blank=True)
    # Its volumes and disks: {"volumes": [{mount, fs, size, encrypted, how}], "disks": [{model, size, serial}]}
    storage = models.JSONField(default=dict, blank=True)
    # The rest of what was read and has no column: processor, memory, when it was started and installed, its kernel.
    details = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["name", "key"]
        constraints = [models.UniqueConstraint(fields=["system", "key"], name="uniq_host_facts")]
        verbose_name_plural = "host facts"

    @property
    def shown_name(self) -> str:
        return self.name or self.fqdn or self.address or self.key

    @property
    def secure_boot_tone(self) -> str:
        return {"on": "good", "off": "critical", "unsupported": "serious", "unknown": "muted"}[self.secure_boot]

    @property
    def source_label(self) -> str:
        return {"ssh": "over SSH", "smb-registry": "over SMB, from its registry", "ssh-powershell": "over SSH, with PowerShell"}.get(self.source, self.source)

    @property
    def mac_addresses(self) -> list[str]:
        return [str(item.get("mac") or "").lower() for item in (self.network or []) if isinstance(item, dict) and item.get("mac")]


class HostSoftware(models.Model):
    """The software a host listed the last time it was pulled, row for row, and the list before that: what the
    software baseline of the ATO is built from, and what has changed is told by."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="host_software")
    key = models.CharField(max_length=255)
    platform = models.CharField(max_length=8)                    # linux, windows
    os_name = models.CharField(max_length=255, blank=True)
    os_version = models.CharField(max_length=120, blank=True)
    # [name, version, arch, vendor, summary, license, install epoch, build epoch, build host, signing key]
    rows = models.JSONField(default=list)
    previous_rows = models.JSONField(default=list, blank=True)
    collected_at = models.DateTimeField(default=timezone.now)
    previous_at = models.DateTimeField(null=True, blank=True)
    package_kind = models.CharField(max_length=8, blank=True)   # rpm, deb ('' on a Windows host)
    # The signing keys the host itself trusts (its gpg-pubkey entries): short key id -> who the key says it belongs to
    keys = models.JSONField(default=dict, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["system", "key"], name="uniq_host_software")]


class Repository(models.Model):
    """A package repository the organization installs from (the content a Foreman or Satellite server offers, a
    mirror, a folder of packages): what the packages on the hosts are held against (collect/repos.py)."""

    class Status(models.TextChoices):
        OK = "ok", "Read"
        FAILED = "failed", "Could not be read"
        SYNCING = "syncing", "Being read"

    name = models.CharField(max_length=120, unique=True)
    source = models.CharField("Address or folder", max_length=600, help_text=(
        "The address of the repository, as a host's .repo file gives it as baseurl (https://foreman.example.mil/pulp/content/…/os/), or a folder "
        "or file on this computer: a repository folder (the one that holds repodata), a primary.xml, or a plain list of package file names."))
    ca_file = models.CharField("Certificate authority file", max_length=500, blank=True,
                               help_text="For an https address whose certificate this computer does not trust already: the authority that issued it (PEM).")
    client_cert = models.CharField("Client certificate file", max_length=500, blank=True,
                                   help_text="Only where the server asks for one (Foreman and Satellite content often does): the certificate (PEM).")
    client_key = models.CharField("Client key file", max_length=500, blank=True, help_text="The key of that certificate, when it is in a file of its own.")
    enabled = models.BooleanField("Hold the hosts' packages against it", default=True)
    packages = models.PositiveIntegerField(default=0)            # in the list that is held
    synced_at = models.DateTimeField(null=True, blank=True)      # when the list that is held was read
    checked_at = models.DateTimeField(null=True, blank=True)     # when it was last tried (or the try that is running began)
    status = models.CharField(max_length=8, blank=True, choices=Status.choices)
    message = models.TextField(blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["name"]
        verbose_name_plural = "repositories"

    def __str__(self) -> str:
        return self.name

    @property
    def is_address(self) -> bool:
        return self.source.lower().startswith(("http://", "https://", "mirrorlist+", "metalink+"))

    @property
    def age_days(self) -> int | None:
        return None if self.synced_at is None else max(0, (timezone.now() - self.synced_at).days)


class SourceCheck(models.Model):
    """Where the packages on an ATO's Linux hosts came from, as last worked out: each package held against the
    repositories. One per ATO; made again after every pull and every reading of the repositories."""

    system = models.OneToOneField("core.System", on_delete=models.CASCADE, related_name="source_check")
    ran_at = models.DateTimeField(default=timezone.now)
    hosts = models.PositiveIntegerField(default=0)
    packages = models.PositiveIntegerField(default=0)            # installed packages looked at, over all the hosts
    matched = models.PositiveIntegerField(default=0)             # of those, the very build a repository offers
    outside = models.PositiveIntegerField(default=0)             # distinct packages judged "likely from outside"
    review = models.PositiveIntegerField(default=0)              # distinct packages to review
    # [{result, name, version, arch, vendor, key, owner, why, hosts[], first, built, buildhost, offered[]}]
    findings = models.JSONField(default=list, blank=True)
    keys = models.JSONField(default=list, blank=True)            # [{key, owner, packages, hosts, trusted}]
    warnings = models.JSONField(default=list, blank=True)
    sources = models.JSONField(default=list, blank=True)         # [{name, packages, synced}] the repositories it was held against
    by_os = models.JSONField(default=list, blank=True)           # [{os, hosts, packages, matched, share}]
    truncated = models.PositiveIntegerField(default=0)           # findings beyond what is kept (0 as a rule)

    def __str__(self) -> str:
        return f"{self.system_id}: {self.outside} outside, {self.review} to review"
