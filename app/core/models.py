from __future__ import annotations

import re

from django.conf import settings
from django.core.validators import RegexValidator
from django.db import models
from django.db.models import F
from django.utils import timezone

from .oslabel import os_label


class System(models.Model):
    """An ATO: one authorization boundary, assessed under one revision of NIST SP 800-53."""

    class Revision(models.TextChoices):
        REV5 = "5", "NIST SP 800-53 Revision 5"
        REV4 = "4", "NIST SP 800-53 Revision 4"

    class Baseline(models.TextChoices):
        MODERATE = "moderate", "NIST Moderate baseline"
        LOW = "low", "NIST Low baseline"
        HIGH = "high", "NIST High baseline"
        PRIVACY = "privacy", "NIST Privacy baseline"
        CNSSI = "cnssi", "CNSSI No. 1253, by categorization"
        DCSA_MLL = "dcsa_mll", "DCSA Moderate-Low-Low"
        DCSA_ISOL = "dcsa_isol", "DCSA M-L-L with the Isolated LAN / P2P overlay"
        DCSA_MUSA = "dcsa_musa", "DCSA M-L-L with the Multi-User Standalone overlay"
        DCSA_SUSA = "dcsa_susa", "DCSA M-L-L with the Single-User Standalone overlay"
        FEDRAMP_HIGH = "fedramp_high", "FedRAMP High"
        FEDRAMP_MOD = "fedramp_mod", "FedRAMP Moderate"
        FEDRAMP_LOW = "fedramp_low", "FedRAMP Low"
        FEDRAMP_LI = "fedramp_li", "FedRAMP LI-SaaS"
        CMS_HIGH = "cms_high", "CMS ARS 5.0 High"
        CMS_MOD = "cms_mod", "CMS ARS 5.0 Moderate"
        CMS_LOW = "cms_low", "CMS ARS 5.0 Low"
        CMS_HVA = "cms_hva", "CMS ARS 5.0 High Value Asset"
        QMULOS = "qmulos", "The controls Q-Compliance holds for it"
        LIBRARY = "library", "A control set from the library"
        EVIDENCE = "evidence", "Only the controls that have evidence"
        CUSTOM = "custom", "Custom list (uploaded from eMASS or typed in)"

    # The control sets by who issues them, in the order they are offered.
    BASELINE_GROUPS = [
        ("NIST SP 800-53B", ["moderate", "low", "high", "privacy"]),
        ("CNSSI No. 1253 (national security systems: DoD, the intelligence community)", ["cnssi"]),
        ("DCSA (DAAPM), cleared industry", ["dcsa_mll", "dcsa_isol", "dcsa_musa", "dcsa_susa"]),
        ("FedRAMP (cloud services)", ["fedramp_high", "fedramp_mod", "fedramp_low", "fedramp_li"]),
        ("CMS (HHS), Acceptable Risk Safeguards", ["cms_high", "cms_mod", "cms_low", "cms_hva"]),
        ("From the monitoring platform", ["qmulos"]),
        ("Your own", ["library", "custom", "evidence"]),
    ]
    LEVELS = {"l": "Low", "m": "Moderate", "h": "High"}

    class AuthStatus(models.TextChoices):
        NONE = "none", "Not yet authorized"
        IATT = "iatt", "IATT"
        ATO = "ato", "ATO"
        ATO_C = "ato_c", "ATO with conditions"
        DATO = "dato", "DATO"
        EXPIRED = "expired", "Expired"

    name = models.CharField(max_length=160, unique=True)
    acronym = models.CharField(
        max_length=40,
        unique=True,
        validators=[RegexValidator(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", "Letters, digits, '-', '_' and '.' only.")],
        help_text="Short name shown in lists and charts.",
    )
    description = models.TextField(blank=True)
    package_id = models.CharField("eMASS ID", max_length=80, blank=True)
    system_type = models.CharField(max_length=80, blank=True, help_text="e.g. Isolated LAN, MUSA, WAN")
    revision = models.CharField("Control catalog", max_length=1, choices=Revision.choices, default=Revision.REV5)
    baseline = models.CharField("Control set", max_length=12, choices=Baseline.choices, default=Baseline.MODERATE)
    # The control ids of a custom control set, e.g. ["AC-1", "AC-2", "AC-2(1)"].
    custom_controls = models.JSONField(default=list, blank=True)
    # For the CNSSI No. 1253 set: the levels of confidentiality, integrity and availability, e.g. "mll".
    categorization = models.CharField("Categorization (C-I-A)", max_length=3, blank=True,
                                      validators=[RegexValidator(r"^[lmh]{3}$", "Three levels, each l, m or h: confidentiality, integrity, availability.")])
    # For the library set: which one. (No constraint in the database: a set that was deleted since reads as "none".)
    control_set = models.ForeignKey("ControlSet", null=True, blank=True, on_delete=models.SET_NULL, db_constraint=False, related_name="systems",
                                    verbose_name="Library control set")
    auth_status = models.CharField("Authorization", max_length=10, choices=AuthStatus.choices, default=AuthStatus.NONE)
    ato_date = models.DateField("Authorization date", null=True, blank=True)
    atd_date = models.DateField("Authorization termination date (ATD)", null=True, blank=True)
    assessment_date = models.DateField("Next assessment", null=True, blank=True)
    issm = models.CharField("ISSM", max_length=120, blank=True)
    isso = models.CharField("ISSO", max_length=120, blank=True)
    # A boundary inside another: an enclave's ATO under the Domain ATO whose directory, ePO, Splunk and scanner it leans
    # on. System validation groups the ATOs this way and the picture of the enclave draws one inside the other. (No
    # constraint in the database, as for the control set: a parent that was deleted since reads as "none".)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, db_constraint=False, related_name="children",
                               verbose_name="Parent ATO (domain)", help_text="The ATO this boundary sits inside and inherits shared services from, if any.")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["acronym"]
        verbose_name = "ATO"

    def __str__(self) -> str:
        return self.acronym or self.name

    BASELINE_SHORT = {
        "moderate": "NIST Moderate", "low": "NIST Low", "high": "NIST High", "privacy": "NIST Privacy", "dcsa_mll": "DCSA M-L-L",
        "dcsa_isol": "DCSA M-L-L + ISOL", "dcsa_musa": "DCSA M-L-L + MUSA", "dcsa_susa": "DCSA M-L-L + SUSA", "evidence": "Evidence only",
        "custom": "Custom set", "qmulos": "Q-Compliance's set", "fedramp_high": "FedRAMP High", "fedramp_mod": "FedRAMP Moderate", "fedramp_low": "FedRAMP Low",
        "fedramp_li": "FedRAMP LI-SaaS", "cms_high": "CMS ARS High", "cms_mod": "CMS ARS Moderate", "cms_low": "CMS ARS Low", "cms_hva": "CMS ARS HVA",
    }

    @property
    def levels(self) -> tuple[str, str, str]:
        """Confidentiality, integrity and availability of the CNSSI No. 1253 set; Moderate-Low-Low where none was given."""
        text = self.categorization if len(self.categorization or "") == 3 else "mll"
        return text[0], text[1], text[2]

    @property
    def categorization_label(self) -> str:
        return "-".join(self.LEVELS[level] for level in self.levels)

    @property
    def library_set(self):
        """The library control set this ATO uses, or None (also when it has been deleted since)."""
        if not self.control_set_id:
            return None
        try:
            return self.control_set
        except ControlSet.DoesNotExist:
            return None

    @property
    def parent_ato(self):
        """The ATO this one sits inside, or None (also when it has been deleted since, or names itself)."""
        if not self.parent_id or self.parent_id == self.pk:
            return None
        try:
            return self.parent
        except System.DoesNotExist:
            return None

    @property
    def revision_label(self) -> str:
        return f"Rev {self.revision}"

    @property
    def baseline_short(self) -> str:
        if self.baseline == self.Baseline.CNSSI:
            return "CNSSI " + "-".join(level.upper() for level in self.levels)
        if self.baseline == self.Baseline.LIBRARY:
            chosen = self.library_set
            return (chosen.name[:26] + "…" if len(chosen.name) > 27 else chosen.name) if chosen else "Library set"
        return self.BASELINE_SHORT.get(self.baseline, self.get_baseline_display())

    @property
    def baseline_label(self) -> str:
        """The control set by name, saying where a DCSA set is taken from under this ATO's revision."""
        if self.baseline == self.Baseline.CNSSI:
            return f"CNSSI No. 1253 {self.categorization_label}"
        if self.baseline == self.Baseline.LIBRARY:
            chosen = self.library_set
            return f"{chosen.name} (library)" if chosen else "A library control set that is no longer on file"
        label = self.get_baseline_display()
        if self.baseline.startswith("dcsa"):
            label += " (CNSSI No. 1253 baseline)" if self.revision == "5" else " (DAAPM table)"
        return label

    @property
    def days_to_assessment(self) -> int | None:
        return (self.assessment_date - timezone.localdate()).days if self.assessment_date else None

    @property
    def days_to_atd(self) -> int | None:
        return (self.atd_date - timezone.localdate()).days if self.atd_date else None


_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$")
# What a host calls itself when nobody named it: not a name to keep it under, since it tells no two machines apart.
NOT_A_NAME = frozenset({"localhost", "localhost.localdomain", "localhost6", "localhost6.localdomain6", "ip6-localhost", "ip6-loopback"})


def normalize_hostname(name: str | None) -> str:
    """Canonical asset key: lower-case short host name (or the IP as-is)."""
    name = (name or "").strip().strip(".").lower()
    if not name:
        return ""
    if _IP_RE.match(name):
        return name
    return name.split(".", 1)[0]


def looks_like_ip(value: str | None) -> bool:
    return bool(value) and bool(_IP_RE.match(value.strip()))


class ControlSet(models.Model):
    """A named control set kept for reuse: an agency's or a program's baseline, loaded from the list it is published as
    (an OSCAL profile or catalog, a spreadsheet, a text file). Any ATO of the same revision can be set to it."""

    name = models.CharField(max_length=120, unique=True)
    issuer = models.CharField("Issued by", max_length=120, blank=True)
    revision = models.CharField("Control catalog", max_length=1, choices=System.Revision.choices, default=System.Revision.REV5)
    source = models.CharField(max_length=300, blank=True, help_text="Where the list came from: the document, its version and date.")
    controls = models.JSONField(default=list)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class OperationalAssets(models.Manager):
    """The systems that are in the boundary: every asset but the ones still being onboarded by a deployment. This is what
    the figures of an ATO are measured over (its posture, its inventory counts, System validation)."""

    def get_queryset(self):
        return super().get_queryset().filter(lifecycle="active")


class Asset(models.Model):
    """A system of an ATO: one machine, one record, wherever the application speaks of it.

    There is one such record for a machine from the day it is first named: by an imported checklist or scan, by a host
    scan, by the network's own devices, or by a deployment that is bringing it in (deployment/). A machine a deployment
    brings in is this same record with `lifecycle` "onboarding": it has its checklists, its scan findings and its
    evidence like any other, and it is left out of the ATO's operational figures until the deployment is approved, which
    makes it "active". Nothing is copied when that happens and its identity never changes.
    """

    class Kind(models.TextChoices):
        WORKSTATION = "workstation", "Workstation"
        SERVER = "server", "Server"
        NETWORK = "network", "Network device"
        OTHER = "other", "Other"
        UNKNOWN = "unknown", "Unclassified"

    class Lifecycle(models.TextChoices):
        ACTIVE = "active", "In the inventory"
        ONBOARDING = "onboarding", "Pending deployment"

    class SystemType(models.TextChoices):
        PHYSICAL = "physical", "Physical server"
        VIRTUAL = "virtual", "Virtual machine"
        HYPERVISOR = "hypervisor", "Hypervisor"
        NETWORK = "network", "Network infrastructure"
        SECURITY = "security", "Security appliance"
        WORKSTATION = "workstation", "Workstation / endpoint"
        OTHER = "other", "Other infrastructure"

    class Criticality(models.TextChoices):
        LOW = "low", "Low"
        MODERATE = "moderate", "Moderate"
        HIGH = "high", "High"
        MISSION = "critical", "Mission critical"

    system = models.ForeignKey(System, on_delete=models.CASCADE, related_name="assets")
    hostname = models.CharField(max_length=255, help_text="Normalised short host name (matching key).")
    fqdn = models.CharField("FQDN", max_length=255, blank=True)
    ip_address = models.CharField("IP address", max_length=64, blank=True)
    mac_address = models.CharField("MAC address", max_length=255, blank=True)
    # Which machine it is, as its firmware says it (collect/smbios.py): from a host scan, a Nessus scan or a checklist.
    serial_number = models.CharField("Serial number", max_length=120, blank=True)
    hardware_id = models.CharField("Hardware ID (HWID)", max_length=80, blank=True)
    os_name = models.CharField("Operating system", max_length=255, blank=True)
    # The product and major release of `os_name` (core/oslabel.py): what a whitelist or a risk acceptance of an
    # operating system is recorded against, so that it keeps applying when the hosts are patched and scanned again.
    os_label = models.CharField("Operating system (product and release)", max_length=120, blank=True, db_index=True)
    kind = models.CharField(max_length=20, choices=Kind.choices, default=Kind.UNKNOWN)
    # What the asset block of its STIG checklists says of it, beyond its name and address: the role and the technology
    # area STIG Viewer asks for, and the target comment (validation/placement.py reads where the machine sits from it).
    stated_role = models.CharField("Role, as its checklists say", max_length=40, blank=True)
    tech_area = models.CharField("Technology area", max_length=60, blank=True)
    target_comment = models.TextField("Target comment of its checklists", blank=True)
    # Evidence timestamps maintained by the importers.
    last_scan_at = models.DateTimeField(null=True, blank=True)
    last_scan_credentialed = models.BooleanField(null=True, blank=True)
    last_checklist_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    # Where the record stands (see the class's own words above). Set to "onboarding" by the deployment that creates the
    # record and to "active" by nothing but the approval of a deployment it is in (deployment/gate.py).
    lifecycle = models.CharField(max_length=12, choices=Lifecycle.choices, default=Lifecycle.ACTIVE, db_index=True)
    # What a person says of the machine, as against what the evidence reports of it: what kind of infrastructure it is,
    # how much depends on it, who answers for it, and the release of its operating system as it is ordered and built
    # ("2022", "9.4", "8.0 U3", "17.12.4"). Entered when a deployment adds the system, and kept on its own page after.
    system_type = models.CharField("System type", max_length=12, choices=SystemType.choices, blank=True)
    criticality = models.CharField(max_length=10, choices=Criticality.choices, blank=True)
    owner = models.CharField("Assigned owner", max_length=150, blank=True)
    os_version = models.CharField("Operating system version", max_length=80, blank=True)

    objects = models.Manager()
    operational = OperationalAssets()

    # Technology areas that say what the machine is, rather than what one of its applications is.
    PLATFORM_AREAS = frozenset({"Windows OS", "UNIX OS", "Internal Network", "Boundary Security", "Domain Name System (DNS)", "Other Review"})

    class Meta:
        ordering = ["hostname"]
        constraints = [models.UniqueConstraint(fields=["system", "hostname"], name="uniq_asset_per_system")]

    def __str__(self) -> str:
        return self.hostname

    @property
    def is_onboarding(self) -> bool:
        return self.lifecycle == self.Lifecycle.ONBOARDING

    @property
    def os_text(self) -> str:
        """The operating system with its release, as one phrase: what a checklist template is chosen by."""
        name, version = (self.os_name or "").strip(), (self.os_version or "").strip()
        return name if not version or version.lower() in name.lower() else f"{name} {version}".strip()

    # What kind of record (`kind`, which the importers guess from an operating system) a declared system type stands for.
    KIND_OF_TYPE = {"physical": "server", "virtual": "server", "hypervisor": "server", "network": "network", "security": "network", "workstation": "workstation",
                    "other": "other"}

    @classmethod
    def guess_kind(cls, os_name: str = "", role: str = "") -> str:
        text = f"{os_name} {role}".lower()
        if any(k in text for k in ("server", "domain controller", "member server", "esxi", "vcenter")):
            return cls.Kind.SERVER
        if any(k in text for k in ("cisco", "ios", "nx-os", "junos", "switch", "router", "firewall", "palo alto", "fortios")):
            return cls.Kind.NETWORK
        if any(k in text for k in ("windows 10", "windows 11", "workstation", "macos", "mac os")):
            return cls.Kind.WORKSTATION
        if any(k in text for k in ("red hat", "rhel", "rocky", "alma", "ubuntu", "linux", "centos", "oracle linux", "suse")):
            return cls.Kind.SERVER
        return cls.Kind.UNKNOWN

    @classmethod
    def locate(cls, system: System, *, hostname: str = "", fqdn: str = "", ip: str = "") -> "Asset | None":
        """The record on file that an evidence file refers to, or None: the same search as `resolve`, which makes nothing.
        It is how the import of a deployment's evidence asks whether a file is of one of the deployment's systems before
        anything is written (ingest/pipeline.py)."""
        candidates: list[str] = []
        if (fqdn or "").strip().strip(".").lower() in NOT_A_NAME:
            fqdn = ""
        for raw in (hostname, fqdn):
            if (raw or "").strip().strip(".").lower() in NOT_A_NAME:
                continue
            key = normalize_hostname(raw)
            if key and not looks_like_ip(key) and key not in candidates:
                candidates.append(key)
        ip = (ip or "").strip()
        usable_ip = ip if ip and not ip.startswith(("127.", "0.", "169.254.")) and ip not in ("::1", "::") else ""
        if candidates:
            found = cls.objects.filter(system=system, hostname__in=candidates).order_by("id").first()
            if found is not None:
                return found
        if usable_ip:
            by_address = list(cls.objects.filter(system=system, ip_address=usable_ip).order_by("id"))
            known_by_address = cls.objects.filter(system=system, hostname=usable_ip).first()
            if candidates:
                return known_by_address or next((a for a in by_address if looks_like_ip(a.hostname)), None)
            return (by_address[0] if by_address else None) or known_by_address
        return None

    @classmethod
    def resolve(cls, system: System, *, hostname: str = "", fqdn: str = "", ip: str = "", mac: str = "",
                os_name: str = "", role: str = "", fallback: str = "", tech_area: str = "", comment: str = "", serial: str = "",
                hardware_id: str = "", when=None) -> tuple["Asset", bool]:
        """Find or create the asset an evidence file refers to.

        Tools name a host differently (NetBIOS name, FQDN, IP address), so the short host name is
        tried first. The IP address joins a file that gives no name to the asset with that address,
        and an asset first seen by its address adopts its name when a later file supplies one; it
        never merges two hosts that each have a name.

        `when` is the time the evidence speaks of, where it has one. What is older than the newest evidence of the asset
        (last year's scan, uploaded today) fills in what is not known yet and replaces nothing.
        """
        candidates: list[str] = []
        if (fqdn or "").strip().strip(".").lower() in NOT_A_NAME:
            fqdn = ""
        for raw in (hostname, fqdn):
            # a machine nobody named says "localhost" (Evaluate-STIG writes that into its checklists): it is then known
            # by its address, as it is when it is scanned, and two such machines stay two assets
            if (raw or "").strip().strip(".").lower() in NOT_A_NAME:
                continue
            key = normalize_hostname(raw)
            if key and not looks_like_ip(key) and key not in candidates:
                candidates.append(key)
        ip = (ip or "").strip()
        usable_ip = ip if ip and not ip.startswith(("127.", "0.", "169.254.")) and ip not in ("::1", "::") else ""
        asset = None
        if candidates:
            asset = cls.objects.filter(system=system, hostname__in=candidates).order_by("id").first()
        if asset is None and usable_ip:
            by_address = list(cls.objects.filter(system=system, ip_address=usable_ip).order_by("id"))
            known_by_address = cls.objects.filter(system=system, hostname=usable_ip).first()
            if candidates:
                # The file names its host. Its address then only identifies an asset that has no name yet:
                # two differently named hosts that share an address (DHCP, NAT) stay two assets.
                asset = known_by_address or next((a for a in by_address if looks_like_ip(a.hostname)), None)
            else:
                asset = (by_address[0] if by_address else None) or known_by_address
        created = changed = False
        if asset is None:
            key = candidates[0] if candidates else (ip or normalize_hostname(fallback) or "unknown-host")
            asset, created = cls.objects.get_or_create(system=system, hostname=key[:255])
        elif candidates and looks_like_ip(asset.hostname):
            if not cls.objects.filter(system=system, hostname=candidates[0]).exclude(pk=asset.pk).exists():
                asset.hostname = candidates[0][:255]
                changed = True
        updates = {
            "fqdn": (fqdn or "").strip().lower()[:255],
            "ip_address": ip[:64],
            "mac_address": (mac or "").strip()[:255],
            "os_name": (os_name or "").strip()[:255],
            "serial_number": (serial or "").strip()[:120],
            "hardware_id": (hardware_id or "").strip()[:80],
        }
        older = not created and when is not None and asset.has_newer_evidence(when)
        for field, value in updates.items():
            if value and getattr(asset, field) != value and not (older and getattr(asset, field)):
                setattr(asset, field, value)
                changed = True
        label = os_label(asset.os_name)
        if asset.os_label != label:
            asset.os_label = label
            changed = True
        if asset.kind == cls.Kind.UNKNOWN:
            kind = cls.guess_kind(asset.os_name, role)
            if kind != cls.Kind.UNKNOWN:
                asset.kind = kind
                changed = True
        # What a checklist's asset block says of the machine. A host has several checklists: the role is whichever
        # names one, the technology area is the operating system's or the network's rather than an application's, and
        # the comment is the one that says the most (validation/placement.py).
        stated = (role or "").strip()
        if stated and stated.lower() != "none" and asset.stated_role != stated[:40] and not (older and asset.stated_role):
            asset.stated_role = stated[:40]
            changed = True
        area = (tech_area or "").strip()[:60]
        if area and area != asset.tech_area and (not asset.tech_area or (area in cls.PLATFORM_AREAS and asset.tech_area not in cls.PLATFORM_AREAS)):
            asset.tech_area = area
            changed = True
        if (comment or "").strip() and comment.strip() != asset.target_comment:
            from validation.placement import better

            if better(comment, asset.target_comment):
                asset.target_comment = comment.strip()[:8000]
                changed = True
        if changed:
            asset.save()
        return asset, created

    def has_newer_evidence(self, when) -> bool:
        """Whether a scan, a dated checklist or a host scan on file speaks of a later time than `when`. (Not by
        `last_checklist_at`: for a checklist that says no time, that is when it was imported.)"""
        if self.last_scan_at is not None and self.last_scan_at > when:
            return True
        checklists = models.Q(evaluated_at__gt=when) | models.Q(evaluated_at=None, dated_at__gt=when)
        return self.checklists.filter(checklists).exists() or self.facts.filter(collected_at__gt=when).exists()


class AuditEvent(models.Model):
    """Append-only application audit trail (also written to the service log)."""

    ts = models.DateTimeField(default=timezone.now, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    username = models.CharField(max_length=150, blank=True)
    ip = models.CharField(max_length=64, blank=True)
    action = models.CharField(max_length=60, db_index=True)
    target = models.CharField(max_length=255, blank=True)
    detail = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-ts", "-id"]

    def __str__(self) -> str:
        return f"{self.ts:%Y-%m-%d %H:%M:%S} {self.username or '-'} {self.action} {self.target}"

    @property
    def pairs(self) -> list[tuple]:
        """The detail as (key, value) pairs, for a template. (A template that asks a dictionary for `.items` is given
        the entry named "items" where there is one, and an export's detail has one: the audit log could not be opened
        while such an event was on the page.)"""
        return list(self.detail.items()) if isinstance(self.detail, dict) else []


class Setting(models.Model):
    """Small key/value store for runtime state and the settings an administrator saves."""

    key = models.CharField(max_length=80, primary_key=True)
    value = models.JSONField(default=dict)
    updated_at = models.DateTimeField(default=timezone.now)

    def __str__(self) -> str:
        return self.key

    @classmethod
    def get(cls, key: str, default=None):
        row = cls.objects.filter(pk=key).first()
        return default if row is None else row.value

    @classmethod
    def put(cls, key: str, value) -> None:
        cls.objects.update_or_create(pk=key, defaults={"value": value, "updated_at": timezone.now()})


class DataVersion(models.Model):
    """Monotonic counter bumped whenever posture data changes; the key for cached aggregates."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    version = models.PositiveBigIntegerField(default=1)

    @classmethod
    def current(cls) -> int:
        return cls.objects.filter(pk=1).values_list("version", flat=True).first() or 0

    @classmethod
    def bump(cls) -> None:
        if not cls.objects.filter(pk=1).update(version=F("version") + 1):
            cls.objects.get_or_create(pk=1)


class Action(models.Model):
    """One entry in the undo history: something a person did that changed data.

    Before the change runs, the rows it may touch are saved to a snapshot file (core/undo.py).
    Undoing the action puts those rows back exactly as they were; redoing it restores the state
    saved just before the undo.
    """

    class State(models.TextChoices):
        APPLIED = "applied", "Applied"
        UNDONE = "undone", "Undone"

    ts = models.DateTimeField(default=timezone.now, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    username = models.CharField(max_length=150, blank=True)
    system = models.ForeignKey(System, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    system_label = models.CharField(max_length=40, blank=True)
    kind = models.CharField(max_length=40)
    label = models.CharField(max_length=300)
    detail = models.JSONField(default=dict, blank=True)
    # [[model label, system id or None], ...]: what the action may have changed.
    touch = models.JSONField(default=list)
    snapshot = models.CharField(max_length=200, blank=True)
    snapshot_bytes = models.BigIntegerField(default=0)
    redo_snapshot = models.CharField(max_length=200, blank=True)
    state = models.CharField(max_length=8, choices=State.choices, default=State.APPLIED)
    undone_at = models.DateTimeField(null=True, blank=True)
    undone_by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = ["-id"]

    def __str__(self) -> str:
        return self.label
