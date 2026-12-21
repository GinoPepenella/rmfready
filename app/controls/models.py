from __future__ import annotations

from django.db import models
from django.utils import timezone


class Control(models.Model):
    """A NIST SP 800-53 control or enhancement, in one revision of the catalog."""

    revision = models.CharField(max_length=1, db_index=True)  # "4" | "5"
    control_id = models.CharField(max_length=20)  # AC-2, AC-2(1)
    family = models.CharField(max_length=4, db_index=True)
    family_name = models.CharField(max_length=120)
    title = models.CharField(max_length=300)
    text = models.TextField(blank=True)
    parent = models.CharField(max_length=20, blank=True)
    withdrawn = models.BooleanField(default=False)
    # Where NIST says a withdrawn control went (incorporated into / moved to).
    successors = models.JSONField(default=list, blank=True)
    sort_key = models.CharField(max_length=24, db_index=True)
    baseline_low = models.BooleanField(default=False)
    baseline_moderate = models.BooleanField(default=False)
    baseline_high = models.BooleanField(default=False)

    class Meta:
        ordering = ["sort_key"]
        constraints = [models.UniqueConstraint(fields=["revision", "control_id"], name="uniq_control_per_revision")]

    def __str__(self) -> str:
        return f"{self.control_id} {self.title}"


class Cci(models.Model):
    """DISA Control Correlation Identifier: the bridge from a STIG rule to the control it implements."""

    cci_id = models.CharField(max_length=20, unique=True)
    definition = models.TextField(blank=True)
    cci_type = models.CharField(max_length=20, blank=True)
    deprecated = models.BooleanField(default=False)

    class Meta:
        ordering = ["cci_id"]
        verbose_name = "CCI"

    def __str__(self) -> str:
        return self.cci_id


class CciRef(models.Model):
    """Where one CCI sits in one revision of the catalog.

    DISA's CCI list names the control item a CCI derives from separately for Revision 4 and
    Revision 5. Where it names only one of them, the reference is carried to the other revision
    by control number (through NIST's "incorporated into" and "moved to" links for withdrawn and
    renumbered controls) and marked `native=False`, so STIG evidence is never lost because a STIG
    release cites CCIs that are newer or older than the ATO's catalog. A CCI the list places in
    neither revision (it still names Revision 3 only) is carried to both the same way.
    """

    cci = models.ForeignKey(Cci, on_delete=models.CASCADE, related_name="refs")
    control = models.ForeignKey(Control, on_delete=models.CASCADE, related_name="cci_refs")
    item = models.CharField(max_length=40)  # "AC-2 (1)", "SC-7 a" as DISA writes it
    native = models.BooleanField(default=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["cci", "control"], name="uniq_cci_control")]

    def __str__(self) -> str:
        return f"{self.cci.cci_id} -> {self.control.control_id}"


class Capability(models.Model):
    """A network-level or enterprise mechanism that answers controls for an ATO.

    Built-in entries come from app/refdata/capabilities.json.gz (DISA STIG and SRG content plus
    curated control items). Custom entries are added in the application.
    """

    key = models.SlugField(max_length=80, unique=True)
    name = models.CharField(max_length=160)
    vendor = models.CharField(max_length=120, blank=True)
    category = models.CharField(max_length=80, db_index=True)
    aliases = models.CharField(max_length=300, blank=True)
    summary = models.TextField(blank=True)
    builtin = models.BooleanField(default=False)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["category", "name"]
        verbose_name_plural = "capabilities"

    def __str__(self) -> str:
        return self.name


class CapabilityComponent(models.Model):
    """One role a capability plays (a firewall's packet filtering, its VPN, its own hardening)."""

    class Basis(models.TextChoices):
        STIG = "stig", "DISA STIG for the product"
        SRG = "srg", "DISA SRG for the technology"
        FAMILY = "family", "DISA STIGs of comparable products"
        VENDOR = "vendor", "The vendor's own STIG (readiness guide)"
        CURATED = "curated", "Curated control items"
        CUSTOM = "custom", "Entered locally"

    capability = models.ForeignKey(Capability, on_delete=models.CASCADE, related_name="components")
    key = models.SlugField(max_length=40)
    label = models.CharField(max_length=160)
    function = models.CharField(max_length=30, blank=True)
    function_label = models.CharField(max_length=120, blank=True)
    statement = models.TextField(blank=True, help_text="What this technology does, as a sentence fragment.")
    default = models.BooleanField(default=True, help_text="Selected when the capability is applied.")
    basis = models.CharField(max_length=10, choices=Basis.choices, default=Basis.CUSTOM)
    source = models.CharField(max_length=400, blank=True)
    # The control items entered for a curated or custom component, kept so they can be re-resolved to CCIs.
    items = models.JSONField(default=list, blank=True)
    # The benchmarks (STIG library identifiers) a built-in component is mapped from: its mapping is the CCIs their rules
    # cite, which `refdata.verify_capabilities` proves and `refdata.sync_capabilities` brings forward with the library.
    benchmarks = models.JSONField(default=list, blank=True)
    order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["capability", "order", "id"]
        constraints = [models.UniqueConstraint(fields=["capability", "key"], name="uniq_component_per_capability")]

    def __str__(self) -> str:
        return f"{self.capability.name}: {self.label}"


class CapabilityMapping(models.Model):
    """A CCI one component answers, and whether it does so for the whole boundary or only for itself."""

    class Scope(models.TextChoices):
        SYSTEM = "system", "System-wide"
        DEVICE = "device", "The device itself"

    class Origin(models.TextChoices):
        STIG = "stig", "DISA requirement"
        CURATED = "curated", "Curated"
        CUSTOM = "custom", "Entered locally"

    component = models.ForeignKey(CapabilityComponent, on_delete=models.CASCADE, related_name="mappings")
    cci = models.ForeignKey(Cci, on_delete=models.CASCADE, related_name="capability_mappings")
    scope = models.CharField(max_length=6, choices=Scope.choices, default=Scope.DEVICE)
    origin = models.CharField(max_length=8, choices=Origin.choices, default=Origin.CUSTOM)
    # DISA requirements behind the mapping: [[STIG ID, title, CAT], ...]
    requirements = models.JSONField(default=list, blank=True)
    why = models.TextField(blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["component", "cci"], name="uniq_mapping_per_component")]


class AppliedCapability(models.Model):
    """A capability recorded as answering controls for one ATO, with the ISSM's justification."""

    class Status(models.TextChoices):
        IMPLEMENTED = "implemented", "In place"
        PLANNED = "planned", "Planned (does not count yet)"

    class Mode(models.TextChoices):
        RECOMMENDED = "recommended", "As mapped: system-wide protections may offset open findings"
        EVIDENCE = "evidence", "Evidence only: fills gaps, never offsets an open finding"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="capabilities")
    capability = models.ForeignKey(Capability, on_delete=models.PROTECT, related_name="applications")
    components = models.JSONField(default=list, help_text="Keys of the components in effect.")
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.IMPLEMENTED)
    mode = models.CharField(max_length=12, choices=Mode.choices, default=Mode.RECOMMENDED)
    statement = models.TextField(
        "Implementation statement", blank=True,
        help_text="How this is implemented for this ATO, as you would tell the assessor: models, where it sits, who operates it.",
    )
    provider = models.CharField(
        "Provided by", max_length=200, blank=True,
        help_text="e.g. System-specific, or 'Inherited from the HQ enclave ATO (eMASS 1234)'.",
    )
    # Control ids the ISSM chose not to claim from this capability.
    excluded = models.JSONField(default=list, blank=True)
    # What the ISSM said of it for this ATO beyond the catalog's mapping:
    #   claimed        controls (or CCIs) it also answers here, as typed ("SC-7(21)", "CCI-001097")
    #   rules_added    STIG rules (SV, Vuln or STIG IDs) whose open findings it answers although no mapped CCI reaches them
    #   rules_removed  STIG rules it does not answer although a mapped CCI reaches them: their findings stay open
    claimed = models.JSONField(default=list, blank=True)
    rules_added = models.JSONField(default=list, blank=True)
    rules_removed = models.JSONField(default=list, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["capability__category", "capability__name"]
        constraints = [models.UniqueConstraint(fields=["system", "capability"], name="uniq_capability_per_system")]
        verbose_name_plural = "applied capabilities"

    def __str__(self) -> str:
        return f"{self.system}: {self.capability}"


class ControlState(models.Model):
    """A decision recorded against one control of one ATO: not applicable, with the reason."""

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="control_states")
    control_id = models.CharField(max_length=20)
    not_applicable = models.BooleanField(default=False)
    note = models.TextField(blank=True)
    updated_by = models.CharField(max_length=150, blank=True)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["system", "control_id"], name="uniq_control_state")]

    def __str__(self) -> str:
        return f"{self.system} {self.control_id}"


class ControlAssessment(models.Model):
    """What an assessor made of one control of one ATO: the determination, in their words, with what the data said of
    the control at that moment. Every assessment is a row of its own and none is changed: the newest of a control is the
    one that stands, and the ones before it are its history.

    It stands beside what the application works out of the evidence (controls/engine.py) and never replaces it: the
    control wall still shows what the findings and the capabilities add up to, and the assessment says what a person
    who looked made of that.
    """

    class Determination(models.TextChoices):
        COMPLIANT = "compliant", "Compliant"
        NONCOMPLIANT = "noncompliant", "Non-compliant"
        NA = "na", "Not applicable"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="control_assessments")
    control_id = models.CharField(max_length=20)
    determination = models.CharField(max_length=14, choices=Determination.choices)
    note = models.TextField(blank=True)
    # What the engine said of the control when it was assessed: so that the assessment can be read against what it
    # rested on, and so that the page can say when the evidence has moved since.
    engine_status = models.CharField(max_length=20, blank=True)
    engine_summary = models.CharField(max_length=300, blank=True)
    assessed_by = models.CharField(max_length=150)
    assessed_name = models.CharField(max_length=200, blank=True)
    assessed_role = models.CharField(max_length=20, blank=True)
    assessed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-assessed_at", "-id"]
        indexes = [models.Index(fields=["system", "control_id", "-id"], name="controls_assess_latest_idx")]

    def __str__(self) -> str:
        return f"{self.system_id} {self.control_id} {self.determination}"

    @property
    def tone(self) -> str:
        return {"compliant": "good", "noncompliant": "critical", "na": "muted"}[self.determination]
