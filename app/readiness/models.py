"""The inspection readiness checklist of a site, and what each ATO answers to it.

The checklist itself is read from the site's workbook (readiness/workbook.py); one is bundled and a revised one can be
loaded over it. An item keeps its place by the checklist it is on and its number, so the answers given to it stay with
it when the workbook is loaded again; an item whose wording changed says so on every answer given before.

Three people work on the same items:

    the ISSO / ISSM   answers (Yes, No, N/A), with a note and where the evidence is
    the validator     answers the items that decide whether a system is ready to deploy
    the SCA           concurs or does not, with a comment of their own

and beside every answer stands what the data on file says of the item (readiness/evaluators.py), where it says anything.
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Catalog(models.Model):
    """A workbook that was loaded: which file, when, by whom, and what it held. The newest is the one in use."""

    filename = models.CharField(max_length=255)
    sha256 = models.CharField(max_length=64)
    year = models.PositiveSmallIntegerField(null=True, blank=True)
    bundled = models.BooleanField(default=False)                 # the one that ships with the program
    loaded_at = models.DateTimeField(default=timezone.now)
    loaded_by = models.CharField(max_length=150, blank=True)
    summary = models.JSONField(default=dict, blank=True)          # {sheets: [{sheet, kind, items, hidden}], added, changed, retired}

    class Meta:
        ordering = ["-id"]

    def __str__(self) -> str:
        return self.filename


class Item(models.Model):
    """One numbered question of a checklist."""

    class Kind(models.TextChoices):
        ISSM = "issm", "ISSM / ISSO Inspection Readiness"
        IT = "it", "IT Self-Inspection (Classified IT Management Review)"
        CPSO = "cpso", "Program Security Management Review (CPSO)"

    kind = models.CharField(max_length=8, choices=Kind.choices)
    number = models.CharField(max_length=12)                     # "12", "15a", "B.10a"
    order = models.PositiveIntegerField(default=0)
    sheet = models.CharField(max_length=80, blank=True)          # the tab it was read from
    hidden = models.BooleanField(default=False)                  # ... which was a hidden one
    section = models.CharField(max_length=200, blank=True)
    subsection = models.CharField(max_length=200, blank=True)
    text = models.TextField()
    detail = models.TextField(blank=True)                        # what the sheet adds under the question
    reference = models.CharField(max_length=300, blank=True)
    controls = models.JSONField(default=list, blank=True)        # NIST SP 800-53 ids the reference names
    mr = models.BooleanField("Management Review item", default=False)
    retired = models.BooleanField(default=False)                 # no longer in the workbook that is in use
    changed_at = models.DateTimeField(null=True, blank=True)     # when its wording last changed

    class Meta:
        ordering = ["kind", "order"]
        constraints = [models.UniqueConstraint(fields=["kind", "number"], name="uniq_readiness_item")]

    def __str__(self) -> str:
        return f"{self.kind} {self.number}"

    @property
    def ref(self) -> str:
        """How a person names it: 'ISSM 49', 'IT 16', 'CPSO B.10a'."""
        return f"{self.kind.upper()} {self.number}"


class Response(models.Model):
    """What one ATO answers to one item, and what the assessor makes of the answer."""

    class Answer(models.TextChoices):
        NONE = "", "Not answered"
        YES = "yes", "Yes"
        NO = "no", "No"
        NA = "na", "N/A"

    class Determination(models.TextChoices):
        NONE = "", "Not assessed"
        CONCUR = "concur", "Concur"
        NONCONCUR = "nonconcur", "Do not concur"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="readiness_responses")
    item = models.ForeignKey(Item, on_delete=models.CASCADE, related_name="responses")
    answer = models.CharField(max_length=4, choices=Answer.choices, blank=True, default="")
    note = models.TextField(blank=True)
    evidence = models.CharField("Where the evidence is", max_length=500, blank=True)
    answered_by = models.CharField(max_length=150, blank=True)
    answered_at = models.DateTimeField(null=True, blank=True)
    # An answer taken over from the item of another checklist that asks the same thing (readiness/mapping.py ALIGNED).
    carried_from = models.ForeignKey(Item, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    # What the data on file said of the item when it was answered: so that the assessor sees what the answer rested on.
    auto_state = models.CharField(max_length=8, blank=True)
    auto_summary = models.CharField(max_length=500, blank=True)
    auto_at = models.DateTimeField(null=True, blank=True)
    # (5.7) The answer is the data's own, applied automatically (services.sync): it follows the data until a person
    # answers the item, and their answer then stands. False for an answer a person gave, or carried from one.
    from_data = models.BooleanField(default=False)
    stale = models.BooleanField(default=False)                   # the question was reworded after it was answered
    determination = models.CharField(max_length=10, choices=Determination.choices, blank=True, default="")
    assessor_note = models.TextField(blank=True)
    assessed_by = models.CharField(max_length=150, blank=True)
    assessed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["system", "item"], name="uniq_readiness_response")]

    def __str__(self) -> str:
        return f"{self.system_id} {self.item_id} {self.answer or '-'}"


class Signoff(models.Model):
    """Somebody putting their name to a checklist of an ATO as it stood: the ISSM to the answers, the SCA to the
    assessment. An answer changed afterwards shows on the page; the sign-off itself is never altered."""

    class Role(models.TextChoices):
        ISSM = "issm", "ISSM"
        SCA = "sca", "SCA"
        VALIDATOR = "validator", "Validator"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="readiness_signoffs")
    kind = models.CharField(max_length=12)                       # the checklist: issm, it, cpso, or "validation"
    role = models.CharField(max_length=10, choices=Role.choices)
    by = models.CharField(max_length=150)
    name = models.CharField(max_length=200, blank=True)
    at = models.DateTimeField(default=timezone.now)
    note = models.TextField(blank=True)
    summary = models.JSONField(default=dict, blank=True)          # the counts as they stood

    class Meta:
        ordering = ["-at", "-id"]


class Baseline(models.Model):
    """What the Configuration Control Board approved: the version of a STIG, of a security tool, of a switch's firmware.

    A fresh installation starts with a row for each common STIG and security product, with no version in it; the versions are typed in under
    System verification. `approved` is read by `readiness.versions.satisfies`: versions separated by commas, each an
    exact version (10.7.19), a pattern (10.7.*), a minimum (>= 9.2.1) or a STIG release (V2R7).
    """

    class Category(models.TextChoices):
        STIG = "stig", "STIG checklist"
        SOFTWARE = "software", "Security software"
        FIRMWARE = "firmware", "Network device software and firmware"

    key = models.SlugField(max_length=80, unique=True)
    category = models.CharField(max_length=10, choices=Category.choices)
    label = models.CharField(max_length=160)
    # How the thing is recognised among what is on file: a regular expression over a benchmark's title, a software
    # title or a device's model.
    pattern = models.CharField(max_length=300, blank=True)
    approved = models.CharField("Approved version(s)", max_length=300, blank=True)
    # A product at the end of its life that is still on the baseline: it has to be on the POA&M and on a RAL.
    sunset = models.BooleanField("End of life (legacy)", default=False)
    note = models.CharField(max_length=300, blank=True)
    builtin = models.BooleanField(default=False)
    updated_by = models.CharField(max_length=150, blank=True)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["category", "label"]

    def __str__(self) -> str:
        return self.label


class DeviceInfo(models.Model):
    """What is known of a network device for System verification: its software and its firmware.

    A switch or a firewall is not logged in to like a host: what it runs comes from its own `show version` (pasted or
    read over SSH), from what a scan reported of it, or is typed in. `source` says which.
    """

    class Source(models.TextChoices):
        MANUAL = "manual", "Typed in"
        SHOW = "show", "show version"
        SCAN = "scan", "Vulnerability scan"
        CHECKLIST = "checklist", "STIG checklist"
        SSH = "ssh", "Read over SSH"
        OUTPUT = "output", "The device's own output"      # a show tech-support or a configuration brought in as network evidence

    asset = models.OneToOneField("core.Asset", on_delete=models.CASCADE, related_name="device_info")
    vendor = models.CharField(max_length=80, blank=True)
    model = models.CharField(max_length=120, blank=True)
    family = models.CharField(max_length=80, blank=True)         # "Catalyst 9300", "ICX 7250": what the CCB approves firmware for
    role = models.CharField(max_length=20, blank=True)           # switch, router, firewall, ... ('' = worked out from what is on file)
    software = models.CharField("Software", max_length=120, blank=True)       # the operating system image: "IOS XE"
    software_version = models.CharField(max_length=80, blank=True)
    firmware_version = models.CharField("Firmware / boot loader version", max_length=80, blank=True)
    serial = models.CharField(max_length=80, blank=True)
    uptime = models.CharField(max_length=120, blank=True)
    source = models.CharField(max_length=10, choices=Source.choices, default=Source.MANUAL)
    raw = models.TextField(blank=True)                           # the `show version` it was read from
    note = models.CharField(max_length=300, blank=True)
    verified_by = models.CharField(max_length=150, blank=True)
    verified_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(default=timezone.now)

    def __str__(self) -> str:
        return f"{self.asset_id}: {self.software} {self.software_version}"
