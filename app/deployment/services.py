"""What is done to a deployment: making one, adding systems, choosing what each is held to, working its requirements,
asking for and deciding dispositions, and recording a reviewer's assessment.

Every function here that changes something writes a line into the deployment's history (`Event`) and into the
application's audit trail, and none of them sets where a requirement, a system or a deployment stands: that is worked
out (deployment/evaluate.py, deployment/gate.py).
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field

from django.db import transaction
from django.utils import timezone

from core.audit import audit
from core.models import Asset, DataVersion, System, looks_like_ip, normalize_hostname
from core.oslabel import os_label

from . import evaluate, gate
from .models import Deployment, Disposition, Event, Member, Requirement, RequirementEvidence, Template, TemplateVersion

MAX_SYSTEMS = 2000                 # systems one deployment may hold
MAX_ROWS = 1000                    # rows one paste or one CSV file adds
MIN_JUSTIFICATION = 30             # characters: a justification is a sentence, not a word
COLUMNS = ("hostname", "ip_address", "operating_system", "os_version", "system_type", "criticality", "owner", "environment")
# What a CSV's header may call each column (compared without regard to case, spaces or punctuation).
ALIASES = {
    "hostname": ("hostname", "host", "name", "system", "systemname", "device", "computername", "fqdn"),
    "ip_address": ("ipaddress", "ip", "address", "ipv4", "managementip", "mgmtip"),
    "operating_system": ("operatingsystem", "os", "osname", "platform", "software"),
    "os_version": ("osversion", "version", "release", "operatingsystemversion", "softwareversion"),
    "system_type": ("systemtype", "type", "kind", "devicetype", "category"),
    "criticality": ("criticality", "critical", "priority", "impact", "tier"),
    "owner": ("owner", "assignedowner", "assignedto", "poc", "administrator", "admin", "responsible"),
    "environment": ("environment", "enclave", "env", "zone", "network", "site"),
}
TYPE_WORDS = [
    ("hypervisor", r"hypervisor|esxi?|vsphere|hyper-?v|proxmox|ahv"),
    ("security", r"security|firewall|\bfw\b|ids|ips|proxy|waf|appliance|cross.?domain|\bcds\b|vpn"),
    ("network", r"network|switch|router|\bsw\b|\brtr\b|wireless|access point|load balancer"),
    ("virtual", r"virtual|\bvm\b|guest"),
    ("workstation", r"workstation|endpoint|desktop|laptop|client"),
    ("physical", r"physical|bare.?metal|server|blade|rack"),
    ("other", r"other|storage|\bnas\b|\bsan\b|filer|printer|kvm|ups"),
]
CRITICALITY_WORDS = {"low": "low", "l": "low", "moderate": "moderate", "medium": "moderate", "mod": "moderate", "m": "moderate", "high": "high", "h": "high",
                     "critical": "critical", "missioncritical": "critical", "mission": "critical", "mc": "critical"}


class Problem(ValueError):
    """Something that is not done, with the reason in words a person can act on."""


def note(deployment: Deployment, kind: str, text: str, *, by: str = "", member: Member | None = None, requirement: Requirement | None = None, artifact=None, **detail) -> Event:
    return Event.objects.create(deployment=deployment, asset_id=member.asset_id if member is not None else None, system_label=member.asset.hostname if member is not None else "",
                                requirement_key=requirement.key if requirement is not None else "", artifact=artifact, by=by[:150], kind=kind[:40], text=text[:600], detail=detail)


# --------------------------------------------------------------------------- #
# Which template a system is held to
# --------------------------------------------------------------------------- #
def template_for(system_type: str, os_text: str) -> Template | None:
    """The checklist for a kind of system: among the enabled templates that have a published version and are for its
    type, the one whose operating system pattern matches (the most specific first), else the one for its type with no
    pattern at all.

    Where nobody said what kind of system it is, what it runs says (a network operating system is a network device);
    and where that says nothing either, it is held to the checklist of a server, which is what most systems are. A
    person puts it on another one from the system's own page where that is wrong."""
    kind = (system_type or "").strip() or type_of("", os_text) or "virtual"
    best, best_rank = None, None
    for template in Template.objects.filter(level=Template.Level.SYSTEM, enabled=True):
        if template.published is None:
            continue
        types = template.system_types or []
        if types and kind not in types:
            continue
        patterns = template.os_patterns or []
        if patterns:
            hit = 0
            for pattern in patterns:
                try:
                    found = re.search(pattern, os_text or "", re.I)
                except re.error:
                    continue
                if found:
                    hit = max(hit, len(found.group(0)))
            if not hit:
                continue
            rank = (2, template.priority, hit)
        else:
            if not types:
                continue                               # a template for nothing in particular is chosen by a person, never by itself
            rank = (1, template.priority, 0)
        if best_rank is None or rank > best_rank:
            best, best_rank = template, rank
    return best


def templates_for(member: Member) -> list[Template]:
    """The templates a person may put a system on: every enabled one for systems that has a published version, the ones
    that fit its type first."""
    found = [template for template in Template.objects.filter(level=Template.Level.SYSTEM, enabled=True) if template.published is not None]
    kind = member.asset.system_type
    return sorted(found, key=lambda template: (bool(template.system_types) and kind not in template.system_types, template.name))


def _applies(row, system_type: str, scenario: str) -> bool:
    if row.scenario not in ("any", scenario):
        return False
    return not row.system_types or not system_type or system_type in row.system_types


@transaction.atomic
def instantiate(member: Member, version: TemplateVersion, *, by: str = "", chosen: bool = False) -> int:
    """Give a system the requirements of a template version, as that version says them now. Where the system already has
    requirements (it is being moved to another version or another template), a requirement that the new version still
    has keeps its work: its notes, what was handed to a reviewer, a reviewer's assessment, its dispositions and its
    evidence. One the new version no longer has is removed, with a line in the history saying so."""
    if member.approved_at is not None:
        raise Problem(f"{member.asset.hostname} was approved on the checklist it had: an approved system's record is not rewritten.")
    wanted = [row for row in version.requirements.all() if _applies(row, member.asset.system_type, member.deployment.scenario)]
    have = {row.key: row for row in member.requirements.all()}
    kept = added = 0
    for row in wanted:
        values = {name: getattr(row, name) for name in Requirement.COPIED}
        existing = have.pop(row.key, None)
        if existing is None:
            Requirement.objects.create(deployment=member.deployment, member=member, template_version=version, **values)
            added += 1
        else:
            for name, value in values.items():
                setattr(existing, name, value)
            existing.template_version = version
            existing.save()
            kept += 1
    gone = list(have.values())
    for row in gone:
        note(member.deployment, "requirement.removed", f"{row.title}: no longer part of the checklist ({version}); it stood at {row.get_status_display().lower()}.", by=by, member=member,
             status=row.status, key=row.key)
        row.delete()
    before = member.template_version
    member.template_version, member.template_chosen_by = version, (by if chosen else "")
    member.save(update_fields=["template_version", "template_chosen_by"])
    if before is None:
        note(member.deployment, "system.checklist", f"Held to {version.template.name} {version.label}: {added} requirement{'s' if added != 1 else ''}"
             + (" (chosen by its type and operating system)." if not chosen else f" (chosen by {by})."), by=by, member=member, version=version.pk)
    elif before.pk != version.pk:
        note(member.deployment, "system.checklist", f"Moved from {before.template.name} {before.label} to {version.template.name} {version.label}: {kept} requirement{'s' if kept != 1 else ''} "
             f"carried over, {added} added, {len(gone)} removed.", by=by, member=member, version=version.pk, before=before.pk)
    Deployment.objects.filter(pk=member.deployment_id).update(evaluated_version=0)
    DataVersion.bump()
    return added


@transaction.atomic
def instantiate_own(deployment: Deployment, *, by: str = "") -> int:
    """Give the deployment the requirements that are asked of it as a whole, from the template for its kind."""
    template = next((item for item in Template.objects.filter(level=Template.Level.DEPLOYMENT, enabled=True).order_by("-priority")
                     if item.scenario in ("any", deployment.scenario) and item.published is not None), None)
    if template is None:
        return 0
    version = template.published
    have = set(deployment.requirements.filter(member__isnull=True).values_list("key", flat=True))
    made = 0
    for row in version.requirements.all():
        if row.key in have or row.scenario not in ("any", deployment.scenario):
            continue
        Requirement.objects.create(deployment=deployment, member=None, template_version=version, **{name: getattr(row, name) for name in Requirement.COPIED})
        made += 1
    if made:
        note(deployment, "deployment.checklist", f"The deployment itself is held to {template.name} {version.label}: {made} requirement{'s' if made != 1 else ''}.", by=by, version=version.pk)
    return made


# --------------------------------------------------------------------------- #
# Making a deployment
# --------------------------------------------------------------------------- #
@transaction.atomic
def create(request, system: System, *, name: str, scenario: str, reference: str = "", description: str = "", expected: int | None = None, planned_for=None) -> Deployment:
    name = " ".join((name or "").split())[:160]
    if not name:
        raise Problem("Give the deployment a name.")
    if Deployment.objects.filter(system=system, name__iexact=name).exists():
        raise Problem(f"{system.acronym} already has a deployment called {name}.")
    by = request.user.get_username()
    deployment = Deployment.objects.create(system=system, scenario=scenario, name=name, reference=(reference or "").strip()[:120], description=(description or "").strip(),
                                           expected_systems=expected or None, planned_for=planned_for, created_by=by)
    words = "a new ATO joining a domain" if deployment.is_new_ato else f"systems added to {system.acronym}"
    note(deployment, "deployment.created", f"Deployment created ({words})" + (f", for {expected} system{'s' if expected != 1 else ''}" if expected else "") + ".", by=by)
    instantiate_own(deployment, by=by)
    audit(request, "deployment.created", f"{system.acronym}: {name}"[:255], scenario=scenario, expected=expected or 0)
    DataVersion.bump()
    return deployment


# --------------------------------------------------------------------------- #
# Adding systems
# --------------------------------------------------------------------------- #
@dataclass
class Row:
    """One system as somebody gave it: typed in, pasted, or read from a CSV file."""

    hostname: str = ""
    ip_address: str = ""
    operating_system: str = ""
    os_version: str = ""
    system_type: str = ""
    criticality: str = ""
    owner: str = ""
    environment: str = ""
    line: int = 0

    def clean(self) -> list[str]:
        """Put the row in order; returns what is wrong with it ([] when nothing is)."""
        problems = []
        self.hostname = (self.hostname or "").strip().strip(".")
        self.ip_address = (self.ip_address or "").strip()
        for name in ("operating_system", "os_version", "owner", "environment"):
            setattr(self, name, " ".join(str(getattr(self, name) or "").split()))
        if not self.hostname:
            problems.append("no host name")
        elif not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?", self.hostname):
            problems.append(f"“{self.hostname[:40]}” is not a host name (letters, digits, '-', '.' and '_')")
        elif normalize_hostname(self.hostname) in ("localhost",):
            problems.append("“localhost” names no machine")
        if self.ip_address:
            import ipaddress

            try:
                self.ip_address = str(ipaddress.ip_address(self.ip_address.split("/")[0]))
            except ValueError:
                problems.append(f"“{self.ip_address[:40]}” is not an IP address")
        self.system_type = type_of(self.system_type, self.operating_system)
        raw = re.sub(r"[^a-z]", "", (self.criticality or "").lower())
        if raw and raw not in CRITICALITY_WORDS:
            problems.append(f"“{self.criticality[:30]}” is not a criticality (low, moderate, high, mission critical)")
        self.criticality = CRITICALITY_WORDS.get(raw, "")
        return problems


def type_of(said: str, os_text: str = "") -> str:
    """A system type from what a person wrote ('VM', 'Switch', 'physical server'); from the operating system where they
    wrote nothing that is one. '' where neither says."""
    text = (said or "").strip().lower()
    if text in dict(Asset.SystemType.choices):
        return text
    for value, label in Asset.SystemType.choices:
        if text and text == label.lower():
            return value
    for value, pattern in TYPE_WORDS:
        if text and re.search(pattern, text):
            return value
    words = (os_text or "").lower()
    if re.search(r"esxi|vsphere", words):
        return "hypervisor"
    if re.search(r"cisco|ios|nx-?os|junos|arista|eos|aruba|procurve|fastiron", words):
        return "network"
    if re.search(r"pan-?os|palo alto|fortios|fortigate|\basa\b|firepower|gaia|check ?point|sonicwall", words):
        return "security"
    if re.search(r"windows (10|11)\b|macos", words):
        return "workstation"
    if re.search(r"ontap|netapp|isilon|onefs|purity|truenas|synology|qnap|data domain|\bidrac\b|\bilo\b|\bipmi\b", words):
        return "other"
    return ""


def _key(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def parse_rows(text: str) -> tuple[list[Row], list[str]]:
    """Systems from text: a CSV with a header row (in any order, under any of the usual names for each column), or lines
    of `hostname, address, operating system, version, type, criticality, owner, environment` without one. Tabs and
    semicolons part the columns as well as commas. Returns (the rows, what could not be read)."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n").lstrip("﻿")
    lines = [line for line in text.split("\n") if line.strip() and not line.lstrip().startswith("#")]
    if not lines:
        return [], []

    def parted(line: str, delimiter: str = "") -> list[str]:
        """One line as its cells. What parts them is the line's own unless the header's is given: tabs where it has any,
        else semicolons where it has more of them than commas, else commas."""
        by = delimiter or ("\t" if "\t" in line else ";" if line.count(";") > line.count(",") else ",")
        return [cell.strip() for cell in next(csv.reader(io.StringIO(line), delimiter=by), [])]

    first_line = lines[0]
    by_header = "\t" if "\t" in first_line else ";" if first_line.count(";") > first_line.count(",") else ","
    header = [_key(cell) for cell in parted(first_line, by_header)]
    by_alias = {alias: column for column, names in ALIASES.items() for alias in names}
    mapping = [by_alias.get(cell) for cell in header]
    has_header = "hostname" in mapping
    problems: list[str] = []
    if has_header:
        named = parted(first_line, by_header)
        unknown = [named[index] for index, column in enumerate(mapping) if column is None and named[index]]
        if unknown:
            problems.append("Columns not read (no system attribute is called that): " + ", ".join(unknown[:8]) + ".")
        body, first = [parted(line, by_header) for line in lines[1:]], 2
    else:
        mapping, body, first = list(COLUMNS), [parted(line) for line in lines], 1
    if len(body) > MAX_ROWS:
        problems.append(f"{len(body):,} rows: the first {MAX_ROWS:,} are read. Add the rest in a second step.")
        body = body[:MAX_ROWS]
    rows = []
    for number, cells in enumerate(body, first):
        values = {}
        for index, cell in enumerate(cells):
            column = mapping[index] if index < len(mapping) else None
            if column and column not in values:
                values[column] = cell
        if not any(str(value).strip() for value in values.values()):
            continue
        rows.append(Row(line=number, **values))
    return rows, problems


@dataclass
class Added:
    members: list = field(default_factory=list)
    created: list = field(default_factory=list)        # host names of the records this made
    referenced: list = field(default_factory=list)     # host names of records that were on file already
    already: list = field(default_factory=list)        # host names that were in the deployment already
    problems: list = field(default_factory=list)
    without_template: list = field(default_factory=list)


def find_asset(system: System, hostname: str, ip_address: str = "") -> Asset | None:
    """The record of a machine that is on file already, by its name; by its address where the record has no name."""
    key = normalize_hostname(hostname)
    if key and not looks_like_ip(key):
        found = Asset.objects.filter(system=system, hostname=key).first()
        if found is not None:
            return found
    address = (ip_address or "").strip()
    if address:
        return Asset.objects.filter(system=system, hostname=address).first()
    return None


@transaction.atomic
def add_systems(request, deployment: Deployment, rows: list[Row], *, reference_existing: bool = True) -> Added:
    """Add systems to a deployment. A system is the ATO's own record of it: the record is made where there is none (as
    one that is being brought in: "onboarding"), and the one on file is taken where there is one. Nothing is copied.

    A row that cannot be read stops nothing: it is reported, and the others are added."""
    if deployment.cancelled:
        raise Problem("The deployment was cancelled: nothing is added to it.")
    by = request.user.get_username()
    system = deployment.system
    out = Added()
    seen: set[str] = set()
    have = {member.asset_id for member in deployment.members.all()}
    room = MAX_SYSTEMS - len(have)
    for row in rows:
        wrong = row.clean()
        where = f"Line {row.line}: " if row.line else ""
        if wrong:
            out.problems.append(where + "; ".join(wrong) + ".")
            continue
        key = normalize_hostname(row.hostname)
        if key in seen:
            out.problems.append(f"{where}{row.hostname} is named twice: the second is left out.")
            continue
        seen.add(key)
        asset = find_asset(system, row.hostname, row.ip_address)
        if asset is not None and asset.pk in have:
            out.already.append(asset.hostname)
            continue
        if room <= 0:
            out.problems.append(f"{where}a deployment holds at most {MAX_SYSTEMS:,} systems.")
            continue
        introduced = asset is None
        if asset is not None and not reference_existing:
            out.problems.append(f"{where}{asset.hostname} is on file in {system.acronym} already. Tick “use the records on file” to bring it into the deployment as it is.")
            continue
        if asset is not None and asset.lifecycle == Asset.Lifecycle.ONBOARDING:
            other = Member.objects.filter(asset=asset, approved_at__isnull=True, deployment__cancelled_at__isnull=True).exclude(deployment=deployment).select_related("deployment").first()
            if other is not None:
                out.problems.append(f"{where}{asset.hostname} is being brought in by another deployment ({other.deployment.name}): a system is in one deployment at a time.")
                continue
        fqdn = row.hostname.lower() if "." in row.hostname and not looks_like_ip(row.hostname) else ""
        if asset is None:
            asset = Asset.objects.create(system=system, hostname=key[:255], fqdn=fqdn[:255], ip_address=row.ip_address[:64], os_name=row.operating_system[:255],
                                         os_label=os_label(row.operating_system), os_version=row.os_version[:80], system_type=row.system_type, criticality=row.criticality,
                                         owner=row.owner[:150], kind=Asset.KIND_OF_TYPE.get(row.system_type) or Asset.guess_kind(row.operating_system),
                                         lifecycle=Asset.Lifecycle.ONBOARDING)
            out.created.append(asset.hostname)
        else:
            # A record that is on file keeps what it says; what it does not say yet is filled in from what was given.
            changed = []
            for name, value in (("ip_address", row.ip_address[:64]), ("os_name", row.operating_system[:255]), ("os_version", row.os_version[:80]), ("system_type", row.system_type),
                                ("criticality", row.criticality), ("owner", row.owner[:150]), ("fqdn", fqdn[:255])):
                if value and not getattr(asset, name):
                    setattr(asset, name, value)
                    changed.append(name)
            if "os_name" in changed:
                asset.os_label = os_label(asset.os_name)
                changed.append("os_label")
            if changed:
                asset.save(update_fields=changed)
            out.referenced.append(asset.hostname)
        member = Member.objects.create(deployment=deployment, asset=asset, introduced=introduced, environment=(row.environment or system.acronym)[:80], added_by=by)
        have.add(asset.pk)
        room -= 1
        note(deployment, "system.added", (f"{asset.hostname} added: a new inventory record of {system.acronym}, pending this deployment." if introduced else
                                          f"{asset.hostname} added: the record that was on file in {system.acronym} ({asset.get_lifecycle_display().lower()})."),
             by=by, member=member, introduced=introduced)
        template = template_for(asset.system_type, asset.os_text)
        if template is not None:
            instantiate(member, template.published, by=by)
        else:
            out.without_template.append(asset.hostname)
        out.members.append(member)
    if out.members:
        from core import derived

        derived.refresh(system)                        # what is on file for a record that was just made pending is counted nowhere from now on
        Deployment.objects.filter(pk=deployment.pk).update(evaluated_version=0)
        DataVersion.bump()
        audit(request, "deployment.systems_added", f"{system.acronym}: {deployment.name}"[:255], added=len(out.members), created=len(out.created), referenced=len(out.referenced),
              names=", ".join(member.asset.hostname for member in out.members[:30])[:500])
    return out


@transaction.atomic
def update_system(request, member: Member, values: dict) -> list[str]:
    """Change what the inventory says of a system of a deployment (its address, its operating system, its type, how much
    depends on it, who answers for it). Returns the names of what changed. A change of its type or operating system that
    another template now fits is offered to the person, never applied by itself."""
    if member.approved_at is not None:
        raise Problem(f"{member.asset.hostname} was approved: its record is kept from its own page in the inventory now.")
    asset = member.asset
    row = Row(hostname=asset.hostname, ip_address=values.get("ip_address", asset.ip_address), operating_system=values.get("operating_system", asset.os_name),
              os_version=values.get("os_version", asset.os_version), system_type=values.get("system_type", asset.system_type),
              criticality=values.get("criticality", asset.criticality), owner=values.get("owner", asset.owner), environment=values.get("environment", member.environment))
    wrong = row.clean()
    if wrong:
        raise Problem("; ".join(wrong) + ".")
    changed = []
    for name, value in (("ip_address", row.ip_address[:64]), ("os_name", row.operating_system[:255]), ("os_version", row.os_version[:80]), ("system_type", row.system_type),
                        ("criticality", row.criticality), ("owner", row.owner[:150])):
        if getattr(asset, name) != value:
            setattr(asset, name, value)
            changed.append(name)
    if changed:
        asset.os_label = os_label(asset.os_name)
        if "system_type" in changed and asset.system_type:
            asset.kind = Asset.KIND_OF_TYPE.get(asset.system_type, asset.kind)
        asset.save()
    if member.environment != row.environment[:80]:
        member.environment = row.environment[:80]
        member.save(update_fields=["environment"])
        changed.append("environment")
    if changed:
        by = request.user.get_username()
        note(member.deployment, "system.edited", f"{asset.hostname}: {', '.join(name.replace('_', ' ') for name in changed)} changed.", by=by, member=member, changed=changed)
        audit(request, "deployment.system_edited", f"{member.deployment.system.acronym}: {asset.hostname}"[:255], changed=changed)
        if member.template_version is None:
            template = template_for(asset.system_type, asset.os_text)
            if template is not None:
                instantiate(member, template.published, by=by)
        Deployment.objects.filter(pk=member.deployment_id).update(evaluated_version=0)
        DataVersion.bump()
    return changed


@transaction.atomic
def remove_system(request, member: Member, reason: str = "") -> str:
    """Take a system out of a deployment that has not approved it. Its inventory record stays where it stood: a record
    this deployment made stays pending, in no deployment, until another deployment brings it in or somebody deletes it.
    It does not become part of the inventory by being taken out of a deployment."""
    if member.approved_at is not None:
        raise Problem(f"{member.asset.hostname} was approved by this deployment: that is part of the record and is not taken back from here.")
    deployment, name = member.deployment, member.asset.hostname
    by = request.user.get_username()
    note(deployment, "system.removed", f"{name} taken out of the deployment" + (f": {reason.strip()[:300]}" if reason.strip() else ".")
         + (" Its record stays pending, in no deployment." if member.introduced else ""), by=by, member=member, introduced=member.introduced)
    member.delete()
    Deployment.objects.filter(pk=deployment.pk).update(evaluated_version=0)
    DataVersion.bump()
    audit(request, "deployment.system_removed", f"{deployment.system.acronym}: {name}"[:255], deployment=deployment.name[:100], reason=reason.strip()[:300])
    return name


@transaction.atomic
def cancel(request, deployment: Deployment, reason: str) -> None:
    if deployment.cancelled:
        return
    if not (reason or "").strip():
        raise Problem("Say why the deployment is given up.")
    by = request.user.get_username()
    deployment.cancelled_at, deployment.cancelled_by, deployment.cancelled_reason = timezone.now(), by, reason.strip()[:300]
    deployment.save(update_fields=["cancelled_at", "cancelled_by", "cancelled_reason"])
    left = deployment.members.filter(approved_at__isnull=True).count()
    note(deployment, "deployment.cancelled", f"Cancelled: {reason.strip()[:300]}" + (f" {left} system{'s' if left != 1 else ''} it had not approved stay{'s' if left == 1 else ''} pending." if left else ""), by=by)
    audit(request, "deployment.cancelled", f"{deployment.system.acronym}: {deployment.name}"[:255], reason=reason.strip()[:300], pending=left)
    DataVersion.bump()


# --------------------------------------------------------------------------- #
# Working a requirement
# --------------------------------------------------------------------------- #
def _open(requirement: Requirement) -> None:
    if requirement.deployment.cancelled:
        raise Problem("The deployment was cancelled.")
    if requirement.member_id is not None and requirement.member.approved_at is not None:
        raise Problem("The system was approved: its checklist is kept as it was approved.")


@transaction.atomic
def save_note(request, requirement: Requirement, text: str) -> None:
    _open(requirement)
    text = (text or "").strip()
    if text == (requirement.note or ""):
        return
    requirement.note = text
    requirement.save(update_fields=["note"])
    note(requirement.deployment, "requirement.note", f"{requirement.title}: note {'changed' if text else 'cleared'}.", by=request.user.get_username(), member=requirement.member,
         requirement=requirement)
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()


@transaction.atomic
def submit(request, requirement: Requirement, text: str = "") -> None:
    """Hand a requirement to a reviewer: the work on it is done as far as whoever is doing it can take it."""
    _open(requirement)
    if requirement.met:
        raise Problem("The requirement is met already.")
    by = request.user.get_username()
    if (text or "").strip():
        requirement.note = text.strip()
    requirement.submitted_by, requirement.submitted_at = by, timezone.now()
    requirement.save(update_fields=["note", "submitted_by", "submitted_at"])
    note(requirement.deployment, "requirement.submitted", f"{requirement.title}: uploaded for review.", by=by, member=requirement.member, requirement=requirement)
    audit(request, "deployment.requirement_submitted", _target(requirement))
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()


@transaction.atomic
def attach(request, requirement: Requirement, artifact) -> None:
    """Tie an artifact that is in the repository to a requirement as its evidence."""
    _open(requirement)
    if artifact.system_id != requirement.deployment.system_id:
        raise Problem("The artifact belongs to another ATO.")
    if artifact.withdrawn:
        raise Problem("The artifact was withdrawn.")
    link, created = RequirementEvidence.objects.get_or_create(requirement=requirement, artifact=artifact, defaults={"linked_by": request.user.get_username()})
    if not created and link.automatic:
        link.automatic, link.linked_by = False, request.user.get_username()
        link.save(update_fields=["automatic", "linked_by"])
    if created:
        note(requirement.deployment, "requirement.evidence", f"{requirement.title}: {artifact.name} tied to it as evidence.", by=request.user.get_username(), member=requirement.member,
             requirement=requirement, artifact=artifact)
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()


@transaction.atomic
def assess(request, requirement: Requirement, result: str, text: str, *, override: str = "") -> None:
    """A reviewer's own assessment of a requirement: satisfied or failed, in their words, on evidence that is on file.

    It is how a requirement only a person can settle is settled, and how one the records leave open is. It does not
    stand over what the records settle: a requirement the scan fails is not satisfied by saying so."""
    from core.permissions import can

    _open(requirement)
    user = request.user
    if not can(user, "deploy_review"):
        raise Problem("Your role does not record an assessment.")
    if result not in (evaluate.SATISFIED, evaluate.FAILED):
        raise Problem("An assessment is satisfied or failed.")
    text = (text or "").strip()
    if len(text) < 10:
        raise Problem("Say what the evidence shows: an assessment without its reason is not one.")
    by = user.get_username()
    evaluate.run(requirement.deployment, force=True)             # (the evidence that speaks of the system is tied to its requirements before it is assessed)
    # (5.7) the two-person rule may be set aside by whoever may decide, with a justification: it is said in the history
    why = " ".join((override or "").split())
    set_aside = ""
    if gate.policy()["two_person"] and requirement.submitted_by and requirement.submitted_by == by and result == evaluate.SATISFIED:
        set_aside = _set_aside(user, why, "You handed this requirement in for review: somebody else assesses it (the organization's policy asks for a second person).")
    if result == evaluate.SATISFIED:
        links = list(RequirementEvidence.objects.filter(requirement=requirement).select_related("artifact", "artifact__action"))
        usable = evaluate._usable_evidence(requirement, links)
        if requirement.evidence_kinds and not usable:
            raise Problem("No evidence that stands is on file for this requirement (" + (requirement.evidence or "an artifact of the kind it asks for")
                          + "): upload it first. A requirement is not satisfied on somebody's word.")
        if gate.policy()["two_person"] and usable and all(artifact.uploaded_by == by for artifact in usable) and not requirement.submitted_by:
            set_aside = _set_aside(user, why, "Every artifact this rests on was uploaded by you: somebody else assesses it (the organization's policy asks for a second person).")
    requirement.assessed, requirement.assessed_by, requirement.assessed_at, requirement.assessment_note = result, by, timezone.now(), text
    requirement.save(update_fields=["assessed", "assessed_by", "assessed_at", "assessment_note"])
    note(requirement.deployment, "requirement.assessed", f"{requirement.title}: assessed as {result} by {by}" + (f", the two-person rule set aside by override: {why[:300]}" if set_aside else "."),
         by=by, member=requirement.member, requirement=requirement, result=result, note=text[:600], override=bool(set_aside))
    audit(request, "deployment.requirement_assessed", _target(requirement), result=result, **({"two_person_override": why[:600]} if set_aside else {}))
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()


def _set_aside(user, why: str, refusal: str) -> str:
    """(5.7) The two-person rule, set aside by override: allowed to whoever may decide on a deployment, with a
    justification of at least a sentence. Returns the justification; raises Problem (the refusal) otherwise."""
    from core.permissions import can

    if not why:
        raise Problem(refusal + " Whoever may authorize may set the rule aside, with a justification.")
    if not can(user, "deploy_decide"):
        raise Problem(refusal + " Only whoever may authorize a deployment sets the rule aside.")
    if len(why) < gate.MIN_OVERRIDE:
        raise Problem(f"Setting the two-person rule aside is recorded with its justification: write at least a sentence ({gate.MIN_OVERRIDE} characters).")
    return why


def _target(requirement: Requirement) -> str:
    where = requirement.member.asset.hostname if requirement.member_id else "the deployment"
    return f"{requirement.deployment.system.acronym}: {requirement.deployment.name[:80]} / {where} / {requirement.key}"[:255]


# --------------------------------------------------------------------------- #
# The two plain acts of a checklist (5.2): an answer, and the ISSM's acceptance
# --------------------------------------------------------------------------- #
MIN_REASON = 10


@transaction.atomic
def answer(request, requirement: Requirement, value: str, text: str = "") -> None:
    """Yes, no or not applicable, by whoever works the checklist; an empty value takes the answer back.

    A line a file settles (the STIG checklist, the scan) is not answered: the file is uploaded. A line the checklist
    says always applies cannot be answered not applicable, and "not applicable" is said with its reason: the ISSM sees
    every one before authorizing. What was read off the machine itself is not answered over (deployment/evaluate.py)."""
    from core.permissions import can

    _open(requirement)
    user = request.user
    if not can(user, "deploy_manage"):
        raise Problem("Your role does not answer a deployment checklist.")
    value = (value or "").strip().lower()
    if value not in ("yes", "no", "na", ""):
        raise Problem("An answer is yes, no or not applicable.")
    if value in ("yes", "no") and not requirement.answerable:
        raise Problem("This line is settled by the file itself: upload it, and the line is completed." if requirement.part == "evidence"
                      else "This line is settled by what the files show: what is open is fixed, or accepted by the ISSM.")
    if value == "na" and requirement.part == "issm":
        raise Problem("This line is settled by what the files show: what is open is fixed, or accepted by the ISSM.")
    held = next((item for item in requirement.dispositions.filter(state=Disposition.State.APPROVED) if item.in_force), None)
    if held is not None and requirement.status in (Requirement.Status.EXCEPTION, Requirement.Status.NA):
        # the line stands by somebody's decision: it is answered again once that decision is taken back, not under it
        raise Problem(f"{held.decided_by} accepted this line as it is: the acceptance is taken back (the ISSM's part of the page) before it is answered again.")
    text = " ".join((text or "").split())
    if value == "na":
        if not requirement.allow_na:
            raise Problem("The checklist does not allow this line to be set not applicable.")
        if len(text) < MIN_REASON:
            raise Problem("Say in a few words why it does not apply: the ISSM reads it before authorizing.")
    by = user.get_username()
    requirement.answer, requirement.answer_note = value, text[:2000] if value else ""
    requirement.answered_by, requirement.answered_at = (by, timezone.now()) if value else ("", None)
    requirement.save(update_fields=["answer", "answer_note", "answered_by", "answered_at"])
    words = {"yes": "answered yes", "no": "answered no", "na": "marked not applicable", "": "answer taken back"}[value]
    note(requirement.deployment, "requirement.answered", f"{requirement.title}: {words}" + (f" ({text[:300]})" if text and value else "") + ".", by=by, member=requirement.member,
         requirement=requirement, answer=value)
    audit(request, "deployment.answered", _target(requirement), answer=value or "cleared")
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()


@transaction.atomic
def answer_all(request, deployment: Deployment, key: str, value: str = "yes") -> list[str]:
    """The same answer to one question for every system of a deployment that still waits for it: thirty workstations
    that all have Secure Boot on are not answered for thirty times. Returns the names of the systems answered for.

    Only a line nobody has answered and nothing on file has settled takes it; a line that is answered, that was read
    off the machine, or that is of an approved system stays as it is. "Not applicable" is said system by system, with
    its reason."""
    from core.permissions import can

    if not can(request.user, "deploy_manage"):
        raise Problem("Your role does not answer a deployment checklist.")
    if deployment.cancelled:
        raise Problem("The deployment was cancelled.")
    value = (value or "").strip().lower()
    if value not in ("yes", "no"):
        raise Problem("For every system at once the answer is yes or no: “not applicable” is said for one system, with its reason.")
    evaluate.run(deployment, by=request.user.get_username(), force=True)          # what waits for an answer is asked of the records as they are now
    rows = [row for row in Requirement.objects.filter(deployment=deployment, key=key, required=True, member__isnull=False, member__approved_at__isnull=True)
            .select_related("deployment", "deployment__system", "member", "member__asset").order_by("member__asset__hostname")
            if row.waits_for == "answer" and not row.answer]
    for row in rows:
        answer(request, row, value)
    return [row.member.asset.hostname for row in rows]


@transaction.atomic
def accept(request, requirement: Requirement, text: str, *, override: bool = False) -> Disposition:
    """The ISSM's acceptance of what a line leaves open (an open CAT I finding, a critical vulnerability, a "no"), in
    one step and under their own name: recorded as an approved exception that covers what is open now and nothing that
    comes up later. Whoever may authorize a deployment may accept; nobody else can.

    (5.7) A line the checklist says has to be met (no exception allowed) is accepted only by override: with a longer
    justification, marked as such on the acceptance, in the history and in the audit log."""
    from core.permissions import can

    _open(requirement)
    user = request.user
    if not can(user, "deploy_decide"):
        raise Problem("Accepting what a checklist leaves open is the ISSM's: your role does not.")
    text = " ".join((text or "").split())
    overriding = not requirement.allow_exception
    if overriding and not override:
        raise Problem("The checklist does not allow this line to be accepted: it has to be met, or accepted by override with a justification.")
    if overriding and len(text) < gate.MIN_OVERRIDE:
        raise Problem(f"An acceptance by override is recorded with its justification: write at least a sentence ({gate.MIN_OVERRIDE} characters).")
    if len(text) < MIN_REASON:
        raise Problem("Say in a few words why it is accepted: it is kept with the approval.")
    if requirement.met:
        raise Problem("The line is met: there is nothing to accept.")
    if requirement.dispositions.filter(state=Disposition.State.PENDING).exists():
        raise Problem("A request for this line already awaits a decision: decide that one.")
    covers = {"keys": list((requirement.trace or {}).get("findings_keys") or []), "status": requirement.status, "why": requirement.explanation[:600]}
    records = evaluate.Records(requirement.deployment, [requirement.member] if requirement.member_id else [], timezone.now())
    found = evaluate.from_records(requirement, records)
    if found is not None and found.keys:
        covers["keys"] = found.keys
    by, now = user.get_username(), timezone.now()
    if overriding:
        covers["override"] = True
    item = Disposition.objects.create(requirement=requirement, kind=Disposition.Kind.EXCEPTION, justification=text[:4000], covers=covers, requested_by=by,
                                      state=Disposition.State.APPROVED, decided_by=by, decided_at=now,
                                      decision_note="Accepted by override: the checklist asks for this line to be met." if overriding else "Accepted by the ISSM on the checklist.")
    note(requirement.deployment, "disposition.decided", f"{requirement.title}: accepted {'by override ' if overriding else ''}by {by}: {text[:300]}", by=by, member=requirement.member,
         requirement=requirement, disposition=item.pk, approved=True, override=overriding)
    audit(request, "deployment.accepted_override" if overriding else "deployment.accepted", _target(requirement), disposition=item.pk, justification=text[:600] if overriding else "")
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()
    return item


@transaction.atomic
def take_back_acceptance(request, item: Disposition) -> None:
    """The ISSM takes an acceptance back before the system is approved: the line stands open again."""
    from core.permissions import can

    if not can(request.user, "deploy_decide"):
        raise Problem("Your role does not decide this.")
    if item.state != Disposition.State.APPROVED:
        raise Problem("Only an acceptance that is in force is taken back.")
    _open(item.requirement)
    by = request.user.get_username()
    item.state, item.decision_note = Disposition.State.WITHDRAWN, f"Taken back by {by}."
    item.save(update_fields=["state", "decision_note"])
    requirement = item.requirement
    note(requirement.deployment, "disposition.withdrawn", f"{requirement.title}: the acceptance was taken back.", by=by, member=requirement.member, requirement=requirement,
         disposition=item.pk)
    audit(request, "deployment.acceptance_withdrawn", _target(requirement), disposition=item.pk)
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()


# --------------------------------------------------------------------------- #
# Dispositions: Not Applicable, and accepted risk
# --------------------------------------------------------------------------- #
@transaction.atomic
def request_disposition(request, requirement: Requirement, kind: str, justification: str, *, reference: str = "", expires_on=None) -> Disposition:
    """Ask for a requirement to be set Not Applicable, or for the risk of not meeting it to be accepted. Asking changes
    nothing: the requirement stands as it stood until somebody who may decide has approved it."""
    from core.permissions import can

    _open(requirement)
    user = request.user
    if not can(user, "deploy_manage"):
        raise Problem("Your role does not ask for a disposition.")
    if kind not in Disposition.Kind.values:
        raise Problem("A disposition is Not Applicable, or an exception.")
    if kind == Disposition.Kind.NA and not requirement.allow_na:
        raise Problem("The checklist does not allow this requirement to be set Not Applicable.")
    if kind == Disposition.Kind.EXCEPTION and not requirement.allow_exception:
        raise Problem("The checklist does not allow an exception to this requirement.")
    justification = (justification or "").strip()
    if len(justification) < MIN_JUSTIFICATION:
        raise Problem(f"The justification is what the decision is taken on: write at least a sentence ({MIN_JUSTIFICATION} characters).")
    if requirement.dispositions.filter(state=Disposition.State.PENDING).exists():
        raise Problem("A request for this requirement already awaits a decision.")
    if expires_on is not None and expires_on < timezone.localdate():
        raise Problem("The date it is good until is in the past.")
    covers = {"keys": list((requirement.trace or {}).get("findings_keys") or []), "status": requirement.status, "why": requirement.explanation[:600]}
    # what the request covers: the findings that are open now, by what tells each apart (a later finding is not covered)
    records = evaluate.Records(requirement.deployment, [requirement.member] if requirement.member_id else [], timezone.now())
    found = evaluate.from_records(requirement, records)
    if found is not None and found.keys:
        covers["keys"] = found.keys
    by = user.get_username()
    item = Disposition.objects.create(requirement=requirement, kind=kind, justification=justification, reference=(reference or "").strip()[:200], expires_on=expires_on,
                                      covers=covers, requested_by=by)
    words = "to be set Not Applicable" if kind == Disposition.Kind.NA else "for an exception (accepted risk)"
    note(requirement.deployment, "disposition.requested", f"{requirement.title}: asked {words}.", by=by, member=requirement.member, requirement=requirement, disposition=item.pk,
         justification=justification[:600])
    audit(request, "deployment.disposition_requested", _target(requirement), kind=kind, disposition=item.pk)
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()
    return item


@transaction.atomic
def decide_disposition(request, item: Disposition, approve: bool, text: str = "", *, override: str = "") -> Disposition:
    """Approve or reject a request. Only somebody who may decide does, and (where the organization asks for a second
    person) not whoever asked."""
    from core.permissions import can

    user = request.user
    if not can(user, "deploy_decide"):
        raise Problem("Your role does not decide a disposition.")
    item = Disposition.objects.select_for_update().select_related("requirement", "requirement__deployment", "requirement__member__asset").get(pk=item.pk)
    if item.state != Disposition.State.PENDING:
        raise Problem("The request was decided already.")
    _open(item.requirement)
    by = user.get_username()
    why = " ".join((override or "").split())
    set_aside = ""
    if gate.policy()["two_person"] and item.requested_by == by and approve:
        set_aside = _set_aside(user, why, "You asked for this: somebody else decides it (the organization's policy asks for a second person).")
    text = (text or "").strip()
    if set_aside:
        text = (text + (" " if text else "") + f"[Two-person rule set aside by override: {why}]").strip()
    if not approve and not text:
        raise Problem("Say why the request is rejected.")
    item.state = Disposition.State.APPROVED if approve else Disposition.State.REJECTED
    item.decided_by, item.decided_at, item.decision_note = by, timezone.now(), text
    item.save(update_fields=["state", "decided_by", "decided_at", "decision_note"])
    requirement = item.requirement
    note(requirement.deployment, "disposition.decided", f"{requirement.title}: {item.get_kind_display().lower()} {'approved' if approve else 'rejected'} by {by}"
         + (f": {text[:300]}" if text else "."), by=by, member=requirement.member, requirement=requirement, disposition=item.pk, approved=approve)
    audit(request, "deployment.disposition_decided", _target(requirement), kind=item.kind, approved=approve, disposition=item.pk, requested_by=item.requested_by,
          **({"two_person_override": why[:600]} if set_aside else {}))
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()
    return item


@transaction.atomic
def withdraw_disposition(request, item: Disposition) -> None:
    if item.state != Disposition.State.PENDING:
        raise Problem("Only a request that awaits a decision is withdrawn.")
    by = request.user.get_username()
    from core.permissions import can

    if item.requested_by != by and not can(request.user, "deploy_decide"):
        raise Problem("Whoever asked withdraws the request, or somebody who may decide it.")
    item.state, item.decided_by, item.decided_at = Disposition.State.WITHDRAWN, by, timezone.now()
    item.save(update_fields=["state", "decided_by", "decided_at"])
    requirement = item.requirement
    note(requirement.deployment, "disposition.withdrawn", f"{requirement.title}: the request was withdrawn.", by=by, member=requirement.member, requirement=requirement, disposition=item.pk)
    Deployment.objects.filter(pk=requirement.deployment_id).update(evaluated_version=0)
    DataVersion.bump()


# --------------------------------------------------------------------------- #
# The Authorizing Official's decision: a record of somebody else's act
# --------------------------------------------------------------------------- #
@transaction.atomic
def record_ao(request, deployment: Deployment, decision: str, reference: str, when) -> None:
    from core.permissions import can

    if not can(request.user, "deploy_decide"):
        raise Problem("Your role does not record the Authorizing Official's decision.")
    if decision not in Deployment.AoDecision.values:
        raise Problem("The decision is authorized, denied, or not recorded.")
    if decision and not (reference or "").strip():
        raise Problem("Name the document the decision is in (the memorandum, its number and date): what is recorded here is a copy of it.")
    by = request.user.get_username()
    deployment.ao_decision, deployment.ao_reference, deployment.ao_date = decision, (reference or "").strip()[:200], when if decision else None
    deployment.ao_recorded_by, deployment.ao_recorded_at = (by, timezone.now()) if decision else ("", None)
    deployment.save(update_fields=["ao_decision", "ao_reference", "ao_date", "ao_recorded_by", "ao_recorded_at"])
    note(deployment, "deployment.ao", (f"The Authorizing Official's decision recorded: {deployment.get_ao_decision_display().lower()} ({deployment.ao_reference})." if decision else
                                      "The record of the Authorizing Official's decision was cleared."), by=by)
    audit(request, "deployment.ao_recorded", f"{deployment.system.acronym}: {deployment.name}"[:255], decision=decision or "cleared", reference=deployment.ao_reference)
    DataVersion.bump()


# --------------------------------------------------------------------------- #
# The marks on the evidence: a system that is being brought in is counted nowhere
# --------------------------------------------------------------------------- #
def apply_lifecycle(system: System) -> int:
    """Bring an ATO's records in line with where its systems stand (core/derived.py calls this with the other marks).

    A system an approval names is in the inventory, whatever its record said (an undo that put an older state of the
    record back does not take it out again). The findings of a system that is still pending are marked as counted
    nowhere, and those of every other system as counted: scan findings here, STIG results in stigs/services.py
    `apply_exclusions`, which reads the same mark."""
    from vulns.models import VulnFinding

    changed = Asset.objects.filter(system=system, lifecycle=Asset.Lifecycle.ONBOARDING, memberships__approved_at__isnull=False).update(lifecycle=Asset.Lifecycle.ACTIVE)
    pending = list(Asset.objects.filter(system=system, lifecycle=Asset.Lifecycle.ONBOARDING).values_list("pk", flat=True))
    findings = VulnFinding.objects.filter(system=system)
    if pending:
        changed += findings.filter(asset_id__in=pending, counted=True).update(counted=False)
        changed += findings.filter(counted=False).exclude(asset_id__in=pending).update(counted=True)
    else:
        changed += findings.filter(counted=False).update(counted=True)
    return changed


def blocks_undo(action) -> str:
    """Why a history entry cannot be undone for the sake of a deployment ('' when it can).

    Undoing an import puts the ATO's asset table back as it was before the import. A system that a deployment added
    since is not in that older state: putting it back would delete the system's record from under the deployment that
    holds it. The entry is refused, and says which systems stand in the way."""
    ids = [system_id for key, system_id in (action.touch or []) if key == "core.Asset" and system_id is not None]
    if not ids:
        return ""
    held = list(Member.objects.filter(deployment__system_id__in=ids, asset__created_at__gt=action.ts).select_related("asset", "deployment")[:6])
    if not held:
        return ""
    names = ", ".join(sorted({member.asset.hostname for member in held})[:5])
    return (f"Systems were added to a deployment after this change ({names}{'…' if len(held) > 5 else ''}, in {held[0].deployment.name}): undoing it would take their records off "
            "the inventory from under that deployment. Take them out of the deployment first.")
