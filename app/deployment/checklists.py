"""Keeping the checklist templates: what an administrator does to them, and the one rule all of it follows.

A published version is never changed. To change a template somebody opens a draft, which starts as a copy of the
published version, edits the draft, and publishes it: that makes a new version, and the one before is marked
superseded and is otherwise left exactly as it was. Every system that was added under the older version stays on it,
with the requirements as that version said them, until a person moves the system (deployment/services.py
`instantiate`). So a change to a template never rewrites an assessment that was made under it.

What changed from one version to the next is worked out when the draft is published and kept with it
(`TemplateVersion.changes`), with who published it and what they said about it; every step is in the audit trail.
"""
from __future__ import annotations

import json
import re

from django.db import transaction
from django.utils import timezone

from core.models import Asset

from . import configrules
from .models import CATEGORIES, METHODS, SCENARIOS, SEVERITIES, RequirementFields, Template, TemplateRequirement, TemplateVersion

KINDS = None            # the artifact kinds, read when first asked for (artifacts imports this app's models)
HOST_CHECKS = ("agent", "dar", "antivirus", "bios", "time", "logging", "device", "firewall", "selinux", "audit", "grub", "fips", "updates", "tpm", "secure_boot",
               "repos", "foreman")      # (5.7) its update repositories or WSUS, reached; a content host of Foreman
RECORD_CHECKS = ("address_in_subnet", "boundary", "parent", "owners", "package")
# What each method is told, for the editor: (key, what it is, kind of value).
PARAMS = {
    "manual": [],
    "stig": [("match", "The STIGs it is about: a pattern over the STIG's title (empty: any STIG on file for the system)", "pattern"),
             ("complete", "Every rule has to be reviewed (off: the checklist being on file ticks the line, and it says how many rules are not reviewed)", "bool")],
    "stig_findings": [("match", "The STIGs it is about (empty: any)", "pattern"), ("max_cat", "The lowest category that counts: 1 for CAT I only, 2 for CAT I and II", "cat"),
                      ("only_cat", "Only this category (empty: every category down to the one above)", "cat?")],
    "stig_rules": [("pattern", "The rules it reads: a pattern over the rule's title", "pattern!"), ("exclude", "... and not the rules whose title matches this", "pattern")],
    "vuln_scan": [("credentialed", "The scan has to have logged in to the system", "bool")],
    "vuln_findings": [("min_severity", "From this severity: 4 critical, 3 high, 2 medium, 1 low", "severity"), ("max_severity", "Up to this severity (empty: critical)", "severity?")],
    "config": [("platform", "A name for the kind of configuration (for the reader of the page only)", "text"), ("rules", "The rules, as a list", "rules"),
               ("on_file", "With no rules: the line is met by the configuration being on file", "bool")],
    "host_fact": [("check", "What was read off the machine: " + ", ".join(HOST_CHECKS), "check"),
                  ("stig_pattern", "Where nothing was read off the machine: the rules of its checklist that speak of it (a pattern over their titles)", "pattern")],
    "record": [("is", "What the record is asked: " + ", ".join(RECORD_CHECKS), "record")],
}


# What a yes-or-no setting is where a line does not state it: a STIG assessment is complete, a scan logged in.
BOOL_DEFAULTS = {("stig", "complete"): True, ("vuln_scan", "credentialed"): True}


class Problem(ValueError):
    """Something about a template that is not as it has to be, in words for whoever is editing it."""


def _kinds() -> set[str]:
    from artifacts.models import Artifact

    return set(Artifact.Kind.values)


def _pattern(value, name: str, required: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise Problem(f"{name}: a pattern is needed.")
        return ""
    if len(text) > 600:
        raise Problem(f"{name}: the pattern is longer than 600 characters.")
    try:
        re.compile(text, re.I)
    except re.error as exc:
        raise Problem(f"{name}: “{text[:80]}” is not a pattern that can be read ({exc}).") from exc
    return text


def clean_params(method: str, params) -> dict:
    """What a method is told, checked and reduced to what it takes. Raises Problem."""
    if params is None:
        params = {}
    if isinstance(params, str):
        text = params.strip()
        if not text:
            params = {}
        else:
            try:
                params = json.loads(text)
            except ValueError as exc:
                raise Problem(f"What the method is told is not valid JSON ({exc}).") from exc
    if not isinstance(params, dict):
        raise Problem("What the method is told is a set of named values.")
    out: dict = {}
    for key, _words, kind in PARAMS.get(method, []):
        value = params.get(key)
        if kind in ("pattern", "pattern!"):
            found = _pattern(value, key, required=kind.endswith("!"))
            if found or key == "match":
                out[key] = found
        elif kind in ("cat", "cat?"):
            if value in (None, ""):
                if kind == "cat":
                    out[key] = 1
                continue
            if str(value) not in ("1", "2", "3"):
                raise Problem(f"{key}: a category is 1, 2 or 3.")
            out[key] = int(value)
        elif kind in ("severity", "severity?"):
            if value in (None, ""):
                if kind == "severity":
                    out[key] = 3
                continue
            if str(value) not in ("1", "2", "3", "4"):
                raise Problem(f"{key}: a severity is 1 (low) to 4 (critical).")
            out[key] = int(value)
        elif kind == "bool":
            # (a line that does not say is told what the method itself goes by when it is not told: deployment/evaluate.py)
            out[key] = BOOL_DEFAULTS.get((method, key), False) if value is None else value in (True, "true", "True", "1", 1, "on", "yes")
        elif kind == "text":
            out[key] = str(value or "").strip()[:80]
        elif kind == "check":
            if value not in HOST_CHECKS:
                raise Problem(f"check: one of {', '.join(HOST_CHECKS)}.")
            out[key] = value
        elif kind == "record":
            if value not in RECORD_CHECKS:
                raise Problem(f"is: one of {', '.join(RECORD_CHECKS)}.")
            out[key] = value
        elif kind == "rules":
            try:
                out[key] = configrules.check(value)
            except configrules.RuleProblem as exc:
                raise Problem(str(exc)) from exc
    if method == "stig_findings" and out.get("only_cat") and out["only_cat"] > out.get("max_cat", 1):
        out["max_cat"] = out["only_cat"]
    if method == "vuln_findings" and out.get("max_severity") and out["max_severity"] < out.get("min_severity", 3):
        raise Problem("max_severity is below min_severity.")
    return out


def clean_requirement(values: dict, *, level: str = "system") -> dict:
    """A requirement as the editor sent it, checked. Raises Problem naming what is wrong."""
    out = {}
    key = re.sub(r"[^a-z0-9-]+", "-", str(values.get("key") or "").strip().lower()).strip("-")[:60]
    if not key:
        raise Problem("A requirement needs a key: a short name of its own that stays the same from one version to the next (it is how a system's work on it is carried over).")
    out["key"] = key
    out["title"] = " ".join(str(values.get("title") or "").split())[:200]
    if not out["title"]:
        raise Problem("A requirement needs a title.")
    out["description"] = str(values.get("description") or "").strip()
    out["category"] = values.get("category") if values.get("category") in dict(CATEGORIES) else "other"
    out["severity"] = values.get("severity") if values.get("severity") in dict(SEVERITIES) else "medium"
    out["method"] = values.get("method") if values.get("method") in dict(METHODS) else "manual"
    if level == "deployment" and out["method"] not in ("manual", "record"):
        raise Problem("A requirement of the deployment as a whole is validated by a reviewer or from the ATO's record: the other methods read one system's evidence.")
    out["params"] = clean_params(out["method"], values.get("params"))
    out["required"] = bool(values.get("required", True))
    out["mandatory"] = bool(values.get("mandatory", True)) and out["required"]
    out["evidence"] = " ".join(str(values.get("evidence") or "").split())[:300]
    kinds = values.get("evidence_kinds") or []
    if isinstance(kinds, str):
        kinds = [part for part in re.split(r"[\s,]+", kinds) if part]
    unknown = [kind for kind in kinds if kind not in _kinds()]
    if unknown:
        raise Problem(f"Not a kind of artifact: {', '.join(unknown[:5])}.")
    out["evidence_kinds"] = list(dict.fromkeys(kinds))
    out["baseline_ref"] = " ".join(str(values.get("baseline_ref") or "").split())[:200]
    out["allow_na"] = bool(values.get("allow_na", True))
    out["allow_exception"] = bool(values.get("allow_exception", True))
    types = values.get("system_types") or []
    if isinstance(types, str):
        types = [part for part in re.split(r"[\s,]+", types) if part]
    unknown = [kind for kind in types if kind not in dict(Asset.SystemType.choices)]
    if unknown:
        raise Problem(f"Not a system type: {', '.join(unknown[:5])}.")
    out["system_types"] = list(dict.fromkeys(types))
    out["scenario"] = values.get("scenario") if values.get("scenario") in dict(SCENARIOS) else "any"
    fresh = values.get("freshness_days")
    if fresh in (None, "", 0, "0"):
        out["freshness_days"] = None
    else:
        try:
            out["freshness_days"] = max(1, min(3650, int(fresh)))
        except (TypeError, ValueError) as exc:
            raise Problem("How long the evidence stays good is a number of days.") from exc
    order = values.get("order")
    try:
        out["order"] = max(0, int(order)) if order not in (None, "") else 0
    except (TypeError, ValueError):
        out["order"] = 0
    return out


def clean_template(values: dict, *, existing: Template | None = None) -> dict:
    out = {"name": " ".join(str(values.get("name") or "").split())[:120], "description": str(values.get("description") or "").strip()}
    if not out["name"]:
        raise Problem("A template needs a name.")
    out["level"] = existing.level if existing is not None else (values.get("level") if values.get("level") in Template.Level.values else Template.Level.SYSTEM)
    types = values.get("system_types") or []
    if isinstance(types, str):
        types = [part for part in re.split(r"[\s,]+", types) if part]
    unknown = [kind for kind in types if kind not in dict(Asset.SystemType.choices)]
    if unknown:
        raise Problem(f"Not a system type: {', '.join(unknown[:5])}.")
    out["system_types"] = list(dict.fromkeys(types))
    patterns = values.get("os_patterns") or []
    if isinstance(patterns, str):
        patterns = [line.strip() for line in patterns.replace("\r", "").split("\n") if line.strip()]
    out["os_patterns"] = [_pattern(pattern, "operating system pattern") for pattern in patterns][:12]
    out["scenario"] = values.get("scenario") if values.get("scenario") in dict(SCENARIOS) else "any"
    try:
        out["priority"] = max(0, min(100, int(values.get("priority") if values.get("priority") not in (None, "") else 50)))
    except (TypeError, ValueError):
        out["priority"] = 50
    out["enabled"] = bool(values.get("enabled", True))
    if out["level"] == Template.Level.SYSTEM and not out["system_types"] and not out["os_patterns"]:
        raise Problem("Say which systems the template is for: at least one system type, or a pattern for the operating system. A template for nothing in particular "
                      "would be chosen for nothing.")
    return out


def _key_of(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:50] or "template"
    key, number = base, 2
    while Template.objects.filter(key=key).exists():
        key, number = f"{base}-{number}", number + 1
    return key


@transaction.atomic
def create(values: dict, *, by: str) -> TemplateVersion:
    """A new template, with an empty first draft to fill in."""
    found = clean_template(values)
    template = Template.objects.create(key=_key_of(found["name"]), builtin=False, created_by=by, **found)
    return TemplateVersion.objects.create(template=template, number=1, status=TemplateVersion.Status.DRAFT, created_by=by)


@transaction.atomic
def update(template: Template, values: dict) -> list[str]:
    """Change what a template is called and which systems it is for. These say which template a system that is added
    from now on is held to; they change nothing for a system that is on one already."""
    found = clean_template(values, existing=template)
    changed = [name for name, value in found.items() if getattr(template, name) != value]
    for name in changed:
        setattr(template, name, found[name])
    if changed:
        template.save(update_fields=changed)
    return changed


@transaction.atomic
def draft_from(template: Template, *, by: str) -> TemplateVersion:
    """The draft of a template: the one that is open, else a new one that starts as a copy of the published version."""
    draft = template.draft
    if draft is not None:
        return draft
    newest = template.versions.order_by("-number").first()
    source = template.published
    draft = TemplateVersion.objects.create(template=template, number=(newest.number if newest else 0) + 1, status=TemplateVersion.Status.DRAFT, created_by=by)
    if source is not None:
        TemplateRequirement.objects.bulk_create([TemplateRequirement(version=draft, **{name: getattr(row, name) for name in RequirementFields.COPIED})
                                                 for row in source.requirements.all()])
    return draft


def _editable(version: TemplateVersion) -> None:
    if not version.editable:
        raise Problem(f"{version} was published: a published version is not changed. Open a draft, change that, and publish it as the next version.")


@transaction.atomic
def save_requirement(version: TemplateVersion, values: dict, *, key: str = "") -> TemplateRequirement:
    """Add a requirement to a draft, or change the one called `key`."""
    _editable(version)
    found = clean_requirement(values, level=version.template.level)
    existing = version.requirements.filter(key=key).first() if key else None
    clash = version.requirements.filter(key=found["key"]).exclude(pk=existing.pk if existing else None).exists()
    if clash:
        raise Problem(f"The draft already has a requirement with the key {found['key']}.")
    if not found["order"]:
        found["order"] = existing.order if existing is not None else (max(version.requirements.values_list("order", flat=True), default=0) + 10)
    if existing is None:
        return TemplateRequirement.objects.create(version=version, **found)
    for name, value in found.items():
        setattr(existing, name, value)
    existing.save()
    return existing


@transaction.atomic
def remove_requirement(version: TemplateVersion, key: str) -> None:
    _editable(version)
    version.requirements.filter(key=key).delete()


@transaction.atomic
def discard(version: TemplateVersion) -> None:
    _editable(version)
    template = version.template
    version.delete()
    if not template.versions.exists() and not template.builtin:
        template.delete()                                # a template that never had a version is the draft and nothing else


def difference(before: TemplateVersion | None, after: TemplateVersion) -> dict:
    """What one version says that the one before did not: {added: [keys], removed: [keys], changed: {key: [fields]}}."""
    old = {row.key: row for row in before.requirements.all()} if before is not None else {}
    new = {row.key: row for row in after.requirements.all()}
    changed = {}
    for key in old.keys() & new.keys():
        fields = [name for name in RequirementFields.COPIED if name not in ("key", "order") and getattr(old[key], name) != getattr(new[key], name)]
        if fields:
            changed[key] = fields
    return {"added": sorted(new.keys() - old.keys()), "removed": sorted(old.keys() - new.keys()), "changed": changed}


@transaction.atomic
def publish(version: TemplateVersion, *, by: str, notes: str = "") -> TemplateVersion:
    """Make a draft the version that systems added from now on are held to. The version it replaces is marked
    superseded and is not otherwise touched; no system is moved."""
    _editable(version)
    rows = list(version.requirements.all())
    if not rows:
        raise Problem("The draft has no requirement: a checklist with nothing on it would find every system ready.")
    if not any(row.required and row.mandatory for row in rows):
        raise Problem("The draft has no mandatory requirement: nothing on it could hold a deployment. Mark what has to be met before a system is deployed.")
    for row in rows:
        clean_requirement({name: getattr(row, name) for name in RequirementFields.COPIED}, level=version.template.level)       # (as it would be checked were it typed in now)
    previous = version.template.published
    changes = difference(previous, version)
    if previous is not None and not (changes["added"] or changes["removed"] or changes["changed"]):
        raise Problem(f"The draft says what {previous} says: there is nothing to publish.")
    version.template.versions.filter(status=TemplateVersion.Status.PUBLISHED).update(status=TemplateVersion.Status.RETIRED)
    version.status, version.published_by, version.published_at = TemplateVersion.Status.PUBLISHED, by, timezone.now()
    version.notes, version.changes = (notes or "").strip(), changes
    version.save(update_fields=["status", "published_by", "published_at", "notes", "changes"])
    return version


# --------------------------------------------------------------------------- #
# A template as a file: to keep a copy of, and to carry to another installation
# --------------------------------------------------------------------------- #
def export(version: TemplateVersion) -> dict:
    template = version.template
    return {"rmfready_template": 1, "key": template.key, "name": template.name, "description": template.description, "level": template.level,
            "system_types": template.system_types, "os_patterns": template.os_patterns, "scenario": template.scenario, "priority": template.priority,
            "version": version.number, "notes": version.notes,
            "requirements": [{name: getattr(row, name) for name in RequirementFields.COPIED} for row in version.requirements.all()]}


@transaction.atomic
def load(document, *, by: str) -> TemplateVersion:
    """Read a template from the file `export` writes: as a draft of the template of that key where there is one, as a new
    template with a first draft where there is none. Nothing is published by loading a file."""
    if not isinstance(document, dict) or document.get("rmfready_template") != 1 or not isinstance(document.get("requirements"), list):
        raise Problem("The file is not a checklist template exported by RMF Ready.")
    if len(document["requirements"]) > 400:
        raise Problem("The file holds more than 400 requirements.")
    template = Template.objects.filter(key=str(document.get("key") or "")[:60]).first()
    if template is None:
        draft = create(document, by=by)
    else:
        if template.draft is not None:
            raise Problem(f"{template.name} has a draft open: publish or discard it before a file is loaded over it.")
        newest = template.versions.order_by("-number").first()
        draft = TemplateVersion.objects.create(template=template, number=(newest.number if newest else 0) + 1, status=TemplateVersion.Status.DRAFT, created_by=by)
    for number, row in enumerate(document["requirements"], 1):
        if not isinstance(row, dict):
            raise Problem(f"Requirement {number} of the file is not a requirement.")
        try:
            save_requirement(draft, {**row, "order": row.get("order") or number * 10})
        except Problem as exc:
            raise Problem(f"Requirement {number} ({str(row.get('key') or row.get('title') or '')[:40]}): {exc}") from exc
    return draft
