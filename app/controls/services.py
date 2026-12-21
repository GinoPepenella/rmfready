"""Working with capabilities and control sets: apply, preview, add, and the evidence behind a control."""
from __future__ import annotations

import io
import json
import re
import zipfile
from collections import defaultdict

from django.db import transaction
from django.db.models import Count, Min
from django.utils import timezone
from django.utils.text import slugify

from core.tabular import SheetError, key, read_sheets
from stigs.models import Finding
from stigs.parsers import ChecklistParseError, ParsedStig, parse_xccdf

from . import engine, refdata
from .models import AppliedCapability, Capability, CapabilityComponent, CapabilityMapping, CciRef

CUSTOM_CATEGORY = "Added locally"
CONTROL_COLUMN = ["controlacronym", "control", "controlid", "controlnumber", "controlidentifier", "securitycontrol",
                  "securitycontrolnumber", "controlno", "acronym", "controls"]
MAX_RULES_SHOWN = 40
ANSWERED_RULES_SHOWN = 150   # rules listed on a capability's page as answered through its mapping


class CapabilityError(ValueError):
    pass


# --------------------------------------------------------------------------- #
# What a capability maps to, read against one catalog revision
# --------------------------------------------------------------------------- #
def capability_controls(capability: Capability, revision: str, component_keys=None) -> list[dict]:
    """The controls a capability answers in a revision, each with the CCIs, scope and DISA requirements behind it."""
    catalog = engine.catalog(revision)
    by_cci = catalog["cci_controls"]
    controls = catalog["controls"]
    mappings = CapabilityMapping.objects.filter(component__capability=capability).select_related("component", "cci")
    if component_keys is not None:
        mappings = mappings.filter(component__key__in=list(component_keys))
    items = {(ref.cci_id, ref.control.control_id): ref.item for ref in
             CciRef.objects.filter(control__revision=revision, cci__capability_mappings__component__capability=capability)
             .select_related("control").distinct()}
    rows: dict[str, dict] = {}
    for m in mappings:
        for control_id in sorted(by_cci.get(m.cci_id, ())):
            control = controls.get(control_id)
            if control is None or control.withdrawn:
                continue
            row = rows.setdefault(control_id, {
                "control_id": control_id, "title": control.title, "family": control.family, "sort_key": control.sort_key,
                "system": False, "components": [], "ccis": [],
            })
            if m.scope == CapabilityMapping.Scope.SYSTEM:
                row["system"] = True
            if m.component.label not in row["components"]:
                row["components"].append(m.component.label)
            row["ccis"].append({
                "cci_id": m.cci.cci_id, "definition": m.cci.definition, "item": items.get((m.cci_id, control_id), ""),
                "scope": m.scope, "origin": m.origin, "requirements": m.requirements or [], "why": m.why, "component": m.component.label,
            })
    return sorted(rows.values(), key=lambda r: r["sort_key"])


def control_count(capability: Capability, revision: str) -> int:
    by_cci = engine.catalog(revision)["cci_controls"]
    found: set[str] = set()
    for cci_id in CapabilityMapping.objects.filter(component__capability=capability, component__default=True).values_list("cci_id", flat=True):
        found.update(by_cci.get(cci_id, ()))
    return len(found)


def catalog_counts(revision: str) -> dict[int, int]:
    """Per capability: how many controls of the revision its default components answer."""
    by_cci = engine.catalog(revision)["cci_controls"]
    found: dict[int, set[str]] = defaultdict(set)
    for capability_id, cci_id in CapabilityMapping.objects.filter(component__default=True).values_list("component__capability_id", "cci_id"):
        found[capability_id].update(by_cci.get(cci_id, ()))
    return {pk: len(ids) for pk, ids in found.items()}


# --------------------------------------------------------------------------- #
# Applying to an ATO
# --------------------------------------------------------------------------- #
def default_statement(capability: Capability, components: list[CapabilityComponent]) -> str:
    """A first draft of the implementation statement, for the ISSM to make specific."""
    parts = [f"{capability.name} {c.statement}." for c in components if c.statement]
    return " ".join(dict.fromkeys(parts)) or capability.summary


def preview(system, cfg: dict, candidate: AppliedCapability) -> list[dict]:
    """What applying (or changing) a capability would do, control by control.

    A control the capability would answer but that is not claimed from it for this ATO (`excluded`) is listed too, as it
    stands without the capability, with 'claimed' False: so that the choice can be taken back.
    """
    current = list(AppliedCapability.objects.filter(system=system).select_related("capability"))
    without = [a for a in current if a.capability_id != candidate.capability_id]
    before = engine.evaluate(system, cfg, applied=without)
    after = engine.evaluate(system, cfg, applied=without + [candidate])
    rows = []
    for control_id, new in after.controls.items():
        old = before.controls.get(control_id)
        answered = candidate.capability.name in new.capabilities
        if not answered:
            continue
        rows.append({
            "control_id": control_id, "title": new.title, "in_scope": new.in_scope, "before": old, "after": new, "claimed": True,
            "changed": old is None or old.status != new.status, "offset": new.offset - (old.offset if old else 0),
            "sort_key": new.sort_key,
        })
    shown = {row["control_id"] for row in rows}
    catalog = engine.catalog(system.revision)["controls"]
    scope_ids = engine.baseline_ids(system)
    for control_id in candidate.excluded or []:
        control = catalog.get(control_id)
        if control is None or control_id in shown:
            continue
        old = before.controls.get(control_id)
        rows.append({
            "control_id": control_id, "title": control.title, "in_scope": old.in_scope if old else (scope_ids is None or control_id in scope_ids),
            "before": old, "after": old, "claimed": False, "changed": False, "offset": 0, "sort_key": control.sort_key,
        })
    rows.sort(key=lambda r: (not r["in_scope"], not r["changed"], r["sort_key"]))
    return rows


def parse_rules(text) -> list[str]:
    """Rule identifiers typed into a form: SV-257777, V-257777 or a STIG ID such as RHEL-09-211010, separated by
    commas, spaces or lines."""
    if not isinstance(text, str):
        text = " ".join(str(part) for part in text or [])
    return engine.rule_tokens(re.split(r"[\s,;]+", text))


def name_rules(tokens) -> tuple[list[str], list[str]]:
    """Rule identifiers as people write them -> (the identifiers they are kept under, those that name no rule on file).

    A rule is kept under its SV number without the revision, whichever way it was named: what is said of it then holds
    when DISA revises the rule's wording, and one rule is never kept twice.
    """
    tokens = engine.rule_tokens(tokens)
    found = engine.rules_named(tokens)
    kept: list[str] = []
    unknown: list[str] = []
    for token in tokens:
        rules = found.get(token) or []
        if not rules:
            unknown.append(token)
        for rule in rules:
            name = engine.rule_token(rule.vuln_num, rule.rule_id)
            if name and name not in kept:
                kept.append(name)
    return kept, unknown


def check_claims(items) -> list[str]:
    """Controls (or CCIs) claimed for one ATO beyond the catalog's mapping, checked against DISA's CCI list."""
    items = parse_items(", ".join(str(item) for item in items or []))
    index = engine._item_index(engine._refdata_stamp())
    nothing = [item for item in items if not index.resolve(item)]
    if nothing:
        raise CapabilityError(f"{', '.join(nothing[:6])}: no CCI of DISA's list belongs to {'it' if len(nothing) == 1 else 'these'}, "
                              "so there is nothing to claim. Check the control number.")
    return items


@transaction.atomic
def apply_capability(system, capability: Capability, *, components: list[str], status: str, mode: str, statement: str,
                     provider: str, excluded: list[str], username: str, claimed=(), rules_added=(), rules_removed=(),
                     checked: bool = True) -> AppliedCapability:
    """Record a capability for an ATO, or change how it is recorded.

    Beyond the catalog's mapping, for this ATO alone: `excluded` are controls not claimed from it, `claimed` controls
    (or CCIs) it answers as well, `rules_added` STIG rules whose open findings it answers although no mapped CCI
    reaches them, and `rules_removed` rules it does not answer although one does.

    What a person types is checked against the CCI list and the rules on file. `checked=False` is for what was
    accepted before and is carried over as it stands (a copy to another ATO): a rule whose STIG has left the library
    since must not stop the copy.
    """
    valid = set(capability.components.values_list("key", flat=True))
    chosen = [k for k in components if k in valid]
    if not chosen:
        raise CapabilityError("Choose at least one component of the capability.")
    if checked:
        claimed = check_claims(claimed)
        added, unknown = name_rules(rules_added)
        removed, unknown_removed = name_rules(rules_removed)
        unknown += [token for token in unknown_removed if token not in unknown]
    else:
        claimed = [" ".join(str(item).split()) for item in claimed or [] if str(item).strip()]
        added, removed, unknown = engine.rule_tokens(rules_added), engine.rule_tokens(rules_removed), []
    if unknown:
        raise CapabilityError(f"No STIG rule on file is named {', '.join(unknown[:8])}{'…' if len(unknown) > 8 else ''}. Check the number "
                              "(SV-257777, V-257777 or the STIG ID), or load the STIG it belongs to into the STIG library first.")
    removed = [token for token in removed if token not in added]   # named both ways: what was added by hand stands
    if len(added) > engine.MAX_RULE_EDITS or len(removed) > engine.MAX_RULE_EDITS:
        raise CapabilityError(f"At most {engine.MAX_RULE_EDITS} rules can be added, or subtracted, by hand for one capability. "
                              "To change more than that, copy the capability and edit what it maps to.")
    now = timezone.now()
    applied, created = AppliedCapability.objects.get_or_create(
        system=system, capability=capability, defaults={"created_by": username[:150], "created_at": now}
    )
    applied.components = chosen
    applied.status = status if status in AppliedCapability.Status.values else AppliedCapability.Status.IMPLEMENTED
    applied.mode = mode if mode in AppliedCapability.Mode.values else AppliedCapability.Mode.RECOMMENDED
    applied.statement = statement.strip()
    applied.provider = provider.strip()[:200]
    applied.excluded = sorted({cid for cid in excluded if cid})
    applied.claimed = claimed
    applied.rules_added = added
    applied.rules_removed = removed
    applied.updated_at = now
    applied.save()
    return applied


def answered_rules(system, cfg: dict, candidate: AppliedCapability, limit: int = ANSWERED_RULES_SHOWN) -> dict:
    """The STIG rules with unresolved findings in the ATO that a capability, applied this way, answers.

    Each rule is listed once, under the identifier it is kept by, as 'mapped' (the capability takes precedence over its
    findings through a CCI it maps to), 'added' (named by hand as answered) or 'removed' (named by hand as not
    answered: its findings stay open). Rules named by hand are listed even when the ATO has no finding of them now.
    """
    empty = {"rows": [], "more": 0, "mapped": 0, "findings": 0, "added": 0, "removed": 0, "why_not": ""}
    if candidate.status != AppliedCapability.Status.IMPLEMENTED or not candidate.components:
        return {**empty, "why_not": "planned"}
    if candidate.mode != AppliedCapability.Mode.RECOMMENDED:
        return {**empty, "why_not": "evidence"}
    precedence = engine.Precedence(system, cfg, [candidate])
    applied_id = candidate.pk
    allowed = {cat for cat in (1, 2, 3) if cfg["controls"]["offset_cats"].get(f"cat{cat}")}
    statuses = [Finding.Status.OPEN] + ([Finding.Status.NOT_REVIEWED] if cfg["stig"]["not_reviewed_counts_open"] else [])
    per_rule: dict[int, dict] = {}
    for rule_pk, cci, n, hosts, cat in (
        Finding.objects.filter(system=system, counted=True, accepted=False, status__in=statuses)
        .values_list("rule_id", "rule__cci_refs").annotate(n=Count("id"), hosts=Count("asset", distinct=True), cat=Min("severity")).order_by()
    ):
        entry = per_rule.setdefault(rule_pk, {"n": n, "hosts": hosts, "cat": cat if cat in (1, 2, 3) else 2, "mapped": False})
        if applied_id in precedence.by_cci.get(cci, ()):
            entry["mapped"] = True
    by_hand = set(precedence.edits.added) | set(precedence.edits.removed)
    wanted = [pk for pk, entry in per_rule.items() if pk in by_hand or (entry["mapped"] and entry["cat"] in allowed)]
    from stigs.models import Rule

    rules: dict[int, Rule] = {}
    for at in range(0, len(wanted), 400):
        rules.update(Rule.objects.select_related("benchmark").in_bulk(wanted[at:at + 400]))
    rows: dict[str, dict] = {}

    def row_for(rule, state: str) -> dict:
        token = engine.rule_token(rule.vuln_num, rule.rule_id)
        row = rows.get(token)
        if row is None:
            row = rows[token] = {
                "token": token, "rule_pk": rule.pk, "stig_id": rule.rule_ver, "vuln_num": rule.vuln_num, "title": rule.title,
                "benchmark": re.sub(r"\s*Security Technical Implementation Guide\s*$", "", rule.benchmark.title or ""),
                "cat": rule.severity if rule.severity in (1, 2, 3) else 2, "n": 0, "hosts": 0, "state": state, "held": True,
            }
        elif _STATE_ORDER[state] < _STATE_ORDER[row["state"]]:
            row["state"] = state
        return row

    for pk in wanted:
        rule = rules.get(pk)
        if rule is None:
            continue
        entry = per_rule[pk]
        state = "added" if pk in precedence.edits.added else ("removed" if pk in precedence.edits.removed else "mapped")
        row = row_for(rule, state)
        row["n"] += entry["n"]
        row["hosts"] = max(row["hosts"], entry["hosts"])
        row["cat"] = min(row["cat"], entry["cat"])
    # rules named by hand that the ATO has no unresolved finding of now: listed, so that they can be taken back
    for state, tokens in (("added", candidate.rules_added), ("removed", candidate.rules_removed)):
        missing = [token for token in engine.rule_tokens(tokens) if token not in rows]
        if not missing:
            continue
        named = engine.rules_named(missing)
        for token in missing:
            rule = next(iter(named.get(token) or []), None)
            if rule is not None and engine.rule_token(rule.vuln_num, rule.rule_id) not in rows:
                row_for(rule, state)
            elif rule is None:
                rows[token] = {"token": token, "rule_pk": None, "stig_id": "", "vuln_num": "", "title": "No rule on file has this number now.",
                               "benchmark": "", "cat": 2, "n": 0, "hosts": 0, "state": state, "held": True}
    for row in rows.values():
        # what the tailoring lets a capability hold: an added CAT I rule holds nothing where CAT I may not be offset
        row["held"] = row["state"] != "removed" and row["cat"] in allowed
    ordered = sorted(rows.values(), key=lambda r: (_STATE_ORDER[r["state"]], r["cat"], -r["n"], r["token"]))
    by_hand_rows = [r for r in ordered if r["state"] != "mapped"]
    mapped = [r for r in ordered if r["state"] == "mapped"]
    return {
        "why_not": "", "rows": by_hand_rows + mapped[:limit], "more": max(0, len(mapped) - limit), "mapped": len(mapped),
        "findings": sum(r["n"] for r in ordered if r["held"]), "added": sum(1 for r in ordered if r["state"] == "added"),
        "removed": sum(1 for r in ordered if r["state"] == "removed"),
    }


_STATE_ORDER = {"added": 0, "removed": 1, "mapped": 2}


def applied_rows(system, cfg: dict) -> list[dict]:
    """The capabilities applied to an ATO with what each one answers there."""
    from .answers import held_findings_by_capability

    evaluation = engine.evaluation_for(system, cfg)
    # open host findings each capability takes precedence over: a finding once, however many controls it stands under
    _total, held = held_findings_by_capability(system, cfg)
    rows = []
    for app in AppliedCapability.objects.filter(system=system).select_related("capability"):
        answered = [c for c in evaluation.controls.values() if app.capability.name in c.capabilities]
        labels = dict(app.capability.components.values_list("key", "label"))
        rows.append({
            "applied": app,
            "components": [labels.get(k, k) for k in app.components or []],
            "controls": len([c for c in answered if c.in_scope]),
            "outside": len([c for c in answered if not c.in_scope]),
            "offset": held.get(app.pk, 0),
        })
    return rows


def copy_applied(source, target, applied_ids=None, *, overwrite: bool = False, username: str = "") -> dict:
    """Apply to `target` the capabilities applied to `source`, as they are applied there.

    Every setting is carried over: the parts in effect, the status, how it counts, the implementation statement,
    who provides it, the controls not claimed or claimed as well, and the STIG rules added or subtracted by hand.
    A capability the target already has is left as the target has
    it unless `overwrite` is set. Returns how many were added, replaced and left alone.
    """
    rows = AppliedCapability.objects.filter(system=source).select_related("capability")
    if applied_ids is not None:
        rows = rows.filter(pk__in=list(applied_ids))
    have = {a.capability_id: a for a in AppliedCapability.objects.filter(system=target)}
    result = {"added": 0, "replaced": 0, "kept": 0, "names": []}
    for row in rows:
        existing = have.get(row.capability_id)
        if existing is not None and not overwrite:
            result["kept"] += 1
            continue
        apply_capability(target, row.capability, components=list(row.components or []), status=row.status, mode=row.mode,
                         statement=row.statement, provider=row.provider, excluded=list(row.excluded or []), username=username,
                         claimed=list(row.claimed or []), rules_added=list(row.rules_added or []), rules_removed=list(row.rules_removed or []),
                         checked=False)
        result["replaced" if existing is not None else "added"] += 1
        result["names"].append(row.capability.name)
    return result


def suggestions(system, control_id: str, limit: int = 12, open_ccis=()) -> list[dict]:
    """Catalog capabilities that map to a control's CCIs and are not applied to the ATO yet.

    `open_ccis` are the CCIs of the control that have an open host finding: a capability that maps to one of them
    would take precedence over that finding, and is listed first.
    """
    catalog = engine.catalog(system.revision)
    control = catalog["controls"].get(control_id)
    if control is None:
        return []
    cci_pks = [cci for cci, _item, _native in catalog["refs"].get(control.pk, ())]
    if not cci_pks:
        return []
    applied = set(AppliedCapability.objects.filter(system=system).values_list("capability_id", flat=True))
    rows = (
        CapabilityMapping.objects.filter(cci_id__in=cci_pks)
        .exclude(component__capability_id__in=applied)
        .values("component__capability_id", "component__capability__key", "component__capability__name",
                "component__capability__category", "scope", "component__default")
        .annotate(n=Count("cci", distinct=True))
    )
    merged: dict[int, dict] = {}
    for r in rows:
        row = merged.setdefault(r["component__capability_id"], {
            "key": r["component__capability__key"], "name": r["component__capability__name"],
            "category": r["component__capability__category"], "ccis": 0, "system": False, "default": False, "answers_open": False,
        })
        row["ccis"] = max(row["ccis"], r["n"])
        row["system"] = row["system"] or r["scope"] == CapabilityMapping.Scope.SYSTEM
        row["default"] = row["default"] or r["component__default"]
    open_ccis = [pk for pk in open_ccis if pk in cci_pks]
    if open_ccis and merged:
        catch_all = engine._catch_all_ccis(engine._refdata_stamp())
        for capability_id, scope, cci in (CapabilityMapping.objects.filter(cci_id__in=open_ccis, component__capability_id__in=list(merged))
                                          .values_list("component__capability_id", "scope", "cci_id")):
            if scope == CapabilityMapping.Scope.SYSTEM or cci not in catch_all:
                merged[capability_id]["answers_open"] = True
    out = sorted(merged.values(), key=lambda r: (not r["answers_open"], not r["system"], not r["default"], -r["ccis"], r["name"]))
    return out[:limit]


# --------------------------------------------------------------------------- #
# Adding to the catalog
# --------------------------------------------------------------------------- #
def parse_items(text: str) -> list[str]:
    """Control items typed into a form: 'SC-7, SC-7(5); CM-7 b' or one per line, or CCI numbers."""
    out: list[str] = []
    for chunk in re.split(r"[,;\n]+", text or ""):
        chunk = " ".join(chunk.split())
        if not chunk:
            continue
        if re.match(r"^CCI-?\d+$", chunk, flags=re.I) or refdata.parse_item(chunk.rstrip("*")):
            if chunk not in out:
                out.append(chunk)
        else:
            raise CapabilityError(f"'{chunk}' is not a control (AC-2, AC-2(1), CM-7 b, SC-7*) or a CCI number.")
    return out


def _unique_key(name: str) -> str:
    base = slugify(name)[:60] or "capability"
    candidate, n = base, 2
    while Capability.objects.filter(key=candidate).exists():
        candidate = f"{base}-{n}"
        n += 1
    return candidate


def _store_component(capability: Capability, *, key: str, label: str, statement: str, items: list[dict], source: str,
                     system_specs: list[str], catch_all: list[str], function: str = "", function_label: str = "", order: int = 0) -> int:
    component = CapabilityComponent.objects.create(
        capability=capability, key=key, label=label[:160], function=function, function_label=function_label[:120],
        statement=statement, default=True, basis=CapabilityComponent.Basis.CUSTOM, source=source[:400], items=items, order=order,
    )
    index = refdata.ItemIndex()
    rows = refdata.build_mappings(component, stig_ccis=None, items=items, system_specs=system_specs, catch_all=catch_all, index=index,
                                  origin_for_items=CapabilityMapping.Origin.CUSTOM)
    CapabilityMapping.objects.bulk_create(rows, batch_size=1000)
    # Keep the scope each CCI resolved to with the item, so that re-resolving the items later (after a new CCI list is
    # loaded by an update) gives the same system-wide and device mappings instead of falling back to "the device itself".
    scope_of = {row.cci_id: row.scope for row in rows}
    resolved = False
    for entry in items:
        if not entry.get("scope") and index.pk.get(entry.get("item")) in scope_of:
            entry["scope"] = scope_of[index.pk[entry["item"]]]
            resolved = True
    if resolved:
        component.items = items
        component.save(update_fields=["items"])
    return len(rows)


@transaction.atomic
def save_custom(*, capability: Capability | None, name: str, vendor: str, category: str, summary: str, statement: str,
                system_items: list[str], device_items: list[str], why: str, username: str) -> tuple[Capability, int]:
    """Create or replace a locally entered capability. Returns it and the number of CCIs it maps to."""
    if not system_items and not device_items:
        raise CapabilityError("Name at least one control (or CCI) this capability answers.")
    if capability is None:
        capability = Capability.objects.create(key=_unique_key(name), name=name[:160], vendor=vendor[:120],
                                               category=(category or CUSTOM_CATEGORY)[:80], summary=summary, builtin=False,
                                               created_by=username[:150])
    else:
        if capability.builtin:
            raise CapabilityError("Built-in capabilities cannot be edited. Copy it instead.")
        capability.name, capability.vendor = name[:160], vendor[:120]
        capability.category, capability.summary = (category or CUSTOM_CATEGORY)[:80], summary
        capability.save()
        capability.components.all().delete()
    items = [{"item": item, "why": why, "scope": CapabilityMapping.Scope.SYSTEM} for item in system_items]
    items += [{"item": item, "why": why, "scope": CapabilityMapping.Scope.DEVICE} for item in device_items if item not in system_items]
    count = _store_component(capability, key="main", label=name, statement=statement, items=items, source="Entered locally",
                             system_specs=[], catch_all=[])
    if not count:
        raise CapabilityError("None of those controls has a CCI in DISA's CCI list, so there is nothing to map. Check the control numbers.")
    return capability, count


@transaction.atomic
def copy_capability(source: Capability, username: str) -> Capability:
    """An editable copy of a catalog entry (to adjust what it maps to)."""
    copy = Capability.objects.create(key=_unique_key(f"{source.name} copy"), name=f"{source.name} (copy)"[:160], vendor=source.vendor,
                                     category=source.category, aliases=source.aliases, summary=source.summary, builtin=False,
                                     created_by=username[:150])
    for component in source.components.all():
        items = [{"item": m.cci.cci_id, "why": m.why, "scope": m.scope, "requirements": m.requirements}
                 for m in component.mappings.select_related("cci")]
        new = CapabilityComponent.objects.create(
            capability=copy, key=component.key, label=component.label, function=component.function,
            function_label=component.function_label, statement=component.statement, default=component.default,
            basis=CapabilityComponent.Basis.CUSTOM, source=f"Copied from the catalog entry ({component.source})"[:400], items=items,
            order=component.order,
        )
        CapabilityMapping.objects.bulk_create([
            CapabilityMapping(component=new, cci_id=m.cci_id, scope=m.scope, origin=m.origin, requirements=m.requirements, why=m.why)
            for m in component.mappings.all()
        ], batch_size=1000)
    return copy


def read_benchmarks(data: bytes, filename: str) -> list[ParsedStig]:
    """The benchmarks in an uploaded STIG: an XCCDF .xml, or the .zip DISA publishes it in."""
    found: list[ParsedStig] = []

    def take(blob: bytes, name: str) -> None:
        try:
            _results, library = parse_xccdf(io.BytesIO(blob), name)
        except ChecklistParseError:
            return
        found.extend(library)

    def walk(zf: zipfile.ZipFile, depth: int) -> None:
        members = [m for m in zf.infolist() if not m.is_dir()]
        if len(members) > 2000 or sum(m.file_size for m in members) > 512 * 1024**2:
            raise CapabilityError("The archive is too large to be one product's STIG.")
        for member in members:
            lower = member.filename.lower()
            if lower.endswith(".zip") and depth < 3:
                try:
                    walk(zipfile.ZipFile(io.BytesIO(zf.read(member))), depth + 1)
                except zipfile.BadZipFile:
                    continue
            elif lower.endswith(".xml") and "xccdf" in lower:
                take(zf.read(member), member.filename.rsplit("/", 1)[-1])

    if data[:2] == b"PK":
        try:
            walk(zipfile.ZipFile(io.BytesIO(data)), 0)
        except zipfile.BadZipFile as exc:
            raise CapabilityError(f"Not a readable ZIP archive: {exc}") from exc
    else:
        take(data, filename)
    if not found:
        raise CapabilityError("No STIG benchmark (XCCDF) was found in the file. Upload the STIG's .zip from DISA, or its -xccdf.xml.")
    return found


def library_benchmarks(pks) -> list[ParsedStig]:
    """Benchmarks already in the STIG library, in the shape an uploaded STIG file is read into."""
    from stigs.models import Benchmark
    from stigs.parsers import ParsedFinding

    severity = {1: "high", 2: "medium", 3: "low"}
    out = []
    for benchmark in Benchmark.objects.filter(pk__in=list(pks)).order_by("title"):
        rules = [ParsedFinding(vuln_num=r.vuln_num, rule_ver=r.rule_ver, title=r.title, severity=severity.get(r.severity, "medium"), ccis=list(r.ccis or []))
                 for r in benchmark.rules.filter(retired=False).order_by("rule_ver", "vuln_num")]   # the newest release on file
        if rules:
            out.append(ParsedStig(stig_id=benchmark.stig_id, title=benchmark.title, version=benchmark.latest_version,
                                  release=benchmark.latest_release, findings=rules))
    if not out:
        raise CapabilityError("That benchmark has no rules on file.")
    return out


@transaction.atomic
def capability_from_benchmarks(benchmarks: list[ParsedStig], *, name: str, vendor: str, category: str, function: str, username: str) -> tuple[Capability, int]:
    """Add a product to the catalog from its STIG: its rules' CCIs are what it answers.

    `function` names the technology (firewall, VPN, ...) whose system-wide controls the catalog already
    knows; without one, every mapping is "the device itself" (evidence only).
    """
    notes = refdata.catalog_functions()
    function_note = notes["functions"].get(function)
    first = benchmarks[0]
    title = name.strip() or re.sub(r"\s*Security Technical Implementation Guide\s*$", "", first.title, flags=re.I).strip()
    capability = Capability.objects.create(
        key=_unique_key(title), name=title[:160], vendor=vendor[:120], category=(category or CUSTOM_CATEGORY)[:80],
        summary=f"Added from {len(benchmarks)} STIG benchmark{'s' if len(benchmarks) != 1 else ''}: " + "; ".join(b.title for b in benchmarks)[:600],
        builtin=False, created_by=username[:150],
    )
    total = 0
    for order, bench in enumerate(benchmarks):
        per_cci: dict[str, list] = {}
        for rule in bench.findings:
            for cci in rule.ccis:
                requirements = per_cci.setdefault(cci, [])
                if len(requirements) < 3:
                    requirements.append([rule.rule_ver or rule.vuln_num, rule.title[:260], {"high": 1, "medium": 2, "low": 3}.get(rule.severity, 2)])
        items = [{"item": cci, "why": "", "scope": "", "requirements": requirements} for cci, requirements in sorted(per_cci.items())]
        label = re.sub(r"\s*Security Technical Implementation Guide\s*$", "", bench.title, flags=re.I).strip()
        version = f"V{bench.version}R{bench.release}" if bench.version or bench.release else ""
        total += _store_component(
            capability, key=f"stig-{order + 1}", label=label, order=order,
            statement=function_note["statement"] if function_note else "is configured to its STIG",
            items=items, source=f"{bench.title} {version}".strip(),
            system_specs=function_note["system"] if function_note else [], catch_all=notes["catch_all"],
            function=function if function_note else "", function_label=function_note["label"] if function_note else "",
        )
    if not total:
        raise CapabilityError("The rules of this benchmark cite no CCIs, so there is nothing to map to controls.")
    return capability, total


# --------------------------------------------------------------------------- #
# Control sets
# --------------------------------------------------------------------------- #
def _oscal_id(text: str) -> str | None:
    """An OSCAL control id as a control number: 'ac-2.1' is AC-2(1). None for anything else (a group, a part)."""
    m = re.fullmatch(r"([a-z]{2})-0*(\d{1,3})(?:\.0*(\d{1,3}))?", str(text or "").strip().lower())
    return (f"{m.group(1).upper()}-{int(m.group(2))}" + (f"({int(m.group(3))})" if m.group(3) else "")) if m else None


def oscal_controls(data: bytes) -> tuple[list[str], dict] | None:
    """The controls an OSCAL profile selects, or an OSCAL catalog holds, with what the file calls itself.

    OSCAL is how NIST, FedRAMP, CMS and others publish their baselines (JSON or XML). None when the file is not OSCAL.
    A profile that takes "everything" from its catalog names no controls, and is refused with that reason.
    """
    head = data[:6000].lstrip(b"\xef\xbb\xbf \t\r\n")
    found: list[str] = []
    facts = {"title": "", "version": "", "modified": ""}
    if head.startswith(b"{"):
        try:
            document = json.loads(data.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(document, dict) or not ({"profile", "catalog"} & set(document)):
            return None
        body = document.get("profile") or document.get("catalog") or {}
        meta = body.get("metadata") or {}
        facts = {"title": str(meta.get("title", "")).strip(), "version": str(meta.get("version", "")).strip(), "modified": str(meta.get("last-modified", ""))[:10]}
        if "profile" in document:
            for imported in body.get("imports") or []:
                for included in imported.get("include-controls") or []:
                    found.extend(included.get("with-ids") or [])
            if not found and any("include-all" in imported for imported in body.get("imports") or []):
                raise CapabilityError("This OSCAL profile takes every control of its catalog and names none: upload the catalog, or a list of the controls.")
        else:
            def walk(node: dict) -> None:
                for control in node.get("controls") or []:
                    found.append(control.get("id", ""))
                    walk(control)
                for group in node.get("groups") or []:
                    walk(group)
            walk(body)
    elif head.startswith(b"<") and b"csrc.nist.gov/ns/oscal" in data[:6000]:
        from defusedxml import ElementTree as SafeET

        try:
            root = SafeET.fromstring(data)
        except Exception as exc:  # noqa: BLE001 - whatever the parser objects to, the answer is the same
            raise CapabilityError(f"The OSCAL file could not be read ({exc.__class__.__name__}).") from exc
        ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
        facts = {"title": (root.findtext(f"{ns}metadata/{ns}title") or "").strip(), "version": (root.findtext(f"{ns}metadata/{ns}version") or "").strip(),
                 "modified": (root.findtext(f"{ns}metadata/{ns}last-modified") or "")[:10]}
        if root.tag == f"{ns}profile":
            found = [el.text or "" for el in root.iter(f"{ns}with-id")]
            if not found and next(root.iter(f"{ns}include-all"), None) is not None:
                raise CapabilityError("This OSCAL profile takes every control of its catalog and names none: upload the catalog, or a list of the controls.")
        else:
            found = [el.get("id", "") for el in root.iter(f"{ns}control")]
    else:
        return None
    ids: list[str] = []
    for item in found:
        cid = _oscal_id(item)
        if cid and cid not in ids:
            ids.append(cid)
    return ids, facts


def read_control_list(data: bytes, filename: str, revision: str) -> tuple[list[str], list[str], dict]:
    """Control ids in an uploaded list: an OSCAL profile or catalog, an eMASS controls export, or any sheet or text
    with control numbers. Returns (ids in the revision's catalog, ids that are not, what the file says of itself)."""
    oscal = oscal_controls(data)
    if oscal is not None:
        found, facts = oscal
        if not found:
            raise CapabilityError("The OSCAL file names no controls.")
        catalog = engine.catalog(revision)["controls"]
        known = [cid for cid in found if cid in catalog and not catalog[cid].withdrawn]
        return sorted(known, key=refdata.sort_key), [cid for cid in found if cid not in known], facts
    known, unknown = parse_control_list(data, filename, revision)
    return known, unknown, {"title": "", "version": "", "modified": ""}


def parse_control_list(data: bytes, filename: str, revision: str) -> tuple[list[str], list[str]]:
    """Control ids in an uploaded list (an eMASS controls export, or any sheet or text with control numbers).

    Returns (ids found in the revision's catalog, ids that are not in it).
    """
    try:
        sheets = read_sheets(data, filename)
    except SheetError as exc:
        raise CapabilityError(str(exc)) from exc
    cells: list = []
    for _name, rows in sheets:
        column = None
        start = 0
        for index, row in enumerate(rows[:40]):
            keys = [key(c) for c in row]
            hit = next((keys.index(alias) for alias in CONTROL_COLUMN if alias in keys), None)
            if hit is not None:
                column, start = hit, index + 1
                break
        if column is not None:
            cells.extend(row[column] for row in rows[start:] if column < len(row))
            break
    else:
        for _name, rows in sheets:
            cells.extend(cell for row in rows for cell in row)
    found: list[str] = []
    for cell in cells:
        for control_id in refdata.control_ids_in(cell):
            if control_id not in found:
                found.append(control_id)
    if not found:
        raise CapabilityError("No control numbers were found. The file needs a column of controls such as AC-2 or AC-2(1).")
    catalog = engine.catalog(revision)["controls"]
    known = [cid for cid in found if cid in catalog and not catalog[cid].withdrawn]
    unknown = [cid for cid in found if cid not in known]
    return sorted(known, key=refdata.sort_key), unknown


# --------------------------------------------------------------------------- #
# The STIG evidence behind a control
# --------------------------------------------------------------------------- #
def control_evidence(system, cci_pks: list[int]) -> dict[int, dict]:
    """Per CCI: the rules whose findings speak to it, worst first, and how many there are in all."""
    if not cci_pks:
        return {}
    rows = (
        Finding.objects.filter(system=system, counted=True, rule__cci_refs__in=cci_pks)
        .values("rule__cci_refs", "rule_id", "rule__vuln_num", "rule__rule_ver", "rule__title", "rule__benchmark__title", "severity", "status")
        .annotate(n=Count("id")).order_by()
    )
    per: dict[int, dict[int, dict]] = defaultdict(dict)
    for r in rows:
        rule = per[r["rule__cci_refs"]].setdefault(r["rule_id"], {
            "rule_id": r["rule_id"], "ref": r["rule__rule_ver"] or r["rule__vuln_num"], "vuln_num": r["rule__vuln_num"],
            "title": r["rule__title"], "benchmark": re.sub(r"\s*Security Technical Implementation Guide\s*$", "", r["rule__benchmark__title"] or ""),
            "cat": r["severity"], "O": 0, "NF": 0, "NR": 0, "NA": 0,
        })
        rule[r["status"]] += r["n"]
        rule["cat"] = min(rule["cat"], r["severity"])
    out = {}
    for cci, rules in per.items():
        ordered = sorted(rules.values(), key=lambda x: (-(x["O"] > 0), x["cat"], -x["O"], -x["NR"], x["ref"]))
        out[cci] = {"rules": ordered[:MAX_RULES_SHOWN], "total": len(ordered), "more": max(0, len(ordered) - MAX_RULES_SHOWN)}
    return out
