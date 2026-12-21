from __future__ import annotations

import re

from django.contrib import messages
from django.db.models import ProtectedError
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from core import charts, undo
from core.audit import audit
from core.models import ControlSet, System
from core.permissions import require_role
from core.scope import require_system
from core.util import csv_response, paginate, stamp
from poam.models import PoamItem
from readiness import ties
from posture.config import get_config
from posture.services import scorecard_for

from . import engine, refdata, services
from .engine import ACCEPTED, NA, NONE, OPEN, PARTIAL, POAM, SATISFIED, STATUS_LABEL
from .models import AppliedCapability, Capability, CapabilityMapping, ControlAssessment, ControlState

STATUS_PARTS = [(SATISFIED, "Satisfied", "good-strong"), (PARTIAL, "Partial", "good-soft"), (ACCEPTED, "Risk accepted", "accent"),
                (POAM, "On POA&M", "warning"), (OPEN, "Not satisfied", "critical"), (NONE, "No evidence", "muted")]
MAX_UPLOAD = 64 * 1024 * 1024
# What a group of the catalog is, where its name does not say it all.
CATEGORY_NOTE = {
    "DISA SRGs and generic STIGs (any vendor)": "One entry per technology, mapped from the guide DISA writes for it whatever the vendor: the Firewall SRG, "
                                               "the Router SRG, the Network Device Management SRG. Use one where the product has no entry of its own below; "
                                               "it answers what any product of that kind answers when it is configured to the guide.",
    "Virtualization and private cloud": "VMware's entries are mapped from the STIGs VMware publishes itself (STIG Readiness Guides) where DISA has "
                                        "none for the version: the same guides the CINC Auditor profiles check.",
}


# --------------------------------------------------------------------------- #
# Controls
# --------------------------------------------------------------------------- #
@require_system
def controls(request):
    system = request.scope.system
    cfg = get_config()
    evaluation = engine.evaluation_for(system, cfg)
    summary = evaluation.summary()
    families = evaluation.families()
    names = engine.family_names(system.revision)
    for row in families:
        row["name"] = names.get(row["family"], row["family"])

    rows = sorted(evaluation.in_scope, key=lambda c: c.sort_key)
    status = request.GET.get("status", "")
    if status in STATUS_LABEL:
        rows = [c for c in rows if c.status == status]
    family = request.GET.get("family", "")
    if family:
        rows = [c for c in rows if c.family == family]
    source = request.GET.get("source", "")
    if source in ("stig", "capability", "both", "monitoring"):
        rows = [c for c in rows if c.source == source]
    elif source == "offset":
        rows = [c for c in rows if c.offset]
    query = request.GET.get("q", "").strip().lower()
    if query:
        rows = [c for c in rows if query in c.control_id.lower() or query in c.title.lower() or any(query in name.lower() for name in c.capabilities)]

    if request.GET.get("format") == "csv":
        audit(request, "export.controls", system.acronym)
        return csv_response(
            f"{system.acronym}-controls-rev{system.revision}-{stamp()}.csv",
            ["Control", "Title", "Status", "Satisfied by", "CCIs with evidence", "CCIs", "Passing checks", "Open CAT I", "Open CAT II",
             "Open CAT III", "Findings offset by a capability", "Findings risk accepted", "Capabilities", "POA&M items", "Note"],
            ([c.control_id, c.title, c.label, c.source_label, c.ccis_evidenced, c.ccis_total, c.passing, c.open[1], c.open[2], c.open[3],
              c.offset, c.accepted, "; ".join(c.capabilities), len(c.poam), c.note]
             for c in rows),
        )

    spec = charts.bar(
        [row["family"] for row in families],
        [{"name": label, "tone": tone, "values": [row[key] for row in families]} for key, label, tone in STATUS_PARTS],
        horizontal=False,
    ) if families else None
    filtered = bool(status or family or source or query)
    overlay = _monitoring_overlay(system)
    return render(request, "controls/controls.html", {
        "system": system, "summary": summary, "families": families, "family_names": names, "overlay": overlay,
        "segments": [{"label": label, "value": summary[key], "tone": tone} for key, label, tone in STATUS_PARTS],
        "source_segments": engine.source_segments(summary),
        "page": paginate(request, rows, 100), "shown": len(rows), "filtered": filtered,
        "status": status, "family": family, "source": source, "q": request.GET.get("q", ""),
        "status_choices": [(key, label) for key, label, _tone in STATUS_PARTS] + [(NA, STATUS_LABEL[NA])],
        "spec": spec, "outside": sorted(evaluation.outside, key=lambda c: c.sort_key)[:60], "outside_count": len(evaluation.outside),
        "derived_refs": evaluation.derived_refs, "baseline_note": engine.baseline_note(system),
        "baseline_source": engine.baseline_source(system),
        "applied_count": AppliedCapability.objects.filter(system=system).count(), "cfg": cfg,
        # open host findings on a requirement a capability answers: each finding once, as the STIG figures count them
        # (the sum over the controls would count a finding once for every control its rule reaches)
        "held_findings": scorecard_for(system, cfg).facts["stig"].get("compensated", 0),
    })


def _monitoring_overlay(system) -> dict:
    """What the monitoring platform says of each control, to lay over the list: {control id: {label, tone, raw, feed}}.
    Empty when nothing has been read (the list is then as it always was), and never a reason for the list to fail."""
    try:
        from conmon import compare

        return {control_id: {"label": reading.get_status_display(), "tone": compare.READING_TONE.get(reading.status, "muted"), "raw": reading.raw_status,
                             "product": reading.feed.product or "Monitoring"}
                for control_id, reading in compare.latest_readings(system).items()}
    except Exception:  # noqa: BLE001 - an overlay that cannot be drawn is left off
        return {}


@require_system
def control_detail(request, control_id: str):
    system = request.scope.system
    cfg = get_config()
    control_id = refdata.normalize_control_id(control_id) or control_id
    catalog = engine.catalog(system.revision)
    control = catalog["controls"].get(control_id)
    if control is None:
        raise Http404(f"{control_id} is not a control of NIST SP 800-53 Revision {system.revision}.")

    if request.method == "POST":
        return _save_control_state(request, system, control_id)

    evaluation = engine.evaluate(system, cfg, detail=True, only=control_id)
    row = evaluation.controls.get(control_id)
    if row is None:
        raise Http404("This control was withdrawn by NIST and has no evidence.")
    evidence = services.control_evidence(system, [c.pk for c in row.ccis if c.nf or c.open_total or c.offset_total or c.not_reviewed or c.na or c.accepted_total])
    for cci in row.ccis:
        found = evidence.get(cci.pk, {})
        cci.rules = found.get("rules", [])
        cci.rules_more = found.get("more", 0)
    order = {"open": 0, "compensated": 1, "accepted": 2, "pass": 3, "attested": 4, "none": 5}
    row.ccis.sort(key=lambda c: (order[c.status], c.item, c.cci_id))

    # One justification per applied capability component answering this control.
    justifications: dict[tuple[int, str], dict] = {}
    applied = {a.pk: a for a in AppliedCapability.objects.filter(system=system).select_related("capability")}
    for cci in row.ccis:
        for cover in cci.coverage:
            entry = justifications.setdefault((cover.applied_id, cover.component), {
                "applied": applied.get(cover.applied_id), "capability": cover.capability, "key": cover.capability_key,
                "component": cover.component, "system": False, "offsets": False, "ccis": [], "requirements": [], "why": [],
            })
            entry["system"] = entry["system"] or cover.scope == CapabilityMapping.Scope.SYSTEM
            entry["offsets"] = entry["offsets"] or cover.offsets
            entry["ccis"].append(cci.cci_id)
            for requirement in cover.requirements:
                if requirement not in entry["requirements"]:
                    entry["requirements"].append(requirement)
            if cover.why and cover.why not in entry["why"]:
                entry["why"].append(cover.why)

    state = ControlState.objects.filter(system=system, control_id=control_id).first()
    made = list(ControlAssessment.objects.filter(system=system, control_id=control_id)[:20])
    scope_ids = engine.baseline_ids(system)
    from . import answers

    return render(request, "controls/control.html", {
        "system": system, "control": control, "row": row, "state": state,
        # the control between what answers it around the hosts and what answers it on them
        "tie": answers.control_tie(system, row),
        "justifications": list(justifications.values()),
        "poam_items": PoamItem.objects.filter(pk__in=row.poam) if row.poam else [],
        "suggestions": services.suggestions(system, control_id, open_ccis=[c.pk for c in row.ccis if c.status == "open"])
        if row.status in (OPEN, NONE, POAM) else [],
        "held_ccis": [c for c in row.ccis if c.status == "compensated"], "open_ccis": [c for c in row.ccis if c.status == "open"],
        "precedence": cfg["controls"].get("precedence", "cci"),
        "in_scope": scope_ids is None or control_id in scope_ids,
        # what else on file speaks to it: the checklist items that cite it, what host scans read, the scans (readiness/ties.py)
        "ties": ties.for_control(system, control_id),
        "enhancements": [c for c in catalog["controls"].values() if c.parent == control_id and not c.withdrawn],
        "parent": catalog["controls"].get(control.parent) if control.parent else None,
        "cfg": cfg, "offset_cats": [c for c in (1, 2, 3) if cfg["controls"]["offset_cats"][f"cat{c}"]],
        "evidenced": [c for c in row.ccis if c.status != "none"], "silent": [c for c in row.ccis if c.status == "none"],
        # what an assessor has made of it (5.9: on this page for every role; the SCA and the ISSM record it here). Every
        # assessment is kept, and the newest is the one that stands.
        "assessments": made, "assessment": made[0] if made else None, "determinations": ControlAssessment.Determination.choices,
        "assessment_moved": bool(made and made[0].engine_status and made[0].engine_status != row.status),
        "assessed_as": STATUS_LABEL.get(made[0].engine_status, "") if made else "",
    })


@require_role("analyst")
def _save_control_state(request, system, control_id: str):
    not_applicable = request.POST.get("not_applicable") == "on"
    note = request.POST.get("note", "").strip()
    if not_applicable and not note:
        messages.error(request, "Give the reason the control is not applicable.")
        return redirect("control_detail", control_id=control_id)
    try:
        with undo.record(request, "control.state", f"Marked {control_id} {'not applicable' if not_applicable else 'applicable'} for {system.acronym}",
                         system=system, groups=["control_state"]):
            if not not_applicable and not note:
                ControlState.objects.filter(system=system, control_id=control_id).delete()
            else:
                ControlState.objects.update_or_create(
                    system=system, control_id=control_id,
                    defaults={"not_applicable": not_applicable, "note": note, "updated_by": request.user.get_username(), "updated_at": timezone.now()},
                )
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect("control_detail", control_id=control_id)
    audit(request, "control.state", f"{system.acronym} {control_id}", not_applicable=not_applicable)
    messages.success(request, f"{control_id} updated.")
    return redirect("control_detail", control_id=control_id)


@require_system
def control_set(request):
    """Which controls the ATO is expected to answer: a published baseline, a CNSSI No. 1253 categorization, a set kept
    in the library, or a list uploaded from eMASS."""
    system = request.scope.system
    catalog = engine.catalog(system.revision)["controls"]
    if request.method == "POST":
        if getattr(request.user, "role", "") not in ("issm", "admin"):   # an ISSO is measured by it
            messages.error(request, "Changing the control set needs the ISSM or administrator role.")
            return redirect("control_set")
        action = request.POST.get("action", "")
        try:
            if action == "baseline":
                baseline = request.POST.get("baseline", "")
                if baseline not in System.Baseline.values or (baseline == System.Baseline.CUSTOM and not system.custom_controls):
                    raise services.CapabilityError("Choose a control set (upload a list before choosing the custom one).")
                if not engine.baseline_available(baseline, system.revision):
                    raise services.CapabilityError(f"{dict(System.Baseline.choices)[baseline]} is not available for Revision {system.revision}.")
                fields = ["baseline", "updated_at"]
                if baseline == System.Baseline.CNSSI:
                    levels = "".join(request.POST.get(name, "") for name in ("cat_c", "cat_i", "cat_a"))
                    if not re.fullmatch(r"[lmh]{3}", levels):
                        raise services.CapabilityError("Choose the confidentiality, integrity and availability levels.")
                    system.categorization = levels
                    fields.append("categorization")
                if baseline == System.Baseline.LIBRARY:
                    chosen = ControlSet.objects.filter(pk=request.POST.get("control_set") or 0, revision=system.revision).first()
                    if chosen is None:
                        raise services.CapabilityError("Choose which library control set (load one on the right first).")
                    system.control_set = chosen
                    fields.append("control_set")
                with undo.record(request, "ato.control_set", f"Changed the control set of {system.acronym}", system=system, groups=["system"]):
                    system.baseline = baseline
                    system.updated_at = timezone.now()
                    system.save(update_fields=fields)
                audit(request, "ato.control_set", system.acronym, baseline=baseline, label=system.baseline_label)
                messages.success(request, f"Control set changed to: {system.baseline_label}.")
            elif action == "upload":
                upload = request.FILES.get("file")
                typed = request.POST.get("controls", "")
                facts = {"title": "", "version": "", "modified": ""}
                if upload is not None:
                    if upload.size > MAX_UPLOAD:
                        raise services.CapabilityError("That file is too large to be a control list.")
                    known, unknown, facts = services.read_control_list(upload.read(), upload.name, system.revision)
                    if not known:
                        raise services.CapabilityError(f"None of the controls in that file are active controls of Revision {system.revision}.")
                elif typed.strip():
                    found = refdata.control_ids_in(typed)
                    known = sorted([c for c in found if c in catalog and not catalog[c].withdrawn], key=refdata.sort_key)
                    unknown = [c for c in found if c not in known]
                    if not known:
                        raise services.CapabilityError("No control numbers of this revision were found in what you typed.")
                else:
                    raise services.CapabilityError("Choose a file or type the control numbers.")
                name = " ".join(request.POST.get("library_name", "").split())[:120]
                if name:
                    # kept by name, for this ATO and any other of the same revision
                    said = " ".join(part for part in (facts["title"], f"version {facts['version']}" if facts["version"] else "", facts["modified"]) if part)
                    source = (" ".join(request.POST.get("library_source", "").split()) or said or (upload.name if upload is not None else "typed in"))[:300]
                    issuer = " ".join(request.POST.get("library_issuer", "").split())[:120]
                    existing = ControlSet.objects.filter(name__iexact=name).first()
                    if existing is not None and existing.revision != system.revision:
                        raise services.CapabilityError(f"The library already has a Revision {existing.revision} set called {existing.name}: give this one another name.")
                    with undo.record(request, "ato.control_set", f"Loaded the control set {name} ({len(known)} controls) and set {system.acronym} to it",
                                     system=system, groups=["system"]):
                        chosen = existing or ControlSet(name=name, revision=system.revision)
                        chosen.issuer, chosen.source, chosen.controls = issuer, source, known
                        chosen.created_by, chosen.created_at = request.user.get_username(), timezone.now()
                        chosen.save()
                        system.control_set, system.baseline, system.updated_at = chosen, System.Baseline.LIBRARY, timezone.now()
                        system.save(update_fields=["control_set", "baseline", "updated_at"])
                    audit(request, "controlset.loaded", name, controls=len(known), unknown=len(unknown), revision=system.revision, replaced=existing is not None)
                    messages.success(request, f"{name} is in the library with {len(known)} controls, and {system.acronym} now uses it.")
                else:
                    with undo.record(request, "ato.control_set", f"Loaded a custom control set for {system.acronym} ({len(known)} controls)",
                                     system=system, groups=["system"]):
                        system.custom_controls = known
                        system.baseline = System.Baseline.CUSTOM
                        system.updated_at = timezone.now()
                        system.save(update_fields=["custom_controls", "baseline", "updated_at"])
                    audit(request, "ato.control_set", system.acronym, baseline="custom", controls=len(known), unknown=len(unknown))
                    messages.success(request, f"Custom control set loaded: {len(known)} controls.")
                if unknown:
                    messages.warning(request, f"{len(unknown)} control number(s) are not active controls of Revision {system.revision} and were left out: "
                                     + ", ".join(unknown[:15]) + ("…" if len(unknown) > 15 else ""))
            elif action == "library_delete":
                if getattr(request.user, "role", "") != "admin":
                    raise services.CapabilityError("Removing a control set from the library needs the administrator role.")
                chosen = ControlSet.objects.filter(pk=request.POST.get("control_set") or 0).first()
                if chosen is None:
                    raise services.CapabilityError("That control set is not in the library any more.")
                users = list(System.objects.filter(control_set=chosen, baseline=System.Baseline.LIBRARY).values_list("acronym", flat=True))
                if users:
                    raise services.CapabilityError(f"{chosen.name} is the control set of {', '.join(users[:6])}: give {'it' if len(users) == 1 else 'them'} another set first.")
                audit(request, "controlset.removed", chosen.name, controls=len(chosen.controls))
                chosen.delete()
                messages.success(request, f"{chosen.name} was removed from the library.")
        except (services.CapabilityError, undo.UndoError) as exc:
            messages.error(request, str(exc))
        return redirect("control_set")

    labels = dict(System.Baseline.choices)
    original = (system.baseline, system.categorization, system.control_set_id)
    library = list(ControlSet.objects.filter(revision=system.revision))
    groups = []
    for title, values in System.BASELINE_GROUPS:
        rows = []
        for value in values:
            system.baseline, system.categorization, system.control_set_id = value, original[1], original[2]
            available = engine.baseline_available(value, system.revision)
            if value == System.Baseline.LIBRARY:
                count = None
            else:
                ids = engine.baseline_ids(system) if available else set()
                count = None if ids is None else len(ids)
            why = ""
            if not available:
                why = "the table on file is for Revision 5" if value == System.Baseline.CNSSI else f"not published for Revision {system.revision}"
            elif value == System.Baseline.CUSTOM and not system.custom_controls:
                why = "upload a list first"
            elif value == System.Baseline.LIBRARY and not library:
                why = "load a set into the library first"
            says = ""
            if value == System.Baseline.QMULOS:
                says = (f"{count} control{'s' if count != 1 else ''} as last read · follows Q-Compliance" if count
                        else "nothing has been read from Q-Compliance for this ATO yet · follows it once there is")
            rows.append({"value": value, "label": labels[value], "count": count, "current": value == original[0], "disabled": bool(why), "why": why,
                         "follows": value == System.Baseline.EVIDENCE, "says": says})
        groups.append({"title": title, "rows": rows})
    system.baseline, system.categorization, system.control_set_id = original
    current = engine.baseline_ids(system)
    overlay = refdata.dcsa_overlay()
    used = {}
    for acronym, set_id in System.objects.filter(baseline=System.Baseline.LIBRARY, control_set__isnull=False).values_list("acronym", "control_set_id"):
        used.setdefault(set_id, []).append(acronym)
    return render(request, "controls/control_set.html", {
        "system": system, "groups": groups, "current": sorted(current, key=refdata.sort_key) if current is not None else None,
        "overlay_source": overlay["source"], "overlay_note": overlay["note"], "baseline_note": engine.baseline_note(system),
        "custom_count": len(system.custom_controls or []), "cnssi_source": refdata.cnssi_1253()["source"],
        "cnssi_levels": [{"letter": letter, "label": label, "value": value}
                         for (letter, label), value in zip((("c", "Confidentiality"), ("i", "Integrity"), ("a", "Availability")), system.levels)],
        "level_choices": list(System.LEVELS.items()),
        "library": [{"set": row, "count": len(row.controls), "used_by": used.get(row.pk, [])} for row in library],
        "library_other": ControlSet.objects.exclude(revision=system.revision).count(), "issuers": refdata.baseline_sets()["issuers"],
        "can_edit": getattr(request.user, "role", "") in ("issm", "admin"),
    })


# --------------------------------------------------------------------------- #
# Capabilities
# --------------------------------------------------------------------------- #
@require_system
def capabilities(request):
    system = request.scope.system
    cfg = get_config()
    applied = services.applied_rows(system, cfg)
    applied_ids = {row["applied"].capability_id for row in applied}
    counts = services.catalog_counts(system.revision)
    groups: dict[str, list] = {}
    for capability in Capability.objects.all().prefetch_related("components"):
        components = list(capability.components.all())
        bases = {c.basis for c in components}
        groups.setdefault(capability.category, []).append({
            "capability": capability, "controls": counts.get(capability.pk, 0), "applied": capability.pk in applied_ids,
            "basis": "stig" if "stig" in bases else ("vendor" if "vendor" in bases else (
                "srg" if "srg" in bases or "family" in bases else ("custom" if "custom" in bases else "curated"))),
            "components": len(components),
        })
    notes = refdata.catalog_functions()
    # in the catalog's own order (the DISA guides that fit any vendor first), then what was added locally
    order = {name: number for number, name in enumerate(notes["categories"])}
    ordered = sorted(groups.items(), key=lambda item: (order.get(item[0], len(order) + (item[0] == services.CUSTOM_CATEGORY)), item[0]))
    return render(request, "controls/capabilities.html", {
        "system": system, "applied": applied, "groups": [(name, entries, CATEGORY_NOTE.get(name, "")) for name, entries in ordered],
        "total": sum(len(v) for v in groups.values()), "catalog_built": notes["built"], "catalog_archives": notes["archives"],
        "summary": engine.evaluation_for(system, cfg).summary(),
        "other_systems": [{"system": other, "applied": AppliedCapability.objects.filter(system=other).count()}
                          for other in System.objects.filter(is_active=True).exclude(pk=system.pk)],
    })


def _copy_targets(request, system, capability) -> list[dict]:
    """The other ATOs a capability can be applied to in the same step, and whether each has it already."""
    have = set(AppliedCapability.objects.filter(capability=capability).values_list("system_id", flat=True))
    chosen = set(request.POST.getlist("also")) if request.method == "POST" else set()
    return [{"system": other, "has": other.pk in have, "checked": str(other.pk) in chosen}
            for other in System.objects.filter(is_active=True).exclude(pk=system.pk)]


@require_POST
@require_role("analyst")
@require_system
def capabilities_copy(request):
    """Apply the capabilities of this ATO to other ATOs, as they are applied here."""
    system = request.scope.system
    targets = list(System.objects.filter(is_active=True, pk__in=[int(v) for v in request.POST.getlist("target") if v.isdigit()]).exclude(pk=system.pk))
    chosen = [int(v) for v in request.POST.getlist("applied") if v.isdigit()]
    overwrite = request.POST.get("overwrite") == "on"
    if not targets:
        messages.error(request, "Select the ATO, or the ATOs, to apply these capabilities to.")
        return redirect(reverse("capabilities") + "#copy")
    if not chosen:
        messages.error(request, "Select at least one capability to copy.")
        return redirect(reverse("capabilities") + "#copy")
    done = []
    for target in targets:
        try:
            with undo.record(request, "capability.copy", f"Applied the capabilities of {system.acronym} to {target.acronym}", system=target,
                             groups=["capabilities"]) as action:
                result = services.copy_applied(system, target, chosen, overwrite=overwrite, username=request.user.get_username())
                if not result["added"] and not result["replaced"]:
                    raise _NothingCopied(result["kept"])
                action.label = (f"Applied {result['added'] + result['replaced']} capabilit{'y' if result['added'] + result['replaced'] == 1 else 'ies'} "
                                f"of {system.acronym} to {target.acronym}")[:300]
                action.save(update_fields=["label"])
        except _NothingCopied as nothing:
            messages.info(request, f"{target.acronym} already has all {nothing.kept} of them: nothing was changed there. "
                                   "Tick “replace” to overwrite what it has.")
            continue
        except (services.CapabilityError, undo.UndoError) as exc:
            messages.error(request, f"{target.acronym}: {exc}")
            continue
        audit(request, "capability.copied", f"{system.acronym} -> {target.acronym}", added=result["added"], replaced=result["replaced"], kept=result["kept"])
        done.append(f"{target.acronym}: {result['added']} added" + (f", {result['replaced']} replaced" if result["replaced"] else "")
                    + (f", {result['kept']} it already had left as they were" if result["kept"] else ""))
    if done:
        messages.success(request, "Capabilities applied. " + "; ".join(done) + ". Each ATO's controls now show them; each copy can be undone from the history.")
    return redirect("capabilities")


class _NothingCopied(Exception):
    """Raised inside undo.record to drop the history entry of a copy that changed nothing."""

    def __init__(self, kept: int):
        super().__init__()
        self.kept = kept


def _listed(request, name: str, pattern: str = r"[\s,;]+") -> list[str]:
    """The values of a form field that carries a list (one field with the values joined, or the field repeated)."""
    return [part for value in request.POST.getlist(name) for part in re.split(pattern, value) if part]


def _form_values(request, capability: Capability, existing: AppliedCapability | None) -> tuple[dict, dict]:
    """How the capability is (to be) applied: (what `apply_capability` takes, what the form shows besides).

    The page lists the controls the capability answers and the STIG rules it holds, each with a box; a list it posts
    says which were shown, so that a box left empty is told from a row that was not on the page.
    """
    components = list(capability.components.all())
    form = {"claimed": "", "rules_add": "", "rules_subtract": "", "errors": []}
    if request.method == "POST":
        chosen = request.POST.getlist("components")
        # controls: those not claimed are the rows shown without a tick, and those excluded before that have no row
        shown = [cid for cid in (refdata.normalize_control_id(v) or "" for v in _listed(request, "ctl_shown", r"[,;]+")) if cid]
        ticked = {refdata.normalize_control_id(v) for v in request.POST.getlist("ctl_on")}
        had = [cid for cid in (refdata.normalize_control_id(v) or "" for v in _listed(request, "had_excluded", r"[,;]+")) if cid]
        excluded = [cid for cid in had if cid not in shown] + [cid for cid in shown if cid not in ticked]
        excluded += [cid for cid in refdata.control_ids_in(request.POST.get("excluded", "")) if cid not in excluded]   # typed: older forms and scripts
        known = engine.catalog(request.scope.system.revision)["controls"]
        excluded = [cid for cid in dict.fromkeys(excluded) if cid in known]   # only controls of the ATO's catalog are kept
        # controls claimed as well: the box holds the whole list
        form["claimed"] = request.POST.get("claimed", "").strip()
        try:
            claimed = services.check_claims([form["claimed"]])
        except services.CapabilityError as exc:
            claimed = []
            form["errors"].append(str(exc))
        # STIG rules: named by hand before, shown with or without a tick, and typed now
        had_added = engine.rule_tokens(_listed(request, "had_rule_added"))
        had_removed = engine.rule_tokens(_listed(request, "had_rule_removed"))
        rule_shown = set(engine.rule_tokens(_listed(request, "rule_shown")))
        rule_on = set(engine.rule_tokens(request.POST.getlist("rule_on")))
        form["rules_add"] = request.POST.get("rules_add", "").strip()
        form["rules_subtract"] = request.POST.get("rules_subtract", "").strip()
        typed_add, unknown = services.name_rules(services.parse_rules(form["rules_add"]))
        typed_subtract, unknown_subtract = services.name_rules(services.parse_rules(form["rules_subtract"]))
        unknown += [token for token in unknown_subtract if token not in unknown]
        if unknown:
            form["errors"].append(f"No STIG rule on file is named {', '.join(unknown[:8])}{'…' if len(unknown) > 8 else ''}. Check the number "
                                  "(SV-257777, V-257777 or the STIG ID), or load the STIG it belongs to into the STIG library first.")
        else:
            form["rules_add"] = form["rules_subtract"] = ""   # taken: they now show as rows
        added = [t for t in had_added if not (t in rule_shown and t not in rule_on)]
        added += [t for t in typed_add if t not in added]
        removed = [t for t in had_removed if not (t in rule_shown and t in rule_on)]
        removed += [t for t in rule_shown if t not in rule_on and t not in had_added and t not in removed]
        removed += [t for t in typed_subtract if t not in removed]
        removed = [t for t in removed if t not in added]
        return {
            "components": [c.key for c in components if c.key in chosen],
            "status": request.POST.get("status", AppliedCapability.Status.IMPLEMENTED),
            "mode": request.POST.get("mode", AppliedCapability.Mode.RECOMMENDED),
            "statement": request.POST.get("statement", ""),
            "provider": request.POST.get("provider", ""),
            "excluded": excluded, "claimed": claimed, "rules_added": added, "rules_removed": removed,
        }, form
    if existing is not None:
        form["claimed"] = ", ".join(existing.claimed or [])
        return {"components": list(existing.components or []), "status": existing.status, "mode": existing.mode,
                "statement": existing.statement, "provider": existing.provider, "excluded": list(existing.excluded or []),
                "claimed": list(existing.claimed or []), "rules_added": list(existing.rules_added or []),
                "rules_removed": list(existing.rules_removed or [])}, form
    defaults = [c for c in components if c.default] or components[:1]
    return {"components": [c.key for c in defaults], "status": AppliedCapability.Status.IMPLEMENTED,
            "mode": AppliedCapability.Mode.RECOMMENDED, "statement": services.default_statement(capability, defaults),
            "provider": "", "excluded": [], "claimed": [], "rules_added": [], "rules_removed": []}, form


@require_system
def capability_detail(request, key: str):
    """A catalog entry: what it maps to, what it would change for this ATO, and the form that applies it."""
    system = request.scope.system
    cfg = get_config()
    capability = get_object_or_404(Capability, key=key)
    existing = AppliedCapability.objects.filter(system=system, capability=capability).first()
    values, form = _form_values(request, capability, existing)
    can_edit = getattr(request.user, "role", "") in ("analyst", "admin")
    for error in form["errors"]:
        messages.error(request, error)

    if request.method == "POST" and request.POST.get("action") == "apply" and not form["errors"]:
        if not can_edit:
            messages.error(request, "Applying a capability needs the analyst role.")
            return redirect("capability_detail", key=key)
        try:
            verb = "Updated" if existing else "Applied"
            with undo.record(request, "capability.apply", f"{verb} {capability.name} for {system.acronym}", system=system, groups=["capabilities"]):
                stored = services.apply_capability(system, capability, username=request.user.get_username(), **values)
            # as it was stored (rules under the numbers they are kept by), for the other ATOs it goes to in the same step
            saved = {**values, "components": list(stored.components), "excluded": list(stored.excluded), "claimed": list(stored.claimed),
                     "rules_added": list(stored.rules_added), "rules_removed": list(stored.rules_removed)}
        except (services.CapabilityError, undo.UndoError) as exc:
            messages.error(request, str(exc))
        else:
            edits = {name: len(values[name]) for name in ("excluded", "claimed", "rules_added", "rules_removed") if values[name]}
            audit(request, "capability.applied", f"{system.acronym}: {capability.name}", components=values["components"], mode=values["mode"],
                  status=values["status"], **edits)
            messages.success(request, f"{verb} {capability.name}. The controls it answers now show it; Undo reverts this.")
            # the same capability, applied the same way, to the other ATOs that were selected
            also = System.objects.filter(is_active=True, pk__in=[int(v) for v in request.POST.getlist("also") if v.isdigit()]).exclude(pk=system.pk)
            for other in also:
                had = AppliedCapability.objects.filter(system=other, capability=capability).exists()
                try:
                    with undo.record(request, "capability.apply", f"{'Updated' if had else 'Applied'} {capability.name} for {other.acronym}",
                                     system=other, groups=["capabilities"]):
                        services.apply_capability(other, capability, username=request.user.get_username(), checked=False, **saved)
                except (services.CapabilityError, undo.UndoError) as exc:
                    messages.error(request, f"{other.acronym}: {exc}")
                    continue
                audit(request, "capability.applied", f"{other.acronym}: {capability.name}", components=values["components"], mode=values["mode"],
                      status=values["status"], copied_from=system.acronym, **edits)
                messages.success(request, f"{'Updated' if had else 'Applied'} {capability.name} for {other.acronym} as well.")
            return redirect("capabilities")

    candidate = AppliedCapability(system=system, capability=capability, components=values["components"], status=values["status"],
                                  mode=values["mode"], excluded=values["excluded"], provider=values["provider"], claimed=values["claimed"],
                                  rules_added=values["rules_added"], rules_removed=values["rules_removed"])
    counts = bool(values["components"]) and values["status"] == AppliedCapability.Status.IMPLEMENTED
    rows = services.preview(system, cfg, candidate) if counts else []
    answered = [r for r in rows if r["claimed"]]
    in_scope = [r for r in answered if r["in_scope"]]
    rules = services.answered_rules(system, cfg, candidate)
    components = list(capability.components.all())
    per_component = {c.key: [] for c in components}
    for control in services.capability_controls(capability, system.revision):
        for cci in control["ccis"]:
            for component in components:
                if component.label == cci["component"]:
                    bucket = per_component[component.key]
                    if not bucket or bucket[-1]["control_id"] != control["control_id"]:
                        bucket.append({"control_id": control["control_id"], "title": control["title"], "system": False, "ccis": []})
                    bucket[-1]["ccis"].append(cci)
                    bucket[-1]["system"] = bucket[-1]["system"] or cci["scope"] == CapabilityMapping.Scope.SYSTEM
    return render(request, "controls/capability.html", {
        "system": system, "capability": capability, "existing": existing, "values": values, "form": form, "can_edit": can_edit,
        "components": [{"component": c, "controls": per_component[c.key], "checked": c.key in values["components"],
                        "system_count": sum(1 for x in per_component[c.key] if x["system"])} for c in components],
        "preview": rows, "answered": len(in_scope), "preview_outside": len(answered) - len(in_scope),
        "unclaimed": sum(1 for r in rows if not r["claimed"]),
        "first_outside": next((r["control_id"] for r in rows if not r["in_scope"]), ""),
        "flips": sum(1 for r in in_scope if r["changed"] and r["after"].status == SATISFIED),
        "partials": sum(1 for r in in_scope if r["changed"] and r["after"].status == PARTIAL),
        "rules": rules, "rule_limit": engine.MAX_RULE_EDITS,
        "other_systems": _copy_targets(request, system, capability),
        "status_choices": AppliedCapability.Status.choices, "mode_choices": AppliedCapability.Mode.choices,
        "offset_cats": [c for c in (1, 2, 3) if cfg["controls"]["offset_cats"][f"cat{c}"]],
        "in_use": capability.applications.exclude(system=system).select_related("system"),
    })


@require_POST
@require_role("analyst")
@require_system
def capability_remove(request, key: str):
    system = request.scope.system
    capability = get_object_or_404(Capability, key=key)
    applied = AppliedCapability.objects.filter(system=system, capability=capability).first()
    if applied is None:
        messages.info(request, f"{capability.name} is not applied to {system.acronym}.")
        return redirect("capabilities")
    try:
        with undo.record(request, "capability.remove", f"Removed {capability.name} from {system.acronym}", system=system, groups=["capabilities"]):
            applied.delete()
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect("capabilities")
    audit(request, "capability.removed", f"{system.acronym}: {capability.name}")
    messages.success(request, f"Removed {capability.name} from {system.acronym}. Undo puts it back.")
    return redirect("capabilities")


@require_role("analyst")
def capability_edit(request, key: str | None = None):
    """Add a capability of your own, or change one you added."""
    capability = get_object_or_404(Capability, key=key, builtin=False) if key else None
    initial = {"name": "", "vendor": "", "category": services.CUSTOM_CATEGORY, "summary": "", "statement": "", "system_items": "",
               "device_items": "", "why": ""}
    if capability is not None and request.method != "POST":
        component = capability.components.first()
        items = component.items if component else []
        initial.update({
            "name": capability.name, "vendor": capability.vendor, "category": capability.category, "summary": capability.summary,
            "statement": component.statement if component else "",
            "system_items": ", ".join(i["item"] for i in items if i.get("scope") == CapabilityMapping.Scope.SYSTEM),
            "device_items": ", ".join(i["item"] for i in items if i.get("scope") != CapabilityMapping.Scope.SYSTEM),
            "why": next((i.get("why", "") for i in items if i.get("why")), ""),
        })
    if request.method == "POST":
        initial = {name: request.POST.get(name, "").strip() for name in initial}
        try:
            if not initial["name"]:
                raise services.CapabilityError("Give the capability a name.")
            system_items = services.parse_items(initial["system_items"])
            device_items = services.parse_items(initial["device_items"])
            with undo.record(request, "catalog.save", f"{'Changed' if capability else 'Added'} capability {initial['name']}", groups=["catalog"]):
                saved, count = services.save_custom(
                    capability=capability, name=initial["name"], vendor=initial["vendor"], category=initial["category"],
                    summary=initial["summary"], statement=initial["statement"], system_items=system_items, device_items=device_items,
                    why=initial["why"], username=request.user.get_username(),
                )
        except (services.CapabilityError, undo.UndoError) as exc:
            messages.error(request, str(exc))
        else:
            audit(request, "catalog.saved", saved.name, ccis=count)
            messages.success(request, f"{saved.name} saved: it maps to {count} CCI{'s' if count != 1 else ''}. Apply it to an ATO from its page.")
            return redirect("capability_detail", key=saved.key)
    categories = sorted(set(Capability.objects.values_list("category", flat=True)) | {services.CUSTOM_CATEGORY})
    return render(request, "controls/capability_form.html", {"capability": capability, "values": initial, "categories": categories})


@require_POST
@require_role("analyst")
def capability_copy(request, key: str):
    source = get_object_or_404(Capability, key=key)
    try:
        with undo.record(request, "catalog.copy", f"Copied capability {source.name}", groups=["catalog"]):
            copy = services.copy_capability(source, request.user.get_username())
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect("capability_detail", key=key)
    audit(request, "catalog.copied", source.name, copy=copy.key)
    messages.success(request, f"Made an editable copy: {copy.name}.")
    return redirect("capability_detail", key=copy.key)


@require_POST
@require_role("analyst")
def capability_delete(request, key: str):
    capability = get_object_or_404(Capability, key=key, builtin=False)
    users = list(capability.applications.select_related("system"))
    if users:
        messages.error(request, f"{capability.name} is applied to " + ", ".join(sorted(a.system.acronym for a in users)) + ". Remove it there first.")
        return redirect("capability_detail", key=key)
    name = capability.name
    try:
        with undo.record(request, "catalog.delete", f"Deleted capability {name}", groups=["catalog"]):
            capability.delete()
    except (undo.UndoError, ProtectedError) as exc:
        messages.error(request, str(exc))
        return redirect("capability_detail", key=key)
    audit(request, "catalog.deleted", name)
    messages.success(request, f"Deleted {name}. Undo brings it back.")
    return redirect("capabilities")


@require_role("analyst")
def capability_import(request):
    """Add a product to the catalog from its STIG: an uploaded file (.zip or XCCDF .xml), or a benchmark of the STIG library."""
    from stigs.models import Benchmark

    notes = refdata.catalog_functions()
    functions = sorted(((key, f["label"]) for key, f in notes["functions"].items() if f["system"]), key=lambda kv: kv[1])
    values = {"name": "", "vendor": "", "category": services.CUSTOM_CATEGORY, "function": ""}
    chosen = [int(v) for v in (request.POST.getlist("benchmark") or request.GET.getlist("benchmark")) if str(v).isdigit()]
    library = list(Benchmark.objects.filter(pk__in=chosen).order_by("title")) if chosen else []
    if request.method == "POST":
        values = {name: request.POST.get(name, "").strip() for name in values}
        upload = request.FILES.get("file")
        try:
            if library:
                benchmarks = services.library_benchmarks([b.pk for b in library])
                source = ", ".join(b.short_title for b in library)
            else:
                if upload is None:
                    raise services.CapabilityError("Choose the STIG file.")
                if upload.size > MAX_UPLOAD:
                    raise services.CapabilityError("That file is too large to be one product's STIG.")
                benchmarks = services.read_benchmarks(upload.read(), upload.name)
                source = upload.name
            with undo.record(request, "catalog.import", f"Added a capability from {source}"[:300], groups=["catalog"]):
                capability, count = services.capability_from_benchmarks(
                    benchmarks, name=values["name"], vendor=values["vendor"], category=values["category"], function=values["function"],
                    username=request.user.get_username(),
                )
        except (services.CapabilityError, undo.UndoError) as exc:
            messages.error(request, str(exc))
        else:
            audit(request, "catalog.imported", capability.name, file=source, ccis=count)
            messages.success(request, f"{capability.name} added from {len(benchmarks)} benchmark(s): {count} CCI mappings.")
            return redirect("capability_detail", key=capability.key)
    categories = sorted(set(Capability.objects.values_list("category", flat=True)) | {services.CUSTOM_CATEGORY})
    return render(request, "controls/capability_import.html", {"values": values, "functions": functions, "categories": categories, "library": library})
