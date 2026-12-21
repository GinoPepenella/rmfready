"""The inspection readiness checklist and System verification: the pages.

The checklist is one page with two addresses: `readiness` in the full interface, `review_checklist` in the review
workspace. It is the same page for the ISSO who answers, the ISSM who signs, the validator who answers the validation
items and the SCA who concurs or does not: what each may do on it comes from their role (core/permissions.py), and
every change is made by a POST that says in words why it was refused when it is.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import urlencode
from django.views.decorators.http import require_POST

from core.audit import audit
from core.models import Asset, DataVersion
from core.permissions import abilities, can, require_ability, require_role
from core.scope import require_system
from core.util import safe_next, stamp, xlsx_bytes, xlsx_response

from . import catalog, evaluators, hosts, mapping, options, services, workbook
from .forms import BaselineForm, DeviceForm, WorkbookForm
from .models import Baseline, Catalog, DeviceInfo, Item, Response, Signoff

LISTS = [(mapping.ONE, "ISSO and IT", "Inspection Readiness and IT self-inspection"), ("cpso", "Program security", "CPSO Management Review")]


def _shell(request) -> dict:
    """The addresses the page links to itself by (one page for every role since 5.9)."""
    return {"checklist_url": reverse("readiness"), "validation_url": reverse("validation")}


def _back(request, item: Item | None = None) -> str:
    target = safe_next(request, reverse("readiness"))
    if item is not None:
        base, _, _fragment = target.partition("#")
        return f"{base}#item-{item.pk}"
    return target


# --------------------------------------------------------------------------- #
# The checklist
# --------------------------------------------------------------------------- #
@require_system
def checklist(request):
    system = request.scope.system
    asked = request.GET.get("list", "")
    kind = mapping.page_kind(asked if asked in Item.Kind.values else mapping.ONE)
    # an item named in the address (a link to IT 7, to ISSM 49): the row it is asked in is opened
    opened = (asked if asked in Item.Kind.values else "issm", request.GET.get("open", ""))
    shows = services.shows()
    show = request.GET.get("show") or "all"
    if show not in dict(shows):
        show = "all"
    q = (request.GET.get("q") or "").strip()
    # a costly evaluator (one that reads the connections of the whole domain) is run when the page is asked for it by name
    demand = [name for name in request.GET.getlist("work") if name in evaluators.ON_DEMAND]
    services.sync(system, request)          # (5.7) the data's answers, applied before anything is shown
    everything = services.rows(system, kind, demand=demand)
    found = [row for row in everything if row.matches(show)]
    if q:
        needle = q.lower()
        found = [row for row in found if row.says(needle) or (opened[1] and opened in {(one.item.kind, one.item.number) for one in (row, *row.twins)})]
    totals = services.stats(everything)
    counts = {key: sum(1 for row in everything if row.matches(key)) for key, _label in shows}
    lists = []
    for key, short, long in LISTS:
        ids = services.counted_ids(key)
        # (5.7) a list with nothing the data answers (the CPSO review) is not shown while manual checks are not
        if not ids and key != kind:
            continue
        # (counted in the database: the other lists' evaluators are not run to show a number on a tab)
        answered = (sum(1 for row in everything if row.answered) if key == kind else
                    len(services.answers([system.pk], key)))
        lists.append({"key": key, "short": short, "long": long, "total": len(ids), "answered": answered, "on": key == kind,
                      "hidden": Item.objects.filter(pk__in=ids, hidden=True).exists()})
    ws = abilities(request.user)
    for row in found:
        row.can_answer = services.may_answer(request.user, row.item)
        row.opened = bool(opened[1]) and opened in {(one.item.kind, one.item.number) for one in (row, *row.twins)}
    current = Catalog.objects.first()
    return render(request, "readiness/checklist.html", {
        **_shell(request), "system": system, "kind": kind, "kind_label": dict(services.CHECKLISTS)[kind], "lists": lists, "sections": services.sections(found),
        "stats": totals, "shown": len(found), "show": show, "shows": [(key, label, counts[key]) for key, label in shows if key in services.SHOWN],
        # a filter reached from a tile or another page, named beside the three so that it can be seen and left
        "show_other": "" if show in services.SHOWN else dict(shows)[show], "show_other_count": counts.get(show, 0),
        "sca_review": options.sca_review(), "manual_listed": options.show_manual(),
        "q": q, "signoffs": services.signoffs(system, kind, everything), "catalog": current,
        "can_assess": ws["can_assess"], "can_sign": ws["can_sign"], "can_answer_any": ws["can_answer"] or ws["can_answer_validation"],
        "modes": [(mode, mapping.MODE_LABEL[mode], mapping.MODE_ABOUT[mode], totals[mode]) for mode in (mapping.AUTO, mapping.ASSISTED, mapping.MANUAL)],
        "manual_hidden": 0 if options.show_manual() else len(services.counted_ids(kind, manual=True)) - len(everything),
        "query": urlencode({key: value for key, value in (("list", kind), ("show", show if show != "all" else ""), ("q", q)) if value}),
        "state_tone": evaluators.STATE_TONE,
    })


@require_POST
@require_system
def answer(request, pk: int):
    system = request.scope.system
    item = get_object_or_404(Item, pk=pk, retired=False)
    if not services.may_answer(request.user, item):
        raise PermissionDenied("Your role does not answer this item.")
    value = request.POST.get("answer", "")
    if value == "clear":
        value = ""
    # 5.4: an answer given from the row itself is recorded without the page being opened again: the row stays where it
    # is, closed or open as the reader left it (static/js/app.js answers with this header and marks the button).
    quiet = request.headers.get("X-Requested-With") == "fetch"
    try:
        services.answer(request, system, item, value, request.POST.get("note") if "note" in request.POST else None,
                        request.POST.get("evidence") if "evidence" in request.POST else None)
    except ValueError as exc:
        if quiet:
            return JsonResponse({"ok": False, "error": str(exc)}, status=400)
        messages.error(request, str(exc))
    else:
        if quiet:
            return JsonResponse({"ok": True, "answer": value, "item": item.pk})
        messages.success(request, f"{item.ref}: {({'yes': 'Yes', 'no': 'No', 'na': 'N/A', '': 'answer cleared'}[value])}.")
    return redirect(_back(request, item))


@require_POST
@require_system
@require_ability("assess")
def assess(request, pk: int):
    system = request.scope.system
    item = get_object_or_404(Item, pk=pk, retired=False)
    if not options.sca_review():
        messages.error(request, f"{item.ref}: the SCA does not review the answers one by one: SCA review is off (Administration, Settings).")
        return redirect(_back(request, item))
    try:
        services.assess(request, system, item, request.POST.get("determination", ""), request.POST.get("assessor_note", ""))
    except ValueError as exc:
        messages.error(request, f"{item.ref}: {exc}")
    return redirect(_back(request, item))


@require_POST
@require_system
def sign(request):
    system = request.scope.system
    kind, role = mapping.page_kind(request.POST.get("list", mapping.ONE)), request.POST.get("role", "")
    if kind not in dict(services.CHECKLISTS) and kind != services.VALIDATION:
        kind = mapping.ONE
    ability = {"issm": "signoff_issm", "sca": "signoff_sca", "validator": "signoff_validator"}.get(role)
    if ability is None or not can(request.user, ability):
        raise PermissionDenied("Your role does not sign this off.")
    services.sync(system, request)
    try:
        services.sign(request, system, kind, role, request.POST.get("note", ""))
    except ValueError as exc:
        messages.error(request, f"Not signed off: {exc}")
    else:
        messages.success(request, f"Signed off as {dict(Signoff.Role.choices)[role]} by {request.user.label}, {timezone.localtime():%-d %b %Y %H:%M}.")
    return redirect(_back(request))


@require_system
def export(request):
    """The checklists of the ATO as a workbook laid out like the one they came from, with what was answered and why."""
    system = request.scope.system
    services.sync(system, request)
    review = options.sca_review()
    sheets = []
    for kind, short, long in LISTS:
        found = services.rows(system, kind, demand=evaluators.ON_DEMAND)       # an export is asked for on purpose: everything is worked out for it
        if not found:
            continue
        # (5.7) the items the checklist lists (options.py), and the SCA's columns only where the SCA reviews each answer
        header = ["#", "Section", "Item", "Reference", "MR", "Yes", "No", "N/A", "Notes", "Where the evidence is", "Answered by", "Answered",
                  "How it is answered", "What the data on file says", "Data as of", "Shared with"] + (["SCA determination", "SCA comment", "Assessed by", "Assessed"] if review else [])
        body = []
        for row in found:
            r = row.response
            body.append([
                ", ".join(one.label for one in (row, *row.twins)), " / ".join(part for part in (row.section, row.subsection) if part),
                "\n".join(f"{one.item.text}" + ("\n" + one.item.detail if one.item.detail else "") for one in (row, *row.twins)),
                "; ".join(dict.fromkeys(one.item.reference for one in (row, *row.twins) if one.item.reference)), "Yes" if any(one.item.mr for one in (row, *row.twins)) else "", "X" if row.answer == "yes" else "", "X" if row.answer == "no" else "", "X" if row.answer == "na" else "",
                row.note, row.evidence, ("The data on file" if r.from_data else r.answered_by) if r else "", r.answered_at if r else "", row.mode_label,
                f"{row.result.headline}: {row.result.summary}" if row.result else "", row.result.as_of if row.result else "",
                ", ".join(a["item"].ref for a in row.aligned),
            ] + ([r.get_determination_display() if r and r.determination else "", r.assessor_note if r else "", r.assessed_by if r else "", r.assessed_at if r else ""]
                 if review else []))
        # a sheet's name takes none of / \ ? * [ ] :
        sheets.append((re.sub(r"[/\\?*\[\]:]", "-", f"{short} ({system.acronym})").replace(" - ", "-")[:31], header, body))
    signed = [[s.get_role_display(), s.kind, s.name or s.by, s.at, s.note, ", ".join(f"{key} {value}" for key, value in s.summary.items())]
              for s in Signoff.objects.filter(system=system)]
    sheets.append(("Sign-offs", ["Role", "Checklist", "By", "When", "Note", "As it stood"], signed))
    audit(request, "export.readiness", system.acronym, items=sum(len(body) for _t, _h, body in sheets[:-1]))
    return xlsx_response(f"{system.acronym}_inspection_readiness_{stamp()}.xlsx", xlsx_bytes(sheets))


@require_role("admin")
def workbook_page(request):
    """Load a revised workbook in place of the checklist in use."""
    form = WorkbookForm(request.POST or None, request.FILES or None)
    preview = None
    if request.method == "POST" and form.is_valid():
        upload = form.cleaned_data["workbook"]
        folder = Path(settings.DATA_DIR) / "tmp"
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=folder, suffix=".xlsx", delete=True) as handle:     # a name of this program's choosing, never the uploader's
            for chunk in upload.chunks():
                handle.write(chunk)
            handle.flush()
            try:
                doc = catalog.build(handle.name)
            except workbook.WorkbookError as exc:
                form.add_error("workbook", str(exc))
                doc = None
        if doc is not None:
            doc["filename"] = Path(upload.name).name[:255]
            known = {(item.kind, item.number): item for item in Item.objects.filter(retired=False)}
            seen, added, reworded = set(), 0, []
            for sheet in doc["checklists"]:
                for entry in sheet["items"]:
                    key = (sheet["kind"], entry["number"])
                    seen.add(key)
                    if key not in known:
                        added += 1
                    elif " ".join(known[key].text.split()) != " ".join(entry["text"].split()):
                        reworded.append({"ref": known[key].ref, "old": known[key].text, "new": entry["text"]})
            preview = {"doc": doc, "added": added, "reworded": reworded, "retired": [item for key, item in known.items() if key not in seen]}
            if request.POST.get("confirm") == "1":
                made = catalog.load(doc, by=request.user.get_username())
                DataVersion.bump()
                audit(request, "readiness.workbook_loaded", made.filename, **{key: made.summary[key] for key in ("added", "changed", "retired")})
                messages.success(request, f"{made.filename} is the checklist in use now: {made.summary['added']} items added, {made.summary['changed']} reworded, "
                                          f"{made.summary['retired']} retired. Every answer stayed with its item.")
                return redirect("readiness")
    return render(request, "readiness/workbook.html", {"form": form, "preview": preview, "catalogs": Catalog.objects.all()[:10],
                                                       "counts": [(label, Item.objects.filter(kind=kind, retired=False).count()) for kind, label in Item.Kind.choices]})


@require_POST
@require_role("admin")
def options_save(request):
    """(5.7) Administration → Settings: the two switches of the inspection checklist (options.py). Neither moves a score."""
    changed = options.save({key: request.POST.get(key) == "on" for key in options.DEFAULTS}, request.user.get_username())
    if changed:
        audit(request, "readiness.options", "inspection checklist", **{key: after for key, (_before, after) in changed.items()})
        messages.success(request, "Inspection checklist: " + "; ".join(f"{options.LABEL[key]} {'on' if after else 'off'}" for key, (_before, after) in changed.items()) + ".")
    else:
        messages.info(request, "Inspection checklist: nothing changed.")
    return redirect(reverse("settings_page") + "#inspection")


# --------------------------------------------------------------------------- #
# System verification
# --------------------------------------------------------------------------- #
VERIFY_ITEMS = [("issm", "25"), ("issm", "29"), ("issm", "37"), ("issm", "44"), ("issm", "55"), ("it", "4"), ("it", "10"), ("it", "11")]


@require_system
def verification(request):
    """Network device information (software and firmware) and the security software on every host (Nessus, Trellix,
    Splunk: installed, at which version), each held against what the Configuration Control Board approved."""
    system = request.scope.system
    views = hosts.views(system)
    devices = [view for view in views if view.is_network]
    computers = [view for view in views if not view.is_network]
    columns = hosts.SECURITY_SOFTWARE
    lines = []
    for view in computers:
        cells = [view.software.get(key) for key, _label in columns]
        servers = [view.software[key] for key, _label in hosts.SERVER_SOFTWARE if key in view.software]
        lines.append({"view": view, "cells": cells, "servers": servers, "read": view.scanned_software or view.endpoint is not None})
    only = request.GET.get("show", "")
    if only == "wrong":
        lines = [line for line in lines if any(cell is not None and cell.ok is False for cell in line["cells"] + line["servers"])]
    elif only == "missing":
        lines = [line for line in lines if line["read"] and any(cell is None for cell in line["cells"])]
    elif only == "unread":
        lines = [line for line in lines if not line["read"]]
    services.sync(system, request)
    by_key = {(row.item.kind, row.item.number): row for row in services.rows(system) if (row.item.kind, row.item.number) in VERIFY_ITEMS}
    totals = {key: {"label": label, "installed": 0, "ok": 0, "wrong": 0, "unheld": 0, "versions": {}} for key, label in columns}
    for view in computers:
        for key, _label in columns:
            item = view.software.get(key)
            if item is None:
                continue
            total = totals[key]
            total["installed"] += 1
            total["ok" if item.ok else "wrong" if item.ok is False else "unheld"] += 1
            if item.version:
                total["versions"][item.version] = total["versions"].get(item.version, 0) + 1
    for total in totals.values():
        total["versions"] = sorted(total["versions"].items(), key=lambda pair: -pair[1])[:4]
    read = sum(1 for view in computers if view.scanned_software or view.endpoint is not None)
    baselines = list(Baseline.objects.all())
    return render(request, "readiness/verification.html", {
        "system": system, "devices": devices, "lines": lines[:600], "columns": columns, "totals": list(totals.values()), "computers": len(computers), "read": read,
        "device_states": {state: sum(1 for view in devices if (view.checks.get("device") and view.checks["device"].state) == state) for state in (hosts.GOOD, hosts.BAD, hosts.UNKNOWN)},
        "baselines": [(label, [b for b in baselines if b.category == key]) for key, label in Baseline.Category.choices], "unset": sum(1 for b in baselines if not b.approved),
        "items": [by_key[key] for key in VERIFY_ITEMS if key in by_key], "can_answer": can(request.user, "answer"), "show": only,
        "epo": hosts.epo_configured(), "learnable": sum(1 for view in devices if view.device is None),
    })


@require_POST
@require_system
@require_ability("answer")
def baseline_save(request, pk: int | None = None):
    baseline = get_object_or_404(Baseline, pk=pk) if pk else None
    if baseline is not None and request.POST.get("quick") == "1":
        # the version alone, from the table itself
        baseline.approved = (request.POST.get("approved") or "").strip()[:300]
        baseline.updated_by, baseline.updated_at = request.user.get_username(), timezone.now()
        baseline.save(update_fields=["approved", "updated_by", "updated_at"])
        DataVersion.bump()
        audit(request, "readiness.baseline", baseline.label, approved=baseline.approved)
        messages.success(request, f"{baseline.label}: approved version{' cleared' if not baseline.approved else ' is ' + baseline.approved}.")
        return redirect(reverse("verification") + "#baselines")
    form = BaselineForm(request.POST, instance=baseline)
    if form.is_valid():
        saved = form.save(by=request.user.get_username())
        DataVersion.bump()
        audit(request, "readiness.baseline", saved.label, approved=saved.approved, new=baseline is None)
        messages.success(request, f"{saved.label} saved.")
    else:
        messages.error(request, "Not saved: " + "; ".join(f"{name}: {' '.join(errors)}" for name, errors in form.errors.items()))
    return redirect(reverse("verification") + "#baselines")


@require_POST
@require_system
@require_ability("answer")
def baseline_delete(request, pk: int):
    baseline = get_object_or_404(Baseline, pk=pk)
    label = baseline.label
    baseline.delete()
    DataVersion.bump()
    audit(request, "readiness.baseline_deleted", label)
    messages.success(request, f"{label} removed from the list.")
    return redirect(reverse("verification") + "#baselines")


@require_system
@require_ability("answer")
def device_edit(request, pk: int | None = None):
    """Describe a network device: paste its `show version`, or type what it runs."""
    system = request.scope.system
    asset = get_object_or_404(Asset, pk=pk, system=system) if pk else None
    device = DeviceInfo.objects.filter(asset=asset).first() if asset is not None else None
    form = DeviceForm(request.POST or None, instance=device, system=system, asset=asset)
    if request.method == "POST" and form.is_valid():
        saved = form.save(by=request.user.get_username())
        DataVersion.bump()
        audit(request, "readiness.device", saved.asset.hostname, software=saved.software_version, firmware=saved.firmware_version, source=saved.source)
        messages.success(request, f"{saved.asset.hostname}: {saved.software} {saved.software_version}".strip() + (f", firmware {saved.firmware_version}" if saved.firmware_version else "") + ".")
        return redirect(reverse("verification") + "#devices")
    return render(request, "readiness/device_form.html", {"form": form, "asset": asset, "device": device, "system": system})


@require_POST
@require_system
@require_ability("answer")
def devices_learn(request):
    """Take what the scans on file say of the network devices nobody has described yet."""
    count = hosts.learn_devices(request.scope.system)
    if count:
        DataVersion.bump()
        messages.success(request, f"{count} network device{'s were' if count != 1 else ' was'} described from the scans on file. A scan names the software, not the firmware: paste “show version” for that.")
    else:
        messages.info(request, "The scans on file name no software version for a device that is not described already.")
    return redirect(reverse("verification") + "#devices")


@require_system
def home(request):
    """The first page of an ATO: is it ready for an inspection, is it secure, and what to do next (readiness/home.py)."""
    from . import home as building

    return render(request, "readiness/home.html", building.build(request, request.scope.system))
