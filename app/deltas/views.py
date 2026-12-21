"""The Deltas page (Systems → Deltas): a team's list uploaded, its columns matched, held against the scans."""
from __future__ import annotations

import hashlib
from datetime import timedelta

from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from core.audit import audit
from core.permissions import has_role, require_role
from core.scope import owned_or_404, require_system
from core.util import csv_response, stamp

from . import compare, reading
from .models import Comparison, Ignored

SHOWN = 100                     # rows of a group shown before "Show all"
DRAFT_DAYS = 2                  # a file whose columns were never matched is let go after this
SESSION_SCAN = "deltas_scan"    # what the new-scan form is filled with (collect/views.py: scope_edit)
# (5.7) the groups' names are a word; what each holds is beside it, shown on hover (ABOUT, {% info %})
GROUPS = {
    reading.HARDWARE: {compare.LIST_ONLY: "Missing", compare.FOUND_ONLY: "Unlisted", compare.DIFFERENT: "Different", "same": "Matching"},
    reading.SOFTWARE: {compare.LIST_ONLY: "Not installed", compare.FOUND_ONLY: "Unlisted", compare.DIFFERENT: "Different", "same": "Matching"},
}
ABOUT = {
    reading.HARDWARE: {compare.LIST_ONLY: "On the team's list, but no scan has read the machine.",
                       compare.FOUND_ONLY: "Read by a scan, but on no row of the team's list.",
                       compare.DIFFERENT: "On both, but a field differs: the list says one thing, the scans another.",
                       "same": "On both, with every field the same."},
    reading.SOFTWARE: {compare.LIST_ONLY: "On the team's list, but installed on no host (or not on the host the list names).",
                       compare.FOUND_ONLY: "Installed on a host, but on no row of the team's list.",
                       compare.DIFFERENT: "On both, but another version than the list's, or on more hosts than the list counts.",
                       "same": "On both, the same version."},
}


def _last_mapping(system, kind: str) -> dict:
    """{field: column name} of the last comparison of this kind: offered first the next time."""
    last = Comparison.objects.filter(system=system, kind=kind, status=Comparison.Status.DONE).first()
    if last is None:
        return {}
    return {name: last.headers[index] for name, index in (last.mapping or {}).items() if isinstance(index, int) and 0 <= index < len(last.headers)}


def _ignored(system, kind: str) -> dict[str, dict[str, Ignored]]:
    out: dict[str, dict[str, Ignored]] = {Ignored.Side.LIST: {}, Ignored.Side.FOUND: {}}
    for entry in Ignored.objects.filter(system=system, kind=kind):
        out[entry.side][entry.key] = entry
    return out


@require_system
def deltas(request):
    """Compare: the upload, and the last comparison made."""
    system = request.scope.system
    last = Comparison.objects.filter(system=system, status=Comparison.Status.DONE).first()
    draft = Comparison.objects.filter(system=system, status=Comparison.Status.DRAFT, created_by=request.user.get_username()).first()
    return render(request, "deltas/compare.html", {
        "system": system, "last": last, "draft": draft, "summary": _summary(last) if last else None,
        "may": has_role(request.user, "analyst"), "kinds": Comparison.Kind.choices,
    })


@require_POST
@require_system
@require_role("analyst")
def upload(request):
    system = request.scope.system
    sent = request.FILES.get("file")
    if sent is None:
        messages.error(request, "Choose the file of the team's list first.")
        return redirect("deltas")
    if sent.size and sent.size > reading.MAX_BYTES:
        messages.error(request, f"The file is larger than {reading.MAX_BYTES // (1024 * 1024)} MB: split it, or keep the columns that matter.")
        return redirect("deltas")
    data = sent.read(reading.MAX_BYTES + 1)
    try:
        sheet = reading.read(data, sent.name)
    except reading.ListError as exc:
        messages.error(request, f"{sent.name}: {exc}")
        return redirect("deltas")
    kind = request.POST.get("kind", "")
    if kind not in dict(Comparison.Kind.choices):
        kind = reading.guess_kind(sheet.headers)
    Comparison.objects.filter(system=system, status=Comparison.Status.DRAFT, created_at__lt=timezone.now() - timedelta(days=DRAFT_DAYS)).delete()
    Comparison.objects.filter(system=system, status=Comparison.Status.DRAFT, created_by=request.user.get_username()).delete()
    made = Comparison.objects.create(system=system, kind=kind, filename=sent.name[:255], sha256=hashlib.sha256(data).hexdigest(), sheet=sheet.sheet[:120],
                                     header_row=sheet.header_row, headers=sheet.headers, rows=sheet.rows, notes=sheet.notes,
                                     created_by=request.user.get_username())
    audit(request, "deltas.uploaded", f"{system.acronym}: {made.filename}", kind=kind, rows=len(sheet.rows), columns=len(sheet.headers))
    return redirect("deltas_map", pk=made.pk)


def _field_rows(item: Comparison, kind: str, chosen: dict) -> list[dict]:
    rows = []
    for name, label, _names in reading.FIELDS[kind]:
        pick = chosen.get(name) or {}
        column = pick.get("column")
        rows.append({"name": name, "label": label, "column": column, "why": pick.get("why", ""),
                     "samples": reading.samples(item.rows, column) if column is not None else []})
    return rows


@require_system
@require_role("analyst")
def match(request, pk: int):
    """Match the columns: each field with the column the page guessed for it (or the one used before), N/A allowed."""
    system = request.scope.system
    item = owned_or_404(request, Comparison.objects.all(), pk=pk)
    kind = request.GET.get("kind") or request.POST.get("kind") or item.kind
    if kind not in dict(Comparison.Kind.choices):
        kind = item.kind
    if request.method == "POST":
        mapping, taken = {}, {}
        for name, label, _names in reading.FIELDS[kind]:
            raw = request.POST.get(f"map_{name}", "")
            if raw.isdigit() and int(raw) < len(item.headers):
                index = int(raw)
                if index in taken:
                    messages.error(request, f"“{item.headers[index]}” is matched to both {taken[index]} and {label}: one column holds one field.")
                    return redirect(f"{reverse('deltas_map', args=[item.pk])}?kind={kind}")
                taken[index] = label
                mapping[name] = index
        key_fields = ("title",) if kind == reading.SOFTWARE else ("hostname", "serial", "mac", "ip")
        if not any(name in mapping for name in key_fields):
            messages.error(request, "Match the column of the software title first." if kind == reading.SOFTWARE else
                           "Match at least one of the columns that say which machine a row is: host name, serial number, MAC address or IP address.")
            return redirect(f"{reverse('deltas_map', args=[item.pk])}?kind={kind}")
        extras = sorted(int(raw) for raw in request.POST.getlist("extra") if raw.isdigit() and int(raw) < len(item.headers) and int(raw) not in taken)
        result = compare.compare(kind, system, item.headers, item.rows, mapping, extras)
        item.kind, item.mapping, item.extras, item.result = kind, mapping, extras, result
        item.counts = {"list_only": len(result["list_only"]), "found_only": len(result["found_only"]), "different": len(result["different"]),
                       "same": result["same"], "rows": len(item.rows)}
        item.status, item.compared_at = Comparison.Status.DONE, timezone.now()
        item.save()
        audit(request, "deltas.compared", f"{system.acronym}: {item.filename}", kind=kind, **item.counts,
              mapping={name: item.headers[index] for name, index in mapping.items()})
        return redirect("deltas_result", pk=item.pk)
    if item.mapping and kind == item.kind:
        chosen = {name: {"column": item.mapping.get(name), "why": "as matched before" if item.mapping.get(name) is not None else ""}
                  for name, _l, _n in reading.FIELDS[kind]}
        extras = set(item.extras or [])
    else:
        chosen = reading.guess(kind, item.headers, item.rows, reading.known_of(system), _last_mapping(system, kind))
        extras = set()
    used = {pick["column"] for pick in chosen.values() if pick.get("column") is not None}
    left = [{"index": i, "name": header, "samples": reading.samples(item.rows, i), "on": i in extras} for i, header in enumerate(item.headers) if i not in used]
    return render(request, "deltas/map.html", {
        "system": system, "item": item, "kind": kind, "kind_label": dict(Comparison.Kind.choices)[kind], "fields": _field_rows(item, kind, chosen),
        "headers": list(enumerate(item.headers)), "left": left, "guessed": sum(1 for pick in chosen.values() if pick.get("column") is not None),
        "kinds": Comparison.Kind.choices,
    })


def _summary(item: Comparison) -> dict:
    """The counts of a comparison as they stand now, with what was ignored taken out."""
    ignored = _ignored(item.system, item.kind)
    result = item.result or {}
    list_only = [r for r in result.get("list_only", []) if r["key"] not in ignored[Ignored.Side.LIST]]
    found_only = [r for r in result.get("found_only", []) if r["key"] not in ignored[Ignored.Side.FOUND]]
    return {"list_only": len(list_only), "found_only": len(found_only), "different": len(result.get("different", [])), "same": result.get("same", 0),
            "ignored": (len(result.get("list_only", [])) - len(list_only)) + (len(result.get("found_only", [])) - len(found_only)),
            "rows": len(item.rows), "labels": GROUPS[item.kind], "about": ABOUT[item.kind]}


@require_system
def result(request, pk: int):
    system = request.scope.system
    item = owned_or_404(request, Comparison.objects.all(), pk=pk)
    if not item.done:
        if has_role(request.user, "analyst"):
            return redirect("deltas_map", pk=item.pk)
        raise Http404("This file's columns have not been matched yet.")
    ignored = _ignored(system, item.kind)
    data = item.result or {}
    everything = request.GET.get("all") == "1"
    groups = []
    for key, side in ((compare.LIST_ONLY, Ignored.Side.LIST), (compare.DIFFERENT, None), (compare.FOUND_ONLY, Ignored.Side.FOUND)):
        rows = data.get(key, [])
        hidden = [row for row in rows if side and row["key"] in ignored[side]] if side else []
        rows = [row for row in rows if not side or row["key"] not in ignored[side]]
        groups.append({"key": key, "side": side or "", "label": GROUPS[item.kind][key], "about": ABOUT[item.kind][key], "rows": rows if everything else rows[:SHOWN], "total": len(rows),
                       "more": max(0, len(rows) - SHOWN) if not everything else 0, "hidden": hidden})
    return render(request, "deltas/result.html", {
        "system": system, "item": item, "groups": groups, "summary": _summary(item), "data": data, "may": has_role(request.user, "analyst"),
        "mapped": [(reading.LABELS[item.kind].get(name, name), item.headers[index]) for name, index in item.mapping.items() if 0 <= index < len(item.headers)],
        "na": [label for name, label in reading.LABELS[item.kind].items() if name not in item.mapping],
        "extras": [item.headers[i] for i in item.extras if 0 <= i < len(item.headers)], "hardware": item.kind == reading.HARDWARE,
    })


@require_POST
@require_system
@require_role("analyst")
def action(request, pk: int):
    """What to do with the rows of a group: scan them, ignore them, or show them again."""
    system = request.scope.system
    item = owned_or_404(request, Comparison.objects.all(), pk=pk)
    what, side = request.POST.get("action", ""), request.POST.get("side", "")
    keys = [key[:255] for key in request.POST.getlist("key") if key]
    back = reverse("deltas_result", args=[item.pk])
    group = compare.LIST_ONLY if side == Ignored.Side.LIST else compare.FOUND_ONLY
    rows = {row["key"]: row for row in (item.result or {}).get(group, [])}
    if what == "unignore":
        wanted = Ignored.objects.filter(system=system, kind=item.kind, key__in=keys or ["\0"])
        if side in (Ignored.Side.LIST, Ignored.Side.FOUND):
            wanted = wanted.filter(side=side)
        gone, _ = wanted.delete()
        audit(request, "deltas.unignored", f"{system.acronym}: {item.filename}", rows=gone)
        messages.success(request, f"{gone} row{'s' if gone != 1 else ''} shown again.")
        return redirect(back)
    if side not in (Ignored.Side.LIST, Ignored.Side.FOUND) or not keys:
        messages.error(request, "Tick the rows first.")
        return redirect(back)
    chosen = [rows[key] for key in keys if key in rows]
    if what == "ignore":
        for row in chosen:
            Ignored.objects.get_or_create(system=system, kind=item.kind, side=side, key=row["key"],
                                          defaults={"label": row.get("label", "")[:255], "created_by": request.user.get_username()})
        audit(request, "deltas.ignored", f"{system.acronym}: {item.filename}", side=side, rows=len(chosen))
        messages.success(request, f"{len(chosen)} row{'s' if len(chosen) != 1 else ''} ignored: not shown again in this program's {item.get_kind_display().lower()} deltas. "
                                  "Show ignored lists them.")
        return redirect(back)
    if what == "scan" and item.kind == reading.HARDWARE:
        targets = []
        for row in chosen:
            where = row.get("target") or ""
            if where and where not in targets:
                targets.append(where)
        if not targets:
            messages.error(request, "None of these rows gives an address or a host name to scan.")
            return redirect(back)
        request.session[SESSION_SCAN] = {"system": system.pk, "hosts": targets[:500], "name": f"Deltas: {item.filename}"[:100]}
        messages.info(request, f"The {len(targets)} machine{'s' if len(targets) != 1 else ''} of the list that no scan has seen {'are' if len(targets) != 1 else 'is'} "
                               "the targets of this scan. Add a credential and launch it.")
        return redirect(reverse("collect_scope_new") + "?from=deltas")
    messages.error(request, "That cannot be done with these rows.")
    return redirect(back)


def scan_prefill(request, system, free_name) -> dict | None:
    """What the new-scan form starts with when it was asked for from the Deltas page (collect/views.py: scope_edit)."""
    from collect.models import Scope

    asked = request.session.pop(SESSION_SCAN, None)
    if not asked or asked.get("system") != system.pk or not asked.get("hosts"):
        return None
    return {"name": free_name(system, asked.get("name") or "Deltas"), "targets": Scope.Targets.HOSTS, "hosts": "\n".join(asked["hosts"])}


@require_system
def export(request, pk: int):
    """Every delta of a comparison as CSV; or (?found=1) the machines or titles the list lacks, under the list's own column names."""
    system = request.scope.system
    item = owned_or_404(request, Comparison.objects.all(), pk=pk)
    if not item.done:
        raise Http404("Not compared yet.")
    data = item.result or {}
    ignored = _ignored(system, item.kind)
    audit(request, "export.deltas", f"{system.acronym}: {item.filename}", found=request.GET.get("found") == "1")
    if request.GET.get("found") == "1":
        rows = [row for row in data.get(compare.FOUND_ONLY, []) if row["key"] not in ignored[Ignored.Side.FOUND]]
        names = list(reading.LABELS[item.kind])
        header = [item.headers[item.mapping[name]] if name in item.mapping else reading.LABELS[item.kind][name] for name in names]
        if item.kind == reading.HARDWARE:
            lines = ([row["label"] if name == "hostname" else row["values"].get(name, "") for name in names] for row in rows)
        else:
            def cells(row):
                values = {"title": row["label"], "version": "; ".join(row.get("versions", [])), "vendor": row.get("vendor", ""),
                          "hostname": "; ".join(row.get("hosts", [])), "count": row.get("host_count", "")}
                return [values.get(name, "") for name in names]
            lines = (cells(row) for row in rows)
        return csv_response(f"{system.acronym}-not-on-the-list-{stamp()}.csv", header, lines)
    labels = GROUPS[item.kind]

    def lines():
        for row in data.get(compare.LIST_ONLY, []):
            if row["key"] not in ignored[Ignored.Side.LIST]:
                yield [labels[compare.LIST_ONLY], row.get("row", ""), row["label"], "", "", "", "", row.get("note", "")]
        for row in data.get(compare.DIFFERENT, []):
            for change in row.get("changes", []):
                yield [labels[compare.DIFFERENT], row.get("row", ""), row["label"], row.get("machine") or row.get("installed", ""), row.get("matched_by", ""),
                       change.get("label", ""), change.get("listed", ""), change.get("found", "")]
        for row in data.get(compare.FOUND_ONLY, []):
            if row["key"] not in ignored[Ignored.Side.FOUND]:
                detail = ", ".join(row.get("sources", [])) if item.kind == reading.HARDWARE else f"{row.get('host_count', 0)} hosts"
                yield [labels[compare.FOUND_ONLY], "", row["label"], row["label"], "", "", "", detail]

    return csv_response(f"{system.acronym}-deltas-{item.kind}-{stamp()}.csv",
                        ["Delta", "Row of the list", "On the list", "Found", "Matched by", "Field", "The list says", "The scans say / note"], lines())


@require_system
def history(request):
    system = request.scope.system
    items = list(Comparison.objects.filter(system=system, status=Comparison.Status.DONE)[:200])
    return render(request, "deltas/history.html", {"system": system, "items": items, "may": has_role(request.user, "analyst")})


@require_POST
@require_system
@require_role("analyst")
def delete(request, pk: int):
    system = request.scope.system
    item = owned_or_404(request, Comparison.objects.all(), pk=pk)
    audit(request, "deltas.deleted", f"{system.acronym}: {item.filename}")
    item.delete()
    messages.success(request, f"The comparison of {item.filename} was removed. What was ignored stays ignored.")
    return redirect("deltas_history")

