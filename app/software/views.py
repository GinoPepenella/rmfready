from __future__ import annotations

from collections import Counter

from django.contrib import messages
from django.db.models import Count, Q
from django.db.models.functions import Lower
from django.shortcuts import redirect, render

from core import charts, undo
from core.audit import audit
from core.scope import require_system
from core.util import csv_response, paginate, stamp
from ingest.views import after_job, submit_files

from .models import SoftwareChange, SoftwareFlag, SoftwareReport, SoftwareTitle, SoftwareWhitelist
from .services import set_whitelist, software_facts, whitelist_keys


class _Unchanged(Exception):
    """Raised inside undo.record to drop the history entry of a form that changed nothing."""


def _save_whitelist(request, system):
    """The tick boxes of the software tables: which titles this ATO has whitelisted."""
    back = request.POST.get("next", "")
    target = back if back.startswith("/software/") else "/software/"
    shown = {SoftwareWhitelist.key(v) for v in request.POST.getlist("shown")} - {""}
    vendors = {SoftwareWhitelist.key(name): vendor for name, vendor in SoftwareTitle.objects.filter(system=system).values_list("name", "vendor")}
    wanted = {}
    for name in request.POST.getlist("listed"):
        key = SoftwareWhitelist.key(name)
        if key:
            wanted[key] = (" ".join(name.split()), vendors.get(key, ""))
    try:
        with undo.record(request, "software.whitelist", f"Changed the software whitelist of {system.acronym}", system=system,
                         groups=["software_whitelist"]) as action:
            result = set_whitelist(system, wanted, shown, request.user.get_username())
            if not result["added"] and not result["removed"]:
                raise _Unchanged()
            action.label = (f"Software whitelist of {system.acronym}: " + ", ".join(part for part in (
                f"{result['added']} title{'s' if result['added'] != 1 else ''} added" if result["added"] else "",
                f"{result['removed']} removed" if result["removed"] else "") if part))[:300]
            action.save(update_fields=["label"])
    except _Unchanged:
        messages.info(request, "Nothing changed: the boxes are as they were.")
        return redirect(target)
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(target)
    audit(request, "software.whitelist", system.acronym, added=result["added"], removed=result["removed"])
    messages.success(request, f"Software whitelist saved: {result['added']} added, {result['removed']} removed. A whitelisted title stays "
                              "whitelisted when a newer baseline report is uploaded. It can be undone from the history.")
    return redirect(target)

TABS = [("titles", "Titles"), ("flags", "Flagged"), ("changes", "Changes")]


@require_system
def software(request):
    system = request.scope.system
    if request.method == "POST":
        if getattr(request.user, "role", "") not in ("analyst", "admin"):
            messages.error(request, "Changing the software baseline needs the analyst role.")
            return redirect("software")
        if request.POST.get("action") == "whitelist":
            return _save_whitelist(request, system)
        job = submit_files(request, system, request.FILES.getlist("files"), "software baseline")
        return redirect("software") if job is None else after_job(request, job, "software")

    facts = software_facts(system)
    reports = list(SoftwareReport.objects.filter(system=system).annotate(n_titles=Count("titles", distinct=True)))
    tab = request.GET.get("tab", "titles")
    if tab not in dict(TABS):
        tab = "titles"
    query = request.GET.get("q", "").strip()
    report = request.GET.get("report", "")

    titles = SoftwareTitle.objects.filter(system=system).select_related("report")
    flags = SoftwareFlag.objects.filter(system=system).select_related("report")
    changes = SoftwareChange.objects.filter(system=system).select_related("report")
    if report.isdigit():
        titles, flags, changes = titles.filter(report_id=int(report)), flags.filter(report_id=int(report)), changes.filter(report_id=int(report))

    show = request.GET.get("show", "")
    sort = request.GET.get("sort", "")
    listed = whitelist_keys(system)
    if tab == "titles":
        rows = titles
        if query:
            rows = rows.filter(Q(name__icontains=query) | Q(vendor__icontains=query) | Q(versions__icontains=query) | Q(purpose__icontains=query))
        if show == "drift":
            rows = rows.filter(version_drift=True)
        elif show == "os":
            rows = rows.filter(software_type__iexact="Operating System")
        elif show == "unknown":
            rows = rows.filter(Q(vendor="") | Q(vendor__iexact="Unknown"))
        elif show == "single":
            rows = rows.filter(host_count=1)
        elif show == "common":
            rows = rows.filter(on_all_hosts=True)
        elif show in ("listed", "unlisted"):
            # the whitelist is matched by the title's name, tidied the way SoftwareWhitelist.key does
            ids = [pk for pk, name in rows.values_list("pk", "name") if (SoftwareWhitelist.key(name) in listed) == (show == "listed")]
            rows = rows.filter(pk__in=ids)
        rows = {"hosts": rows.order_by("-host_count", Lower("name")), "vendor": rows.order_by(Lower("vendor"), Lower("name"))}.get(
            sort, rows.order_by(Lower("name"), "vendor"))
    elif tab == "flags":
        rows = flags
        if query:
            rows = rows.filter(Q(name__icontains=query) | Q(host__icontains=query) | Q(vendor__icontains=query))
        if show in ("unapproved", "unsigned"):
            rows = rows.filter(kind=show)
        elif show in ("listed", "unlisted"):
            ids = [pk for pk, name in rows.values_list("pk", "name") if (SoftwareWhitelist.key(name) in listed) == (show == "listed")]
            rows = rows.filter(pk__in=ids)
    else:
        rows = changes
        if query:
            rows = rows.filter(Q(name__icontains=query) | Q(hosts__icontains=query) | Q(vendor__icontains=query))
        if show in dict(SoftwareChange.Change.choices):
            rows = rows.filter(change=show)

    if request.GET.get("format") == "csv":
        audit(request, "export.software", f"{system.acronym} {tab}")
        if tab == "titles":
            return csv_response(
                f"{system.acronym}-software-baseline-{stamp()}.csv",
                ["Software Vendor", "Software Name", "Version", "Software Type", "Host Count", "Version Drift", "OS Version(s)",
                 "License or Contract", "In Service Date", "Approval Status", "Purpose", "Whitelisted", "Report"],
                ([t.vendor, t.name, t.versions, t.software_type, t.host_count, "Yes" if t.version_drift else "", t.os_versions, t.license,
                  t.in_service, t.approval_status, t.purpose, "Yes" if SoftwareWhitelist.key(t.name) in listed else "", str(t.report)]
                 for t in rows.iterator(chunk_size=2000)),
            )
        if tab == "flags":
            return csv_response(
                f"{system.acronym}-software-flagged-{stamp()}.csv",
                ["Flag", "Host", "IP", "Package", "Version", "Arch", "Vendor", "Signature", "Detail", "Whitelisted"],
                ([f.get_kind_display(), f.host, f.ip, f.name, f.version, f.arch, f.vendor, f.signature, f.detail,
                  "Yes" if SoftwareWhitelist.key(f.name) in listed else ""] for f in rows.iterator(chunk_size=2000)),
            )
        return csv_response(
            f"{system.acronym}-software-changes-{stamp()}.csv",
            ["Change", "Hosts", "Software", "Version", "Previous version", "Vendor", "Operating system"],
            ([c.get_change_display(), c.hosts, c.name, c.version, c.previous_version, c.vendor, c.os_name] for c in rows.iterator(chunk_size=2000)),
        )

    spec = {}
    if facts["titles"]:
        vendors = list(titles.values_list("vendor").annotate(n=Count("id")).order_by("-n")[:10])
        spec["vendors"] = charts.bar([v or "Unknown" for v, _ in vendors], [{"name": "Titles", "values": [n for _, n in vendors]}],
                                     horizontal=True, label_width=210)
        os_rows = Counter()
        for r in reports:
            for name, hosts in (r.summary.get("os") or {}).items():
                os_rows[name] += hosts or 0
        if not os_rows:
            for name, hosts in titles.filter(software_type__iexact="Operating System").values_list("name", "host_count"):
                os_rows[name] += hosts or 0
        if os_rows:
            ranked = os_rows.most_common(10)
            spec["os"] = charts.bar([n for n, _ in ranked], [{"name": "Hosts", "values": [h for _, h in ranked]}], horizontal=True, label_width=210)
        kinds = Counter(changes.values_list("change", flat=True))
        if kinds:
            labels = {"added": "Added", "updated": "Updated", "removed": "Removed", "new_host": "New host", "host_missing": "Host missing"}
            order = [c for c, _ in SoftwareChange.Change.choices if kinds.get(c)]
            spec["changes"] = charts.bar([labels.get(c, c) for c in order], [{"name": "Changes", "values": [kinds[c] for c in order]}])
    page = paginate(request, rows, 100)
    if tab == "titles":
        # a title that the same reports flag as unapproved or unsigned says so in the baseline table too
        flagged: dict[str, set] = {}
        for name, kind in flags.values_list("name", "kind").distinct():
            flagged.setdefault(name.lower(), set()).add(kind)
        for title in page:
            title.flag_kinds = sorted(flagged.get(title.name.lower(), ()))
    if tab in ("titles", "flags"):
        seen: set[str] = set()
        for row in page:
            row.wl_key = SoftwareWhitelist.key(row.name)
            row.whitelisted = row.wl_key in listed
            # one box per title on the page: the same package on several hosts shares it
            row.wl_first = row.wl_key not in seen
            seen.add(row.wl_key)
    on_file = {SoftwareWhitelist.key(name) for name in titles.values_list("name", flat=True)} | {SoftwareWhitelist.key(name) for name in flags.values_list("name", flat=True)}
    return render(request, "software/software.html", {
        "system": system, "facts": facts, "reports": reports, "tab": tab, "tabs": TABS, "page": page,
        "q": query, "show": show, "sort": sort, "report": report, "spec": spec,
        "flag_counts": Counter(flags.values_list("kind", flat=True)),
        "types": list(titles.values_list("software_type").annotate(n=Count("id")).order_by("-n")[:6]),
        # whitelisted titles the reports on file do not list at present: still in force for the next report, and removable
        "waiting": [entry for entry in SoftwareWhitelist.objects.filter(system=system) if entry.name_key not in on_file][:60],
    })
