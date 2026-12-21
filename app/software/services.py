"""Storing a software baseline report for an ATO, and the figures the pages draw from it."""
from __future__ import annotations

from collections import Counter

from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone

from .models import SoftwareChange, SoftwareFlag, SoftwareReport, SoftwareTitle, SoftwareWhitelist
from .parsers import ParsedReport

# What an upload that lacks a column keeps from the title already on file (the eMASS-layout CSV has no
# host counts; the host-detail CSV has no approval status).
CARRIED = ("host_count", "host_share", "version_drift", "os_versions", "license", "in_service", "approval_status",
           "end_of_life", "purpose", "hostnames")


def _key(name: str, vendor: str) -> tuple[str, str]:
    return name.strip().lower(), vendor.strip().lower()


def _target(parsed: ParsedReport, system) -> tuple[SoftwareReport | None, str, str]:
    """The report on file this upload belongs to, and the (program, platform) to store it under."""
    reports = list(SoftwareReport.objects.filter(system=system))
    program, platform = parsed.program, parsed.platform
    if not program:
        # A CSV file does not say which program it was built for: it belongs with the report of its platform.
        same = [r for r in reports if r.platform == platform or platform == "unknown"]
        if len(same) == 1:
            return same[0], same[0].program, same[0].platform
        if len(reports) == 1 and platform == "unknown":
            return reports[0], reports[0].program, reports[0].platform
    found = next((r for r in reports if r.program == program and r.platform == platform), None)
    return found, program, platform


@transaction.atomic
def import_report(parsed: ParsedReport, *, system, filename: str = "", sha256: str = "", now=None) -> dict:
    """Make the ATO's software baseline reflect an uploaded report.

    A workbook carries everything and replaces the report of the same program and platform. A CSV
    file carries one table and replaces just that table of the report it belongs to.
    """
    now = now or timezone.now()
    report, program, platform = _target(parsed, system)
    if report is not None and sha256 and report.file_sha256 == sha256:
        return {"type": "software", "skipped": "this report has already been imported"}
    created = report is None
    if created:
        report = SoftwareReport.objects.create(system=system, program=program[:120], platform=platform, imported_at=now)
    report.source_filename = (filename or "")[:255]
    report.file_sha256 = sha256
    report.imported_at = now
    if parsed.title:
        report.title = parsed.title
    if parsed.generated_at:
        report.generated_at = parsed.generated_at
    if parsed.hosts is not None:
        report.hosts = parsed.hosts
    if parsed.summary:
        report.summary = parsed.summary

    stats = {"titles": report.titles.count(), "added": 0, "removed": 0}
    if "titles" in parsed.sections:
        existing = {_key(t.name, t.vendor): t for t in report.titles.all()}
        rows = []
        for item in parsed.titles:
            values = dict(item)
            old = existing.get(_key(item["name"], item["vendor"]))
            if old is not None:
                for name in CARRIED:
                    if values.get(name) in (None, "", False):
                        values[name] = getattr(old, name)
                values["on_all_hosts"] = old.on_all_hosts
            rows.append(SoftwareTitle(system=system, report=report, **values))
        incoming = {_key(i["name"], i["vendor"]) for i in parsed.titles}
        stats["added"] = len(incoming - set(existing)) if existing else 0
        stats["removed"] = len(set(existing) - incoming)
        report.titles.all().delete()
        SoftwareTitle.objects.bulk_create(rows, batch_size=1000)
        stats["titles"] = len(rows)
        if report.hosts is None:
            counts = [r.host_count for r in rows if r.host_count]
            report.hosts = max(counts) if counts else None
    if "common" in parsed.sections:
        common = {_key(n, v) for n, v in parsed.common}
        for title in report.titles.all():
            flag = _key(title.name, title.vendor) in common
            if title.on_all_hosts != flag:
                SoftwareTitle.objects.filter(pk=title.pk).update(on_all_hosts=flag)
    for kind in (SoftwareFlag.Kind.UNAPPROVED, SoftwareFlag.Kind.UNSIGNED):
        if kind in parsed.sections:
            report.flags.filter(kind=kind).delete()
            SoftwareFlag.objects.bulk_create(
                [SoftwareFlag(system=system, report=report, **f) for f in parsed.flags if f["kind"] == kind], batch_size=1000
            )
    if "changes" in parsed.sections:
        report.changes.all().delete()
        SoftwareChange.objects.bulk_create([SoftwareChange(system=system, report=report, **c) for c in parsed.changes], batch_size=1000)
    report.save()

    flags = Counter(report.flags.values_list("kind", flat=True))
    return {
        "type": "software",
        "report": str(report) or "Software baseline",
        "platform": report.get_platform_display(),
        "new_report": created,
        "tables": parsed.sections,
        "titles": stats["titles"],
        "titles_added": stats["added"],
        "titles_removed": stats["removed"],
        "hosts": report.hosts,
        "unapproved": flags.get("unapproved", 0),
        "unsigned": flags.get("unsigned", 0),
        "changes": report.changes.count(),
        "warnings": parsed.warnings,
    }


def whitelist_keys(system) -> set[str]:
    """The titles an ATO has whitelisted, as the keys titles and flagged packages are matched by."""
    return set(SoftwareWhitelist.objects.filter(system=system).values_list("name_key", flat=True))


def set_whitelist(system, wanted: dict[str, tuple[str, str]], shown: set[str], username: str = "") -> dict:
    """Make the whitelist match the boxes of a submitted table.

    `shown` holds the keys of every title the page listed, `wanted` the selected ones with their name and vendor.
    Titles that were not on the page keep their entry, so a filtered or paged table never drops one by accident.
    The whitelist names the title, not a report: it applies to every baseline report uploaded afterwards.
    """
    now = timezone.now()
    existing = {entry.name_key: entry for entry in SoftwareWhitelist.objects.filter(system=system)}
    added = removed = 0
    for key in sorted(set(wanted) & shown):
        if key and key not in existing:
            name, vendor = wanted[key]
            SoftwareWhitelist.objects.create(system=system, name=name[:200], name_key=key, vendor=vendor[:200],
                                             created_by=username[:150], created_at=now)
            added += 1
    for key in sorted((shown - set(wanted)) & set(existing)):
        existing[key].delete()
        removed += 1
    return {"added": added, "removed": removed}


def software_facts(system) -> dict:
    """Counts for the dashboard, the posture snapshot and the Software page.

    A package whose title is whitelisted is not counted as unapproved or unsigned: the ATO has reviewed it.
    """
    titles = SoftwareTitle.objects.filter(system=system)
    today = timezone.localdate()
    agg = titles.aggregate(
        titles=Count("id"),
        os=Count("id", filter=Q(software_type__iexact="Operating System")),
        drift=Count("id", filter=Q(version_drift=True)),
        unknown_vendor=Count("id", filter=Q(vendor="") | Q(vendor__iexact="Unknown")),
        eol=Count("id", filter=Q(end_of_life__lt=today)),
        on_all=Count("id", filter=Q(on_all_hosts=True)),
        vendors=Count("vendor", distinct=True),
    )
    listed = whitelist_keys(system)
    flags: Counter = Counter()
    excused: Counter = Counter()
    for kind, name in SoftwareFlag.objects.filter(system=system).values_list("kind", "name"):
        (excused if SoftwareWhitelist.key(name) in listed else flags)[kind] += 1
    reports = list(SoftwareReport.objects.filter(system=system))
    hosts = sum(r.hosts or 0 for r in reports) if reports else 0
    newest = max((r.report_date for r in reports), default=None)
    return {
        "reports": len(reports),
        "hosts": hosts,
        "newest": newest,
        "age_days": (timezone.now() - newest).days if newest else None,
        **agg,
        "unapproved": flags.get("unapproved", 0),
        "unsigned": flags.get("unsigned", 0),
        "changes": SoftwareChange.objects.filter(system=system).count(),
        "whitelisted": len(listed),
        "whitelisted_on_file": sum(1 for name in titles.values_list("name", flat=True) if SoftwareWhitelist.key(name) in listed),
        "flags_excused": excused.get("unapproved", 0) + excused.get("unsigned", 0),
    }
