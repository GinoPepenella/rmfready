"""Advanced search (5.7): the kinds of thing that can be found, one class each.

A kind turns a `Query` into filters on what the application holds, and answers with a `Found`:

    count       how many, counted by the database
    rows(a, b)  the rows from a to b, each {title, url, sub, badge, cells, program}
    summary     the figures for "is it in my environment" at the top of the page (the kinds where that is a question)
    note        one line said under the kind's name (what was left out, what is only in the library)
    csv()       (header, rows): everything found, for a download

To add a kind: write a class like the ones below (`key`, `label`, `icon`, `columns`, the field words it understands
in `fields`, and `find(ctx) -> Found`), and add it to `KINDS` where it should stand on the page, or call `register`
from the application that holds its data. Nothing else has to change: the page, its tabs, `kind:` and the CSV read
`KINDS`. A summary with `program_ids` counts in "found in N programs"; one with `said` adds that line to the answer.
docs/SEARCH.md has the whole of it.

Every kind keeps to the programs the search was handed (`ctx.ids`: the active ATOs the signed-in person's pages
show, narrowed by the program filter), counts in the database, asks for a page of rows at a time, and takes the names
it shows for a page of rows in one more query, never one per row. Nothing here writes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from functools import cached_property
from typing import Callable, Iterable
from urllib.parse import urlencode

from django.db.models import Count, Exists, Max, Min, OuterRef, Q
from django.db.models.functions import Lower
from django.urls import reverse
from django.utils import formats, timezone

from core.templatetags.viz import CAT_LABELS, SEVERITY_NAME, SEVERITY_TONE

from . import query as ql

NAMES_SHOWN = 3             # host names said in a row before "and N more"
NAMES_READ = 2000           # ... and how many are read for one page of rows
SUMMARY_TITLES = 600        # software titles read for the figures at the top
HOSTS_READ = 300            # hosts whose package lists are read for "which host has which version"
HOST_ROWS = 500             # (5.7) rows of the hosts table on the Software tab (all of them in its CSV)
HOST_ROWS_OVERVIEW = 15     # ... and under the answer of a search of everything


@dataclass
class Ctx:
    """What one search is asked: by whom, in which programs, for what."""

    request: object
    query: ql.Query
    systems: list                       # the programs searched
    current: object | None              # the program the person's pages are about
    severity: str = ""                  # a key of query.SEVERITY_CHOICES
    state: str = ""                     # a value of query.STATES
    now: object = None
    summarize: bool = True              # work out the figures at the top (the overview of every kind asks for them)

    @cached_property
    def ids(self) -> list[int]:
        return [system.pk for system in self.systems]

    @cached_property
    def by_id(self) -> dict:
        return {system.pk: system for system in self.systems}

    def acronym(self, system_id) -> str:
        system = self.by_id.get(system_id)
        return system.acronym if system is not None else ""

    def go(self, system_id, url: str) -> str:
        """The address of a page about one program: as it is where that program is the one selected, and by way of the
        step that selects it first where it is another (views.go)."""
        if system_id is None or self.current is None or system_id == self.current.pk:
            return url
        return reverse("advanced_search_go") + "?" + urlencode({"p": system_id, "to": url})

    @cached_property
    def sla_days(self) -> dict:
        from posture.config import get_config

        return get_config()["vuln"]["sla_days"]

    @property
    def vuln_severities(self) -> tuple:
        return ql.SEVERITIES[self.severity][0] if self.severity else ()

    @property
    def cat(self) -> int:
        return ql.SEVERITIES[self.severity][1] if self.severity else 0


@dataclass
class Found:
    count: int = 0
    rows: Callable[[int, int], list] = lambda start, stop: []
    summary: dict | None = None
    note: str = ""
    csv: Callable[[], tuple[list, Iterable]] | None = None
    extra: dict = field(default_factory=dict)


def _words(words: list[str], *names: str) -> Q:
    """Every word, each in at least one of the named columns."""
    cond = Q()
    for word in words:
        one = Q()
        for name in names:
            one |= Q(**{f"{name}__icontains": word})
        cond &= one
    return cond


def _address_q(found: dict, column: str) -> Q:
    if "exact" in found:
        return Q(**{f"{column}__in": found["exact"]})
    cond = Q()
    for start in found["starts"]:
        cond |= Q(**{f"{column}__startswith": start})
    return cond


def _host_q(value: str, prefix: str = "") -> Q:
    """A machine by its name or by its address (`host:`)."""
    found = ql.address(value)
    cond = Q(**{f"{prefix}hostname__icontains": value}) | Q(**{f"{prefix}fqdn__icontains": value})
    return cond | _address_q(found, f"{prefix}ip_address") if found else cond


def _ip_q(value: str, column: str) -> Q:
    found = ql.address(value)
    return _address_q(found, column) if found else Q(**{f"{column}__startswith": value})


def _names(pairs: dict, key, more: int) -> str:
    """'web01, web02, web03 and 4 more': the first names of a row's hosts, and how many there are besides."""
    names = sorted(pairs.get(key, ()))
    if not names:
        return str(more) if more else "–"
    shown = ", ".join(names[:NAMES_SHOWN])
    rest = max(more, len(names)) - min(len(names), NAMES_SHOWN)
    return f"{shown} and {rest} more" if rest > 0 else shown


def _control_q(control: str, listed: str, *columns: str) -> Q:
    """Where a control is named: in a list of control ids (JSON), with its enhancements when it is a base control, or
    in free text, where 'AC-2' is in 'AC-2, AC-3' or 'AC-2(1)' and not in 'AC-23'."""
    cond = Q(**{f"{listed}__icontains": f'"{control}"'})
    if "(" not in control:
        cond |= Q(**{f"{listed}__icontains": f'"{control}('})
    for column in columns:
        cond |= Q(**{f"{column}__iexact": control}) | Q(**{f"{column}__iendswith": control})
        for after in (",", ";", " ", "(", ")", ".", ":", "/", "\n"):
            cond |= Q(**{f"{column}__icontains": control + after})
    return cond


def _day(value) -> str:
    """A day as the pages write one ('8 Dec 2026'): a moment in time on the local calendar."""
    if not value:
        return ""
    if getattr(value, "tzinfo", None) is not None:
        value = timezone.localtime(value)
    return formats.date_format(value, "j M Y")


def _plural(count: int, one: str, many: str = "") -> str:
    return f"{count:,} {one if count == 1 else (many or one + 's')}"


def _split(listed: str) -> list[str]:
    """The versions or names a cell lists, whichever of ; , or a new line it separates them with."""
    return [part.strip() for part in re.split(r"[;,\n]", listed or "") if part.strip()]


def _key(version: str) -> tuple:
    """A version as numbers, for comparing: '124.0.6367.91' -> (124, 0, 6367, 91); '7.4.33-1.el8' -> (7, 4, 33, 1, 8)."""
    return tuple(int(part) for part in re.findall(r"\d+", version or "")[:8])


_RANGE = re.compile(r"^(<=|>=|<|>|=)\s*(\S+)$")


def version_test(values: list[str]):
    """What `version:` asks, as a test on one version: '7.4' is in it, '<124' is under 124, '>=7.4' at least 7.4.
    -> (the parts written as text, the test), where the test is None when nothing compares."""
    plain, ranges = [], []
    for value in values:
        match = _RANGE.match(value.strip())
        if match and _key(match[2]):
            ranges.append((match[1], _key(match[2])))
        else:
            plain.append(value)
    if not ranges:
        return plain, None

    def test(version: str) -> bool:
        have = _key(version)
        if not have:
            return False
        for sign, bound in ranges:
            width = max(len(have), len(bound))
            a, b = have + (0,) * (width - len(have)), bound + (0,) * (width - len(bound))
            if not {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b, "=": a == b}[sign]:
                return False
        return True

    return plain, test


class Kind:
    key = ""
    label = ""
    icon = "search"
    columns: list[str] = []
    fields: frozenset = frozenset()     # the field words it understands (program: and kind: are for every kind)
    per_program = True                  # its rows belong to a program (False: reference data, the same for all)
    nowrap: frozenset = frozenset()     # the columns kept on one line (dates, counts)
    about = ""                          # what it searches, said in the help under the box

    def skipped(self, ctx: Ctx) -> str:
        """Why this kind is not searched for this query ('' when it is): a field word it has no notion of."""
        strange = [name for name in ctx.query.used if name not in self.fields and name not in ("severity", "status")]
        return f"{strange[0]}: is not about {self.label.lower()}" if strange else ""

    def find(self, ctx: Ctx) -> Found:          # pragma: no cover
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# Hosts
# --------------------------------------------------------------------------- #
class Hosts(Kind):
    key, label, icon = "hosts", "Hosts", "server"
    columns = ["Address", "Operating system", "Last scan"]
    nowrap = frozenset({"Last scan"})
    fields = frozenset({"host", "ip", "os", "software"})
    about = ("name, full name, address (the start of one, or a subnet), MAC address, operating system, owner, serial number, model; "
             "with software:, the hosts whose package list (from a host scan) names it; with os:, their operating system")

    def find(self, ctx: Ctx) -> Found:
        from collect.models import HostFacts
        from core.models import Asset

        qs = Asset.objects.filter(system_id__in=ctx.ids)
        for word in ctx.query.words:
            found = ql.address(word)
            if found:
                qs = qs.filter(_address_q(found, "ip_address"))
                continue
            hardware = HostFacts.objects.filter(Q(serial__iexact=word) | Q(model__icontains=word) | Q(manufacturer__icontains=word)).values("asset_id")
            qs = qs.filter(Q(hostname__icontains=word) | Q(fqdn__icontains=word) | Q(mac_address__icontains=word) | Q(serial_number__icontains=word) | Q(hardware_id__icontains=word) | Q(os_name__icontains=word)
                           | Q(os_label__icontains=word) | Q(owner__icontains=word) | Q(pk__in=hardware))
        for value in ctx.query.values("host"):
            qs = qs.filter(_host_q(value))
        for value in ctx.query.values("ip"):
            qs = qs.filter(_ip_q(value, "ip_address"))
        for value in ctx.query.values("os"):          # (5.7) os:rocky, os:"windows server 2022"
            qs = qs.filter(Q(os_name__icontains=value) | Q(os_label__icontains=value) | Q(os_version__icontains=value))
        for value in ctx.query.values("software"):
            from collect.models import HostSoftware

            listed = HostSoftware.objects.filter(system_id=OuterRef("system_id"), key=OuterRef("key"), rows__icontains=value)
            qs = qs.filter(pk__in=HostFacts.objects.filter(asset__isnull=False).filter(Exists(listed)).values("asset_id"))
        qs = qs.order_by(Lower("hostname"), "system_id")

        def rows(start: int, stop: int) -> list:
            return [{
                "title": host.hostname, "url": reverse("asset_detail", args=[host.pk]),
                "sub": " · ".join(part for part in (host.fqdn if host.fqdn and host.fqdn.lower() != host.hostname.lower() else "",
                                                    host.get_system_type_display() if host.system_type else "",
                                                    "pending deployment" if host.lifecycle == Asset.Lifecycle.ONBOARDING else "") if part),
                "badge": None, "program": ctx.acronym(host.system_id),
                "cells": [host.ip_address or "–", host.os_label or host.os_name or "–", _day(host.last_scan_at) or "never"],
            } for host in qs[start:stop]]

        def csv():
            header = ["Program", "Host", "Full name", "Address", "MAC address", "Operating system", "Version", "Type", "Owner", "Last scan", "Last checklist", "Serial number", "Hardware ID"]
            return header, ([ctx.acronym(h.system_id), h.hostname, h.fqdn, h.ip_address, h.mac_address, h.os_label or h.os_name, h.os_version,
                             h.get_system_type_display() if h.system_type else "", h.owner, h.last_scan_at, h.last_checklist_at, h.serial_number, h.hardware_id] for h in qs.iterator(chunk_size=2000))

        count = qs.count()
        summary = None
        if count and ctx.summarize:
            summary = {"count": count, "program_ids": set(qs.values_list("system_id", flat=True).distinct().order_by())}
        return Found(count=count, rows=rows, csv=csv, summary=summary)


# --------------------------------------------------------------------------- #
# Software
# --------------------------------------------------------------------------- #
class Software(Kind):
    key, label, icon = "software", "Software", "package"
    columns = ["Versions", "Hosts"]
    nowrap = frozenset({"Hosts"})
    fields = frozenset({"software", "version", "host"})
    about = "title, vendor and version, from the software baseline and the host scans"

    RANGE_READ = 5000                   # titles compared one by one for a version range ('<124'): beyond that, the first ones

    def _titles(self, ctx: Ctx):
        from software.models import SoftwareTitle

        qs = SoftwareTitle.objects.filter(system_id__in=ctx.ids)
        qs = qs.filter(_words(ctx.query.words, "name", "vendor", "versions"))
        qs = qs.filter(_words(ctx.query.values("software"), "name", "vendor"))
        plain, test = version_test(ctx.query.values("version"))
        qs = qs.filter(_words(plain, "versions"))
        qs = qs.filter(_words(ctx.query.values("host"), "hostnames"))
        if test is not None:
            kept = [pk for pk, listed in qs.values_list("pk", "versions")[:self.RANGE_READ] if any(test(version) for version in _split(listed))]
            qs = qs.filter(pk__in=kept)
        return qs

    def find(self, ctx: Ctx) -> Found:
        qs = self._titles(ctx).select_related("report").order_by("-host_count", Lower("name"), "system_id")
        count = qs.count()

        def rows(start: int, stop: int) -> list:
            out = []
            for title in qs[start:stop]:
                names = _split(title.hostnames)
                hosts = _names({0: names}, 0, title.host_count or 0) if names else (_plural(title.host_count, "host") if title.host_count else "–")
                out.append({
                    # (the software page follows the program of the report it is filtered by: core/scope.py OWNED_FILTERS)
                    "title": title.name, "url": reverse("software") + "?" + urlencode({"q": title.name, "report": title.report_id}),
                    "sub": " · ".join(part for part in (title.vendor, title.software_type, title.report.get_platform_display() if title.report.platform != "unknown" else "",
                                                        f"end of life {_day(title.end_of_life)}" if title.end_of_life else "") if part),
                    "badge": None, "program": ctx.acronym(title.system_id),
                    "cells": [title.versions[:90] + ("…" if len(title.versions) > 90 else "") or "–", hosts],
                })
            return out

        def csv():
            header = ["Program", "Platform", "Software", "Vendor", "Versions", "Hosts", "Host names", "Type", "Operating systems", "Approval status", "End of life"]
            return header, ([ctx.acronym(t.system_id), t.report.get_platform_display(), t.name, t.vendor, t.versions, t.host_count, t.hostnames, t.software_type,
                             t.os_versions, t.approval_status, t.end_of_life] for t in qs.iterator(chunk_size=2000))

        return Found(count=count, rows=rows, csv=csv, summary=self._summary(ctx, count) if count and ctx.summarize else None)

    def _summary(self, ctx: Ctx, count: int) -> dict:
        """On how many hosts of how many programs, and in which versions. A report that names the hosts of its titles is
        counted host by host; one that gives only a number per title counts as its most widespread title, which is then
        the least it can be ("at least"). A title's host count is for all its versions together: when `version:` is
        asked, the versions that fit are said and the hosts are not counted."""
        plain, test = version_test(ctx.query.values("version"))
        wanted = [value.lower() for value in plain]
        numbers = [word.lower() for word in ctx.query.words if word[:1].isdigit()]
        by_version = bool(ctx.query.values("version"))
        reports: dict[int, dict] = {}
        versions: dict[str, int] = {}
        programs = set()
        read = self._titles(ctx).order_by("-host_count").values_list("system_id", "report_id", "versions", "host_count", "hostnames", "name", "vendor")[:SUMMARY_TITLES]
        for system_id, report_id, listed, host_count, hostnames, name, vendor in read:
            of_version = [number for number in numbers if number not in f"{name} {vendor}".lower()]
            by_version = by_version or bool(of_version)
            programs.add(system_id)
            entry = reports.setdefault(report_id, {"names": set(), "most": 0, "unnamed": False})
            names = {name.lower() for name in _split(hostnames)}
            entry["names"] |= names
            entry["most"] = max(entry["most"], host_count or 0)
            entry["unnamed"] = entry["unnamed"] or (not names and bool(host_count))
            for version in _split(listed):
                if (test is None or test(version)) and all(value in version.lower() for value in wanted + of_version):
                    versions[version] = versions.get(version, 0) + 1
        hosts = None if by_version else sum(max(len(entry["names"]), entry["most"]) for entry in reports.values())
        least = any(entry["unnamed"] and entry["most"] != len(entry["names"]) for entry in reports.values()) or count > SUMMARY_TITLES
        top = sorted(versions, key=lambda version: (-versions[version], version))[:4]
        return {"hosts": hosts, "least": least, "titles": count, "programs": len(programs), "program_ids": programs, "versions": top,
                "more_versions": max(0, len(versions) - len(top))}

    def hosts(self, ctx: Ctx, limit: int = HOST_ROWS) -> dict:
        """(5.7) Every host that has it, one row each, with its program, address, operating system, the version on it,
        when that was seen and where from.

        From, in this order (a host is listed once, from the first that names it):
          the package lists the host scans keep (collect.HostSoftware): the exact version, the first HOSTS_READ hosts;
          the scan findings about it (Nessus or Tenable.sc: a plugin whose name has every word), still there: the
            version the plugin says is installed ("Installed version : 8.0.28"), when it says one;
          the software lists that name their hosts (the software baseline: the title's versions).
        A software list that counts hosts without naming them is said under the table."""
        import re

        from collect.models import HostFacts, HostSoftware
        from core.models import Asset
        from vulns.models import VulnFinding

        words = [word.lower() for word in ctx.query.words + ctx.query.values("software")]
        plain, test = version_test(ctx.query.values("version"))
        versions = [value.lower() for value in plain]
        named = [value.lower() for value in ctx.query.values("host")]
        empty = {"rows": [], "hosts": 0, "more": False, "versions": [], "more_versions": 0, "unnamed": [], "shown": 0}
        if not words:
            return empty

        def fits_version(version: str) -> bool:
            low = str(version or "").lower()
            return all(value in low for value in versions) and (test is None or test(str(version or "")))

        def fits_host(*names) -> bool:
            return not named or any(value in str(name or "").lower() for value in named for name in names)

        rows, listed_assets, listed_names = [], set(), set()
        assets = {}

        def asset_of(asset_id):
            return assets.get(asset_id)

        def add(system_id, host, address, os_label, asset, name, vendor, version, seen, source, note=""):
            rows.append({"program": ctx.acronym(system_id), "host": host, "address": address or "", "os": os_label or "",
                         "url": ctx.go(system_id, reverse("asset_detail", args=[asset.pk])) if asset is not None else "",
                         "name": name, "vendor": vendor or "", "version": str(version or ""), "seen": seen, "source": source, "note": note,
                         "key": (system_id, str(host).lower())})
            if asset is not None:
                listed_assets.add(asset.pk)
            listed_names.add((system_id, str(host).lower()))

        # 1. the host scans' package lists
        qs = HostSoftware.objects.filter(system_id__in=ctx.ids)
        for word in words + versions:
            qs = qs.filter(rows__icontains=word)
        read = list(qs.order_by("system_id", "key").only("system_id", "key", "rows", "collected_at", "os_name", "os_version")[:HOSTS_READ + 1])
        more = len(read) > HOSTS_READ
        facts = {(f.system_id, f.key): f for f in HostFacts.objects.filter(system_id__in=ctx.ids, key__in=[host.key for host in read[:HOSTS_READ]]).only(
            "system_id", "key", "name", "address", "asset_id")}
        ids = {f.asset_id for f in facts.values() if f.asset_id}
        if ids:                                     # (one query for all of them)
            assets.update({a.pk: a for a in Asset.objects.filter(pk__in=ids).only("pk", "hostname", "ip_address", "os_name", "os_label")})
        for host in read[:HOSTS_READ]:
            known = facts.get((host.system_id, host.key))
            asset = asset_of(known.asset_id) if known is not None else None
            shown = (asset.hostname if asset is not None else "") or (known.name if known is not None and known.name else host.key)
            if not fits_host(shown, host.key):
                continue
            for package in host.rows:
                name, version, _arch, vendor = (list(package) + ["", "", "", ""])[:4]
                said = f"{name} {vendor}".lower()
                if not all(word in said or word in str(version).lower() for word in words) or not fits_version(version):
                    continue
                os_label = " ".join(x for x in (host.os_name, host.os_version) if x) or (asset.os_label or asset.os_name if asset is not None else "")
                add(host.system_id, shown, (asset.ip_address if asset is not None else "") or (known.address if known is not None else ""), os_label, asset,
                    name, vendor, version, host.collected_at, "Host scan")

        # 2. the scan findings about it, still there
        found = VulnFinding.objects.filter(system_id__in=ctx.ids).exclude(state=VulnFinding.State.FIXED)
        for word in words:
            found = found.filter(plugin__name__icontains=word)
        installed = re.compile(r"installed version\s*:\s*(\S+)", re.I)
        older = re.compile(r"<\s*(\d[\w.+-]*)")
        by_asset: dict[int, dict] = {}
        for finding in found.select_related("plugin", "asset").order_by("asset_id", "-severity").only(
                "system_id", "asset_id", "severity", "last_seen", "plugin_output", "plugin__name", "asset__hostname", "asset__ip_address", "asset__os_name",
                "asset__os_label")[:HOSTS_READ * 20]:
            if finding.asset_id in listed_assets or (finding.system_id, (finding.asset.hostname or "").lower()) in listed_names:
                continue
            entry = by_asset.setdefault(finding.asset_id, {"finding": finding, "count": 0, "version": "", "seen": finding.last_seen})
            entry["count"] += 1
            entry["seen"] = max(entry["seen"], finding.last_seen) if entry["seen"] else finding.last_seen
            if not entry["version"]:
                match = installed.search(finding.plugin_output or "")
                entry["version"] = match.group(1).rstrip(",;") if match else ""
            if not entry["version"] and not entry.get("below"):
                # a plugin that says no version is named for the versions it is about: "Google Chrome < 124.0.6367.201"
                match = older.search(finding.plugin.name or "")
                entry["below"] = f"older than {match.group(1)}" if match else ""
        for entry in by_asset.values():
            finding, asset = entry["finding"], entry["finding"].asset
            if not fits_host(asset.hostname) or (versions or test is not None) and not (entry["version"] and fits_version(entry["version"])):
                continue
            assets[asset.pk] = asset
            add(finding.system_id, asset.hostname, asset.ip_address, asset.os_label or asset.os_name, asset, finding.plugin.name[:90], "",
                entry["version"] or entry.get("below", ""), entry["seen"], "Scan finding", f"{entry['count']} finding{'s' if entry['count'] != 1 else ''}")

        # 3. the software lists that name their hosts; and those that only count them
        unnamed = []
        titles = list(self._titles(ctx).only("system_id", "name", "vendor", "versions", "host_count", "hostnames")[:SUMMARY_TITLES])
        wanted = {(t.system_id, name.lower()) for t in titles for name in _split(t.hostnames)}
        by_name = {}
        if wanted:
            for asset in Asset.objects.annotate(low=Lower("hostname")).filter(system_id__in={key[0] for key in wanted}, low__in={key[1] for key in wanted}).only(
                    "pk", "system_id", "hostname", "ip_address", "os_name", "os_label"):
                by_name[(asset.system_id, asset.hostname.lower())] = asset
        for title in titles:
            names = _split(title.hostnames)
            listed_versions = ", ".join(v for v in _split(title.versions) if fits_version(v)) if (versions or test is not None) else title.versions
            if (versions or test is not None) and not listed_versions:
                continue
            if not names:
                if title.host_count and not named:
                    unnamed.append(f"{ctx.acronym(title.system_id)}: {title.name} {title.versions[:60]} on {_plural(title.host_count, 'host')}, "
                                   "which its software list counts without naming them")
                continue
            for name in names:
                asset = by_name.get((title.system_id, name.lower()))
                if (title.system_id, name.lower()) in listed_names or asset is not None and asset.pk in listed_assets or not fits_host(name):
                    continue
                add(title.system_id, asset.hostname if asset is not None else name, asset.ip_address if asset is not None else "",
                    (asset.os_label or asset.os_name) if asset is not None else "", asset, title.name, title.vendor, listed_versions[:90], None, "Software list")

        rows.sort(key=lambda row: (row["program"], row["host"].lower(), row["name"].lower()))
        hosts = {row["key"] for row in rows}
        by_version: dict[str, set] = {}
        for row in rows:
            if row["version"] and "," not in row["version"] and not row["version"].startswith("older than"):
                by_version.setdefault(row["version"], set()).add(row["key"])
        tally = sorted(((version, len(on)) for version, on in by_version.items()), key=lambda pair: (-pair[1], pair[0]))
        return {"rows": rows[:limit] if limit else rows, "all_rows": rows, "hosts": len(hosts), "more": more, "shown": min(len(rows), limit or len(rows)),
                "total_rows": len(rows), "versions": tally[:6], "more_versions": max(0, len(tally) - 6), "unnamed": unnamed[:6]}

    def hosts_csv(self, ctx: Ctx):
        table = self.hosts(ctx, limit=0)
        header = ["Program", "Host", "IP address", "Operating system", "Software", "Vendor", "Version", "Last seen", "Source", "Note"]
        return header, ([row["program"], row["host"], row["address"], row["os"], row["name"], row["vendor"], row["version"],
                         row["seen"].isoformat() if row["seen"] else "", row["source"], row["note"]] for row in table["all_rows"])


# --------------------------------------------------------------------------- #
# Vulnerabilities (scan findings)
# --------------------------------------------------------------------------- #
class Vulnerabilities(Kind):
    key, label, icon = "vulns", "Vulnerabilities", "bug"
    columns = ["Hosts", "State", "First seen"]
    nowrap = frozenset({"First seen"})
    fields = frozenset({"cve", "plugin", "host", "ip", "software"})
    about = "scan findings by plugin number, plugin name, CVE, IAVM, and the plugin's synopsis and description; software: looks in the plugin's name"

    def _plugins(self, ctx: Ctx):
        from vulns.models import Plugin

        qs = Plugin.objects.all()
        for word in ctx.query.words:
            cve = ql.cve_id(word)
            if cve:
                qs = qs.filter(cves__icontains=f'"{cve}"')
                continue
            cond = Q(name__icontains=word) | Q(synopsis__icontains=word) | Q(description__icontains=word) | Q(cves__icontains=word) | Q(iavm__icontains=word)
            if word.isdigit() and len(word) <= 9:
                cond |= Q(plugin_id=int(word))
            qs = qs.filter(cond)
        for value in ctx.query.values("cve"):
            cve = ql.cve_id(value)
            qs = qs.filter(cves__icontains=f'"{cve}"' if cve else value)
        for value in ctx.query.values("plugin"):
            qs = qs.filter(plugin_id=int(value)) if value.isdigit() and len(value) <= 9 else qs.none()
        for value in ctx.query.values("software"):
            qs = qs.filter(name__icontains=value)
        return qs

    def _base(self, ctx: Ctx):
        """The findings the query names, in every state: the state filter is put on by whoever lists them."""
        from vulns.models import VulnFinding

        qs = VulnFinding.objects.filter(system_id__in=ctx.ids, counted=True, plugin__in=self._plugins(ctx).values("pk"))
        for value in ctx.query.values("host"):
            qs = qs.filter(_host_q(value, "asset__"))
        for value in ctx.query.values("ip"):
            qs = qs.filter(_ip_q(value, "asset__ip_address"))
        if ctx.vuln_severities:
            qs = qs.filter(severity__in=ctx.vuln_severities)
        return qs

    def _late(self, ctx: Ctx) -> Q:
        from vulns.models import CAT_TO_SEVERITIES

        late = Q()
        for cat in (1, 2, 3):
            late |= Q(severity__in=CAT_TO_SEVERITIES[cat], first_seen__lt=ctx.now - timedelta(days=ctx.sla_days[f"cat{cat}"]))
        return late

    def _in_state(self, ctx: Ctx, qs):
        from risk.services import documented_q

        if ctx.state == "":
            return qs.filter(state="open")
        if ctx.state == "open":
            return qs.filter(state="open", accepted=False)
        if ctx.state == "accepted":
            return qs.filter(state="open", accepted=True)
        if ctx.state == "poam":
            return qs.filter(state="open").filter(documented_q())
        if ctx.state == "fixed":
            return qs.filter(state="fixed")
        if ctx.state == "nr":
            return qs.none()
        return qs

    def find(self, ctx: Ctx) -> Found:
        from risk.services import documented_q
        from vulns.models import Plugin

        base = self._base(ctx)
        listed = self._in_state(ctx, base)
        opened, late = Q(state="open", accepted=False), self._late(ctx)
        groups = (listed.values("plugin_id", "system_id")
                  .annotate(n_open=Count("id", filter=opened), n_late=Count("id", filter=opened & late), n_accepted=Count("id", filter=Q(state="open", accepted=True)),
                            n_fixed=Count("id", filter=Q(state="fixed")), n_hosts=Count("asset_id", distinct=True), worst=Max("severity"),
                            first=Min("first_seen"))
                  .order_by("-worst", "-n_open", "-n_hosts", "plugin_id", "system_id"))
        count = groups.count()

        def rows(start: int, stop: int) -> list:
            page = list(groups[start:stop])
            plugins = Plugin.objects.in_bulk({row["plugin_id"] for row in page})
            names: dict = {}
            on_page = listed.filter(plugin_id__in=list(plugins), system_id__in={row["system_id"] for row in page})
            for plugin_id, system_id, hostname in on_page.values_list("plugin_id", "system_id", "asset__hostname").distinct().order_by()[:NAMES_READ]:
                names.setdefault((plugin_id, system_id), set()).add(hostname)
            out = []
            for row in page:
                plugin = plugins[row["plugin_id"]]
                state = [_plural(row["n_open"], "open", "open")] if row["n_open"] else []
                state += [f"{row['n_late']} past deadline"] if row["n_late"] else []
                state += [f"{row['n_accepted']} accepted or on the POA&M"] if row["n_accepted"] else []
                state += [f"{row['n_fixed']} fixed"] if row["n_fixed"] else []
                out.append({
                    "title": plugin.name, "url": ctx.go(row["system_id"], reverse("vuln_plugin", args=[plugin.plugin_id])),
                    "sub": " · ".join(part for part in (f"Plugin {plugin.plugin_id}", ", ".join(plugin.cves[:3]) + (f" and {len(plugin.cves) - 3} more" if len(plugin.cves) > 3 else ""),
                                                        "known exploited" if plugin.known_exploited else ("exploit available" if plugin.exploit_available else "")) if part),
                    "badge": {"text": SEVERITY_NAME.get(row["worst"], ""), "cls": f"tone-{SEVERITY_TONE.get(row['worst'], 'muted')}"},
                    "program": ctx.acronym(row["system_id"]),
                    "cells": [_names(names, (row["plugin_id"], row["system_id"]), row["n_hosts"]), " · ".join(state) or "–", _day(row["first"]) or "–"],
                })
            return out

        def csv():
            header = ["Program", "Host", "Address", "Plugin ID", "Plugin", "Severity", "CVEs", "IAVM", "State", "Port", "Protocol", "First seen", "Last seen", "Fixed",
                      "Known exploited", "Solution"]
            found = listed.select_related("plugin", "asset").order_by("-severity", "plugin_id", "system_id", "asset__hostname")
            return header, ([ctx.acronym(x.system_id), x.asset.hostname, x.asset.ip_address, x.plugin.plugin_id, x.plugin.name, x.severity_label, x.plugin.cves, x.plugin.iavm,
                             ("Whitelisted" if x.accepted_wl else "Accepted or on the POA&M") if x.accepted and x.state == "open" else x.get_state_display(), x.port or "", x.protocol,
                             x.first_seen, x.last_seen, x.fixed_at, "yes" if x.plugin.known_exploited else "", x.plugin.solution] for x in found.iterator(chunk_size=2000))

        found = Found(count=count, rows=rows, csv=csv)
        if not ctx.summarize:
            return found
        # The figures at the top are about every state, whatever the list is narrowed to. Set aside as posture/facts.py
        # sets them apart: risk accepted, on the POA&M (an ongoing item documents it), on a whitelisted host.
        still, listed_apart = Q(state="open"), Q(accepted_wl__isnull=True)
        figures = {name[2:]: value for name, value in base.aggregate(
            f_n_open=Count("id", filter=opened), f_hosts=Count("asset_id", distinct=True, filter=opened),
            f_critical=Count("id", filter=opened & Q(severity=4)), f_high=Count("id", filter=opened & Q(severity=3)), f_medium=Count("id", filter=opened & Q(severity=2)),
            f_low=Count("id", filter=opened & Q(severity=1)), f_late=Count("id", filter=opened & late),
            f_accepted=Count("id", filter=still & listed_apart & Q(accepted=True)), f_poam=Count("id", filter=still & listed_apart & documented_q()),
            f_whitelisted=Count("id", filter=still & Q(accepted_wl__isnull=False)), f_fixed=Count("id", filter=Q(state="fixed")),
            f_kev=Count("id", filter=opened & Q(plugin__known_exploited=True))).items()}
        if any(figures[name] for name in ("n_open", "accepted", "whitelisted", "fixed")):
            figures["risk_accepted"] = figures["accepted"] - figures["poam"]
            figures["levels"] = [(SEVERITY_NAME[level].lower(), figures[SEVERITY_NAME[level].lower()], SEVERITY_TONE[level]) for level in (4, 3, 2, 1)
                                 if figures[SEVERITY_NAME[level].lower()]]
            figures["program_ids"] = set(base.filter(state="open").values_list("system_id", flat=True).distinct().order_by())
            found.summary = figures
        elif not count and (ctx.query.words or ctx.query.values("cve") or ctx.query.values("plugin")):
            known = self._plugins(ctx).count()
            if known:
                found.note = f"{_plural(known, 'plugin')} on file {'fits' if known == 1 else 'fit'} and none has a finding in the programs searched."
        return found


# --------------------------------------------------------------------------- #
# STIG findings
# --------------------------------------------------------------------------- #
class StigFindings(Kind):
    key, label, icon = "stigs", "STIG findings", "list-checks"
    columns = ["Hosts", "State"]
    fields = frozenset({"sv", "control", "host", "ip", "software"})
    about = "checklist results by Vuln ID (V-…), rule ID (SV-…), STIG ID, rule title, the STIG's name, CCI and control; software: looks in the STIG's name"

    def _rules(self, ctx: Ctx):
        from stigs.models import Rule

        qs = Rule.objects.all()
        for word in ctx.query.words:
            qs = self._rule(qs, word, text=True)
        for value in ctx.query.values("sv"):
            number = ql.rule_number(value, bare=True)
            qs = qs.filter(self._numbered(number)) if number else qs.filter(Q(rule_ver__icontains=value) | Q(rule_id__icontains=value) | Q(vuln_num__icontains=value))
        for value in ctx.query.values("control"):
            cci, control = ql.cci_id(value), ql.control_id(value, loose=True)
            if cci:
                qs = qs.filter(cci_refs__cci_id=cci)
            elif control:
                qs = qs.filter(self._under(control))
            else:
                qs = qs.none()
        for value in ctx.query.values("software"):
            qs = qs.filter(benchmark__title__icontains=value)
        return qs

    @staticmethod
    def _numbered(number: str) -> Q:
        return Q(vuln_num__iexact=f"V-{number}") | Q(rule_id__istartswith=f"SV-{number}r") | Q(rule_id__iexact=f"SV-{number}")

    @staticmethod
    def _under(control: str) -> Q:
        """The rules whose CCIs a control (and, for a base control, its enhancements are not meant) is assessed by."""
        from controls.models import CciRef

        return Q(cci_refs__in=CciRef.objects.filter(control__control_id=control).values("cci_id"))

    def _rule(self, qs, word: str, text: bool):
        number, cci, control = ql.rule_number(word), ql.cci_id(word), ql.control_id(word)
        if number:
            return qs.filter(self._numbered(number))
        if cci:
            return qs.filter(cci_refs__cci_id=cci)
        if control:
            return qs.filter(self._under(control))
        cond = (Q(title__icontains=word) | Q(rule_ver__icontains=word) | Q(vuln_num__icontains=word) | Q(rule_id__icontains=word) | Q(group_title__icontains=word)
                | Q(benchmark__title__icontains=word))
        return qs.filter(cond)

    def _base(self, ctx: Ctx):
        from stigs.models import Finding

        qs = Finding.objects.filter(system_id__in=ctx.ids, counted=True, rule__in=self._rules(ctx).values("pk"))
        for value in ctx.query.values("host"):
            qs = qs.filter(_host_q(value, "asset__"))
        for value in ctx.query.values("ip"):
            qs = qs.filter(_ip_q(value, "asset__ip_address"))
        if ctx.cat:
            qs = qs.filter(severity=ctx.cat)
        return qs

    def _in_state(self, ctx: Ctx, qs):
        from risk.services import documented_q

        unresolved = Q(status__in=("O", "NR"))
        if ctx.state == "":
            return qs.filter(unresolved)
        if ctx.state == "open":
            return qs.filter(status="O", accepted=False)
        if ctx.state == "nr":
            return qs.filter(status="NR", accepted=False)
        if ctx.state == "accepted":
            return qs.filter(unresolved, accepted=True)
        if ctx.state == "poam":
            return qs.filter(unresolved).filter(documented_q())
        if ctx.state == "fixed":
            return qs.filter(status="NF")
        return qs

    def find(self, ctx: Ctx) -> Found:
        from risk.services import documented_q
        from stigs.models import Rule

        base = self._base(ctx)
        listed = self._in_state(ctx, base)
        opened, unreviewed, accepted = Q(status="O", accepted=False), Q(status="NR", accepted=False), Q(status__in=("O", "NR"), accepted=True)
        groups = (listed.values("rule_id", "system_id")
                  .annotate(n_open=Count("id", filter=opened), n_nr=Count("id", filter=unreviewed), n_accepted=Count("id", filter=accepted),
                            n_nf=Count("id", filter=Q(status="NF")), n_na=Count("id", filter=Q(status="NA")), n_hosts=Count("asset_id", distinct=True), cat=Min("severity"))
                  .order_by("cat", "-n_open", "-n_nr", "-n_hosts", "rule_id", "system_id"))
        count = groups.count()

        def rows(start: int, stop: int) -> list:
            page = list(groups[start:stop])
            rules = Rule.objects.select_related("benchmark").in_bulk({row["rule_id"] for row in page})
            names: dict = {}
            on_page = listed.filter(rule_id__in=list(rules), system_id__in={row["system_id"] for row in page})
            for rule_id, system_id, hostname in on_page.values_list("rule_id", "system_id", "asset__hostname").distinct().order_by()[:NAMES_READ]:
                names.setdefault((rule_id, system_id), set()).add(hostname)
            out = []
            for row in page:
                rule = rules[row["rule_id"]]
                state = [_plural(row["n_open"], "open", "open")] if row["n_open"] else []
                state += [f"{row['n_nr']} not reviewed"] if row["n_nr"] else []
                state += [f"{row['n_accepted']} accepted or on the POA&M"] if row["n_accepted"] else []
                state += [f"{row['n_nf']} not a finding"] if row["n_nf"] else []
                state += [f"{row['n_na']} not applicable"] if row["n_na"] else []
                out.append({
                    "title": f"{rule.vuln_num} · {rule.title[:150]}" + ("…" if len(rule.title) > 150 else ""), "url": ctx.go(row["system_id"], reverse("stig_rule", args=[rule.pk])),
                    "sub": " · ".join(part for part in (rule.benchmark.short_title, rule.rule_ver, rule.sv_id) if part),
                    "badge": {"text": CAT_LABELS.get(row["cat"], ""), "cls": f"cat{row['cat']}"},
                    "program": ctx.acronym(row["system_id"]),
                    "cells": [_names(names, (row["rule_id"], row["system_id"]), row["n_hosts"]), " · ".join(state) or "–"],
                })
            return out

        def csv():
            header = ["Program", "Host", "Address", "STIG", "STIG ID", "Vuln ID", "Rule ID", "CAT", "Status", "Accepted or on the POA&M", "Title", "CCIs", "Unresolved since"]
            found = listed.select_related("rule", "rule__benchmark", "asset").order_by("severity", "rule__vuln_num", "system_id", "asset__hostname")
            return header, ([ctx.acronym(x.system_id), x.asset.hostname, x.asset.ip_address, x.rule.benchmark.short_title, x.rule.rule_ver, x.rule.vuln_num, x.rule.sv_id,
                             CAT_LABELS.get(x.severity, ""), x.get_status_display(), "yes" if x.accepted else "", x.rule.title, x.rule.ccis, x.first_seen]
                            for x in found.iterator(chunk_size=2000))

        found = Found(count=count, rows=rows, csv=csv)
        if not ctx.summarize:
            return found
        figures = {name[2:]: value for name, value in base.aggregate(
            f_n_open=Count("id", filter=opened), f_hosts=Count("asset_id", distinct=True, filter=opened | unreviewed), f_nr=Count("id", filter=unreviewed),
            f_cat1=Count("id", filter=opened & Q(severity=1)), f_cat2=Count("id", filter=opened & Q(severity=2)), f_cat3=Count("id", filter=opened & Q(severity=3)),
            f_accepted=Count("id", filter=accepted), f_poam=Count("id", filter=Q(status__in=("O", "NR")) & documented_q()),
            f_passing=Count("id", filter=Q(status="NF")), f_rules=Count("rule_id", distinct=True)).items()}
        if any(figures[name] for name in ("n_open", "nr", "accepted", "passing")):
            figures["risk_accepted"] = figures["accepted"] - figures["poam"]
            figures["cats"] = ", ".join(f"{CAT_LABELS[cat]} {figures[f'cat{cat}']:,}" for cat in (1, 2, 3) if figures[f"cat{cat}"])
            figures["program_ids"] = set(base.filter(status__in=("O", "NR")).values_list("system_id", flat=True).distinct().order_by())
            found.summary = figures
        elif not count and (ctx.query.words or ctx.query.values("sv") or ctx.query.values("control")) and not figures["rules"]:
            from stigs.models import Finding

            library = list(self._rules(ctx).select_related("benchmark").order_by("severity", "vuln_num")[:3])
            on_file = library and Finding.objects.filter(system_id__in=ctx.ids, counted=True, rule__in=self._rules(ctx).values("pk")).exists()
            if library and not on_file:
                known = self._rules(ctx).count()
                first = library[0]
                found.note = (f"{first.vuln_num} is in the STIG library ({first.benchmark.short_title}) and no checklist on file has it." if known == 1 else
                              f"{known:,} rules of the STIG library fit and no checklist on file has one of them.")
                found.extra["library"] = [{"label": f"{rule.vuln_num} · {rule.title[:110]}", "url": reverse("stig_rule", args=[rule.pk])} for rule in library]
        return found


# --------------------------------------------------------------------------- #
# Controls and CCIs (reference data: the same for every program)
# --------------------------------------------------------------------------- #
class Controls(Kind):
    key, label, icon = "controls", "Controls", "shield-check"
    columns = ["What"]
    fields = frozenset({"control"})
    per_program = False
    about = "controls by number, title and text, and CCIs by number and definition"

    def find(self, ctx: Ctx) -> Found:
        from controls.models import Cci, CciRef, Control

        revision = ctx.current.revision if ctx.current is not None else "5"
        controls = Control.objects.filter(revision=revision)
        ccis = Cci.objects.all()
        for word in ctx.query.words + ctx.query.values("control"):
            loose = word in ctx.query.values("control")
            cci, control = ql.cci_id(word), ql.control_id(word, loose=loose)
            if cci:
                controls = controls.filter(pk__in=CciRef.objects.filter(cci__cci_id=cci).values("control_id"))
                ccis = ccis.filter(cci_id=cci)
            elif control:
                controls = controls.filter(Q(control_id=control) | Q(control_id__startswith=control + "(")) if "(" not in control else controls.filter(control_id=control)
                ccis = ccis.filter(pk__in=CciRef.objects.filter(control__control_id=control, control__revision=revision).values("cci_id"))
            else:
                controls = controls.filter(Q(control_id__icontains=word) | Q(title__icontains=word) | Q(family_name__icontains=word) | Q(text__icontains=word))
                ccis = ccis.filter(Q(cci_id__icontains=word) | Q(definition__icontains=word))
        controls = controls.order_by("withdrawn", "sort_key")
        ccis = ccis.order_by("cci_id")
        n_controls, n_ccis = controls.count(), ccis.count()

        def rows(start: int, stop: int) -> list:
            out = []
            for control in controls[start:stop] if start < n_controls else ():
                out.append({
                    "title": f"{control.control_id} · {control.title}", "url": reverse("control_detail", args=[control.control_id]),
                    "sub": control.family_name + (" · withdrawn" if control.withdrawn else ""), "badge": None, "program": "",
                    "cells": [f"Control, Rev. {revision}"],
                })
            left = stop - start - len(out)
            if left > 0:
                first = max(0, start - n_controls)
                for cci in ccis[first:first + left]:
                    out.append({
                        "title": cci.cci_id, "url": reverse("stig_findings") + "?" + urlencode({"status": "all", "cci": cci.cci_id}),
                        "sub": cci.definition[:220] + ("…" if len(cci.definition) > 220 else ""), "badge": None, "program": "",
                        "cells": ["CCI" + (", deprecated" if cci.deprecated else "")],
                    })
            return out

        def csv():
            def lines():
                for control in controls.iterator():
                    yield ["Control", control.control_id, control.title, control.family_name, "withdrawn" if control.withdrawn else ""]
                for cci in ccis.iterator():
                    yield ["CCI", cci.cci_id, cci.definition, "", "deprecated" if cci.deprecated else ""]
            return ["What", "Number", "Title or definition", "Family", "Note"], lines()

        return Found(count=n_controls + n_ccis, rows=rows, csv=csv)


# --------------------------------------------------------------------------- #
# POA&M items
# --------------------------------------------------------------------------- #
class Poam(Kind):
    key, label, icon = "poam", "POA&M items", "flag"
    columns = ["Status", "Scheduled completion"]
    nowrap = frozenset({"Scheduled completion"})
    fields = frozenset({"sv", "cve", "plugin", "control", "host"})
    about = "items by number, title, weakness, the checks, plugins and controls they list, office and devices affected"
    TEXT = ("title", "emass_id", "description", "controls_text", "security_checks", "source", "office", "affected", "mitigations", "comments")

    def find(self, ctx: Ctx) -> Found:
        from poam.models import PoamItem

        qs = PoamItem.objects.filter(system_id__in=ctx.ids)
        for word in ctx.query.words:
            number, control = ql.rule_number(word), ql.control_id(word)
            if control:                                         # a control: where it is named, and not AC-23 for AC-2
                qs = qs.filter(_control_q(control, "control_ids", "controls_text", "title"))
                continue
            cond = _words([word], *self.TEXT) | Q(vuln_ids__icontains=word)
            if number:
                cond |= Q(vuln_ids__icontains=f'"V-{number}"') | Q(security_checks__icontains=f"V-{number}")
            if word.isdigit():
                cond |= Q(plugin_ids__icontains=word)
            qs = qs.filter(cond)
        for value in ctx.query.values("sv"):
            number = ql.rule_number(value, bare=True)
            qs = qs.filter(Q(vuln_ids__icontains=f'"V-{number}"') | Q(security_checks__icontains=f"V-{number}")) if number else qs.filter(security_checks__icontains=value)
        for value in ctx.query.values("cve"):
            qs = qs.filter(_words([ql.cve_id(value) or value], *self.TEXT))
        for value in ctx.query.values("plugin"):
            qs = qs.filter(plugin_ids__icontains=value) if value.isdigit() else qs.none()
        for value in ctx.query.values("control"):
            control = ql.control_id(value, loose=True)
            qs = qs.filter(_control_q(control, "control_ids", "controls_text", "title")) if control else qs.filter(controls_text__icontains=value)
        for value in ctx.query.values("host"):
            qs = qs.filter(affected__icontains=value)
        if ctx.cat:
            qs = qs.filter(severity=ctx.cat)
        wanted = {"open": ["ongoing"], "poam": ["ongoing"], "accepted": ["accepted"], "fixed": ["completed"], "nr": []}.get(ctx.state)
        if wanted is not None:
            qs = qs.filter(status__in=wanted)
        qs = qs.order_by("status", "severity", "scheduled_completion", "system_id", "row")
        today = ctx.now.date()

        def rows(start: int, stop: int) -> list:
            return [{
                "title": item.title, "url": reverse("poam_detail", args=[item.pk]),
                "sub": " · ".join(part for part in (f"Item {item.emass_id}" if item.emass_id else f"Row {item.row}", item.office, item.controls_text[:60]) if part),
                "badge": {"text": CAT_LABELS.get(item.severity, ""), "cls": f"cat{item.severity}"} if item.severity in CAT_LABELS else None,
                "program": ctx.acronym(item.system_id),
                "cells": [item.get_status_display(), (_day(item.scheduled_completion) + (
                    ", past" if item.status == "ongoing" and item.scheduled_completion < today else "")) if item.scheduled_completion else "–"],
            } for item in qs[start:stop]]

        def csv():
            header = ["Program", "Item", "Title", "Status", "CAT", "Scheduled completion", "Completed", "Office", "Controls", "Security checks", "Devices affected"]
            return header, ([ctx.acronym(i.system_id), i.emass_id or f"row {i.row}", i.title, i.get_status_display(), CAT_LABELS.get(i.severity, ""), i.scheduled_completion,
                             i.completed_on, i.office, i.controls_text, i.security_checks, i.affected] for i in qs.iterator(chunk_size=2000))

        return Found(count=qs.count(), rows=rows, csv=csv)


# --------------------------------------------------------------------------- #
# Risk acceptances
# --------------------------------------------------------------------------- #
class RiskAcceptances(Kind):
    key, label, icon = "risk", "Risk acceptances", "scale"
    columns = ["State", "Expires"]
    nowrap = frozenset({"Expires"})
    fields = frozenset({"cve", "plugin", "sv", "host"})
    about = "acceptances by title, justification, who accepted, reference, and the plugins, CVEs, rules and hosts they name"
    TEXT = ("title", "justification", "approved_by", "reference", "cves", "plugin_ids", "plugin_families", "rule_ids", "text_terms", "os_terms", "os_labels",
            "host_terms", "benchmark_terms")

    def find(self, ctx: Ctx) -> Found:
        from risk.models import RiskAcceptance

        qs = RiskAcceptance.objects.filter(system_id__in=ctx.ids).filter(_words(ctx.query.words, *self.TEXT))
        for value in ctx.query.values("cve"):
            qs = qs.filter(_words([ql.cve_id(value) or value], "cves", "title", "justification"))
        for value in ctx.query.values("plugin"):
            qs = qs.filter(plugin_ids__icontains=value) if value.isdigit() else qs.none()
        for value in ctx.query.values("sv"):
            number = ql.rule_number(value, bare=True)
            qs = qs.filter(rule_ids__icontains=f"V-{number}" if number else value)
        for value in ctx.query.values("host"):
            qs = qs.filter(host_terms__icontains=value)
        qs = qs.order_by("-is_active", "expires_on", "system_id", "title")

        def rows(start: int, stop: int) -> list:
            return [{
                "title": item.title, "url": reverse("risk_detail", args=[item.pk]),
                "sub": " · ".join(part for part in (item.get_scope_display(), f"accepted by {item.approved_by}" if item.approved_by else "", item.reference) if part),
                "badge": None, "program": ctx.acronym(item.system_id),
                "cells": [item.state_label, _day(item.expires_on) or "no date"],
            } for item in qs[start:stop]]

        def csv():
            header = ["Program", "Title", "Applies to", "State", "Accepted by", "Accepted on", "Expires", "Reference", "Justification"]
            return header, ([ctx.acronym(i.system_id), i.title, i.get_scope_display(), i.state_label, i.approved_by, i.approved_on, i.expires_on, i.reference, i.justification]
                            for i in qs.iterator(chunk_size=2000))

        return Found(count=qs.count(), rows=rows, csv=csv)


# --------------------------------------------------------------------------- #
# Inspection checklist items (reference data)
# --------------------------------------------------------------------------- #
class Inspection(Kind):
    key, label, icon = "inspection", "Inspection items", "square-check"
    columns = ["List"]
    fields = frozenset({"control"})
    per_program = False
    about = "the items of the inspection checklist by number, wording, section and the reference they give"

    def find(self, ctx: Ctx) -> Found:
        from readiness.models import Item
        from readiness.services import listed_ids

        qs = Item.objects.filter(pk__in=listed_ids(), hidden=False)        # (5.7) the items the checklist lists
        for word in ctx.query.words:
            control = ql.control_id(word)
            if control:
                qs = qs.filter(_control_q(control, "controls", "text", "reference"))
                continue
            qs = qs.filter(_words([word], "text", "detail", "section", "subsection", "reference") | Q(number__iexact=word))
        for value in ctx.query.values("control"):
            control = ql.control_id(value, loose=True)
            qs = qs.filter(_control_q(control, "controls", "text", "reference")) if control else qs.none()
        qs = qs.order_by("kind", "order", "number")

        def rows(start: int, stop: int) -> list:
            name = "readiness"
            return [{
                "title": f"{item.ref} · {item.text[:170]}" + ("…" if len(item.text) > 170 else ""),
                "url": reverse(name) + "?" + urlencode({"list": item.kind, "q": item.number, "open": item.number}) + f"#item-{item.pk}",
                "sub": " · ".join(part for part in (item.section, item.reference[:80]) if part), "badge": None, "program": "",
                "cells": [item.get_kind_display()],
            } for item in qs[start:stop]]

        def csv():
            return ["List", "Item", "Section", "Wording", "Reference", "Controls"], (
                [i.get_kind_display(), i.number, i.section, i.text, i.reference, i.controls] for i in qs.iterator())

        return Found(count=qs.count(), rows=rows, csv=csv)


# --------------------------------------------------------------------------- #
# Evidence
# --------------------------------------------------------------------------- #
class Evidence(Kind):
    key, label, icon = "evidence", "Evidence", "archive"
    columns = ["Kind", "Handed in"]
    nowrap = frozenset({"Handed in"})
    fields = frozenset({"host"})
    about = "the files of the evidence repository by name, by what the person handing them in wrote, and by SHA-256"

    def find(self, ctx: Ctx) -> Found:
        from artifacts.models import Artifact

        qs = Artifact.objects.filter(system_id__in=ctx.ids)
        for word in ctx.query.words:
            cond = _words([word], "name", "note", "uploaded_by")
            if len(word) >= 8 and all(ch in "0123456789abcdef" for ch in word.lower()):
                cond |= Q(sha256__istartswith=word)
            qs = qs.filter(cond)
        for value in ctx.query.values("host"):
            qs = qs.filter(Q(asset__hostname__icontains=value) | Q(pk__in=Artifact.objects.filter(subjects__asset__hostname__icontains=value).values("pk")))
        qs = qs.order_by("-uploaded_at", "-pk")

        def rows(start: int, stop: int) -> list:
            return [{
                "title": item.name, "url": ctx.go(item.system_id, reverse("artifact", args=[item.pk])),
                "sub": " · ".join(part for part in (item.note[:120], f"by {item.uploaded_by}" if item.uploaded_by else "", "withdrawn" if item.withdrawn_at else "") if part),
                "badge": None, "program": ctx.acronym(item.system_id),
                "cells": [item.get_kind_display(), _day(item.uploaded_at)],
            } for item in qs[start:stop]]

        def csv():
            header = ["Program", "File", "Kind", "Handed in", "By", "Size", "SHA-256", "Note"]
            return header, ([ctx.acronym(i.system_id), i.name, i.get_kind_display(), i.uploaded_at, i.uploaded_by, i.size, i.sha256, i.note] for i in qs.iterator(chunk_size=2000))

        return Found(count=qs.count(), rows=rows, csv=csv)


# --------------------------------------------------------------------------- #
# Deployments
# --------------------------------------------------------------------------- #
class Deployments(Kind):
    key, label, icon = "deployments", "Deployments", "boxes"
    columns = ["Systems", "Planned for"]
    nowrap = frozenset({"Planned for"})
    fields = frozenset({"host"})
    about = "New System Certification: deployments by name, change or work order, description and the systems in them"

    def find(self, ctx: Ctx) -> Found:
        from deployment.models import Deployment, Member

        qs = Deployment.objects.filter(system_id__in=ctx.ids)
        for word in ctx.query.words:
            qs = qs.filter(_words([word], "name", "reference", "description") | Q(pk__in=Member.objects.filter(_host_q(word, "asset__")).values("deployment_id")))
        for value in ctx.query.values("host"):
            qs = qs.filter(pk__in=Member.objects.filter(_host_q(value, "asset__")).values("deployment_id"))
        qs = qs.annotate(n_members=Count("members")).order_by("-created_at", "-pk")

        def rows(start: int, stop: int) -> list:
            return [{
                "title": item.name, "url": ctx.go(item.system_id, reverse("deployment_detail", args=[item.pk])),
                "sub": " · ".join(part for part in (item.get_scenario_display(), item.reference, "cancelled" if item.cancelled else "") if part),
                "badge": None, "program": ctx.acronym(item.system_id),
                "cells": [str(item.n_members), _day(item.planned_for) or "–"],
            } for item in qs[start:stop]]

        def csv():
            header = ["Program", "Deployment", "Scenario", "Change or work order", "Systems", "Planned for", "Created", "Cancelled"]
            return header, ([ctx.acronym(i.system_id), i.name, i.get_scenario_display(), i.reference, i.n_members, i.planned_for, i.created_at, "yes" if i.cancelled else ""]
                            for i in qs.iterator(chunk_size=2000))

        return Found(count=qs.count(), rows=rows, csv=csv)


# --------------------------------------------------------------------------- #
# Pages of the application: what the search box in the top bar finds (core/find.py), as the last and smallest group
# --------------------------------------------------------------------------- #
class Pages(Kind):
    key, label, icon = "pages", "Pages", "app-window"
    columns = []
    per_program = False
    about = "the pages of the application, as the search box in the top bar finds them"

    def skipped(self, ctx: Ctx) -> str:
        return "a field word is not about pages" if ctx.query.used else ""

    def find(self, ctx: Ctx) -> Found:
        from core import find

        words = find.norm(" ".join(ctx.query.words)).split()
        if not words:
            return Found()
        user = ctx.request.user
        found = find.rank(find.places(user), words)

        def rows(start: int, stop: int) -> list:
            return [{"title": place["label"], "url": place["url"], "sub": " › ".join(place["path"]), "badge": None, "program": "", "cells": []}
                    for place in found[start:stop]]

        return Found(count=len(found), rows=rows)


# The kinds, in the order the page shows them: what is in the environment first, what is written about it next, the
# reference data and the pages last.
KINDS: list[Kind] = [Software(), Vulnerabilities(), StigFindings(), Hosts(), Poam(), RiskAcceptances(), Controls(), Inspection(), Evidence(), Deployments(), Pages()]
BY_KEY = {kind.key: kind for kind in KINDS}
# other names a kind answers to after `kind:`
KIND_ALIASES = {
    "vuln": "vulns", "vulnerability": "vulns", "vulnerabilities": "vulns", "scan": "vulns", "scans": "vulns", "cve": "vulns", "cves": "vulns", "plugin": "vulns",
    "stig": "stigs", "sv": "stigs", "svs": "stigs", "finding": "stigs", "findings": "stigs", "rule": "stigs", "rules": "stigs",
    "host": "hosts", "system": "hosts", "systems": "hosts", "asset": "hosts", "assets": "hosts", "machine": "hosts",
    "sw": "software", "package": "software", "packages": "software", "app": "software",
    "control": "controls", "cci": "controls", "ccis": "controls", "poa&m": "poam", "poams": "poam", "acceptance": "risk", "acceptances": "risk", "ra": "risk",
    "checklist": "inspection", "item": "inspection", "items": "inspection", "artifact": "evidence", "artifacts": "evidence", "file": "evidence", "files": "evidence",
    "deployment": "deployments", "page": "pages",
}


def register(kind: Kind, after: str = "", aliases: tuple = ()) -> None:
    """Add a kind to the search from the application that holds its data, e.g. from its AppConfig.ready():

        from core.search.kinds import register
        register(ContainerImages(), after="vulns", aliases=("container", "containers", "image", "images"))

    The page, its tabs, `kind:` and the CSV pick it up. Registering the same key again replaces the kind."""
    for position, known in enumerate(KINDS):
        if known.key == kind.key:
            KINDS[position] = kind
            break
    else:
        at = next((position + 1 for position, known in enumerate(KINDS) if known.key == after), len(KINDS) - 1)
        KINDS.insert(at, kind)
    BY_KEY[kind.key] = kind
    for alias in aliases:
        KIND_ALIASES[alias.lower()] = kind.key


# Containers are added with `register` (above) by the containers application (containers/search.py).


def kind_key(word: str) -> str:
    low = (word or "").strip().lower()
    return low if low in BY_KEY else KIND_ALIASES.get(low, "")


__all__ = ["BY_KEY", "Ctx", "Found", "KINDS", "Kind", "kind_key", "register", "version_test"]
