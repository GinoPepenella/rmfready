"""What was open on the day of each scan and each checklist of an ATO (5.8).

The daily snapshots (posture/models.py) begin on the day the program first saw the ATO. The evidence reaches further back:
a scan carries the date it ran, a checklist the date of its checks or of its file. From those this works out how many
findings were open at the end of every day that brought evidence, so that a year of old scans uploaded this morning shows
as the year it was, whichever order the files came in and whether they came in one archive or one by one.

It is counted from what is on file, every time the data changes, and stored nowhere: a scan undone or removed is out of it
again. Nothing is guessed: a system counts from the first scan or checklist of it, and no score is given to a day the
program did not see. The last point is today, as every other page counts it.

Left out as everywhere else: what does not count (a STIG taken out of the metrics, a system still being deployed, a
whitelisted host); a risk-accepted finding, from the day it was accepted; and what an ongoing POA&M item documents. The
POA&M does not say since when, so that is left out of every day: the line would otherwise fall on the day the file came in.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta

from django.core.cache import cache
from django.utils import timezone

from core.models import Asset, DataVersion, System

VULN = {4: "critical", 3: "high", 2: "medium", 1: "low"}
STIG = {1: "cat1_stig", 2: "cat2_stig", 3: "cat3_stig"}
VULN_KEYS = [*VULN.values(), *(f"{name}_unique" for name in VULN.values())]
STIG_KEYS = list(STIG.values())
MAX_POINTS = 60


@dataclass
class Timeline:
    """`days`: every day that brought evidence, oldest first. `values[key][i]`: what was open at the end of days[i], None
    while there was no evidence of that kind yet."""

    days: list[date] = field(default_factory=list)
    values: dict[str, list] = field(default_factory=dict)
    vuln_days: set = field(default_factory=set)
    stig_days: set = field(default_factory=set)

    def at(self, day: date, key: str):
        """The figure as it stood at the end of `day`, or None when nothing on file says."""
        index = bisect_right(self.days, day) - 1
        return self.values[key][index] if index >= 0 and key in self.values else None

    def series(self, keys: list[str], today: dict | None = None, *, since: date | None = None) -> dict | None:
        """{'days': [iso], key: [...]} for a chart: the days that brought evidence of these figures, and today as `today`
        (a headline, posture.services.headline) gives it. None where there is no progression to draw: fewer than two days."""
        of_kind = set()
        if any(key in VULN_KEYS for key in keys):
            of_kind |= self.vuln_days
        if any(key in STIG_KEYS for key in keys):
            of_kind |= self.stig_days
        now = timezone.localdate()
        days = [day for day in self.days if day in of_kind and (since is None or day >= since)]
        if today is not None:
            days = [day for day in days if day < now]
        days = thin(days, MAX_POINTS - 1)
        out = {"days": [day.isoformat() for day in days], **{key: [self.at(day, key) for day in days] for key in keys}}
        if today is not None:
            out["days"].append(now.isoformat())
            for key in keys:
                out[key].append(today.get(key))
        return out if len(out["days"]) > 1 else None


def thin(days: list[date], keep: int) -> list[date]:
    """At most `keep` of the days, evenly spread, the first and the last among them."""
    if len(days) <= keep:
        return days
    step = (len(days) - 1) / (keep - 1)
    return [days[round(i * step)] for i in range(keep)]


def _ends(days: list[date]) -> list[datetime]:
    tz = timezone.get_current_timezone()
    return [timezone.make_aware(datetime.combine(day + timedelta(days=1), time.min), tz) for day in days]


def _accepted_from(system: System) -> dict[int, datetime]:
    """When each risk acceptance of the ATO took effect."""
    from risk.models import RiskAcceptance

    tz = timezone.get_current_timezone()
    return {ra.pk: timezone.make_aware(datetime.combine(ra.approved_on, time.min), tz) if ra.approved_on else ra.created_at
            for ra in RiskAcceptance.objects.filter(system=system).only("pk", "approved_on", "created_at")}


def of(system: System) -> Timeline:
    """The timeline of one ATO, kept until any data changes."""
    key = f"timeline:{system.pk}:{DataVersion.current()}:{timezone.localdate().isoformat()}"
    found = cache.get(key)
    if found is None:
        found = build(system)
        cache.set(key, found, 900)
    return found


def build(system: System) -> Timeline:
    from risk import services as risk_services
    from stigs.models import Checklist, ChecklistRun, Finding
    from stigs.parsers import qualifier_key
    from vulns.history import NOTE_BEFORE
    from vulns.models import ScanHost, VulnFinding

    out = Timeline()
    live = set(Asset.operational.filter(system=system).values_list("pk", flat=True))
    unlisted = set(risk_services.whitelisted_assets(system))
    accepted_from = _accepted_from(system)

    # ------------------------------------------------------------------ the days there is evidence of
    scanned = [timezone.localtime(when).date() for when in ScanHost.objects.filter(asset__system=system, asset__in=live - unlisted).exclude(ended_at=None)
               .exclude(note=NOTE_BEFORE).values_list("ended_at", flat=True).distinct()]
    out.vuln_days = set(scanned)
    current = {}
    for c in Checklist.objects.filter(system=system, counted=True).only("pk", "asset_id", "benchmark_id", "qualifier", "evaluated_at", "dated_at", "imported_at"):
        current[(c.asset_id, c.benchmark_id, qualifier_key(c.qualifier))] = c
    chains: dict[tuple, list] = defaultdict(list)
    for run in ChecklistRun.objects.filter(system=system).order_by("ran_at", "id"):
        where = (run.asset_id, run.benchmark_id, qualifier_key(run.qualifier))
        if where in current:                    # (a checklist that was taken away, or does not count, has no history here either)
            chains[where].append((run.ran_at, run.open_rules))
    for where, checklist in current.items():
        chains[where].append((checklist.dated or checklist.imported_at, checklist.pk))
    out.stig_days = {timezone.localtime(when).date() for chain in chains.values() for when, _what in chain}
    out.days = sorted(out.vuln_days | out.stig_days)
    if not out.days:
        return out
    ends, count = _ends(out.days), len(out.days)

    def spread(start, end) -> tuple[int, int]:
        """The days a finding open from `start` to `end` was open at the end of: [from, to)."""
        return bisect_right(ends, start), (count if end is None else bisect_left(ends, end))

    # ------------------------------------------------------------------ vulnerabilities, from the history of each finding
    change = {key: [0] * (count + 1) for key in [*VULN.values(), *STIG.values()]}
    once: dict[tuple[int, int], int] = defaultdict(int)        # (severity, plugin) -> a bit for every day it was open somewhere
    rows = VulnFinding.objects.filter(system=system, counted=True).values_list(
        "asset_id", "plugin_id", "severity", "state", "first_seen", "fixed_at", "last_seen", "earlier", "accepted", "accepted_ra", "accepted_wl")
    for asset_id, plugin_id, severity, state, first_seen, fixed_at, last_seen, earlier, accepted, accepted_ra, accepted_wl in rows.iterator(chunk_size=5000):
        if severity not in VULN or asset_id in unlisted or accepted_wl is not None or (accepted and accepted_ra not in accepted_from):
            continue
        until = (fixed_at or last_seen) if state == VulnFinding.State.FIXED else (accepted_from[accepted_ra] if accepted else None)
        spans = [(datetime.fromisoformat(start), datetime.fromisoformat(end)) for start, end in earlier or []]
        for start, end in [*spans, (first_seen, until)]:
            begin, stop = spread(start, end)
            if stop <= begin:
                continue
            change[VULN[severity]][begin] += 1
            change[VULN[severity]][stop] -= 1
            once[(severity, plugin_id)] |= (1 << stop) - (1 << begin)
    for (severity, _plugin), bits in once.items():
        line = out.values.setdefault(f"{VULN[severity]}_unique", [0] * count)
        for i in range(count):
            if bits >> i & 1:
                line[i] += 1

    # ------------------------------------------------------------------ STIG findings, from each checklist and those before it
    open_now: dict[int, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    taken: dict[tuple[int, int], datetime | None] = {}         # since when it is accepted; None: on the POA&M, left out of every day
    for checklist_id, rule_id, asset_id, cat, accepted, accepted_ra in Finding.objects.filter(
            system=system, counted=True, status=Finding.Status.OPEN).values_list("checklist_id", "rule_id", "asset_id", "severity", "accepted", "accepted_ra").iterator(chunk_size=5000):
        open_now[checklist_id][str(cat)].append(rule_id)
        if accepted:
            taken[(asset_id, rule_id)] = accepted_from.get(accepted_ra)
    for (asset_id, _benchmark, _qualifier), chain in chains.items():
        chain.sort(key=lambda link: link[0])
        if asset_id not in live:
            continue
        for i, (when, what) in enumerate(chain):
            begin, stop = spread(when, chain[i + 1][0] if i + 1 < len(chain) else None)
            if stop <= begin:
                continue                        # another one the same day
            rules = open_now.get(what, {}) if isinstance(what, int) else what
            for cat, key in STIG.items():
                for rule_id in rules.get(str(cat), ()):
                    if (asset_id, rule_id) not in taken:
                        ends_at = stop
                    elif (off := taken[(asset_id, rule_id)]) is None:
                        continue
                    else:
                        ends_at = min(stop, max(begin, bisect_left(ends, off)))
                    if ends_at > begin:
                        change[key][begin] += 1
                        change[key][ends_at] -= 1

    for key, steps in change.items():
        running, line = 0, []
        for i in range(count):
            running += steps[i]
            line.append(running)
        out.values[key] = line
    for key in VULN_KEYS:
        out.values.setdefault(key, [0] * count)
    # no figure before the first evidence of its kind: nothing was known, which is not the same as nothing open
    for keys, when in ((VULN_KEYS, out.vuln_days), (STIG_KEYS, out.stig_days)):
        first = out.days.index(min(when)) if when else count
        for key in keys:
            out.values[key][:first] = [None] * first
    return out
