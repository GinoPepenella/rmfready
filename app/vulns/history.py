"""Older scans in the history of a host (5.8).

Scans are not always brought in as they were made: last year's scans are uploaded after this year's, or all of them
together in one archive. What a host's newest scan says decides what is open now, whichever order they come in. An older
scan says what was open *then*: what it reported and no later scan does was open from its day until the next scan that
did not report it; what it reported and the next scan reports too has been open since its day, not since the later one's.

`backfill` puts the results of one older scan of a host in their place among what is on file, so that what is open now, and
the history of every finding, read the same as if the scans had been imported in the order they were made. A finding holds the times it was
open: `earlier` (those that ended and came back), then `first_seen` to `fixed_at`.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from core.models import Asset

from .models import ScanHost, VulnFinding

# What a host of an older scan says of itself on the Scans page (and what versions before 5.8, which kept such a host and
# did not put it in the history, said of it: importing such a file again puts it there).
NOTE = "Older than the newest scan of this host: what it found is in the timeline."
NOTE_BEFORE = "Older than the scan already on file for this host; kept as history only."
PARTIAL_NOTE = "An export of results: findings were added and refreshed, none closed."
PARTIAL_OLDER_NOTE = "An export of results, older than the newest scan of this host: what it found is in the timeline, and it closed nothing."
EXPORT_POLICY = "Exported results (CSV)"


def _when(value) -> datetime:
    return datetime.fromisoformat(value) if isinstance(value, str) else value


def spans(finding: VulnFinding) -> list[list]:
    """[[opened, fixed or None], ...], oldest first."""
    out = [[_when(start), _when(end)] for start, end in finding.earlier or []]
    out.append([finding.first_seen, finding.fixed_at if finding.state == VulnFinding.State.FIXED else None])
    return sorted(out, key=lambda span: span[0])


def _store(finding: VulnFinding, held: list[list]) -> None:
    held = sorted(held, key=lambda span: span[0])
    *before, last = held
    finding.earlier = [[start.isoformat(), end.isoformat()] for start, end in before if end is not None]
    finding.first_seen, finding.fixed_at = last
    finding.state = VulnFinding.State.OPEN if last[1] is None else VulnFinding.State.FIXED


@dataclass
class Later:
    """A scan of the host later than the one being put in its place, as far as it decides what that one adds."""

    when: datetime
    credentialed: bool = True
    closes: bool = False            # what it does not report, it says is fixed
    whole: bool = True              # not an export of results


def _chain(asset: Asset, findings, at, *, credentialed: bool, partial: bool) -> tuple[list[datetime], bool, list[Later]]:
    """The other scans of the host around one that ended `at`: when the earlier ones ran, whether the last whole one of
    them had credentials, and the later ones. A scan that lost its credentials closes nothing (vulns/services.py), so which
    scan comes before it matters: the one being added may be that."""
    rows = list(ScanHost.objects.filter(asset=asset).exclude(ended_at=None).exclude(note=NOTE_BEFORE).order_by("ended_at", "id")
                .values_list("ended_at", "credentialed", "note", "scan__policy"))
    earlier = [when for when, _cred, _note, _policy in rows if when <= at]
    known = False
    later = []
    for when, cred, note, policy in rows:
        whole = note not in (PARTIAL_NOTE, PARTIAL_OLDER_NOTE) and policy != EXPORT_POLICY
        if when > at:
            later.append(Later(when, credentialed=bool(cred), whole=whole))
        elif whole:
            known = bool(cred)
    # A scan whose record was cleaned up (core/retention.py) is still known by what it opened and closed.
    on_file = {one.when for one in later}
    held = [span for finding in findings for span in spans(finding)]
    ended = {end for _start, end in held if end is not None and end > at}
    started = {start for start, _end in held if start > at}
    if asset.last_scan_at and asset.last_scan_at > at and asset.last_scan_at not in on_file:
        ended.add(asset.last_scan_at)
    later += [Later(when) for when in ended - on_file] + [Later(when, whole=False) for when in started - ended - on_file]
    later.sort(key=lambda one: one.when)
    sight = known if partial else credentialed
    for one in later:
        if one.whole:
            one.closes = not (sight and not one.credentialed)
            sight = one.credentialed
    return earlier, known, later


def _reported(finding: VulnFinding, held: list[list], later: Later) -> bool:
    """Whether a later scan reported the finding, as what is on file says it."""
    span = next((span for span in held if span[0] <= later.when and (span[1] is None or later.when < span[1])), None)
    if span is None or later.when > finding.last_seen:
        return False
    # an export that did not report it left it open all the same: it is only known to have when the finding begins or ends with it
    return later.whole or later.when in (span[0], finding.last_seen)


def backfill(scan, asset: Asset, host, plugin_pks: dict[int, int], at, *, credentialed: bool, partial: bool, auto_close: bool, stats) -> bool:
    """Put what an older scan of `asset`, ended `at`, reported into the history of its findings: from its day on, the scans
    after it are gone through again, as they would have been had this one been there. What the newest scan reports stays
    open, and what it closed stays closed. Returns whether this is the newest whole scan (every later one is an export)."""
    existing = {(f.plugin_id, f.port, f.protocol): f for f in VulnFinding.objects.filter(asset=asset)}
    earlier, known, later = _chain(asset, existing.values(), at, credentialed=credentialed, partial=partial)
    closes = auto_close and not partial and not (known and not credentialed)
    items: dict[tuple[int, int, str], object] = {}
    for item in host.items:
        items.setdefault((plugin_pks[item.plugin_id], item.port, item.protocol), item)
    create, update = [], []
    for key in {**existing, **items}:
        finding, item = existing.get(key), items.get(key)
        held = spans(finding) if finding is not None else []
        now_on = [span[:] for span in held if span[0] <= at]
        since = None
        if now_on and (now_on[-1][1] is None or now_on[-1][1] > at):
            since = now_on.pop()[0]                         # open on the day of this scan, as far as was known
        if item is not None and since is None:
            # an export that says when the scanner first saw the finding keeps its real age
            since = at if now_on else min(item.meta.get("first_seen") or at, at)
        elif item is None and since is not None and closes and any(when >= since for when in earlier):
            # (where no scan on file had reported it yet, its age is what a later export said of it: this scan does not deny that)
            now_on.append([since, at])
            since = None
        for one in later:
            if finding is not None and _reported(finding, held, one):
                since = since or one.when
            elif one.closes and since is not None:
                now_on.append([since, one.when])
                since = None
        if since is not None:
            now_on.append([since, None])
        if finding is None:
            finding = VulnFinding(
                system_id=asset.system_id, asset=asset, plugin_id=key[0], port=item.port, protocol=item.protocol, svc_name=item.svc_name, severity=item.severity,
                last_seen=at, last_scan=scan, plugin_output=item.plugin_output, counted=asset.lifecycle == Asset.Lifecycle.ACTIVE)
            create.append(finding)
            stats["history_findings"] += 1
        else:
            if item is not None and at > finding.last_seen:
                # no scan after this one reports it: what it said of the finding is the last word on it
                finding.last_seen, finding.last_scan = at, scan
                finding.severity, finding.plugin_output, finding.svc_name = item.severity, item.plugin_output, item.svc_name
            elif now_on == held:
                continue
            update.append(finding)
            if item is not None and now_on != held:
                stats["history_findings" if len(now_on) > len(held) else "history_longer"] += 1
        _store(finding, now_on)
    if create:
        VulnFinding.objects.bulk_create(create, batch_size=1000)
    if update:
        VulnFinding.objects.bulk_update(update, ["state", "first_seen", "last_seen", "fixed_at", "earlier", "severity", "plugin_output", "svc_name", "last_scan"],
                                        batch_size=500)
    return not partial and not any(one.whole for one in later)
