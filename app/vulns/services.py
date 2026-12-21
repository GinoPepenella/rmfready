"""Applying a Nessus scan to the vulnerability ledger.

Findings are tracked per asset + plugin + port across scans, so each one has a
first-seen date (for ageing / SLA), is re-confirmed by later scans, and is
closed automatically when a later scan of the same host no longer reports it.
"""
from __future__ import annotations

from collections import Counter

from django.db import transaction
from django.utils import timezone

from core.models import Asset

from . import history
from .models import Plugin, Scan, ScanHost, VulnFinding
from .parsers import NessusParseError, ParsedHost, iter_nessus, plugin_fields

PLUGIN_UPDATE_FIELDS = [
    "name", "family", "severity", "synopsis", "description", "solution", "see_also", "cvss_base", "cvss3_base",
    "cves", "iavm", "stig_severity", "exploit_available", "known_exploited", "patch_published", "vuln_published",
    "plugin_modified", "updated_at",
]
FINDING_UPDATE_FIELDS = ["severity", "state", "first_seen", "last_seen", "fixed_at", "last_scan", "plugin_output", "svc_name", "earlier"]


class _PluginCache:
    """Create/refresh Plugin rows at most once per import."""

    def __init__(self):
        self.pk = dict(Plugin.objects.values_list("plugin_id", "pk"))
        self.touched: set[int] = set()

    def ensure(self, items, *, older: bool = False) -> None:
        """`older`: the items are of a scan older than what is on file. Plugins it is the first to name are made; one that
        is known keeps what a newer scan said of it."""
        new: dict[int, Plugin] = {}
        refresh: dict[int, dict] = {}
        for item in items:
            if item.plugin_id in self.touched or (older and item.plugin_id in self.pk):
                continue
            self.touched.add(item.plugin_id)
            fields = plugin_fields(item)
            if item.plugin_id in self.pk:
                refresh[item.plugin_id] = fields
            else:
                new[item.plugin_id] = Plugin(plugin_id=item.plugin_id, **fields)
        if new:
            Plugin.objects.bulk_create(new.values(), batch_size=500, ignore_conflicts=True)
            self.pk.update(Plugin.objects.filter(plugin_id__in=list(new)).values_list("plugin_id", "pk"))
        if refresh:
            now = timezone.now()
            rows = list(Plugin.objects.filter(plugin_id__in=list(refresh)))
            for row in rows:
                for name, value in refresh[row.plugin_id].items():
                    setattr(row, name, value)
                row.updated_at = now
            Plugin.objects.bulk_update(rows, PLUGIN_UPDATE_FIELDS, batch_size=200)


def _apply_host(scan: Scan, host: ParsedHost, *, system, plugins: _PluginCache, auto_close: bool, now, tz, stats: Counter,
                partial: bool = False) -> None:
    """Apply what one scan saw on one host. `partial`: the results are an export an analyst may have filtered (a CSV),
    not the scan itself: its findings are added and refreshed, nothing is closed for being absent, and what is known
    about how the host was last scanned is left as it is."""
    ended = host.ended(tz) or now
    asset, created = Asset.resolve(
        system,
        hostname=host.hostname,
        fqdn=host.fqdn,
        ip=host.ip,
        mac=host.mac,
        os_name=host.os_name,
        fallback=host.name,
        serial=host.machine.get("serial", ""),
        hardware_id=host.machine.get("hardware_id", ""),
        when=ended,
    )
    if created:
        stats["new_assets"] += 1
    started = host.started(tz) or ended
    credentialed = host.credentialed
    by_sev = Counter(item.severity for item in host.items)
    is_newest = asset.last_scan_at is None or ended >= asset.last_scan_at

    record = ScanHost(
        scan=scan,
        asset=asset,
        name=host.name[:255],
        ip=host.ip[:64],
        os_name=host.os_name,
        started_at=started,
        ended_at=ended,
        credentialed=credentialed,
        plugin_feed=host.plugin_feed,
        scanner_version=host.scanner_version,
        critical=by_sev[4],
        high=by_sev[3],
        medium=by_sev[2],
        low=by_sev[1],
        is_latest=is_newest,
        applied=is_newest,
    )
    stats["hosts"] += 1
    stats["info_skipped"] += host.info_items
    stats["compliance_skipped"] += host.compliance_items
    if credentialed:
        stats["credentialed"] += 1
    for sev, count in by_sev.items():
        stats[f"sev{sev}"] += count

    if not is_newest:
        # (5.8) not what is open now, and what was open then: its findings go into the history (vulns/history.py)
        plugins.ensure(host.items, older=True)
        newest_whole = history.backfill(scan, asset, host, plugins.pk, ended, credentialed=bool(credentialed), partial=partial, auto_close=auto_close, stats=stats)
        record.note = history.PARTIAL_OLDER_NOTE if partial else history.NOTE
        record.save()
        if newest_whole:            # (only exports are newer, and an export does not say how the host was scanned)
            Asset.objects.filter(pk=asset.pk).update(last_scan_credentialed=bool(credentialed))
            if host.sightings:
                from containers import nessus as container_nessus

                container_nessus.record(system, asset, container_nessus.unknown(asset, host.sightings), ended, whole=False)
        stats["historical_hosts"] += 1
        return

    # what the scan said of container engines on the host (containers/nessus.py): informational, so not a finding
    if host.sightings or (credentialed and not partial):
        from containers import nessus as container_nessus

        stats["container_hosts"] += 1 if container_nessus.record(system, asset, host.sightings, ended, whole=bool(credentialed) and not partial) else 0

    plugins.ensure(host.items)
    existing = {(f.plugin_id, f.port, f.protocol): f for f in VulnFinding.objects.filter(asset=asset)}
    seen: set[tuple[int, int, str]] = set()
    to_create: list[VulnFinding] = []
    to_update: list[VulnFinding] = []

    for item in host.items:
        key = (plugins.pk[item.plugin_id], item.port, item.protocol)
        seen.add(key)
        finding = existing.get(key)
        if finding is None:
            to_create.append(
                VulnFinding(
                    system=system,
                    asset=asset,
                    plugin_id=key[0],
                    port=item.port,
                    protocol=item.protocol,
                    svc_name=item.svc_name,
                    severity=item.severity,
                    state=VulnFinding.State.OPEN,
                    # an export that says when the scanner first saw the finding keeps its real age
                    first_seen=min(item.meta.get("first_seen") or ended, ended),
                    last_seen=ended,
                    last_scan=scan,
                    plugin_output=item.plugin_output,
                    counted=asset.lifecycle == Asset.Lifecycle.ACTIVE,      # (a system a deployment is still bringing in: core/derived.py)
                )
            )
            stats["new"] += 1
            continue
        if finding.state == VulnFinding.State.FIXED:
            if finding.fixed_at:
                finding.earlier = [*(finding.earlier or []), [finding.first_seen.isoformat(), finding.fixed_at.isoformat()]]
            finding.state = VulnFinding.State.OPEN
            finding.first_seen = ended  # a regression starts a new clock
            finding.fixed_at = None
            stats["reopened"] += 1
        else:
            stats["still_open"] += 1
        finding.severity = item.severity
        finding.last_seen = ended
        finding.last_scan = scan
        finding.plugin_output = item.plugin_output
        finding.svc_name = item.svc_name
        to_update.append(finding)

    # Anything previously open that this scan did not report is treated as fixed,
    # unless the scan lost credentials: an unauthenticated scan cannot see local
    # checks, so their absence proves nothing.
    lost_credentials = bool(asset.last_scan_credentialed) and not credentialed and not partial
    if partial:
        record.note = history.PARTIAL_NOTE
    elif auto_close and not lost_credentials:
        for key, finding in existing.items():
            if key not in seen and finding.state == VulnFinding.State.OPEN:
                finding.state = VulnFinding.State.FIXED
                finding.fixed_at = ended
                to_update.append(finding)
                stats["fixed"] += 1
    elif lost_credentials:
        record.note = "This scan saw less of the host than the previous one; findings it did not report were left open."
        stats["credential_regressions"] += 1

    if to_create:
        VulnFinding.objects.bulk_create(to_create, batch_size=1000)
    if to_update:
        VulnFinding.objects.bulk_update(to_update, FINDING_UPDATE_FIELDS, batch_size=500)

    ScanHost.objects.filter(asset=asset, is_latest=True).update(is_latest=False)
    record.save()
    if partial:
        Asset.objects.filter(pk=asset.pk).update(last_scan_at=ended)
    else:
        Asset.objects.filter(pk=asset.pk).update(last_scan_at=ended, last_scan_credentialed=bool(credentialed))


@transaction.atomic
def import_nessus(source, *, system, filename: str = "", sha256: str = "", auto_close: bool = True, now=None, events=None,
                  partial: bool = False, only=None) -> dict:
    """Import a .nessus file (path or binary file object) for one ATO.

    `events` replaces the file with results already read into the parser's events (vulns/csvscan.py reads a CSV
    export into them); `partial` then says the results are an export, not a whole scan (see `_apply_host`).
    `only` is a test of a host (name, address, full name): hosts it does not pass are left out, as when a scan of a
    whole network is applied to one of the ATOs on it (vulns/tenable.py).
    """
    now = now or timezone.now()
    on_file = Scan.objects.filter(system=system, file_sha256=sha256) if sha256 else Scan.objects.none()
    if on_file.exists():
        if not ScanHost.objects.filter(scan__in=on_file, note=history.NOTE_BEFORE).exists():
            return {"type": "nessus", "skipped": "this scan file has already been imported"}
        on_file.delete()            # kept by a version that did not put an older scan into the history: it is read again, and is

    tz = timezone.get_current_timezone()
    scan = Scan.objects.create(system=system, source_filename=(filename or "")[:255], file_sha256=sha256, imported_at=now)
    plugins = _PluginCache()
    stats: Counter = Counter()
    first = last = None

    for kind, payload in (iter_nessus(source) if events is None else events):
        if kind == "report":
            scan.name = (payload or "")[:255]
        elif kind == "policy":
            scan.policy = (payload or "")[:255]
        elif kind == "host":
            if only is not None and not only(payload.hostname or payload.name, payload.ip, payload.fqdn):
                stats["left_out"] += 1
                continue
            _apply_host(scan, payload, system=system, plugins=plugins, auto_close=auto_close and not partial, now=now, tz=tz,
                        stats=stats, partial=partial)
            ended = payload.ended(tz)
            started = payload.started(tz)
            if started and (first is None or started < first):
                first = started
            if ended and (last is None or ended > last):
                last = ended

    if not stats["hosts"]:
        if stats["left_out"]:
            scan.delete()
            raise NessusParseError(f"None of the scan's {stats['left_out']} hosts is among the hosts named for this ATO.")
        raise NessusParseError("The scan file contains no hosts.")

    scan.started_at = first
    scan.ended_at = last or now
    scan.host_count = stats["hosts"]
    scan.credentialed_count = stats["credentialed"]
    scan.critical, scan.high, scan.medium, scan.low = stats["sev4"], stats["sev3"], stats["sev2"], stats["sev1"]
    scan.save()

    warnings = []
    # (Whether a host was scanned with credentials is not reported or scored: appliances are scanned without them
    # by design. It is still used above, silently, so that a scan that lost its credentials does not close findings
    # it could no longer see.)
    if stats["historical_hosts"]:
        warnings.append(f"An older scan, of {timezone.localtime(scan.ended_at):%-d %b %Y}: {stats['historical_hosts']} host{'s have' if stats['historical_hosts'] != 1 else ' has'} "
                        "a newer one on file. What it found was added to the timeline; what is open now did not change.")
    if partial:
        scan.policy = scan.policy or history.EXPORT_POLICY
        scan.save(update_fields=["policy"])
        warnings.append("This is an export of scan results, not a scan file: its findings were added and refreshed, and none was "
                        "closed for being absent from it. A .nessus scan of the same hosts closes what is fixed.")
    return {
        "type": "nessus",
        "format": "csv" if partial else "nessus",
        "scan": scan.name or filename,
        "scan_id": scan.pk,
        "hosts": stats["hosts"],
        "new_assets": stats["new_assets"],
        "critical": stats["sev4"],
        "high": stats["sev3"],
        "medium": stats["sev2"],
        "low": stats["sev1"],
        "new_findings": stats["new"],
        "reopened": stats["reopened"],
        "still_open": stats["still_open"],
        "fixed": stats["fixed"],
        "scan_date": timezone.localtime(scan.ended_at).date().isoformat(),
        "history_hosts": stats["historical_hosts"],
        "history_findings": stats["history_findings"],
        "history_longer": stats["history_longer"],
        "hosts_left_out": stats["left_out"],
        "info_items_skipped": stats["info_skipped"],
        "compliance_items_skipped": stats["compliance_skipped"],
        "warnings": warnings,
    }
