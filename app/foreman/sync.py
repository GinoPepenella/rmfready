"""Reading a Foreman server and tying what it holds to the assets, as epo/sync.py does for ePO:

    by its name          the short host name (Foreman names a host by its full name; the part before the first dot)
    by its full name     where the asset has one
    by its MAC address   where both sides hold one
    by its address       only where exactly one asset has that address and is known by nothing else

A reading replaces what was known of every host the server lists, and marks the ones it no longer lists as gone.
"""
from __future__ import annotations

import logging
import re
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from core.audit import audit
from core.models import Asset, DataVersion, normalize_hostname

from . import client as foreman_client
from .models import Host, Server, Sync

log = logging.getLogger("rmfready.foreman")
_MAC = re.compile(r"[^0-9a-f]")


def client_for(server: Server, transport=None) -> foreman_client.Client:
    from core import secrets

    return foreman_client.Client(server.base_url, server.username, secrets.reveal(server.secret), ca_file=server.ca_file,
                                 timeout=server.timeout or 60, transport=transport)


def check(server: Server, transport=None) -> dict:
    """Log in and note what answered. Raises ForemanError with a sentence a person can act on."""
    try:
        found = client_for(server, transport).check()
    except Exception as exc:
        server.status, server.message, server.checked_at = "failed", str(exc)[:2000], timezone.now()
        server.save(update_fields=["status", "message", "checked_at"])
        raise
    server.status, server.message, server.checked_at = "ok", "", timezone.now()
    server.info = {**(server.info or {}), **found}
    server.save(update_fields=["status", "message", "checked_at", "info"])
    return found


def _mac(value: str) -> str:
    return _MAC.sub("", (value or "").lower())


def correlate(server: Server | None = None) -> dict:
    """Tie every host Foreman lists to the asset it is. Returns {'matched', 'unmatched', 'changed'}."""
    from epo.sync import _chain

    hosts = Host.objects.filter(gone=False)
    if server is not None:
        hosts = hosts.filter(server=server)
    by_name: dict[str, list] = {}
    by_fqdn: dict[str, list] = {}
    by_ip: dict[str, list] = {}
    by_mac: dict[str, list] = {}
    for asset in Asset.objects.filter(system__is_active=True).select_related("system"):
        by_name.setdefault(asset.hostname, []).append(asset)
        if asset.fqdn:
            by_fqdn.setdefault(asset.fqdn.lower().rstrip("."), []).append(asset)
        if asset.ip_address:
            by_ip.setdefault(asset.ip_address, []).append(asset)
        for mac in re.split(r"[\s,;]+", asset.mac_address or ""):
            if len(_mac(mac)) == 12:
                by_mac.setdefault(_mac(mac), []).append(asset)
    matched = unmatched = changed = 0
    for row in hosts:
        found, how = None, ""
        candidates = by_name.get(row.host_key) or []
        if len(candidates) == 1:
            found, how = candidates[0], "name"
        elif len(candidates) > 1:
            agreeing = [a for a in candidates if (row.ip_address and a.ip_address == row.ip_address) or (a.fqdn and a.fqdn.lower().rstrip(".") == row.name.lower())]
            if len(agreeing) == 1:
                found, how = agreeing[0], "name"
            elif len(agreeing) > 1:
                owners = [a for a in agreeing if all(a.system_id == b.system_id or a.system_id in _chain(b.system) for b in agreeing)]
                if len(owners) == 1:
                    found, how = owners[0], "name"
        if found is None and "." in row.name:
            candidates = by_fqdn.get(row.name.lower().rstrip(".")) or []
            if len(candidates) == 1:
                found, how = candidates[0], "fqdn"
        if found is None and len(_mac(row.mac_address)) == 12:
            candidates = by_mac.get(_mac(row.mac_address)) or []
            if len(candidates) == 1:
                found, how = candidates[0], "mac"
        if found is None and row.ip_address:
            candidates = by_ip.get(row.ip_address) or []
            if len(candidates) == 1 and candidates[0].hostname == row.ip_address:
                found, how = candidates[0], "ip"
        asset_id, system_id = (found.pk, found.system_id) if found else (None, None)
        if row.asset_id != asset_id or row.system_id != system_id or row.matched_by != how:
            Host.objects.filter(pk=row.pk).update(asset_id=asset_id, system_id=system_id, matched_by=how)
            changed += 1
        matched += 1 if found else 0
        unmatched += 0 if found else 1
    if changed:
        DataVersion.bump()
    return {"matched": matched, "unmatched": unmatched, "changed": changed}


FIELDS = ("name", "ip", "mac", "os", "organization", "location", "hostgroup", "lifecycle_environment", "content_view", "content_source", "registered",
          "registered_at", "last_checkin", "last_report", "subscription_status", "global_status", "errata", "upgradable")


def store(server: Server, reading: foreman_client.Reading, now=None) -> dict:
    """Keep what a reading brought back. Returns {'hosts', 'new', 'gone'}."""
    now = now or timezone.now()
    known = {row.foreman_id: row for row in Host.objects.filter(server=server)}
    seen: set[int] = set()
    new = 0
    with transaction.atomic():
        for entry in reading.hosts:
            key = int(entry["id"])
            if not key or key in seen or not entry["name"]:
                continue
            seen.add(key)
            row = known.get(key)
            if row is None:
                row, new = Host(server=server, foreman_id=key), new + 1
            row.name, row.host_key = entry["name"][:255], normalize_hostname(entry["name"])[:255]
            row.ip_address, row.mac_address, row.os = entry["ip"][:64], entry["mac"][:64], entry["os"][:160]
            row.organization, row.location, row.hostgroup = entry["organization"][:160], entry["location"][:160], entry["hostgroup"][:300]
            row.lifecycle_environment, row.content_view, row.content_source = entry["lifecycle_environment"][:160], entry["content_view"][:300], entry["content_source"][:255]
            row.registered, row.registered_at, row.last_checkin, row.last_report = entry["registered"], entry["registered_at"], entry["last_checkin"], entry["last_report"]
            row.subscription_status, row.global_status = entry["subscription_status"][:80], entry["global_status"][:40]
            row.errata, row.upgradable, row.raw = entry["errata"], entry["upgradable"], _plain(entry["raw"])
            row.seen_at, row.gone = now, False
            row.save()
        gone = Host.objects.filter(server=server, gone=False).exclude(foreman_id__in=seen).update(gone=True)
    return {"hosts": len(seen), "new": new, "gone": gone}


def _plain(value):
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _details(server: Server, api: foreman_client.Client, reading: foreman_client.Reading) -> None:
    """A host tied to an asset whose list entry held no content facet (an older Katello lists less): asked one by one."""
    wanted = list(Host.objects.filter(server=server, gone=False, asset__isnull=False, registered=False).values_list("foreman_id", flat=True)[:foreman_client.MAX_DETAILS])
    lacking = {entry["id"] for entry in reading.hosts if not entry.get("has_content")}
    asked = 0
    for host_id in wanted:
        if host_id not in lacking:
            continue
        try:
            entry = api.detail(host_id)
        except foreman_client.ForemanError as exc:
            reading.notes.append(f"Host {host_id} could not be read on its own: {exc}")
            break
        asked += 1
        if entry.get("has_content"):
            store(server, foreman_client.Reading(hosts=[entry]))
    if asked:
        reading.notes.append(f"{asked} host{'s were' if asked != 1 else ' was'} read one by one for its content.")


def run(server: Server, by: str = "", transport=None, request=None) -> Sync:
    """One reading of a server, start to end. It never raises: what went wrong is on the record it returns."""
    record = Sync.objects.create(server=server, status="running", by=by[:150])
    now = timezone.now()
    try:
        api = client_for(server, transport)
        reading = api.read()
        kept = store(server, reading, now)
        tied = correlate(server)
        if reading.katello:
            _details(server, api, reading)
        record.status, record.hosts, record.matched = "ok", kept["hosts"], tied["matched"]
        record.message = " ".join(reading.notes)[:4000]
        server.status, server.message = "ok", ""
        server.info = {**(server.info or {}), "version": reading.version, "katello": reading.katello, "hosts": kept["hosts"], "matched": tied["matched"],
                       "unmatched": tied["unmatched"], "notes": reading.notes[:12]}
        server.synced_at = now
    except Exception as exc:  # noqa: BLE001 - a reading that fails is a line on the page, never a page that fails
        log.warning("Foreman %s could not be read: %s", server.name, exc)
        record.status, record.message = "failed", str(exc)[:4000]
        server.status, server.message = "failed", str(exc)[:2000]
    record.finished_at = server.checked_at = timezone.now()
    record.save()
    if server.every_hours:
        server.next_run_at = timezone.now() + timedelta(hours=server.every_hours)
    server.save()
    DataVersion.bump()
    audit(request, "foreman.read", server.name, status=record.status, hosts=record.hosts, matched=record.matched)
    return record


def tick() -> int:
    """Read the servers whose time has come (the worker calls this). Returns how many were read."""
    now = timezone.now()
    count = 0
    for server in Server.objects.filter(enabled=True, stand_in=False, every_hours__gt=0):
        if server.next_run_at is None or server.next_run_at <= now:
            run(server, by="schedule")
            count += 1
    return count


# --------------------------------------------------------------------------- #
# What the checklist and the pages ask
# --------------------------------------------------------------------------- #
def connected() -> bool:
    """Whether a Foreman server is on file (and switched on)."""
    return Server.objects.filter(enabled=True).exists()


def hosts_of(asset_ids) -> dict[int, Host]:
    """The Foreman host of each asset, where one is tied to it (the one read most recently where two servers know it)."""
    out: dict[int, Host] = {}
    for row in Host.objects.filter(asset_id__in=list(asset_ids), gone=False, server__enabled=True).select_related("server").order_by("seen_at"):
        out[row.asset_id] = row
    return out


def server_names() -> set[str]:
    """The host names of the Foreman servers on file: what a host's registration and its repositories are held against."""
    names = set()
    for server in Server.objects.filter(enabled=True):
        if server.hostname:
            names.add(server.hostname)
    # and the smart proxies (capsules) that serve content to its hosts: a host is often given its packages by one of them
    for source in Host.objects.filter(gone=False, server__enabled=True).exclude(content_source="").values_list("content_source", flat=True).distinct()[:200]:
        names.add(source.lower())
    return names
