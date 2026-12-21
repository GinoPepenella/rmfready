"""Reading an ePO server and tying what it holds to the assets.

A reading replaces what was known of every system the server lists (and marks the ones it no longer lists as gone, so
that a system retired from ePO does not keep vouching for an asset). Then every system is tied to the asset it is:

    by its name          the short host name, as every importer keys an asset
    by its full name     where ePO holds one and the asset has one
    by its address       only where exactly one asset has that address, and neither side is named otherwise
    by its MAC address   where both sides hold one

A system of ePO belongs to the ATO of the asset it was tied to. What ePO manages and no ATO holds, and the assets ePO
has never heard of, are both findings in themselves: the first is a machine outside every boundary, the second a
machine without the endpoint protection the checklist asks about.
"""
from __future__ import annotations

import logging
import re
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from core.audit import audit
from core.models import Asset, DataVersion, normalize_hostname

from . import client as epo_client
from .models import Endpoint, Server, Sync

log = logging.getLogger("rmfready.epo")
_MAC = re.compile(r"[^0-9a-f]")


def credentials(server: Server) -> tuple[str, str]:
    """(the password or client secret, the API key), read back from their stored form."""
    from core import secrets

    return secrets.reveal(server.secret), secrets.reveal(server.api_key)


def client_for(server: Server, transport=None):
    password, api_key = credentials(server)
    return epo_client.for_server(server, password, api_key, transport=transport)


def check(server: Server, transport=None) -> dict:
    """Log in and note what answered. Raises EpoError with a sentence a person can act on."""
    try:
        found = client_for(server, transport).check()
    except Exception as exc:
        server.status, server.message, server.checked_at = "failed", str(exc)[:2000], timezone.now()
        server.save(update_fields=["status", "message", "checked_at"])
        raise
    server.status, server.message, server.checked_at = "ok", "", timezone.now()
    server.info = {**(server.info or {}), **{key: value for key, value in found.items() if value is not None}}
    server.save(update_fields=["status", "message", "checked_at", "info"])
    return found


def _mac(value: str) -> str:
    return _MAC.sub("", (value or "").lower())


def _chain(system) -> set[int]:
    """The ids of the ATOs a boundary sits inside."""
    out, current = set(), system.parent_ato
    while current is not None and current.pk not in out and current.pk != system.pk:
        out.add(current.pk)
        current = current.parent_ato
    return out


def correlate(server: Server | None = None) -> dict:
    """Tie every system ePO lists to the asset it is. Returns {'matched', 'unmatched', 'changed'}."""
    endpoints = Endpoint.objects.filter(gone=False)
    if server is not None:
        endpoints = endpoints.filter(server=server)
    assets = list(Asset.objects.filter(system__is_active=True).select_related("system"))
    by_name: dict[str, list[Asset]] = {}
    by_fqdn: dict[str, list[Asset]] = {}
    by_ip: dict[str, list[Asset]] = {}
    by_mac: dict[str, list[Asset]] = {}
    for asset in assets:
        by_name.setdefault(asset.hostname, []).append(asset)
        if asset.fqdn:
            by_fqdn.setdefault(asset.fqdn.lower().rstrip("."), []).append(asset)
        if asset.ip_address:
            by_ip.setdefault(asset.ip_address, []).append(asset)
        for mac in re.split(r"[\s,;]+", asset.mac_address or ""):
            if len(_mac(mac)) == 12:
                by_mac.setdefault(_mac(mac), []).append(asset)
    matched = unmatched = changed = 0
    for endpoint in endpoints:
        found, how = None, ""
        candidates = by_name.get(endpoint.host_key) or []
        if len(candidates) == 1:
            found, how = candidates[0], "name"
        elif len(candidates) > 1:
            # the same short name in two ATOs: the one whose address or full name agrees, else none (never a guess)
            agreeing = [a for a in candidates if (endpoint.ip_address and a.ip_address == endpoint.ip_address)
                        or (endpoint.fqdn and a.fqdn and a.fqdn.lower() == endpoint.fqdn.lower())]
            if len(agreeing) == 1:
                found, how = agreeing[0], "name"
            elif len(agreeing) > 1:
                # one machine that several ATOs list (a domain's servers are in every enclave's package): it is the asset
                # of the ATO that sits above all the others, and the enclaves see it through that one (readiness/hosts.py)
                owners = [a for a in agreeing if all(a.system_id == b.system_id or a.system_id in _chain(b.system) for b in agreeing)]
                if len(owners) == 1:
                    found, how = owners[0], "name"
        if found is None and endpoint.fqdn:
            candidates = by_fqdn.get(endpoint.fqdn.lower().rstrip(".")) or []
            if len(candidates) == 1:
                found, how = candidates[0], "fqdn"
        if found is None and len(_mac(endpoint.mac_address)) == 12:
            candidates = by_mac.get(_mac(endpoint.mac_address)) or []
            if len(candidates) == 1:
                found, how = candidates[0], "mac"
        if found is None and endpoint.ip_address:
            candidates = by_ip.get(endpoint.ip_address) or []
            # an address alone ties a system only to an asset that is itself known by nothing but its address
            if len(candidates) == 1 and candidates[0].hostname == endpoint.ip_address:
                found, how = candidates[0], "ip"
        asset_id, system_id = (found.pk, found.system_id) if found else (None, None)
        if endpoint.asset_id != asset_id or endpoint.system_id != system_id or endpoint.matched_by != how:
            Endpoint.objects.filter(pk=endpoint.pk).update(asset_id=asset_id, system_id=system_id, matched_by=how)
            changed += 1
        if found:
            matched += 1
        else:
            unmatched += 1
    if changed:
        DataVersion.bump()
    return {"matched": matched, "unmatched": unmatched, "changed": changed}


def store(server: Server, reading: epo_client.Reading, now=None) -> dict:
    """Keep what a reading brought back. Returns {'endpoints', 'new', 'gone'}."""
    now = now or timezone.now()
    known = {endpoint.key: endpoint for endpoint in Endpoint.objects.filter(server=server)}
    seen: set[str] = set()
    new = 0
    with transaction.atomic():
        for entry in reading.endpoints:
            key = (entry["key"] or entry["name"]).strip()[:255]
            if not key or key in seen:
                continue
            seen.add(key)
            row = known.get(key)
            if row is None:
                row = Endpoint(server=server, key=key)
                new += 1
            row.name = entry["name"][:255]
            row.host_key = normalize_hostname(entry["name"])[:255]
            row.domain, row.fqdn = entry["domain"][:255], entry["fqdn"][:255]
            row.ip_address, row.mac_address = entry["ip_address"][:64], entry["mac_address"][:64]
            row.os_type, row.os_version, row.platform = entry["os_type"][:120], entry["os_version"][:120], entry["platform"]
            row.user_name, row.group_path, row.tags = entry["user_name"][:255], entry["group_path"][:500], entry["tags"][:500]
            row.agent_guid, row.agent_version = entry["agent_guid"][:80], entry["agent_version"][:40]
            row.managed, row.last_update = entry["managed"], entry["last_update"]
            row.products = entry["products"]
            row.dat_version, row.dat_date, row.engine_version = entry["dat_version"][:40], entry["dat_date"], entry["engine_version"][:40]
            row.encryption, row.encryption_detail = entry["encryption"][:20], entry["encryption_detail"][:300]
            row.raw = _plain(entry["raw"])
            row.seen_at, row.gone = now, False
            row.save()
        gone = Endpoint.objects.filter(server=server, gone=False).exclude(key__in=seen).update(gone=True)
    return {"endpoints": len(seen), "new": new, "gone": gone}


def _plain(value):
    """What ePO sent, as JSON can hold it."""
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def run(server: Server, by: str = "", transport=None, request=None) -> Sync:
    """One reading of a server, start to end. It never raises: what went wrong is on the record it returns."""
    record = Sync.objects.create(server=server, status="running", by=by[:150])
    now = timezone.now()
    try:
        reading = client_for(server, transport).read()
        kept = store(server, reading, now)
        tied = correlate(server)
        record.status, record.endpoints, record.matched = "ok", kept["endpoints"], tied["matched"]
        record.message = " ".join(reading.notes)[:4000]
        server.status, server.message = "ok", ""
        server.info = {**(server.info or {}), "version": reading.version or (server.info or {}).get("version", ""), "tables": len(reading.tables),
                       "endpoints": kept["endpoints"], "matched": tied["matched"], "unmatched": tied["unmatched"], "notes": reading.notes[:12]}
        server.synced_at = now
    except Exception as exc:  # noqa: BLE001 - a reading that fails is a line on the page, never a page that fails
        log.warning("ePO %s could not be read: %s", server.name, exc)
        record.status, record.message = "failed", str(exc)[:4000]
        server.status, server.message = "failed", str(exc)[:2000]
    record.finished_at = server.checked_at = timezone.now()
    record.save()
    if server.every_hours:
        server.next_run_at = timezone.now() + timedelta(hours=server.every_hours)
    server.save()
    DataVersion.bump()
    audit(request, "epo.read", server.name, status=record.status, endpoints=record.endpoints, matched=record.matched)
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
