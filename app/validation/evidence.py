"""Bringing in what the network says of itself, and keeping it.

A file is read by whoever's words it holds (netparse/). A device's output is then tied to the asset it is of (made,
where the ATO has none of that name: a switch whose configuration is on file is an asset), what it says of the device
itself goes to System verification (the model, the software, the firmware: readiness.DeviceInfo), and the subnets its
interfaces are on are put on file or put right (correlate.learn_subnets). What answered a scan is kept as it answered.

A newer reading takes an older one's place: of the same device, or of the same networks by the same tool. The older
one is kept and marked, so that what changed can still be seen. The text of a file is not kept at all: only the facts.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

from django.db import transaction
from django.utils import timezone

from core.models import Asset, DataVersion, System

from . import netparse
from .models import Evidence

MANAGEMENT = re.compile(r"mgmt|management|^me\d|^fxp\d|^em\d|^oob|loopback0$|^lo0", re.I)


class EvidenceProblem(ValueError):
    """Something a person can act on."""


@dataclass
class Result:
    evidence: Evidence | None = None
    created: bool = False
    status: str = ""                # new | same | older | unrecognised
    message: str = ""
    warnings: list = field(default_factory=list)
    learned: list = field(default_factory=list)       # the subnets put on file or put right
    asset_created: bool = False

    def summary(self) -> dict:
        """As the import pages keep the outcome of a file (ingest.models.ImportFile.summary)."""
        evidence = self.evidence
        out = {"type": "network", "status": self.status, "message": self.message, "warnings": self.warnings[:10],
               "subnets": [f"{subnet.name} {subnet.cidr}" for subnet in self.learned][:20], "asset_created": self.asset_created}
        if evidence is not None:
            out.update(kind=evidence.kind, device=evidence.device, platform=evidence.platform, evidence=evidence.pk, counts=evidence.summary,
                       captured=evidence.captured_at.isoformat())
        if self.status == "same":
            out["skipped"] = self.message
        return out


def domain_of(system: System) -> list[System]:
    """The ATO's domain: the ATO at the top of it and every ATO under that one."""
    from . import services, topology

    return topology._tree(services.root_of(system), list(System.objects.filter(is_active=True)))


def primary_address(facts: dict, known: str = "") -> str:
    """The address a device is known by: the one on file if it is one of its own, else its management interface's,
    else the first address it has."""
    interfaces = [item for item in facts.get("interfaces", []) if item.get("address")]
    if known and any(item["address"] == known for item in interfaces):
        return known
    for item in interfaces:
        if MANAGEMENT.search(item["name"]) or MANAGEMENT.search(item.get("zone") or "") or MANAGEMENT.search(item.get("vrf") or "") \
                or re.search(r"\b(mgmt|management|oob)\b", item.get("description") or "", re.I):
            return item["address"]
    usable = [item for item in interfaces if not item["address"].startswith(("127.", "169.254.")) and not item.get("shutdown")]
    return usable[0]["address"] if usable else ""


def _device_asset(system: System, parsed) -> tuple[Asset, System, bool]:
    """The asset a device's output is of: in this ATO, else in another ATO of its domain that lists a device of that
    name (the domain's core switch is the domain's asset, whoever brought its output in), else made here."""
    facts = parsed.facts
    device = facts["device"]
    name = netparse.common.short(parsed.device)
    for candidate in [system] + [other for other in domain_of(system) if other.pk != system.pk]:
        found = Asset.objects.filter(system=candidate, hostname=name).first()
        if found is not None:
            return found, candidate, False
    addresses = {item["address"] for item in facts.get("interfaces", []) if item.get("address")}
    if addresses:
        # known by an address so far (a scan saw it and no name came with it): it is that asset, and now has a name
        for candidate in [system] + [other for other in domain_of(system) if other.pk != system.pk]:
            found = next((asset for asset in Asset.objects.filter(system=candidate, ip_address__in=addresses) if asset.hostname == asset.ip_address), None)
            if found is not None:
                return found, candidate, False
    words = " ".join(part for part in (device.get("vendor"), device.get("os"), device.get("version")) if part)
    fqdn = f"{name}.{device['domain']}" if device.get("domain") and "." not in parsed.device else (parsed.device if "." in parsed.device else "")
    asset, created = Asset.resolve(system, hostname=name, fqdn=fqdn, ip=primary_address(facts), os_name=words, role=device.get("role", ""))
    return asset, system, created


def _keep_device(asset: Asset, parsed, by: str) -> None:
    """What the device says of itself, where System verification and the pages of the asset show it."""
    from readiness.models import DeviceInfo

    device = parsed.facts["device"]
    changed = []
    words = " ".join(part for part in (device.get("vendor"), device.get("os"), device.get("version")) if part)
    if words and device.get("version") and asset.os_name != words:
        asset.os_name = words[:255]
        changed.append("os_name")
    if asset.kind in (Asset.Kind.UNKNOWN, Asset.Kind.OTHER) and device.get("role") in ("switch", "router", "firewall"):
        asset.kind = Asset.Kind.NETWORK
        changed.append("kind")
    address = primary_address(parsed.facts, asset.ip_address)
    if address and asset.ip_address != address:
        asset.ip_address = address
        changed.append("ip_address")
    own = sorted({item["mac"] for item in parsed.facts.get("interfaces", []) if item.get("mac")})
    if own and not asset.mac_address:
        asset.mac_address = ", ".join(own[:8])[:255]
        changed.append("mac_address")
    if device.get("domain") and not asset.fqdn:
        asset.fqdn = f"{asset.hostname}.{device['domain']}"[:255]
        changed.append("fqdn")
    if changed:
        from core.oslabel import os_label

        asset.os_label = os_label(asset.os_name)
        asset.save(update_fields=changed + ["os_label"])
    if not (device.get("version") or device.get("model")):
        return
    info = DeviceInfo.objects.filter(asset=asset).first() or DeviceInfo(asset=asset)
    before = (info.software_version, info.firmware_version)
    info.vendor = device.get("vendor") or info.vendor
    info.model = (device.get("model") or info.model)[:120]
    info.family = (device.get("family") or info.family)[:80]
    info.role = device.get("role") or info.role
    info.software = (device.get("os") or info.software)[:120]
    info.software_version = (device.get("version") or info.software_version)[:80]
    info.firmware_version = (device.get("firmware") or info.firmware_version)[:80]
    info.serial = (device.get("serial") or info.serial)[:80]
    info.uptime = (device.get("uptime") or info.uptime)[:120]
    info.source = DeviceInfo.Source.OUTPUT
    info.updated_at = timezone.now()
    if before != (info.software_version, info.firmware_version) and info.verified_at:
        # somebody verified the versions that were on file: these are others
        info.note = (f"Verified by {info.verified_by} on {timezone.localtime(info.verified_at):%d %b %Y} at {' / '.join(part for part in before if part)}; "
                     "the device's own output has said otherwise since.")[:300]
        info.verified_by, info.verified_at = "", None
    info.save()


def _supersede(evidence: Evidence) -> None:
    """Mark the readings this one takes the place of, or this one where a newer reading is on file already."""
    if evidence.kind == Evidence.Kind.DEVICE:
        others = Evidence.objects.filter(kind=Evidence.Kind.DEVICE, superseded=False).exclude(pk=evidence.pk)
        others = others.filter(asset=evidence.asset) if evidence.asset_id else others.filter(system=evidence.system, device__iexact=evidence.device)
    else:
        mine = set(evidence.networks.split())
        others = [other for other in Evidence.objects.filter(system=evidence.system, kind=evidence.kind, superseded=False).exclude(pk=evidence.pk)
                  if set(other.networks.split()) <= mine or set(other.networks.split()) == mine]
    for other in others:
        if other.captured_at <= evidence.captured_at:
            other.superseded = True
            other.save(update_fields=["superseded"])
        elif evidence.kind == Evidence.Kind.DEVICE or set(other.networks.split()) >= set(evidence.networks.split()):
            evidence.superseded = True
    if evidence.superseded:
        evidence.save(update_fields=["superseded"])


def bring_in(system: System, data: bytes, filename: str = "", by: str = "", *, sha256: str = "", parsed=None, now=None) -> Result:
    """Read one file and keep what it says. Raises EvidenceProblem for a file that is nobody's words."""
    now = now or timezone.now()
    if parsed is None:
        if len(data) > netparse.MAX_BYTES:
            raise EvidenceProblem(f"Larger than {netparse.MAX_BYTES // (1024 * 1024)} MB: bring in the device's output, not an archive of its logs.")
        parsed = netparse.read(netparse.decode(data), filename)
    if parsed is None:
        raise EvidenceProblem("Not recognised as a device's output or a scan of a network: a Cisco show tech-support or configuration, a Juniper, Palo Alto, "
                              "Fortinet or Check Point configuration, or nmap's XML output.")
    digest = sha256 or hashlib.sha256(data).hexdigest()
    with transaction.atomic():
        result = Result(warnings=list(parsed.warnings))
        home, asset = system, None
        if parsed.kind == "device":
            asset, home, result.asset_created = _device_asset(system, parsed)
        same = Evidence.objects.filter(system=home, sha256=digest).first() if digest else None
        if same is not None:
            # (a reading whose device was taken off the inventory since, and is on it again, is that device's again)
            if same.asset_id is None and asset is not None and parsed.kind == "device":
                same.asset = asset
                same.save(update_fields=["asset"])
                DataVersion.bump()
            result.evidence, result.status = same, "same"
            result.message = f"Already on file: brought in on {timezone.localtime(same.imported_at):%d %b %Y} as {same.name}."
            # 5.4: the same output, read by a reader that has learned more since (a firewall's rules): what was kept of
            # it is brought up to what is read from it now. The text itself was never kept, so this is the one way.
            if parsed.kind == "device" and "rules" not in (same.facts or {}):
                same.facts, same.summary = parsed.facts, parsed.summary
                same.save(update_fields=["facts", "summary"])
                DataVersion.bump()
                found = len(parsed.facts.get("rules") or [])
                result.message += f" Read again by this version: {found} filtering rule{'s' if found != 1 else ''} on file now."
            return result
        captured = parsed.captured_at or now
        if captured > now + timezone.timedelta(days=1):
            result.warnings.append(f"Its own clock says {captured:%d %b %Y}, which is in the future: the day it was brought in is taken instead.")
            captured, parsed.captured_at = now, None
        kind = Evidence.Kind.DEVICE if parsed.kind == "device" else Evidence.Kind.NMAP if parsed.kind == "nmap" else Evidence.Kind.SWEEP
        evidence = Evidence.objects.create(
            system=home, kind=kind, name=(filename or parsed.device or "network evidence")[:255], platform=parsed.platform, device=parsed.device[:255], asset=asset,
            networks="\n".join(parsed.facts.get("networks") or []), captured_at=captured, captured_known=parsed.captured_at is not None, imported_at=now,
            imported_by=by[:150], sha256=digest, facts=parsed.facts, summary=parsed.summary)
        result.evidence, result.created, result.status = evidence, True, "new"
        _supersede(evidence)
        if evidence.superseded:
            result.status = "older"
            result.message = "A newer reading of the same is on file: this one is kept for the record and is not what the picture is drawn from."
        elif parsed.kind == "device":
            _keep_device(asset, parsed, by)
        if not parsed.captured_at:
            result.warnings.append("The output does not say when it was made (it holds no “show clock”): the day it was brought in is taken.")
        if home.pk != system.pk:
            result.warnings.append(f"{parsed.device} is an asset of {home.acronym}: its output is kept there.")
        from . import correlate

        if not evidence.superseded:
            result.learned = correlate.learn_subnets(home, by=by or "network evidence")
        DataVersion.bump()
    if not result.message:
        counts = evidence.summary
        if parsed.kind == "device":
            label = netparse.PLATFORM_LABEL.get(parsed.platform, parsed.platform)
            result.message = (f"{parsed.device} ({label}): {counts['addressed']} addressed interface{'s' if counts['addressed'] != 1 else ''} of {counts['interfaces']}, "
                              f"{counts['neighbors']} neighbour{'s' if counts['neighbors'] != 1 else ''}, {counts['arp']} ARP and {counts['mac']} MAC table entries"
                              + (f"; {len(result.learned)} subnet{'s' if len(result.learned) != 1 else ''} put on file or put right" if result.learned else "") + ".")
        else:
            result.message = f"{counts['up']} of {counts['asked']} address{'es' if counts['asked'] != 1 else ''} answered ({', '.join(parsed.facts.get('networks') or [])[:120]})."
    return result


def remove(evidence: Evidence) -> None:
    """Take a reading off file. The reading it had taken the place of comes back into the picture."""
    with transaction.atomic():
        kind, asset_id, system, device, networks = evidence.kind, evidence.asset_id, evidence.system, evidence.device, set(evidence.networks.split())
        evidence.delete()
        older = Evidence.objects.filter(kind=kind, superseded=True)
        older = older.filter(asset_id=asset_id) if kind == Evidence.Kind.DEVICE and asset_id else older.filter(system=system, device__iexact=device) \
            if kind == Evidence.Kind.DEVICE else older.filter(system=system)
        for other in older.order_by("-captured_at"):
            if kind == Evidence.Kind.DEVICE or set(other.networks.split()) <= networks:
                other.superseded = False
                other.save(update_fields=["superseded"])
                if kind == Evidence.Kind.DEVICE:
                    break
        DataVersion.bump()


def current(systems, kind: str | None = None):
    """The readings the picture is drawn from: of these ATOs, the newest of each device and of each network."""
    found = Evidence.objects.filter(system__in=systems, superseded=False)
    return found.filter(kind=kind) if kind else found


def in_network(address: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
