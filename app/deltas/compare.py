"""Holding a team's list against what RMF Ready knows of the program.

Hardware. Every machine the program has on file (core.Asset) or that a host scan read (collect.HostFacts) is one
`Machine`, with what the scans read of it before what was typed: its names, serial number, MAC and IP addresses, make,
model, operating system and owner. A row of the list is the machine its host name names (short or full, any case), or
else the machine of its serial number, of one of its MAC addresses, of one of its IP addresses: the first that names
exactly one machine, and the result says which it was. Then:

    On the list, not seen by any scan   no machine matches, or the one that does has never been read by any scan,
                                        checklist or host scan (a system a deployment named and nothing has read yet)
    Seen by scans, not on the list      a machine some scan read that no row matches
    On both, but different              a field the list and the scans both give, that they give differently

Software. What the host scans read of each host (collect.HostSoftware), or, where no host scan has read software, the
software reports on file (software.SoftwareTitle). A title is matched by its name tidied of versions, architectures and
punctuation ("Google Chrome (64-bit)" is "google chrome"), where the list's name may be the start of the one installed
("Adobe Acrobat Reader DC" for "Adobe Acrobat Reader DC - English"). With a host column, a row is about that host.

    On the list, not installed          not installed anywhere (with a host column: not on that host)
    Installed, not on the list          installed on a host, and on no row (every host it is on)
    On both, but different              another version than the list's, or on more hosts than the list's count
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from django.urls import reverse

from core.oslabel import os_label

from .reading import HARDWARE, LABELS, SOFTWARE, short

LIST_ONLY, FOUND_ONLY, DIFFERENT = "list_only", "found_only", "different"
_SPLIT = re.compile(r"[;,\s|/]+")
_PLACEHOLDER = {"", "n/a", "na", "none", "unknown", "tbd", "to be filled by o.e.m.", "default string", "system serial number", "0", "-", "--"}
_NOISE = {"x64", "x86", "x86_64", "amd64", "arm64", "aarch64", "i686", "noarch", "64", "32", "bit", "64bit", "32bit", "en", "us", "en-us", "english"}
_MAKER_WORDS = re.compile(r"\b(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|plc|technologies|technology|computer|computers|systems)\b\.?")


# --------------------------------------------------------------------------- #
# Tidying, so that two ways of writing one thing are one
# --------------------------------------------------------------------------- #
def title_key(name: str) -> str:
    text = re.sub(r"\(.*?\)|\[.*?\]", " ", (name or "").lower())
    text = re.sub(r"[^a-z0-9+#]+", " ", text)
    words = [w for w in text.split() if w not in _NOISE and not re.fullmatch(r"v?\d+([.\-_]\d+)*[a-z]?\d*", w)]
    return " ".join(words)


def _maker(text: str) -> str:
    return " ".join(_MAKER_WORDS.sub(" ", re.sub(r"[^a-z0-9 ]+", " ", (text or "").lower())).split())


def _plain(text: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).split())


def _serial(text: str) -> str:
    value = re.sub(r"\s+", "", (text or "")).lower()
    return "" if value in _PLACEHOLDER else value


def mac_of(text: str) -> str:
    hexes = re.sub(r"[^0-9a-f]", "", (text or "").lower())
    return ":".join(hexes[i:i + 2] for i in range(0, 12, 2)) if len(hexes) == 12 else ""


def macs_of(text: str) -> set:
    found = {mac_of(part) for part in re.split(r"[;,\s|]+", text or "") if part}
    found.discard("")
    if not found and mac_of(text):
        found.add(mac_of(text))
    return found


def ips_of(text: str) -> set:
    out = set()
    for part in _SPLIT.split(text or ""):
        part = part.strip()
        if not part:
            continue
        try:
            out.add(str(ipaddress.ip_address(part.split("%")[0])))
        except ValueError:
            try:
                out.add(str(ipaddress.ip_interface(part).ip))
            except ValueError:
                continue
    return out


def _same_text(a: str, b: str) -> bool:
    x, y = _plain(a), _plain(b)
    return x == y or (len(x) > 2 and len(y) > 2 and (x in y or y in x))


def _same_maker(a: str, b: str) -> bool:
    x, y = _maker(a), _maker(b)
    if not x or not y:
        return _same_text(a, b)
    return x == y or x in y or y in x or x.split()[0] == y.split()[0]


def _same_os(a: str, b: str) -> bool:
    if _same_text(a, b):
        return True
    x, y = os_label(a), os_label(b)
    return bool(x) and bool(y) and (x.lower() == y.lower() or x.lower() in y.lower() or y.lower() in x.lower())


def same_version(listed: str, found: str) -> bool:
    """'9.4' is '9.4.0'; '120' is '120.0.6099.71'; '9' is not '8.10'. Compared by their parts, the shorter as the start of the longer."""
    a = [p for p in re.split(r"[.\-_+~:]", (listed or "").strip().lower().lstrip("v")) if p]
    b = [p for p in re.split(r"[.\-_+~:]", (found or "").strip().lower().lstrip("v")) if p]
    if not a or not b:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    if longer[:len(shorter)] == shorter:
        return all(p.strip("0") == "" for p in longer[len(shorter):]) or len(shorter) < len(longer)
    return False


# --------------------------------------------------------------------------- #
# The machines of the program
# --------------------------------------------------------------------------- #
@dataclass
class Machine:
    key: str                     # how it is remembered when ignored: its short name, else its address
    name: str
    url: str = ""
    names: set = field(default_factory=set)
    serials: set = field(default_factory=set)
    macs: set = field(default_factory=set)
    ips: set = field(default_factory=set)
    values: dict = field(default_factory=dict)       # {field: what RMF Ready holds of it}
    sources: list = field(default_factory=list)      # what has read it: "host scan", "vulnerability scan", "checklist"
    pending: bool = False                            # a system a deployment is bringing in

    @property
    def seen(self) -> bool:
        return bool(self.sources)

    def target(self) -> str:
        return next(iter(sorted(self.ips)), "") or self.values.get("hostname", "") or self.name


def machines_of(system) -> list[Machine]:
    from collect.models import HostFacts
    from core.models import Asset

    found: dict[str, Machine] = {}
    for asset in Asset.objects.filter(system=system):
        machine = Machine(key=short(asset.hostname) or asset.ip_address, name=asset.hostname, url=reverse("asset_detail", args=[asset.pk]),
                          pending=asset.lifecycle == Asset.Lifecycle.ONBOARDING)
        for value in (asset.hostname, asset.fqdn):
            if value:
                machine.names.update({value.lower(), short(value)})
        machine.ips |= ips_of(asset.ip_address)
        machine.macs |= macs_of(asset.mac_address)
        if _serial(asset.serial_number):
            machine.serials.add(_serial(asset.serial_number))
        machine.values.update({"hostname": asset.fqdn or asset.hostname, "ip": asset.ip_address, "mac": asset.mac_address, "serial": asset.serial_number, "os": asset.os_name,
                               "os_version": asset.os_version, "owner": asset.owner})
        if asset.last_scan_at:
            machine.sources.append("vulnerability scan")
        if asset.last_checklist_at:
            machine.sources.append("checklist")
        found[f"a{asset.pk}"] = machine
    for facts in HostFacts.objects.filter(system=system):
        machine = found.get(f"a{facts.asset_id}") if facts.asset_id else None
        if machine is None:
            machine = Machine(key=short(facts.name or facts.key) or facts.address, name=facts.shown_name, url=reverse("collect_host", args=[facts.pk]))
            found[f"f{facts.pk}"] = machine
        for value in (facts.name, facts.key, facts.fqdn):
            if value:
                machine.names.update({value.lower(), short(value)})
        machine.ips |= ips_of(facts.address)
        for adapter in facts.network or []:
            if isinstance(adapter, dict):
                for address in adapter.get("addresses") or []:
                    machine.ips |= ips_of(str(address))
        machine.macs |= {mac_of(mac) for mac in facts.mac_addresses if mac_of(mac)}
        if _serial(facts.serial):
            machine.serials.add(_serial(facts.serial))
        # what the host scan read is put before what was typed or imported
        read = {"serial": facts.serial, "manufacturer": facts.manufacturer, "model": facts.model, "os": facts.os_name, "os_version": facts.os_version,
                "hostname": facts.fqdn or facts.name}
        machine.values.update({k: v for k, v in read.items() if v})
        if facts.address and not machine.values.get("ip"):
            machine.values["ip"] = facts.address
        if facts.mac_addresses and not machine.values.get("mac"):
            machine.values["mac"] = ", ".join(facts.mac_addresses)
        machine.sources.insert(0, "host scan")
    for machine in found.values():
        machine.names.discard("")
    return list(found.values())


def _index(machines: list[Machine]) -> dict[str, dict[str, list[Machine]]]:
    index: dict[str, dict[str, list[Machine]]] = {"hostname": {}, "serial": {}, "mac": {}, "ip": {}}
    for machine in machines:
        for name in machine.names:
            index["hostname"].setdefault(name, []).append(machine)
        for serial in machine.serials:
            index["serial"].setdefault(serial, []).append(machine)
        for mac in machine.macs:
            index["mac"].setdefault(mac, []).append(machine)
        for ip in machine.ips:
            index["ip"].setdefault(ip, []).append(machine)
    return index


MATCHED_BY = {"hostname": "host name", "serial": "serial number", "mac": "MAC address", "ip": "IP address"}


def _value(row: list[str], mapping: dict, name: str) -> str:
    index = mapping.get(name)
    return row[index].strip() if index is not None and 0 <= index < len(row) else ""


def _extras(row: list[str], headers: list[str], extras: list[int]) -> list[list[str]]:
    return [[headers[i], row[i]] for i in extras if 0 <= i < len(row) and row[i]]


def _find(row: list[str], mapping: dict, index) -> tuple[Machine | None, str]:
    host = _value(row, mapping, "hostname")
    keys = []
    if host:
        keys.append(("hostname", {host.lower(), short(host)}))
    if _serial(_value(row, mapping, "serial")):
        keys.append(("serial", {_serial(_value(row, mapping, "serial"))}))
    if _value(row, mapping, "mac"):
        keys.append(("mac", macs_of(_value(row, mapping, "mac"))))
    if _value(row, mapping, "ip"):
        keys.append(("ip", ips_of(_value(row, mapping, "ip"))))
    for kind, values in keys:
        hits = {id(m): m for value in values for m in index[kind].get(value, ())}
        if len(hits) == 1:
            return next(iter(hits.values())), kind
    return None, ""


def _differences(row: list[str], mapping: dict, machine: Machine, matched_by: str) -> list[dict]:
    out = []

    def differ(name: str, listed: str, found: str) -> None:
        out.append({"field": name, "label": LABELS[HARDWARE][name], "listed": listed, "found": found})

    listed = {name: _value(row, mapping, name) for name in LABELS[HARDWARE]}
    held = machine.values
    if listed["hostname"] and matched_by != "hostname" and listed["hostname"].lower() not in machine.names and short(listed["hostname"]) not in machine.names:
        differ("hostname", listed["hostname"], held.get("hostname") or machine.name)
    if listed["ip"] and machine.ips and not (ips_of(listed["ip"]) & machine.ips):
        differ("ip", listed["ip"], ", ".join(sorted(machine.ips)))
    if listed["mac"] and machine.macs and not (macs_of(listed["mac"]) & machine.macs):
        differ("mac", listed["mac"], ", ".join(sorted(machine.macs)))
    if _serial(listed["serial"]) and machine.serials and _serial(listed["serial"]) not in machine.serials:
        differ("serial", listed["serial"], held.get("serial", ""))
    if listed["manufacturer"] and held.get("manufacturer") and not _same_maker(listed["manufacturer"], held["manufacturer"]):
        differ("manufacturer", listed["manufacturer"], held["manufacturer"])
    if listed["model"] and held.get("model") and not _same_text(listed["model"], held["model"]):
        differ("model", listed["model"], held["model"])
    if listed["os"] and held.get("os") and not _same_os(listed["os"], held["os"]):
        differ("os", listed["os"], held["os"])
    if listed["os_version"] and held.get("os_version") and not same_version(listed["os_version"], held["os_version"]):
        differ("os_version", listed["os_version"], held["os_version"])
    if listed["owner"] and held.get("owner") and _plain(listed["owner"]) != _plain(held["owner"]):
        differ("owner", listed["owner"], held["owner"])
    return out


def _row_key(row: list[str], mapping: dict) -> tuple[str, str]:
    """How a row of the list is remembered when it is ignored, and what it is called."""
    for name in ("hostname", "serial", "ip", "mac", "asset_tag"):
        value = _value(row, mapping, name)
        if value:
            return (short(value) if name == "hostname" else value.lower())[:255], value[:255]
    first = next((cell for cell in row if cell), "")
    return first.lower()[:255], first[:255]


def compare_hardware(system, headers: list[str], rows: list[list[str]], mapping: dict, extras: list[int]) -> dict:
    machines = machines_of(system)
    index = _index(machines)
    list_only, different, same = [], [], 0
    matched: dict[int, int] = {}                    # id(machine) -> the row (counted from 1) that matched it first
    by: dict[str, int] = {}
    for number, row in enumerate(rows, start=1):
        key, label = _row_key(row, mapping)
        machine, kind = _find(row, mapping, index)
        shown = {name: _value(row, mapping, name) for name in ("hostname", "ip", "serial", "model", "location", "asset_tag") if _value(row, mapping, name)}
        if machine is None or not machine.seen:
            note = ""
            if machine is not None:
                note = "On file as a system a deployment is bringing in; no scan has read it yet." if machine.pending else "On file, but no scan or checklist has read it."
            list_only.append({"row": number, "key": key, "label": label, "values": shown, "target": _scan_target(row, mapping), "note": note,
                              "url": machine.url if machine else "", "extras": _extras(row, headers, extras)})
            continue
        by[MATCHED_BY[kind]] = by.get(MATCHED_BY[kind], 0) + 1
        first = matched.setdefault(id(machine), number)
        changes = _differences(row, mapping, machine, kind)
        if first != number:
            changes.append({"field": "duplicate", "label": "Listed twice", "listed": f"row {number}", "found": f"the same machine as row {first}"})
        if changes:
            different.append({"row": number, "key": key, "label": label, "machine": machine.name, "url": machine.url, "matched_by": MATCHED_BY[kind],
                              "changes": changes, "extras": _extras(row, headers, extras)})
        else:
            same += 1
    found_only = []
    for machine in machines:
        if id(machine) in matched or not machine.seen:
            continue
        found_only.append({"key": machine.key.lower()[:255], "label": machine.name[:255], "url": machine.url, "sources": machine.sources,
                           "pending": machine.pending, "values": {k: v for k, v in machine.values.items() if v and k in ("hostname", "ip", "mac", "serial", "manufacturer", "model", "os", "os_version", "owner")},
                           "target": machine.target()})
    found_only.sort(key=lambda entry: entry["label"].lower())
    return {"list_only": list_only, "found_only": found_only, "different": different, "same": same, "matched_by": by,
            "seen": sum(1 for machine in machines if machine.seen), "source": "machines"}


def _scan_target(row: list[str], mapping: dict) -> str:
    ips = sorted(ips_of(_value(row, mapping, "ip")))
    return ips[0] if ips else _value(row, mapping, "hostname")


# --------------------------------------------------------------------------- #
# Software
# --------------------------------------------------------------------------- #
@dataclass
class Title:
    key: str
    name: str
    vendor: str = ""
    hosts: dict = field(default_factory=dict)       # host -> {versions}

    @property
    def versions(self) -> set:
        return {v for versions in self.hosts.values() for v in versions if v}


def installed_of(system) -> tuple[dict[str, Title], dict[str, str], str]:
    """{title key: Title}, {short host name: shown host name} of the hosts whose software was read, and where it came from."""
    from collect.models import HostFacts, HostSoftware

    titles: dict[str, Title] = {}
    hosts: dict[str, str] = {}
    shown = {facts.key: facts.shown_name for facts in HostFacts.objects.filter(system=system)}
    for record in HostSoftware.objects.filter(system=system):
        host = shown.get(record.key, record.key)
        hosts[short(host)] = host
        hosts.setdefault(short(record.key), host)
        for row in record.rows or ():
            name = str(row[0]) if row else ""
            key = title_key(name)
            if not key:
                continue
            title = titles.setdefault(key, Title(key=key, name=name, vendor=str(row[3]) if len(row) > 3 and row[3] else ""))
            title.hosts.setdefault(host, set()).add(str(row[1]) if len(row) > 1 and row[1] else "")
    if titles:
        return titles, hosts, "host scans"
    from software.models import SoftwareTitle

    for record in SoftwareTitle.objects.filter(system=system):
        key = title_key(record.name)
        if not key:
            continue
        title = titles.setdefault(key, Title(key=key, name=record.name, vendor=record.vendor))
        versions = {v.strip() for v in (record.versions or "").split(";") if v.strip()} or {""}
        names = [h.strip() for h in (getattr(record, "hostnames", "") or "").split(";") if h.strip()]
        for host in names or [f"{record.host_count or 0} hosts"]:
            title.hosts.setdefault(host, set()).update(versions)
            if names:
                hosts[short(host)] = host
    return titles, hosts, "software reports" if titles else ""


def _match_title(key: str, titles: dict[str, Title]) -> list[Title]:
    if not key:
        return []
    if key in titles:
        return [titles[key]]
    starts = [t for k, t in titles.items() if k.startswith(key + " ")]
    if starts:
        return starts
    if len(key) > 3:
        ends = [t for k, t in titles.items() if k.endswith(" " + key) or key.startswith(k + " ")]
        return ends
    return []


def _number(text: str) -> int | None:
    found = re.search(r"\d+", (text or "").replace(",", ""))
    return int(found.group(0)) if found else None


def compare_software(system, headers: list[str], rows: list[list[str]], mapping: dict, extras: list[int]) -> dict:
    titles, hosts, source = installed_of(system)
    list_only, different, same = [], [], 0
    used: set[str] = set()
    for number, row in enumerate(rows, start=1):
        name = _value(row, mapping, "title")
        if not name:
            continue
        key = title_key(name)
        version, vendor, host, count = (_value(row, mapping, n) for n in ("version", "vendor", "hostname", "count"))
        found = _match_title(key, titles)
        for title in found:
            used.add(title.key)
        label = f"{name} on {host}" if host else name
        ignore_key = (f"{key}@{short(host)}" if host else key)[:255]
        base = {"row": number, "key": ignore_key, "label": label[:255], "title": name, "version": version, "vendor": vendor, "host": host,
                "extras": _extras(row, headers, extras)}
        if host:
            on = hosts.get(short(host))
            if on is None:
                list_only.append({**base, "note": "No host scan has read the software of this host."})
                continue
            versions = {v for title in found for v in title.hosts.get(on, ())}
            if not any(on in title.hosts for title in found):
                list_only.append({**base, "note": f"Not installed on {on}." if found else ""})
                continue
            if version and versions and not any(same_version(version, v) for v in versions if v):
                different.append({**base, "installed": name, "changes": [{"label": "Version", "listed": version, "found": ", ".join(sorted(v for v in versions if v))}]})
            else:
                same += 1
            continue
        if not found:
            list_only.append({**base, "note": ""})
            continue
        changes = []
        installed = {v: sorted(h for t in found for h, vs in t.hosts.items() if v in vs) for t in found for v in t.versions}
        if version and installed and not any(same_version(version, v) for v in installed):
            changes.append({"label": "Version", "listed": version, "found": "; ".join(f"{v} on {len(h)} host{'s' if len(h) != 1 else ''}" for v, h in sorted(installed.items()))})
        elif version:
            others = {v: h for v, h in installed.items() if not same_version(version, v)}
            if others:
                changes.append({"label": "Other versions too", "listed": version,
                                "found": "; ".join(f"{v} on {len(h)} host{'s' if len(h) != 1 else ''}" for v, h in sorted(others.items()))})
        on_hosts = len({h for t in found for h in t.hosts})
        allowed = _number(count)
        if allowed is not None and source == "host scans" and on_hosts > allowed:
            changes.append({"label": "Count", "listed": count, "found": f"installed on {on_hosts} hosts"})
        if changes:
            different.append({**base, "installed": "; ".join(sorted({t.name for t in found})), "changes": changes})
        else:
            same += 1
    found_only = []
    for key, title in sorted(titles.items(), key=lambda pair: pair[1].name.lower()):
        if key in used:
            continue
        found_only.append({"key": key[:255], "label": title.name[:255], "vendor": title.vendor, "versions": sorted(title.versions)[:12],
                           "hosts": sorted(title.hosts)[:40], "host_count": len(title.hosts)})
    return {"list_only": list_only, "found_only": found_only, "different": different, "same": same, "matched_by": {},
            "seen": len(titles), "hosts_read": len(set(hosts.values())), "source": source}


def compare(kind: str, system, headers: list[str], rows: list[list[str]], mapping: dict, extras: list[int]) -> dict:
    mapping = {name: int(index) for name, index in (mapping or {}).items() if index is not None and str(index).lstrip("-").isdigit()}
    if kind == SOFTWARE:
        return compare_software(system, headers, rows, mapping, extras)
    return compare_hardware(system, headers, rows, mapping, extras)
