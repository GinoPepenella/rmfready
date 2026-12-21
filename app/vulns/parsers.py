"""Streaming parser for Nessus / ACAS `.nessus` (NessusClientData_v2) exports.

Scan exports run to hundreds of megabytes, so the file is read incrementally:
one <ReportHost> is materialised at a time and released as soon as it has
been handed to the importer.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone as dt_timezone
from defusedxml.ElementTree import ParseError, iterparse

SCAN_INFO_PLUGIN = 19506
OUTPUT_LIMIT = 4000
_META_TAGS = {
    "synopsis", "description", "solution", "see_also", "risk_factor", "cvss_base_score", "cvss3_base_score",
    "stig_severity", "exploit_available", "exploited_by_malware", "patch_publication_date",
    "vuln_publication_date", "plugin_modification_date", "plugin_publication_date",
}


from collect import smbios  # noqa: E402 - the serial number and the hardware ID of a host
from containers.nessus import sighting as container_sighting  # noqa: E402 - what a host's plugins say of container engines


class NessusParseError(ValueError):
    pass


@dataclass
class ParsedItem:
    plugin_id: int
    name: str
    family: str
    severity: int
    port: int
    protocol: str
    svc_name: str
    plugin_output: str = ""
    meta: dict = field(default_factory=dict)


@dataclass
class ParsedHost:
    name: str
    props: dict[str, str] = field(default_factory=dict)
    items: list[ParsedItem] = field(default_factory=list)
    scan_info: str = ""
    info_items: int = 0
    compliance_items: int = 0
    machine: dict = field(default_factory=dict)     # its serial number and hardware ID, as the plugins that list its BIOS and maker say them (collect/smbios.py)
    sightings: list = field(default_factory=list)   # what it said of container engines (containers/nessus.py), informational plugins included

    # ---- identity ---------------------------------------------------------
    @property
    def ip(self) -> str:
        ip = self.props.get("host-ip", "").strip()
        if not ip and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", self.name.strip()):
            ip = self.name.strip()
        return ip

    @property
    def fqdn(self) -> str:
        for key in ("host-fqdn", "host-rdns"):
            value = self.props.get(key, "").strip()
            if value and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value):
                return value
        return ""

    @property
    def hostname(self) -> str:
        for key in ("netbios-name", "hostname"):
            value = self.props.get(key, "").strip()
            if value:
                return value
        if self.fqdn:
            return self.fqdn
        name = self.name.strip()
        return "" if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", name) else name

    @property
    def mac(self) -> str:
        return ", ".join(self.props.get("mac-address", "").split())[:255]

    @property
    def os_name(self) -> str:
        raw = self.props.get("operating-system") or self.props.get("os") or ""
        return raw.strip().splitlines()[0][:255] if raw.strip() else ""

    # ---- evidence quality --------------------------------------------------
    @property
    def credentialed(self) -> bool | None:
        tag = self.props.get("Credentialed_Scan", "").strip().lower()
        if tag in ("true", "false"):
            return tag == "true"
        m = re.search(r"Credentialed checks\s*:\s*(yes|no)", self.scan_info, flags=re.I)
        return (m.group(1).lower() == "yes") if m else None

    @property
    def plugin_feed(self) -> str:
        m = re.search(r"Plugin feed version\s*:\s*(\d+)", self.scan_info, flags=re.I)
        return m.group(1) if m else ""

    @property
    def scanner_version(self) -> str:
        m = re.search(r"Nessus version\s*:\s*([\w.\-]+)", self.scan_info, flags=re.I)
        return m.group(1)[:40] if m else ""

    def _time(self, which: str, tz) -> datetime | None:
        stamp = self.props.get(f"HOST_{which}_TIMESTAMP", "").strip()
        if stamp.isdigit():
            return datetime.fromtimestamp(int(stamp), tz=dt_timezone.utc)
        raw = self.props.get(f"HOST_{which}", "").strip()
        if raw:
            for fmt in ("%a %b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S"):
                try:
                    return datetime.strptime(" ".join(raw.split()), fmt).replace(tzinfo=tz)
                except ValueError:
                    continue
        return None

    def started(self, tz) -> datetime | None:
        return self._time("START", tz)

    def ended(self, tz) -> datetime | None:
        return self._time("END", tz) or self._time("START", tz)


def parse_plugin_date(raw: str | None) -> date | None:
    raw = (raw or "").strip()
    for fmt in ("%Y/%m/%d", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw, fmt).date()
        except ValueError:
            continue
    return None


def _to_float(raw: str | None) -> float | None:
    try:
        return float((raw or "").strip())
    except ValueError:
        return None


def _is_compliance(item) -> bool:
    if (item.get("pluginFamily") or "") == "Policy Compliance":
        return True
    return (item.findtext("compliance") or "").strip().lower() == "true"


def _build_host(elem, min_severity: int) -> ParsedHost:
    host = ParsedHost(name=elem.get("name", ""))
    for tag in elem.findall("HostProperties/tag"):
        name = tag.get("name")
        if name:
            host.props[name] = tag.text or ""

    told = smbios.uuid(host.props.get("bios-uuid"))
    if told:
        host.machine["hardware_id"] = told

    seen: set[tuple[int, int, str]] = set()
    for item in elem.findall("ReportItem"):
        try:
            plugin_id = int(item.get("pluginID") or 0)
            severity = int(item.get("severity") or 0)
            port = int(item.get("port") or 0)
        except ValueError:
            continue
        if plugin_id == SCAN_INFO_PLUGIN:
            host.scan_info = item.findtext("plugin_output") or ""
        if _is_compliance(item):
            host.compliance_items += 1
            continue
        if severity == 0:
            for key, value in smbios.from_nessus(plugin_id, item.get("pluginName") or "", item.findtext("plugin_output") or "").items():
                if value:
                    host.machine.setdefault(key, value)
        seen_engine = container_sighting(plugin_id, item.get("pluginName") or "", severity, item.findtext("plugin_output") or "")
        if seen_engine:
            host.sightings.append(seen_engine)
        if severity < min_severity or plugin_id <= 0:
            host.info_items += 1
            continue
        protocol = (item.get("protocol") or "")[:10]
        key = (plugin_id, port, protocol)
        if key in seen:
            continue
        seen.add(key)

        meta: dict = {}
        cves: list[str] = []
        iavm: list[str] = []
        known_exploited = False
        output = ""
        for child in item:
            tag = child.tag
            text = (child.text or "").strip()
            if not text:
                continue
            if tag == "plugin_output":
                output = text if len(text) <= OUTPUT_LIMIT else text[:OUTPUT_LIMIT] + "\n… [truncated]"
            elif tag == "cve":
                cves.append(text)
            elif tag == "xref":
                upper = text.upper()
                if upper.startswith(("IAVA:", "IAVB:", "IAVT:")):
                    iavm.append(upper)
                elif upper.startswith("CISA-KNOWN-EXPLOITED"):
                    known_exploited = True
            elif tag in ("iava", "iavb", "iavt"):
                iavm.append(f"{tag.upper()}:{text}")
            elif tag == "cisa-known-exploited":
                known_exploited = True
            elif tag in _META_TAGS:
                meta[tag] = text
        meta["cves"] = list(dict.fromkeys(cves))
        meta["iavm"] = list(dict.fromkeys(iavm))
        meta["known_exploited"] = known_exploited
        host.items.append(
            ParsedItem(
                plugin_id=plugin_id,
                name=(item.get("pluginName") or f"Plugin {plugin_id}")[:400],
                family=(item.get("pluginFamily") or "")[:160],
                severity=max(0, min(severity, 4)),
                port=port,
                protocol=protocol,
                svc_name=(item.get("svc_name") or "")[:80],
                plugin_output=output,
                meta=meta,
            )
        )
    return host


def iter_nessus(source, *, min_severity: int = 1):
    """Yield ("report", name), ("policy", name) and ("host", ParsedHost) events."""
    try:
        context = iterparse(source, events=("start", "end"))
        _, root = next(context)
    except StopIteration as exc:
        raise NessusParseError("The file is empty.") from exc
    except Exception as exc:
        raise NessusParseError(f"Not a readable .nessus file: {exc}") from exc
    if root.tag != "NessusClientData_v2":
        raise NessusParseError(f"Unexpected root element <{root.tag}>; expected <NessusClientData_v2>.")

    try:
        for event, elem in context:
            if event == "start":
                if elem.tag == "Report":
                    yield "report", elem.get("name", "")
                continue
            if elem.tag == "ReportHost":
                yield "host", _build_host(elem, min_severity)
                elem.clear()
            elif elem.tag == "Policy":
                yield "policy", (elem.findtext("policyName") or "").strip()
                elem.clear()
    except ParseError as exc:
        raise NessusParseError(f"The file is truncated or not well-formed XML ({exc}).") from exc
    except NessusParseError:
        raise
    except Exception as exc:  # defusedxml: DTD / entity declarations are refused
        raise NessusParseError(f"The file was rejected by the XML parser: {exc}") from exc


def plugin_fields(item: ParsedItem) -> dict:
    """Database field values for a Plugin row, from one report item."""
    m = item.meta
    return {
        "name": item.name,
        "family": item.family,
        "severity": item.severity,
        "synopsis": m.get("synopsis", ""),
        "description": m.get("description", ""),
        "solution": m.get("solution", ""),
        "see_also": m.get("see_also", ""),
        "cvss_base": _to_float(m.get("cvss_base_score")),
        "cvss3_base": _to_float(m.get("cvss3_base_score")),
        "cves": m.get("cves", []),
        "iavm": m.get("iavm", []),
        "stig_severity": (m.get("stig_severity") or "")[:4],
        "exploit_available": (m.get("exploit_available") or "").lower() == "true",
        "known_exploited": bool(m.get("known_exploited")),
        "patch_published": parse_plugin_date(m.get("patch_publication_date")),
        "vuln_published": parse_plugin_date(m.get("vuln_publication_date")),
        "plugin_modified": parse_plugin_date(m.get("plugin_modification_date")),
    }
