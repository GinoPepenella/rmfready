"""Scan results exported as a spreadsheet: the CSV of Nessus, and the CSV of Tenable.sc / ACAS.

A `.nessus` file is the scan itself; these are what an analyst exports from the scanner's console when the scan file is
not to hand, and what most people are actually sent. Two shapes are common and both are read:

  * Nessus (the scanner's own *Export > CSV*): `Plugin ID, CVE, CVSS v2.0 Base Score, Risk, Host, Protocol, Port, Name,
    Synopsis, Description, Solution, See Also, Plugin Output`, with one line for every CVE a plugin names.
  * Tenable.sc / ACAS (*Vulnerability Detail List* and the analysis views): `Plugin, Plugin Name, Family, Severity,
    IP Address, Protocol, Port, Exploit?, Repository, MAC Address, DNS Name, NetBIOS Name, Plugin Text, Synopsis,
    Description, Solution, ... CVE, Cross References, First Discovered, Last Observed, ...`.

Columns are found by name, loosely (core/tabular.py), wherever the header row sits, so an export with the columns in
another order, with some left out, or saved again from Excel reads the same.

The rows become the same events the `.nessus` parser yields, so that one importer applies both. One difference is
kept: an export is whatever the analyst filtered it to (one severity, one repository, the exploitable ones), so it
*adds and refreshes* findings and never closes one. Only a scan file, which reports everything it looked at, shows
that a finding is gone.
"""
from __future__ import annotations

import re
from datetime import datetime, time, timezone as dt_timezone

from core.tabular import Row, clean, find_date, find_header, key, read_sheets, to_date

from containers.nessus import sighting as container_sighting
from .parsers import NessusParseError, ParsedHost, ParsedItem

FORMAT = "csv"
OUTPUT_LIMIT = 4000
COLUMNS = {
    "plugin_id": ["pluginid", "plugin", "pluginnumber", "nessuspluginid"],
    "name": ["pluginname", "name", "vulnerabilityname", "title"],
    "family": ["family", "pluginfamily"],
    "severity": ["severity", "risk", "riskfactor"],
    "host": ["host", "ipaddress", "ip", "hostip", "ipv4address", "asset"],
    "dns": ["dnsname", "fqdn", "hostname", "dns"],
    "netbios": ["netbiosname", "netbios"],
    "mac": ["macaddress", "mac"],
    "os": ["operatingsystem", "os"],
    "protocol": ["protocol"],
    "port": ["port"],
    "cve": ["cve", "cves"],
    "cvss2": ["cvssv20basescore", "cvssv2basescore", "cvssbasescore", "cvss", "cvss2basescore"],
    "cvss3": ["cvssv30basescore", "cvssv3basescore", "cvss3basescore", "cvssv31basescore"],
    "synopsis": ["synopsis"],
    "description": ["description"],
    "solution": ["solution", "remediation"],
    "see_also": ["seealso"],
    "output": ["pluginoutput", "plugintext", "output"],
    "stig_severity": ["stigseverity"],
    "exploit": ["exploit", "exploitavailable", "exploitable"],
    "xrefs": ["crossreferences", "xref", "xrefs", "crossreference"],
    "first": ["firstdiscovered", "firstseen", "firstobserved", "firstfound"],
    "last": ["lastobserved", "lastseen", "lastfound"],
    "patch_published": ["patchpublicationdate"],
    "vuln_published": ["vulnpublicationdate", "vulnerabilitypublicationdate"],
    "plugin_modified": ["pluginmodificationdate"],
}
# The columns that make a sheet a scan export, and not a POA&M or a software list that happens to have a Severity column.
REQUIRED = ("plugin_id", "host", "severity")
ANY_OF = ("name", "synopsis", "port", "protocol", "output")
_SEVERITY = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "info": 0, "informational": 0, "none": 0, "": 0,
             "4": 4, "3": 3, "2": 2, "1": 1, "0": 0}
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:]+$")
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_IAVM = re.compile(r"\bIAV([ABT])\s*[:#|]?\s*(\d{4}-[ABT]-\d{4})", re.I)
_TRUE = {"yes", "true", "y", "1", "x"}


def find_table(rows: list[list]):
    """(header row index, columns) when the sheet is a scan export, else None."""
    return find_header(rows, COLUMNS, required=REQUIRED, any_of=ANY_OF, minimum=4, scan=30)


def looks_like_scan(rows: list[list]) -> bool:
    return find_table(rows) is not None


def _severity(raw: str) -> int | None:
    return _SEVERITY.get(key(raw))


def _moment(row: Row, field: str) -> datetime | None:
    """A date column as a moment (noon UTC of the day it names; a scanner's time zone is not in the export)."""
    raw = row.raw(field)
    day = to_date(raw)
    if day is None and raw not in (None, ""):
        day, _rest = find_date(clean(raw))
    return datetime.combine(day, time(12, 0), tzinfo=dt_timezone.utc) if day else None


def _port(raw: str) -> int:
    try:
        return max(0, min(int(float(raw)), 65535))
    except (TypeError, ValueError):
        return 0


def iter_csv(data: bytes, filename: str = ""):
    """Yield ("report", name) and ("host", ParsedHost) for a scan exported as CSV (or as a workbook)."""
    for title, rows in read_sheets(data, filename):
        found = find_table(rows)
        if found is not None:
            yield from _events(rows, found, title, filename)
            return
    raise NessusParseError("Not a scan export: it has no Plugin, Host (or IP Address) and Severity (or Risk) columns.")


def _events(rows: list[list], found, title: str, filename: str):
    header_index, columns = found
    hosts: dict[str, ParsedHost] = {}
    items: dict[tuple[str, int, int, str], ParsedItem] = {}
    newest: dict[str, datetime] = {}
    cves_of: dict[tuple[str, int, int, str], set[str]] = {}
    for cells in rows[header_index + 1:]:
        row = Row(cells, columns)
        if row.is_blank:
            continue
        plugin_text, host_name = row.text("plugin_id"), row.text("host")
        if not host_name or not plugin_text.split(".")[0].strip().isdigit():
            continue
        plugin_id = int(plugin_text.split(".")[0])
        severity = _severity(row.text("severity"))
        if severity is None:
            continue
        host = hosts.get(host_name.lower())
        if host is None:
            host = hosts[host_name.lower()] = ParsedHost(name=host_name)
            if _IP.match(host_name):
                host.props["host-ip"] = host_name
            else:
                host.props["hostname"] = host_name
        for prop, field in (("host-fqdn", "dns"), ("netbios-name", "netbios"), ("mac-address", "mac"), ("operating-system", "os")):
            value = row.text(field)
            if field == "netbios":
                value = value.rsplit("\\", 1)[-1]     # DOMAIN\HOST: the host is what identifies the asset
            if value and prop not in host.props:
                host.props[prop] = value
        last = _moment(row, "last")
        if last and (host_name.lower() not in newest or last > newest[host_name.lower()]):
            newest[host_name.lower()] = last
        seen_engine = container_sighting(plugin_id, row.text("name"), severity, row.text("output"))
        if seen_engine:
            host.sightings.append(seen_engine)
        if severity < 1 or plugin_id <= 0:
            host.info_items += 1
            continue
        port, protocol = _port(row.text("port")), row.text("protocol").lower()[:10]
        cves = [c.upper() for c in _CVE.findall(row.text("cve"))]
        xrefs = row.text("xrefs")
        item_key = (host_name.lower(), plugin_id, port, protocol)
        item = items.get(item_key)
        if item is not None:
            # Nessus writes one line per CVE of the same finding: the lines differ in that column alone. Added in place,
            # with a set of those already there (a copy of the list for each line takes the square of the lines in time).
            seen = cves_of.get(item_key)
            if seen is None:
                seen = cves_of[item_key] = set(item.meta["cves"])
            for cve in cves:
                if cve not in seen:
                    seen.add(cve)
                    item.meta["cves"].append(cve)
            continue
        output = row.text("output")
        meta = {
            "synopsis": row.text("synopsis"), "description": row.text("description"), "solution": row.text("solution"),
            "see_also": row.text("see_also"), "cvss_base_score": row.text("cvss2"), "cvss3_base_score": row.text("cvss3"),
            "stig_severity": row.text("stig_severity"), "exploit_available": "true" if key(row.text("exploit")) in _TRUE else "",
            "cves": list(dict.fromkeys(cves + [c.upper() for c in _CVE.findall(xrefs)])),
            "iavm": list(dict.fromkeys(f"IAV{kind.upper()}:{number.upper()}" for kind, number in _IAVM.findall(xrefs))),
            "known_exploited": "CISA-KNOWN-EXPLOITED" in xrefs.upper(),
        }
        for field in ("patch_published", "vuln_published", "plugin_modified"):
            day = to_date(row.raw(field)) or find_date(row.text(field))[0]
            if day:
                meta[{"patch_published": "patch_publication_date", "vuln_published": "vuln_publication_date",
                      "plugin_modified": "plugin_modification_date"}[field]] = day.isoformat()
        first = _moment(row, "first")
        if first:
            meta["first_seen"] = first
        item = items[item_key] = ParsedItem(
            plugin_id=plugin_id, name=(row.text("name") or f"Plugin {plugin_id}")[:400], family=row.text("family")[:160],
            severity=severity, port=port, protocol=protocol, svc_name="",
            plugin_output=output if len(output) <= OUTPUT_LIMIT else output[:OUTPUT_LIMIT] + "\n… [truncated]", meta=meta)
        host.items.append(item)
    if not hosts:
        raise NessusParseError("The scan export has a header and no finding under it.")
    yield "report", (title if title and title != "csv" else filename)
    for name, host in hosts.items():
        when = newest.get(name)
        if when:
            host.props["HOST_END_TIMESTAMP"] = str(int(when.timestamp()))
        yield "host", host
