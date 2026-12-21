"""Readers for the reports of the eMASS software baseline tool.

The tool writes, per set of hosts (and since version 3.3 per platform), a workbook and, when CSV
output is on, the same tables as CSV files:

  workbook tabs                  CSV file
  Summary                        -
  Software Baseline              software_host_detail.csv  (and emass_software_baseline.csv, the eMASS template layout)
  Common Baseline                software_common_baseline.csv
  Changes Since Last Scan        software_changes.csv
  Unapproved Software            unapproved_software.csv
  RPMs Not Signed by Repo        rpms_not_signed_by_repo.csv

Tables are recognised by their column names, wherever the header row sits, so a file that was
renamed, trimmed or re-saved still reads. Everything here is pure parsing: no database access.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone

from core.tabular import Row, SheetError, clean, find_header, read_sheets, to_bool, to_date

TITLE_COLUMNS: dict[str, list[str]] = {
    "name": ["softwarename"],
    "vendor": ["softwarevendor"],
    "versions": ["versions", "version"],
    "software_type": ["softwaretype"],
    "host_count": ["hostcount"],
    "share": ["ofhosts", "pctofhosts"],
    "hostnames": ["hostnames", "hostname", "hosts"],
    "drift": ["versiondrift"],
    "os_versions": ["osversions", "osversion"],
    "license": ["license", "licenseorcontract"],
    "in_service": ["inservicedate"],
    "approval": ["approvalstatus"],
    "eol": ["endoflifesupportdate", "endoflife"],
    "purpose": ["purpose"],
}
FLAG_COLUMNS: dict[str, list[str]] = {
    "program": ["program"],
    "host": ["host", "hostname"],
    "ip": ["ipaddresses", "ipaddress"],
    "name": ["package", "software", "softwarename"],
    "version": ["version"],
    "arch": ["arch", "architecture"],
    "vendor": ["vendor"],
    "signature": ["signature"],
    "signing_key": ["signingkey"],
    "in_repos": ["inrepositories", "inrepository"],
    "detail": ["approvaldetail", "detail"],
}
CHANGE_COLUMNS: dict[str, list[str]] = {
    "change": ["change"],
    "hosts": ["hosts", "hostname", "host"],
    "name": ["packagerpm", "package", "software", "softwarename"],
    "version": ["version"],
    "previous_version": ["previousversion"],
    "vendor": ["vendor"],
    "os": ["operatingsystem", "os"],
}
# Summary-tab sections whose rows are kept as written: {section: {label: value}}.
SUMMARY_SECTIONS = {
    "system information": "system", "scan coverage": "coverage", "key metrics": "metrics", "changes since last scan": "changes",
    "operating system distribution": "os", "top vendors by title count": "vendors", "unapproved software": "unapproved",
}


class SoftwareParseError(ValueError):
    pass


@dataclass
class ParsedReport:
    titles: list[dict] = field(default_factory=list)
    common: list[tuple[str, str]] = field(default_factory=list)  # (name, vendor) of titles on every host
    flags: list[dict] = field(default_factory=list)
    changes: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    title: str = ""
    program: str = ""
    platform: str = "unknown"
    generated_at: datetime | None = None
    hosts: int | None = None
    sections: list[str] = field(default_factory=list)  # what the file held: titles, common, changes, unapproved, unsigned
    warnings: list[str] = field(default_factory=list)


def _int(value) -> int | None:
    text = clean(value)
    try:
        return int(float(text)) if text else None
    except ValueError:
        return None


def _share(value) -> float | None:
    text = clean(value).rstrip("%").strip()
    try:
        number = float(text) if text else None
    except ValueError:
        return None
    if number is None:
        return None
    return number / 100.0 if number > 1.0 else number


def _titles(rows: list[list], header_index: int, columns: dict[str, int]) -> list[dict]:
    out = []
    for cells in rows[header_index + 1:]:
        row = Row(cells, columns)
        name = row.text("name")
        if row.is_blank or not name or name.lower().startswith("none."):
            continue
        versions = [v.strip() for v in row.text("versions").replace("\n", ";").split(";") if v.strip()]
        drift = to_bool(row.raw("drift"))
        out.append({
            "name": name[:200],
            "vendor": row.text("vendor")[:200],
            "versions": "; ".join(versions),
            "software_type": row.text("software_type")[:60],
            "host_count": _int(row.raw("host_count")),
            "host_share": _share(row.raw("share")),
            "version_drift": bool(drift) if drift is not None else False,
            "os_versions": row.text("os_versions"),
            "license": row.text("license")[:200],
            "in_service": to_date(row.raw("in_service")),
            "approval_status": row.text("approval")[:80],
            "end_of_life": to_date(row.raw("eol")),
            "purpose": row.text("purpose"),
            "hostnames": row.text("hostnames"),
        })
    return out


def _flags(rows: list[list], header_index: int, columns: dict[str, int], kind: str) -> list[dict]:
    out = []
    for cells in rows[header_index + 1:]:
        row = Row(cells, columns)
        if row.is_blank or not row.text("name"):
            continue
        detail = row.text("detail")
        key_note = row.text("signing_key")
        out.append({
            "kind": kind,
            "host": row.text("host")[:255],
            "ip": row.text("ip")[:255],
            "name": row.text("name")[:200],
            "version": row.text("version")[:120],
            "arch": row.text("arch")[:20],
            "vendor": row.text("vendor")[:200],
            "signature": row.text("signature")[:120],
            "detail": "; ".join(part for part in (detail, f"signing key {key_note}" if key_note and key_note != "None" else "") if part),
        })
    return out


def _change_code(text: str) -> str:
    low = text.lower()
    if "new host" in low:
        return "new_host"
    if "not in this scan" in low or "missing" in low:
        return "host_missing"
    if low.startswith("add"):
        return "added"
    if low.startswith("rem") or low.startswith("del"):
        return "removed"
    return "updated"


def _changes(rows: list[list], header_index: int, columns: dict[str, int]) -> list[dict]:
    out = []
    for cells in rows[header_index + 1:]:
        row = Row(cells, columns)
        change = row.text("change")
        if row.is_blank or not change or change.lower().startswith(("no change", "no previous")):
            continue
        out.append({
            "change": _change_code(change),
            "hosts": row.text("hosts")[:255],
            "name": row.text("name")[:200],
            "version": row.text("version")[:120],
            "previous_version": ("" if row.text("previous_version") == "None" else row.text("previous_version"))[:120],
            "vendor": ("" if row.text("vendor") == "None" else row.text("vendor"))[:200],
            "os_name": ("" if row.text("os") == "None" else row.text("os"))[:200],
        })
    return out


def _summary(rows: list[list], report: ParsedReport) -> None:
    """The Summary tab: a title line, a 'Generated ...' line, then labelled two- or three-column sections."""
    section = None
    for index, cells in enumerate(rows):
        texts = [clean(c) for c in cells]
        filled = [t for t in texts if t]
        if not filled:
            continue
        first = filled[0]
        if index < 3 and len(filled) == 1 and not report.title and "generated" not in first.lower():
            report.title = first[:200]
            if " - " in first:
                report.program = first.rsplit(" - ", 1)[1].strip()[:120]
            continue
        if first.lower().startswith("generated "):
            stamp = first[10:].split("|")[0].strip()
            for fmt in ("%B %d, %Y %H:%M", "%B %d, %Y %H:%M:%S", "%B %d, %Y"):
                try:
                    report.generated_at = datetime.strptime(stamp, fmt).replace(tzinfo=dt_timezone.utc)
                    break
                except ValueError:
                    continue
            continue
        if len(filled) == 1 and first.lower() in SUMMARY_SECTIONS:
            section = SUMMARY_SECTIONS[first.lower()]
            report.summary.setdefault(section, {})
            continue
        if section and len(filled) >= 2 and first.lower() not in ("field", "metric", "result", "change", "operating system", "vendor"):
            value = filled[1]
            if section in ("os", "vendors"):
                report.summary[section][first[:120]] = _int(value) or 0
            else:
                number = _int(value)
                report.summary[section][first[:120]] = number if number is not None and re.fullmatch(r"-?\d+(\.0+)?", value) else value[:200]
    system = report.summary.get("system", {})
    if system.get("Program") and not report.program:
        report.program = str(system["Program"])[:120]
    metrics = report.summary.get("metrics", {})
    hosts = metrics.get("Hosts Inventoried")
    if isinstance(hosts, int):
        report.hosts = hosts


def _platform(report: ParsedReport, filename: str) -> str:
    """Linux, Windows or both: from the report title or file name, else from the operating systems listed."""
    text = f"{report.title} {filename}".lower()
    if "windows software baseline" in text or re.search(r"[_ ]windows[_ .]", text):
        named = "windows"
    elif "linux software baseline" in text or re.search(r"[_ ]linux[_ .]", text):
        named = "linux"
    else:
        named = ""
    systems = [t["name"].lower() for t in report.titles if t["software_type"].lower() == "operating system"]
    systems += [str(name).lower() for name in report.summary.get("os", {})]
    has_windows = any("windows" in name for name in systems)
    has_other = any("windows" not in name for name in systems)
    if has_windows and has_other:
        return "mixed"
    if has_windows:
        return "windows"
    if has_other:
        return "linux"
    return named or "unknown"


def parse_report(data: bytes, filename: str = "") -> ParsedReport:
    """Read a baseline workbook, or one of the tool's CSV files."""
    try:
        sheets = read_sheets(data, filename)
    except SheetError as exc:
        raise SoftwareParseError(str(exc)) from exc
    report = ParsedReport()
    low_name = filename.lower()
    for name, rows in sheets:
        sheet = name.lower()
        if sheet == "summary":
            _summary(rows, report)
            continue
        header = find_header(rows, FLAG_COLUMNS, required=("name", "signature"), any_of=("detail", "in_repos", "signing_key"), minimum=4)
        if header:
            kind = "unsigned" if ("not signed" in sheet or "not_signed" in low_name) else "unapproved"
            report.flags.extend(_flags(rows, *header, kind))
            report.sections.append(kind)
            continue
        header = find_header(rows, CHANGE_COLUMNS, required=("change", "name"), any_of=("previous_version", "hosts"), minimum=4)
        if header:
            report.changes.extend(_changes(rows, *header))
            report.sections.append("changes")
            continue
        header = find_header(rows, TITLE_COLUMNS, required=("name", "vendor"), any_of=("versions", "software_type"), minimum=3)
        if header:
            titles = _titles(rows, *header)
            if "common" in sheet or "common_baseline" in low_name:
                report.common.extend((t["name"], t["vendor"]) for t in titles)
                report.sections.append("common")
            elif report.titles:
                continue  # a second copy of the baseline table in the same file
            else:
                report.titles = titles
                report.sections.append("titles")
    if not report.sections:
        raise SoftwareParseError(
            "Not a software baseline report: no Software Baseline, Changes, or Unapproved Software table was found. "
            "Upload the workbook the baseline tool wrote, or one of its CSV files."
        )
    report.platform = _platform(report, filename)
    if report.titles and not any(t["host_count"] for t in report.titles):
        report.warnings.append("This file has no host counts (the eMASS template layout): upload the workbook or "
                               "software_host_detail.csv as well to see how widely each title is installed.")
    return report
