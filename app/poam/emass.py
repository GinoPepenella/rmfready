"""Reading an eMASS POA&M export.

Both generations of the eMASS POA&M template are read, in any branch's variant:

  current   one row per milestone ("Milestone ID", "Milestone Description",
            "Milestone Scheduled Completion Date", ...), with the item's own columns
            repeated or left blank on the extra rows
  legacy    one row per item; every milestone in a single "Milestone with Completion Dates" cell

Columns are found by name wherever the header row sits, so title blocks and classification
banners above the table do not matter. An upload replaces the ATO's POA&M with the file's
contents: the export is the whole list, so an item that is no longer in it is no longer open.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from django.db import transaction
from django.utils import timezone

from controls.refdata import control_ids_in
from core.tabular import RISK_LABEL, Row, SheetError, clean, find_date, find_header, key, metadata_above, read_sheets, to_date, to_risk, unmapped_columns

from .models import PoamItem

COLUMNS: dict[str, list[str]] = {
    "emass_id": ["poamitemid", "poamid", "displaypoamid", "itemid", "poamitemidnumber", "poamitem"],
    "description": ["controlvulnerabilitydescription", "vulnerabilitydescription", "weaknessdescription", "weakness",
                    "weaknessordeficiency", "description"],
    "controls": ["controlsaps", "securitycontrolnumberncnacontrolsonly", "securitycontrolnumber*", "securitycontrols",
                 "securitycontrol", "controlacronyms", "controlacronym", "controls", "control"],
    "office": ["officeorg", "officeorganization", "pocorganization", "responsibleoffice", "office", "pointofcontact", "poc"],
    "security_checks": ["securitychecks", "securitycheck"],
    "resources": ["resourcesrequired", "resources"],
    "scheduled": ["poamscheduledcompletiondate", "scheduledcompletiondate", "scheduledcompletion", "duedate"],
    "completed": ["poamcompletiondate", "completiondate", "actualcompletiondate", "datecompleted"],
    "risk_expires": ["poamrequestedriskacceptedexpirationdate", "requestedriskacceptedexpirationdate",
                     "riskacceptedexpirationdate", "riskacceptanceexpires"],
    "milestone_id": ["milestoneid"],
    "milestone_text": ["milestonewithcompletiondates", "milestoneswithcompletiondates", "milestonedescription", "milestones"],
    "milestone_status": ["milestonestatus"],
    "milestone_changes": ["milestonechanges", "milestonestatuscomments"],
    "milestone_due": ["milestonescheduledcompletiondate", "milestonedate", "milestoneduedate"],
    "milestone_done": ["milestonecompletiondate"],
    "source": ["sourceidentifyingvulnerability", "sourceidentifyingcontrolvulnerability", "identificationsource",
               "sourceidentifyingweakness", "source"],
    "source_details": ["identificationsourcedetails"],
    "status": ["poamstatus", "status"],
    "comments": ["comments", "comment"],
    "raw_severity": ["rawseverity"],
    "affected": ["devicesaffected", "affecteddevices", "assetsaffected"],
    "mitigations": ["mitigations*", "mitigation"],
    "predisposing": ["predisposingconditions"],
    "severity": ["severity"],
    "relevance": ["relevanceofthreat"],
    "threat": ["threatdescription"],
    "likelihood": ["likelihood"],
    "impact": ["impact"],
    "impact_description": ["impactdescription"],
    "residual": ["residualrisklevel", "residualrisk"],
    "recommendations": ["recommendations"],
    "residual_after": ["resultingresidualriskafterproposedmitigations", "resultingresidualrisklevelafterproposedmitigations"],
    "system": ["system", "systemacronym"],
}
ITEM_SIGNATURE = ("description",)
ANY_OF = ("scheduled", "raw_severity", "milestone_text", "security_checks", "emass_id", "status", "office")

STATUS = {
    "ongoing": PoamItem.Status.ONGOING, "open": PoamItem.Status.ONGOING, "inprogress": PoamItem.Status.ONGOING,
    "started": PoamItem.Status.ONGOING, "delayed": PoamItem.Status.ONGOING, "pending": PoamItem.Status.ONGOING,
    "notstarted": PoamItem.Status.ONGOING, "draft": PoamItem.Status.ONGOING,
    "riskaccepted": PoamItem.Status.RISK_ACCEPTED, "accepted": PoamItem.Status.RISK_ACCEPTED,
    "completed": PoamItem.Status.COMPLETED, "complete": PoamItem.Status.COMPLETED, "closed": PoamItem.Status.COMPLETED,
    "archived": PoamItem.Status.COMPLETED,
    "notapplicable": PoamItem.Status.CANCELLED, "na": PoamItem.Status.CANCELLED, "cancelled": PoamItem.Status.CANCELLED,
    "canceled": PoamItem.Status.CANCELLED, "falsepositive": PoamItem.Status.CANCELLED,
}
_CAT_WORDS = {"i": 1, "ii": 2, "iii": 3, "cati": 1, "catii": 2, "catiii": 3, "1": 1, "2": 2, "3": 3,
              "veryhigh": 1, "high": 1, "critical": 1, "moderate": 2, "medium": 2, "low": 3, "verylow": 3}
_VULN = re.compile(r"\bV-\d{3,7}\b", re.I)
_PLUGIN = re.compile(r"(?:plugin(?:\s*id)?\s*[:#]?\s*)?(?<![Vv]-)\b(\d{4,7})\b(?!r\d)", re.I)


@dataclass
class ParsedMilestone:
    description: str = ""
    due: date | None = None
    completed: bool = False
    completed_on: date | None = None
    changes: str = ""
    emass_id: str = ""


@dataclass
class ParsedItem:
    description: str
    emass_id: str = ""
    controls: str = ""
    office: str = ""
    security_checks: str = ""
    resources: str = ""
    scheduled: date | None = None
    completed: date | None = None
    risk_expires: date | None = None
    source: str = ""
    status: str = ""
    comments: str = ""
    raw_severity: str = ""
    affected: str = ""
    mitigations: str = ""
    predisposing: str = ""
    severity: str = ""
    relevance: str = ""
    threat: str = ""
    likelihood: str = ""
    impact: str = ""
    impact_description: str = ""
    residual: str = ""
    recommendations: str = ""
    residual_after: str = ""
    system: str = ""
    extra: dict = field(default_factory=dict)
    milestones: list[ParsedMilestone] = field(default_factory=list)

    @property
    def identity(self) -> str:
        return "|".join((self.emass_id, key(self.description)[:400], key(self.security_checks), key(self.controls)))


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #
_MS_DATE_LINE = re.compile(
    r"^(?:milestone\s*)?(?:scheduled\s*)?(?:completion\s*)?(?:due\s*)?dates?\s*[:\-]\s*(.+)$", re.I
)
_MS_START = re.compile(r"^milestone\s*#?\s*\d+\s*[:.)\-]*\s*(.*)$", re.I)
_MS_DONE = re.compile(r"\(?\b(complete|completed|done|closed)\b\)?\s*$", re.I)


def parse_milestone_cell(text: str) -> list[ParsedMilestone]:
    """Milestones written into one cell (the legacy template), in any of the layouts seen in the wild:

        Apply the vendor patch - 2026-08-01 (complete)
        Milestone 2: Validate with a re-scan
        Milestone Date: 15-Sep-2026
    """
    out: list[ParsedMilestone] = []
    current: ParsedMilestone | None = None
    for raw in (text or "").replace("\r", "\n").split("\n"):
        line = raw.strip().strip("•*").strip()
        if not line:
            continue
        m = _MS_DATE_LINE.match(line)
        if m and current is not None:
            current.due = to_date(m.group(1).strip()) or find_date(m.group(1))[0] or current.due
            continue
        m = _MS_START.match(line)
        if m:
            current = ParsedMilestone()
            out.append(current)
            line = m.group(1).strip()
            if not line:
                continue
        elif current is not None and not current.description:
            pass  # the text of a "Milestone N:" header written on its own line
        elif current is not None and to_date(line) and current.due is None:
            current.due = to_date(line)
            continue
        else:
            current = ParsedMilestone()
            out.append(current)
        done = _MS_DONE.search(line)
        if done:
            current.completed = True
            line = line[: done.start()].rstrip(" -–(")
        due, rest = find_date(line)
        if due:
            current.due = due
            line = rest.rstrip(" -–:;,(").strip()
        current.description = (current.description + " " + line).strip()[:2000]
    return [m for m in out if m.description or m.due]


def _row_milestones(row: Row) -> list[ParsedMilestone]:
    """The milestone(s) on one row of the current template (one milestone per row, numbered by "Milestone ID").

    Its date is in a column of its own in some variants and written into the "Milestone with Completion
    Dates" cell in others, so a row without a date column is read the way a legacy cell is.
    """
    text = row.text("milestone_text")
    due = row.date("milestone_due")
    done = row.date("milestone_done")
    status = key(row.text("milestone_status"))
    if not (text or due or done):
        return []
    finished = bool(done) or status in ("completed", "complete", "closed", "done")
    if due or done or not text:
        found = [ParsedMilestone(description=text[:2000], due=due, completed=finished, completed_on=done)]
    else:
        found = parse_milestone_cell(text) or [ParsedMilestone(description=text[:2000])]
        for milestone in found:
            milestone.completed = milestone.completed or finished
    found[0].changes = row.text("milestone_changes")
    found[0].emass_id = row.text("milestone_id")[:40]
    return found


def read_poam_sheet(rows: list[list]) -> tuple[list[ParsedItem], dict]:
    """Rows of a POA&M worksheet -> items. Returns (items, info) or raises LookupError when it is not one."""
    header = find_header(rows, COLUMNS, required=ITEM_SIGNATURE, any_of=ANY_OF, minimum=3)
    if header is None:
        raise LookupError("not a POA&M sheet")
    header_index, columns = header
    extras = unmapped_columns(rows[header_index], columns)
    per_row_milestones = any(name in columns for name in ("milestone_due", "milestone_id", "milestone_status"))
    items: list[ParsedItem] = []
    current: ParsedItem | None = None
    skipped = 0
    for cells in rows[header_index + 1:]:
        row = Row(cells, columns)
        if row.is_blank:
            continue
        description = row.text("description")
        if not description:
            more = _row_milestones(row) if per_row_milestones else []
            if more and current is not None:
                current.milestones.extend(more)  # a further milestone of the item above
            elif current is not None and not per_row_milestones and row.text("milestone_text"):
                current.milestones.extend(parse_milestone_cell(row.text("milestone_text")))
            else:
                skipped += 1
            continue
        item = ParsedItem(
            description=description,
            emass_id=row.text("emass_id")[:40],
            controls=row.text("controls"),
            office=row.text("office"),
            security_checks=row.text("security_checks"),
            resources=row.text("resources"),
            scheduled=row.date("scheduled"),
            completed=row.date("completed"),
            risk_expires=row.date("risk_expires"),
            source=" — ".join(part for part in (row.text("source"), row.text("source_details")) if part),
            status=row.text("status"),
            comments=row.text("comments"),
            raw_severity=row.text("raw_severity"),
            affected=row.text("affected"),
            mitigations=row.text("mitigations"),
            predisposing=row.text("predisposing"),
            severity=row.text("severity"),
            relevance=row.text("relevance"),
            threat=row.text("threat"),
            likelihood=row.text("likelihood"),
            impact=row.text("impact"),
            impact_description=row.text("impact_description"),
            residual=row.text("residual"),
            recommendations=row.text("recommendations"),
            residual_after=row.text("residual_after"),
            system=row.text("system"),
            extra={name: clean(cells[i]) for i, name in extras.items() if i < len(cells) and clean(cells[i])},
        )
        if current is not None and item.identity == current.identity:
            item = current  # the same item repeated on the row of its next milestone
        else:
            items.append(item)
            current = item
        if per_row_milestones:
            item.milestones.extend(_row_milestones(row))
        elif row.text("milestone_text"):
            parsed = parse_milestone_cell(row.text("milestone_text"))
            changes = row.text("milestone_changes")
            if parsed and changes:
                parsed[0].changes = changes
            item.milestones.extend(parsed)
    info = {
        "header_row": header_index + 1,
        "columns": sorted(columns),
        "ignored_columns": sorted(set(extras.values())),
        "rows_skipped": skipped,
        "metadata": metadata_above(rows, header_index),
    }
    return items, info


# --------------------------------------------------------------------------- #
# Interpreting and storing
# --------------------------------------------------------------------------- #
class PoamImportError(ValueError):
    pass


def severity_cat(*values) -> int | None:
    for value in values:
        k = re.sub(r"^category", "cat", key(value))
        if k in _CAT_WORDS:
            return _CAT_WORDS[k]
    return None


def _title(description: str) -> str:
    first = next((line.strip() for line in description.splitlines() if line.strip()), description.strip())
    return first if len(first) <= 300 else first[:297].rstrip() + "…"


def vuln_ids_in(text: str) -> list[str]:
    """STIG Vuln IDs (V-230221) and rule IDs (SV-230221r858734_rule) named in a Security Checks cell."""
    found = [v.upper() for v in _VULN.findall(text or "")]
    found += [f"V-{m}" for m in re.findall(r"\bSV-(\d+)r\d+", text or "", flags=re.I)]
    return list(dict.fromkeys(found))


def plugin_ids_in(text: str, hinted: bool) -> list[int]:
    """Scanner plugin IDs in a Security Checks cell: those written 'plugin 12345', or bare numbers when the
    item's source says it came from a vulnerability scan."""
    out: list[int] = []
    for match in _PLUGIN.finditer(text or ""):
        if "plugin" in match.group(0).lower() or hinted:
            value = int(match.group(1))
            if value not in out:
                out.append(value)
    return out


def parse_poam(data: bytes, filename: str = "") -> tuple[list[ParsedItem], dict]:
    """Items of the first worksheet that is a POA&M. Raises PoamImportError when the file has none."""
    try:
        sheets = read_sheets(data, filename)
    except SheetError as exc:
        raise PoamImportError(str(exc)) from exc
    for name, rows in sheets:
        try:
            items, info = read_poam_sheet(rows)
        except LookupError:
            continue
        info["sheet"] = name
        return items, info
    raise PoamImportError(
        "No POA&M table found. The file needs a header row with a weakness description column "
        "(e.g. 'Control Vulnerability Description') and the usual eMASS POA&M columns."
    )


def looks_like_poam(rows: list[list]) -> bool:
    return find_header(rows, COLUMNS, required=ITEM_SIGNATURE, any_of=ANY_OF, minimum=3) is not None


@transaction.atomic
def replace_poam(items: list[ParsedItem], *, system, now=None) -> dict:
    """Make the ATO's POA&M exactly what the export holds."""
    now = now or timezone.now()
    today = timezone.localdate(now)
    on_file = list(PoamItem.objects.filter(system=system))
    before = {(p.emass_id or p.title): p.status for p in on_file}
    # An export that gives no completion date says only that an item is completed. The day it was first seen completed
    # is kept across uploads, so that "completed in the last year" (posture/facts.py) does not start again with each one.
    seen_completed = {(p.emass_id or p.title): p.completed_on for p in on_file
                      if p.status == PoamItem.Status.COMPLETED and p.completed_on}
    PoamItem.objects.filter(system=system).delete()
    rows: list[PoamItem] = []
    unknown_status: set[str] = set()
    no_controls = 0
    for index, item in enumerate(items, start=1):
        status_key = key(item.status)
        status = STATUS.get(status_key)
        if status is None:
            if status_key:
                unknown_status.add(item.status)
            status = PoamItem.Status.ONGOING
        checks_text = " ".join((item.security_checks, item.source))
        hinted = bool(re.search(r"acas|nessus|tenable|vulnerability scan", checks_text, flags=re.I))
        control_ids = control_ids_in(item.controls)
        if not control_ids:
            no_controls += 1
        completed = item.completed or ((seen_completed.get(item.emass_id[:40] or _title(item.description)) or today)
                                       if status == PoamItem.Status.COMPLETED else None)
        rows.append(PoamItem(
            system=system,
            row=index,
            emass_id=item.emass_id[:40],
            title=_title(item.description),
            description=item.description,
            controls_text=item.controls[:500],
            control_ids=control_ids,
            security_checks=item.security_checks,
            vuln_ids=vuln_ids_in(checks_text),
            plugin_ids=plugin_ids_in(item.security_checks, hinted),
            source=item.source,
            severity=severity_cat(item.raw_severity, item.severity) or 2,
            status=status,
            scheduled_completion=item.scheduled,
            completed_on=completed,
            risk_accepted_until=item.risk_expires,
            office=item.office[:200],
            resources=item.resources,
            mitigations=item.mitigations,
            comments=item.comments,
            affected=item.affected,
            residual_risk=RISK_LABEL.get(to_risk(item.residual), "")[:20],
            milestones=[
                {"description": m.description, "due": m.due.isoformat() if m.due else "", "completed": bool(m.completed), "changes": m.changes}
                for m in item.milestones
            ],
            extra={k: v for k, v in item.extra.items() if v},
            imported_at=now,
        ))
    PoamItem.objects.bulk_create(rows, batch_size=500)
    after = {(p.emass_id or p.title): p.status for p in rows}
    warnings = []
    if unknown_status:
        warnings.append("Status not recognised (kept as Ongoing): " + ", ".join(sorted(unknown_status)[:6]) + ".")
    if no_controls:
        warnings.append(f"{no_controls} item(s) name no control, so they cannot justify one.")
    return {
        "type": "poam",
        "items": len(rows),
        "ongoing": sum(1 for r in rows if r.status == PoamItem.Status.ONGOING),
        "risk_accepted": sum(1 for r in rows if r.status == PoamItem.Status.RISK_ACCEPTED),
        "completed": sum(1 for r in rows if r.status == PoamItem.Status.COMPLETED),
        "overdue": sum(1 for r in rows if r.is_overdue),
        "milestones": sum(len(r.milestones) for r in rows),
        "added": len(set(after) - set(before)),
        "removed": len(set(before) - set(after)),
        "controls": len({cid for r in rows for cid in r.control_ids}),
        "warnings": warnings,
    }
