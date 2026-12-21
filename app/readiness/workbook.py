"""Reading the inspection readiness workbook: every tab, hidden ones too.

The workbook an inspection is prepared from ("Consolidated MR-Inspection Readiness Checklist") is a set of checklists
laid out for printing: a title block, a header row that names the columns, sections, and one numbered row per item.
Nothing in it is typed for a program to read, so the layout is recognised rather than assumed:

    a header row        is a row that holds the word REFERENCE
    a section           is the text on a header row, or a row whose first column holds text and no number
    a sub-section       is a row with text in the second column only
    an item             is a row whose first column is a number ("12", "15a") and whose second holds the question
    the MR column       marks the items that are also part of the Management Review ("Yes")

A tab is one of three kinds: a checklist (items a person answers), a reference sheet (a site's own notes on how
its reviewers verify an item and where its files are: recognised, left out, and said so) or nothing recognisable
(left out, and said so). A reference sheet is not loaded because it is one site's: it names that site's shares, its
people and the versions its own board approved, and it numbers its entries by a revision of the checklist that only
that site can tie to today's. How an item is verified by hand is this program's own (readiness/mapping.py), and the
versions a board approved are entered by each program (System Inventory, System verification).

Which checklist a tab is, is read from its title block:

    issm    the ISSM / ISSO Inspection Readiness Checklist
    it      the Classified IT Management Review Checklist (the IT self-inspection)
    cpso    the Program Security Management Review Checklist (physical and program security)

`read(path)` returns plain dictionaries; `readiness.catalog` turns them into the rows the application keeps.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

NUMBER = re.compile(r"^\d{1,3}[a-z]?$")
_BASE = re.compile(r"\b([A-Z]{2})\s?-\s?(\d{1,2})")
_PAREN = re.compile(r"\(\s*(\d{1,2}|ALL|[a-z])\s*\)", re.I)
_SPACE = re.compile(r"[ \t ]+")

# What the title block says -> the checklist a tab is.
KINDS = [
    ("issm", re.compile(r"inspection readiness checklist", re.I)),
    ("it", re.compile(r"classified it\b.*review checklist|information technology", re.I)),
    ("cpso", re.compile(r"program security management review", re.I)),
]
LIST_TITLE = {
    "issm": "ISSM / ISSO Inspection Readiness",
    "it": "IT Self-Inspection (Classified IT Management Review)",
    "cpso": "Program Security Management Review (CPSO)",
}


class WorkbookError(ValueError):
    """The file is not a workbook this reader can make a checklist of."""


def clean(value) -> str:
    """A cell as text: no non-breaking spaces, no trailing blanks on any line, no blank first or last line."""
    if value is None:
        return ""
    lines = [_SPACE.sub(" ", line).rstrip() for line in str(value).replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines).strip()


def controls_of(reference: str) -> list[str]:
    """The NIST SP 800-53 controls a reference names, as the catalog writes them.

    'AC-19(5), MP-4'            -> AC-19(5), MP-4
    'AC-2,(9),(10)'             -> AC-2, AC-2(9), AC-2(10)       an enhancement after a comma belongs to the control before it
    'JSIG AC-2(7)-(11)'         -> AC-2(7) … AC-2(11)            a range of enhancements
    'AU-10(ALL)', 'CM-7(b)'     -> AU-10, CM-7                   "all" and a lettered part name the control itself
    'CP-9 (1)'                  -> CP-9(1)
    """
    text = reference or ""
    found: list[str] = []

    def add(control: str) -> None:
        if control not in found:
            found.append(control)

    bases = list(_BASE.finditer(text))
    for index, match in enumerate(bases):
        base = f"{match.group(1)}-{int(match.group(2))}"
        tail = text[match.end():bases[index + 1].start() if index + 1 < len(bases) else len(text)]
        parts = list(_PAREN.finditer(tail))
        numbers: list[int] = []
        position = 0
        for part_index, part in enumerate(parts):
            between = tail[position:part.start()]
            position = part.end()
            token = part.group(1)
            if not token.isdigit():
                continue
            number = int(token)
            # "(7)-(11)": everything between the two
            if numbers and re.fullmatch(r"\s*-\s*", between) and part_index > 0 and number > numbers[-1]:
                numbers.extend(range(numbers[-1] + 1, number + 1))
            else:
                numbers.append(number)
        # the control itself is meant unless the reference names only enhancements of it right after the number ("AC-19(5)")
        first = tail.lstrip()[:1]
        if not numbers or first != "(":
            add(base)
        for number in numbers:
            add(f"{base}({number})")
    return found


def _rows(sheet) -> list[list[str]]:
    return [[clean(cell) for cell in row] for row in sheet.iter_rows(values_only=True)]


def _kind(title_lines: list[str], sheet_name: str) -> str:
    text = " ".join(title_lines)
    for key, pattern in KINDS:
        if pattern.search(text):
            return key
    name = sheet_name.strip().lower()
    return {"it": "it", "cpso": "cpso"}.get(name, "")


def _split(text: str) -> tuple[str, str]:
    """The question, and what the sheet adds under it (the lines that begin with a star, the blanks to fill in)."""
    lines = text.split("\n")
    head = [lines[0].strip()]
    rest: list[str] = []
    for line in lines[1:]:
        stripped = line.strip()
        if rest or not stripped or stripped.startswith(("*", "o ", "-", "•")) or "____" in stripped or re.match(r"^[A-Z][A-Za-z ]+:", stripped):
            rest.append(line.rstrip())
        else:
            head.append(stripped)
    detail = "\n".join(re.sub(r"_{3,}", "______", line).strip() for line in rest).strip("\n")
    return re.sub(r"_{3,}", "______", " ".join(head)).strip(), detail


def _checklist(name: str, rows: list[list[str]], hidden: bool) -> dict | None:
    header_at = next((i for i, row in enumerate(rows) if any(cell.upper() == "REFERENCE" for cell in row)), None)
    if header_at is None:
        return None
    title_lines = [row[0] for row in rows[:header_at] if row and row[0]]
    kind = _kind(title_lines, name)
    header = [cell.upper() for cell in rows[header_at]]
    ref_col = header.index("REFERENCE")
    mr_col = header.index("MR") if "MR" in header else None
    year = next((int(m.group(0)) for line in title_lines for m in [re.search(r"\b20\d\d\b", line)] if m), None)
    items: list[dict] = []
    section = subsection = letter = ""
    for row in rows[header_at:]:
        row = row + [""] * (ref_col + 2 - len(row))
        first, second, reference = row[0], row[1], row[ref_col]
        if (second or first).upper().startswith("REMARKS / COMMENTS"):
            break
        if NUMBER.match(first) and second:
            text, detail = _split(second)
            items.append({
                # a sheet whose sections are lettered starts its numbers again in each: "B.10a"
                "number": f"{letter}.{first}" if letter else first, "section": section, "subsection": subsection, "text": text, "detail": detail,
                "reference": "" if reference.upper() in ("N/A", "REFERENCE") else reference, "controls": controls_of(reference),
                "mr": bool(mr_col is not None and len(row) > mr_col and row[mr_col].strip().lower() == "yes"),
            })
            continue
        if reference.upper() == "REFERENCE" or (first and not second):
            # a section: its name is in the first column (the ISSM sheet) or the second (the other two)
            name_ = (first if first and not NUMBER.match(first) else second).strip()
            lettered = re.match(r"^([A-Z])\.\s+(.*)$", name_)
            letter, name_ = (lettered.group(1), lettered.group(2).strip()) if lettered else ("", name_)
            # "Information Technology Items (the security office will conduct the review…)": the name, without the aside
            section = name_.split(" (", 1)[0].strip() if len(name_) > 70 else name_
            subsection = ""
        elif second and not first and not reference:
            subsection = second
    if not items:
        return None
    return {"sheet": name, "kind": kind, "title": " · ".join(title_lines[:2]), "list_title": LIST_TITLE.get(kind, name), "year": year, "hidden": hidden,
            "items": items}


def _is_reference(rows: list[list[str]]) -> bool:
    """A site's reference sheet: a tab with an ADDITIONAL RESOURCES column and numbered entries under it."""
    header_at = next((i for i, row in enumerate(rows) if any("ADDITIONAL RESOURCES" in cell.upper() for cell in row)), None)
    return header_at is not None and any(NUMBER.match(row[0]) and len(row) > 1 and row[1] for row in rows[header_at + 1:] if row)


def read(path) -> dict:
    """Every tab of the workbook -> {'sha256', 'filename', 'checklists': [...], 'reference': [names of the reference
    sheets that were left out], 'skipped': [names of the tabs that are nothing recognisable]}"""
    from openpyxl import load_workbook

    path = Path(path)
    data = path.read_bytes()
    try:
        book = load_workbook(path, data_only=True)
    except Exception as exc:  # noqa: BLE001 - openpyxl raises many kinds for a file that is not a workbook
        raise WorkbookError(f"{path.name} could not be opened as an Excel workbook ({exc.__class__.__name__}).") from exc
    out = {"sha256": hashlib.sha256(data).hexdigest(), "filename": path.name, "checklists": [], "reference": [], "skipped": []}
    for sheet in book.worksheets:
        rows = _rows(sheet)
        hidden = sheet.sheet_state != "visible"
        found = _checklist(sheet.title, rows, hidden)
        if found is not None:
            out["checklists"].append(found)
            continue
        if _is_reference(rows):
            out["reference"].append(sheet.title)
        else:
            out["skipped"].append(sheet.title)
    if not out["checklists"]:
        raise WorkbookError(f"{path.name} holds no tab laid out as a checklist (a header row with REFERENCE, then numbered items).")
    return out
