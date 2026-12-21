"""Reading spreadsheets people (and eMASS) hand us.

Exports differ between eMASS versions, service branches and whoever tidied
the file up afterwards, so nothing here depends on column order, sheet name
or where the header row sits: columns are found by name, loosely, and
whatever is not recognised is reported instead of silently dropped.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import date, datetime, timedelta, timezone as dt_timezone


class SheetError(ValueError):
    """A spreadsheet that cannot be read at all."""


def key(text) -> str:
    """'POA&M Item ID' -> 'poamitemid'. The form column names are compared in."""
    return re.sub(r"[^a-z0-9]", "", str(text if text is not None else "").lower())


def clean(value) -> str:
    """A cell as trimmed text ('' for empty cells; whole numbers without a trailing .0)."""
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d") if (value.hour, value.minute, value.second) == (0, 0, 0) else value.strftime("%Y-%m-%d %H:%M")
    if isinstance(value, date):
        return value.isoformat()
    return str(value).replace("\r\n", "\n").replace("\r", "\n").strip()


_DATE_FORMATS = (
    "%Y-%m-%d", "%m/%d/%Y", "%d-%b-%Y", "%d %b %Y", "%m/%d/%y", "%Y/%m/%d", "%d-%b-%y", "%B %d, %Y", "%b %d, %Y",
    "%d %B %Y", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%m-%d-%Y", "%Y%m%d",
)
_DATE_TOKEN = re.compile(
    r"\d{4}-\d{1,2}-\d{1,2}|\d{1,2}/\d{1,2}/\d{2,4}|\d{1,2}-[A-Za-z]{3}-\d{2,4}|\d{1,2} [A-Za-z]{3,9} \d{4}|[A-Za-z]{3,9} \d{1,2}, \d{4}"
)


def to_date(raw) -> date | None:
    """A date from a date cell, a date string in the usual formats, or a Unix timestamp (eMASS API)."""
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, (int, float)):
        number = float(raw)
        if number > 10_000_000_000:  # milliseconds
            number /= 1000.0
        if number >= 86_400 * 365:  # a Unix time after 1971
            try:
                return datetime.fromtimestamp(number, tz=dt_timezone.utc).date()
            except (OverflowError, OSError, ValueError):   # after the year 9999: no date
                return None
        if 20_000 < number < 80_000:  # an Excel serial date that lost its cell format
            return date(1899, 12, 30) + timedelta(days=int(number))
        return None
    text = str(raw).strip()
    if not text:
        return None
    if re.fullmatch(r"\d{9,13}(\.\d+)?", text):
        return to_date(float(text))
    text = re.sub(r"(?<=\d)(st|nd|rd|th)\b", "", text)
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def find_date(text: str) -> tuple[date | None, str]:
    """The last date mentioned in free text, and the text with it removed."""
    found = None
    span = None
    for match in _DATE_TOKEN.finditer(text or ""):
        value = to_date(match.group(0))
        if value:
            found, span = value, match.span()
    if found is None:
        return None, text
    rest = (text[: span[0]] + text[span[1]:]).strip()
    return found, rest


def to_bool(raw) -> bool | None:
    if isinstance(raw, bool):
        return raw
    k = key(raw)
    if k in ("yes", "y", "true", "t", "1", "x"):
        return True
    if k in ("no", "n", "false", "f", "0"):
        return False
    return None


_RISK = {
    "verylow": "very_low", "vl": "very_low", "low": "low", "l": "low", "moderate": "moderate", "medium": "moderate",
    "mod": "moderate", "m": "moderate", "high": "high", "h": "high", "veryhigh": "very_high", "vh": "very_high",
    "critical": "very_high",
}
RISK_LABEL = {"very_low": "Very Low", "low": "Low", "moderate": "Moderate", "high": "High", "very_high": "Very High"}


def to_risk(raw) -> str:
    """'Very High' / 'Moderate' / ... -> the stored risk level ('' when not a level)."""
    return _RISK.get(key(raw), "")


# --------------------------------------------------------------------------- #
# Reading files
# --------------------------------------------------------------------------- #
def decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16"):
        try:
            return data.decode(encoding)
        except UnicodeError:
            continue
    return data.decode("latin-1")


# A workbook is a zip: a small file can unpack to much, and one cell far down and to the right makes every cell before it.
MAX_UNPACKED = 1024 ** 3        # bytes a workbook unpacks to
MAX_CELLS = 10_000_000          # cells of a workbook (the empty ones between others counted) or of a CSV file


def _rows(rows, counted: list[int]) -> list[list]:
    """The rows as lists, stopping at MAX_CELLS for the whole file (`counted` carries the count from sheet to sheet)."""
    out = []
    for row in rows:
        counted[0] += max(len(row), 1)
        if counted[0] > MAX_CELLS:
            raise SheetError(f"The file has more than {MAX_CELLS:,} cells (empty ones between others counted): split it into smaller files.")
        out.append(list(row))
    return out


def read_sheets(data: bytes, filename: str = "") -> list[tuple[str, list[list]]]:
    """[(sheet name, rows)] for an .xlsx / .xlsm workbook or a delimited text file."""
    counted = [0]
    if data[:2] == b"PK" or filename.lower().endswith((".xlsx", ".xlsm")):
        import zipfile

        from openpyxl import load_workbook

        try:
            unpacked = sum(member.file_size for member in zipfile.ZipFile(io.BytesIO(data)).infolist())
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            raise SheetError(f"Not a readable .xlsx workbook: {exc}") from exc
        if unpacked > MAX_UNPACKED:
            raise SheetError(f"The workbook unpacks to more than {MAX_UNPACKED // 1024 ** 2:,} MB: split it into smaller files.")
        try:
            workbook = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        except Exception as exc:
            raise SheetError(f"Not a readable .xlsx workbook: {exc}") from exc
        sheets = []
        for worksheet in workbook.worksheets:
            if getattr(worksheet, "sheet_state", "visible") == "veryHidden":
                continue
            # A read-only worksheet can report stale dimensions; resetting makes openpyxl scan the real cells.
            if hasattr(worksheet, "reset_dimensions"):
                worksheet.reset_dimensions()
            sheets.append((worksheet.title, _rows(worksheet.iter_rows(values_only=True), counted)))
        return sheets
    text = decode_text(data)
    try:
        dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    try:
        return [("csv", _rows(csv.reader(io.StringIO(text, newline=""), dialect), counted))]
    except csv.Error as exc:
        raise SheetError(f"Not a readable CSV file: {exc}") from exc


# --------------------------------------------------------------------------- #
# Finding columns
# --------------------------------------------------------------------------- #
def match_columns(row: list, spec: dict[str, list[str]]) -> dict[str, int]:
    """Which column holds each field. An alias ending in '*' matches any header that starts with it."""
    keys = [key(cell) for cell in row]
    columns: dict[str, int] = {}
    taken: set[int] = set()
    for field, aliases in spec.items():
        for alias in aliases:
            index = None
            if alias.endswith("*"):
                prefix = alias[:-1]
                index = next((i for i, k in enumerate(keys) if k.startswith(prefix) and i not in taken), None)
            elif alias in keys:
                index = next((i for i, k in enumerate(keys) if k == alias and i not in taken), None)
            if index is not None:
                columns[field] = index
                taken.add(index)
                break
    return columns


def find_header(rows: list[list], spec: dict[str, list[str]], *, required=(), any_of=(), minimum: int = 2, scan: int = 60):
    """Locate the header row: the first row (near the top) naming the required columns.

    Returns (row index, {field: column index}) or None. Exports put title blocks,
    classification banners and metadata above the table, so the header is searched for.
    """
    for index, row in enumerate(rows[:scan]):
        if not row:
            continue
        columns = match_columns(row, spec)
        if len(columns) < minimum:
            continue
        if any(name not in columns for name in required):
            continue
        if any_of and not any(name in columns for name in any_of):
            continue
        return index, columns
    return None


class Row:
    """One data row, addressed by field name."""

    __slots__ = ("cells", "columns")

    def __init__(self, cells: list, columns: dict[str, int]):
        self.cells = cells
        self.columns = columns

    def raw(self, field: str):
        index = self.columns.get(field)
        return self.cells[index] if index is not None and index < len(self.cells) else None

    def text(self, field: str) -> str:
        return clean(self.raw(field))

    def date(self, field: str) -> date | None:
        return to_date(self.raw(field))

    @property
    def is_blank(self) -> bool:
        return not any(clean(cell) for cell in self.cells)


def unmapped_columns(header: list, columns: dict[str, int]) -> dict[int, str]:
    """Header cells with a name that no field claimed: {column index: header text}."""
    used = set(columns.values())
    return {i: clean(cell) for i, cell in enumerate(header) if clean(cell) and i not in used}


def metadata_above(rows: list[list], header_index: int) -> dict[str, str]:
    """'Label:' / value pairs in the block above a table (eMASS exports put system details there)."""
    found: dict[str, str] = {}
    for row in rows[:header_index]:
        cells = [clean(cell) for cell in row]
        for i, cell in enumerate(cells):
            if cell.endswith(":") and len(cell) > 2:
                value = next((c for c in cells[i + 1:] if c), "")
                if value and not value.endswith(":"):
                    found.setdefault(key(cell), value)
    return found
