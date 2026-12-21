"""Reading a program's PPSM registration: a CSV or a workbook, whatever its layout.

PPSM exports differ from one program to the next (the DoD PPSM registry's, a program's own sheet), so nothing here
depends on the order of the columns or the row the header is on. The columns are guessed from their headers and from
what is in them; the person sees the guess, changes any of it (or sets a field to N/A), and confirms. Only then are the
lines kept (`build`).
"""
from __future__ import annotations

import hashlib
import re
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from core import tabular

from .models import Ppsm, PpsmEntry

MAX_ROWS = 5000
MAX_COLUMNS = 40
# The fields of a line, in the order the page asks them, with the header words that name each.
FIELDS = {
    "port": ("Port", ["port", "ports", "portnumber", "portnumbers", "portrange", "portranges", "destinationport", "destinationports", "dstport", "dport",
                      "localport", "serverport", "listeningport", "portsrange", "port*"]),
    "protocol": ("Protocol", ["protocol", "protocols", "proto", "transport", "transportprotocol", "tcpudp", "ipprotocol", "protocol*"]),
    "service": ("Service", ["service", "services", "servicename", "application", "applicationservice", "app", "applicationname", "software", "service*", "name"]),
    "direction": ("Direction", ["direction", "flow", "inout", "inboundoutbound", "trafficdirection", "direction*"]),
    "boundary": ("Boundary", ["boundary", "boundaries", "dodboundary", "boundarycrossed", "category", "cal", "zone", "networkboundary", "boundary*"]),
    "data_service": ("Data service", ["dataservice", "dataservices", "datatype", "data", "dataservice*"]),
    "approved": ("Approved", ["approved", "approval", "approvalstatus", "registered", "registrationstatus", "status", "authorized", "ppsmapproved", "approved*"]),
    "note": ("Note", ["notes", "note", "comment", "comments", "remarks", "justification", "description", "purpose"]),
}
LABELS = {field: label for field, (label, _words) in FIELDS.items()}
_PORT_CELL = re.compile(r"^\s*(?:(tcp|udp)\s*[/: ]\s*)?(\d{1,5})(?:\s*[-–]\s*(\d{1,5}))?(?:\s*[/: ]\s*(tcp|udp))?\s*$", re.I)
_ANY = {"any", "all", "*", "anyport", "allports", "065535", "165535"}


class PpsmError(ValueError):
    """A file that cannot be read as a PPSM; the message is for the person."""


# --------------------------------------------------------------------------- #
# Cells
# --------------------------------------------------------------------------- #
def ports_in(text: str) -> tuple[list[tuple[int, int, str]], str]:
    """A port cell -> ([(low, high, protocol the cell itself names or '')], a problem or '').
    '443' · '8000-8100' · '443/tcp' · 'TCP 22' · '80, 443' · 'Any'."""
    text = tabular.clean(text)
    if not text:
        return [], "no port"
    if tabular.key(text) in _ANY:
        return [(1, 65535, "")], ""
    out = []
    for token in re.split(r"[,;\n]+|\s+and\s+", text):
        token = token.strip()
        if not token:
            continue
        match = _PORT_CELL.match(token)
        if not match:
            return [], f"“{text[:40]}” is not a port"
        low, high = int(match.group(2)), int(match.group(3) or match.group(2))
        if low > high:
            low, high = high, low
        if not (0 <= low <= 65535 and 1 <= high <= 65535):
            return [], f"“{text[:40]}”: ports run from 1 to 65535"
        out.append((max(low, 1), high, (match.group(1) or match.group(4) or "").lower()))
    return out, ("" if out else "no port")


def protocol_of(text: str) -> str:
    """'TCP' · 'udp' · 'TCP/UDP' · 'Both' -> tcp, udp, both; '' for one that is neither (ICMP, ESP) or not given."""
    words = tabular.key(text)
    if not words:
        return ""
    tcp, udp = "tcp" in words, "udp" in words
    if (tcp and udp) or words in ("both", "any", "all"):
        return "both"
    return "tcp" if tcp else ("udp" if udp else "-")


def approved_of(text: str) -> bool | None:
    words = tabular.key(text)
    if not words:
        return None
    if words.startswith(("not", "un", "denied", "reject", "pending", "disapprov", "expired", "withdrawn", "removed")) or words in ("no", "n", "false"):
        return False
    if words.startswith(("approv", "regist", "authoriz", "yes", "active", "accepted", "valid")) or words in ("y", "true", "x"):
        return True
    return tabular.to_bool(text)


# --------------------------------------------------------------------------- #
# The file -> a draft, with the columns guessed
# --------------------------------------------------------------------------- #
def _cells(row) -> list[str]:
    return [tabular.clean(cell)[:300] for cell in list(row)[:MAX_COLUMNS]]


def guess(header: list[str], rows: list[list[str]]) -> dict[str, int]:
    """Which column holds each field: by the header's words first, then by what the cells hold where no header says."""
    spec = {field: words for field, (_label, words) in FIELDS.items()}
    columns = tabular.match_columns(header, spec)
    taken = set(columns.values())
    sample = [row for row in rows[:200] if any(row)]

    def share(index: int, test) -> float:
        values = [row[index] for row in sample if index < len(row) and row[index]]
        return sum(1 for value in values if test(value)) / len(values) if values else 0.0

    width = max([len(header)] + [len(row) for row in sample]) if sample or header else 0
    if "port" not in columns:
        best = max(((share(index, lambda value: bool(ports_in(value)[0])), index) for index in range(width) if index not in taken), default=(0, None))
        if best[0] >= 0.6:
            columns["port"] = best[1]
            taken.add(best[1])
    if "protocol" not in columns:
        best = max(((share(index, lambda value: protocol_of(value) in ("tcp", "udp", "both")), index) for index in range(width) if index not in taken), default=(0, None))
        if best[0] >= 0.6:
            columns["protocol"] = best[1]
            taken.add(best[1])
    if "approved" not in columns:
        best = max(((share(index, lambda value: approved_of(value) is not None), index) for index in range(width) if index not in taken), default=(0, None))
        if best[0] >= 0.8:
            columns["approved"] = best[1]
    return columns


def read(system, data: bytes, filename: str, username: str) -> Ppsm:
    """Read an uploaded file into a draft version, with its columns guessed. Nothing is held against the hosts yet."""
    if not data:
        raise PpsmError("The file is empty.")
    try:
        sheets = tabular.read_sheets(data, filename)
    except tabular.SheetError as exc:
        raise PpsmError(str(exc)) from exc
    spec = {field: words for field, (_label, words) in FIELDS.items()}
    chosen = None
    for name, rows in sheets:
        found = tabular.find_header(rows, spec, any_of=("port",), minimum=2)
        if found is not None:
            chosen = (name, rows, found[0])
            break
    if chosen is None:
        # no row names a port column: the first sheet with anything on it, its first row as the header, and the
        # columns guessed from what is in them
        for name, rows in sheets:
            # the header is the first row as wide as the table under it (a title block above it is one cell wide)
            counts = [sum(1 for cell in row if tabular.clean(cell)) for row in rows[:200]]
            wide = [count for count in counts if count >= 2]
            if not wide and not any(counts):
                continue
            usual = max(set(wide), key=lambda count: (wide.count(count), count)) if wide else 1
            first = next((index for index, count in enumerate(counts[:60]) if count >= usual), None)
            if first is not None:
                chosen = (name, rows, first)
                break
    if chosen is None:
        raise PpsmError("Nothing is in the file.")
    name, rows, header_index = chosen
    table = [_cells(row) for row in rows[header_index:header_index + MAX_ROWS + 1]]
    table = [row for index, row in enumerate(table) if index == 0 or any(row)]
    header, body = table[0], table[1:]
    if not body:
        raise PpsmError("The file names its columns, and has no line below them.")
    with transaction.atomic():
        Ppsm.objects.filter(system=system, draft=True, uploaded_at__lt=timezone.now() - timedelta(days=1)).delete()
        return Ppsm.objects.create(system=system, filename=(filename or "PPSM")[:255], sha256=hashlib.sha256(data).hexdigest(), uploaded_by=username[:150],
                                   sheet=str(name)[:120], header_row=header_index, raw=table, columns=guess(header, body))


def preview(ppsm: Ppsm, columns: dict[str, int], limit: int = 8) -> list[dict]:
    """The first lines as they would be kept with these columns."""
    lines, _skipped = lines_of(ppsm.raw[1:limit + 1], columns, start=ppsm.header_row + 2)
    return lines


def lines_of(rows: list[list[str]], columns: dict[str, int], start: int = 2) -> tuple[list[dict], list[dict]]:
    """Rows -> ([line], [{row, why}]): a cell naming several ports or a range makes one line each."""

    def cell(row, field) -> str:
        index = columns.get(field)
        return row[index] if index is not None and index < len(row) else ""

    lines, skipped = [], []
    for offset, row in enumerate(rows):
        number = start + offset
        if not any(row):
            continue
        found, problem = ports_in(cell(row, "port"))
        if not found:
            skipped.append({"row": number, "why": problem})
            continue
        stated = protocol_of(cell(row, "protocol"))
        if stated == "-":
            skipped.append({"row": number, "why": f"protocol {cell(row, 'protocol')[:20]}: not TCP or UDP"})
            continue
        for low, high, in_cell in found:
            protocol = stated or in_cell or "both"
            lines.append({"row": number, "port_low": low, "port_high": high, "protocol": protocol, "service": cell(row, "service")[:200],
                          "direction": cell(row, "direction")[:120], "boundary": cell(row, "boundary")[:300], "data_service": cell(row, "data_service")[:200],
                          "approved": approved_of(cell(row, "approved")) if "approved" in columns else None, "note": cell(row, "note")[:300],
                          "assumed": not stated and not in_cell, "every": low == 1 and high == 65535})
    return lines, skipped


def build(ppsm: Ppsm, columns: dict[str, int]) -> Ppsm:
    """Keep the lines of a draft with the columns the person confirmed, and hold this version from now on."""
    width = max((len(row) for row in ppsm.raw), default=0)
    columns = {field: index for field, index in columns.items() if field in FIELDS and isinstance(index, int) and 0 <= index < width}
    if "port" not in columns:
        raise PpsmError("Say which column holds the port.")
    lines, skipped = lines_of(ppsm.raw[1:], columns, start=ppsm.header_row + 2)
    if not lines:
        raise PpsmError("No line of the file names a port in that column.")
    with transaction.atomic():
        PpsmEntry.objects.filter(ppsm=ppsm).delete()
        PpsmEntry.objects.bulk_create([PpsmEntry(ppsm=ppsm, row=line["row"], port_low=line["port_low"], port_high=line["port_high"], protocol=line["protocol"],
                                                 service=line["service"], direction=line["direction"], boundary=line["boundary"], data_service=line["data_service"],
                                                 approved=line["approved"],
                                                 note=("Protocol not given: taken as TCP and UDP. " if line["assumed"] else "") + line["note"][:250])
                                      for line in lines])
        Ppsm.objects.filter(system=ppsm.system, current=True).exclude(pk=ppsm.pk).update(current=False)
        ppsm.columns, ppsm.draft, ppsm.current, ppsm.entries_count, ppsm.skipped = columns, False, True, len(lines), skipped[:200]
        ppsm.save()
    return ppsm


def current(system) -> Ppsm | None:
    return Ppsm.objects.filter(system=system, current=True, draft=False).first()
