"""Small helpers shared by the views."""
from __future__ import annotations

import csv
import re
from datetime import date, datetime

from django.core.paginator import Paginator
from django.http import StreamingHttpResponse
from django.utils import timezone

# How long a result that was worked out from the data is kept in memory. Every such result is kept under a key that
# names the data's version (core.models.DataVersion), so a change of the data never shows an old one; this only bounds
# how long an unchanged installation goes without working it out again. What depends on the day (a signature's age, a
# machine not seen for ninety days) moves by days, not by minutes.
CACHE_SECONDS = 30 * 60


def paginate(request, queryset, per_page: int = 50):
    paginator = Paginator(queryset, per_page)
    return paginator.get_page(request.GET.get("page") or 1)


def int_param(request, name: str, default: int | None = None, choices=None) -> int | None:
    try:
        value = int(request.GET.get(name, ""))
    except (TypeError, ValueError):
        return default
    if choices is not None and value not in choices:
        return default
    return value


class _Echo:
    def write(self, value):
        return value


def _cell(value):
    """CSV-safe cell: neutralise spreadsheet formula injection, format dates."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        return timezone.localtime(value).strftime("%Y-%m-%d %H:%M") if timezone.is_aware(value) else value.strftime("%Y-%m-%d %H:%M")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        value = "; ".join(str(v) for v in value)
    text = str(value)
    # Where the comma is the decimal sign, Excel also parts cells at a semicolon, and lines at their end (also between
    # quotes): each part that would begin a formula gets the apostrophe.
    parts = re.split(r"(?<=[;\t\r\n])", text)
    text = "".join("'" + part if _is_formula(part.rstrip(";\t\r\n"), index > 0) else part for index, part in enumerate(parts))
    if text[:1] in ("\t", "\r"):
        text = "'" + text
    return text


def _is_formula(part: str, within: bool) -> bool:
    """Text a spreadsheet takes for a formula. A number is none, and neither is a line of a list ("- like this") within a longer text."""
    if not re.match(r" *[=+\-@]", part) or _looks_numeric(part):
        return False
    return not (within and re.fullmatch(r" *[-+] [^|!(]*", part))


def _looks_numeric(text: str) -> bool:
    try:
        float(text)
        return True
    except ValueError:
        return False


def csv_response(filename: str, header: list[str], rows) -> StreamingHttpResponse:
    """Stream rows as a CSV download (UTF-8 with BOM so Excel opens it correctly)."""
    writer = csv.writer(_Echo())

    def generate():
        yield "﻿" + writer.writerow(header)
        for row in rows:
            yield writer.writerow([_cell(v) for v in row])

    response = StreamingHttpResponse(generate(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def stamp() -> str:
    return timezone.localtime().strftime("%Y%m%d")


def safe_next(request, default: str = "/") -> str:
    """A same-site redirect target taken from the form's `next` field (never an open redirect).

    Only an address on this site that starts at its root is taken ("/stigs/?cat=1"). Anything else (another
    site, or a fragment of an address such as "?cat=1", which `redirect` would try to read as the name of a
    page) gives the default.
    """
    from django.utils.http import url_has_allowed_host_and_scheme

    target = (request.POST.get("next") or request.GET.get("next") or "").strip()
    if (target.startswith("/") and not target.startswith("//")
            and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}, require_https=request.is_secure())):
        return target
    return default


def xlsx_bytes(sheets: list[tuple[str, list[str], list]]) -> bytes:
    """A workbook from [(sheet title, header, rows)], formatted for people to read and tools to import."""
    import io

    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    wb.remove(wb.active)
    for title, header, rows in sheets:
        ws = wb.create_sheet(title[:31])
        ws.append(header)
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="2A78D6")
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        widths = [len(str(h)) for h in header]
        for row in rows:
            values = []
            for index, value in enumerate(row):
                value = _cell(value)
                values.append(value)
                if index < len(widths):
                    widths[index] = max(widths[index], min(60, len(value.split("\n")[0]) if value else 0))
            ws.append(values)
        for index, width in enumerate(widths, start=1):
            ws.column_dimensions[get_column_letter(index)].width = max(10, min(60, width + 2))
        ws.freeze_panes = "A2"
    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def xlsx_response(filename: str, data: bytes):
    from django.http import HttpResponse

    response = HttpResponse(data, content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
