"""Template tags for the UI: icons, formatting helpers and server-rendered figures.

Meters, segmented bars, ranked bars and sparklines are plain HTML / SVG rendered here on the
server: no JavaScript needed, print-friendly, and each carries its values as text. Charts with
axes are ECharts options built in core/charts.py and drawn by the `echart` tag (templatetags/charts.py).
"""
from __future__ import annotations

import re
from datetime import date, datetime

from django import template
from django.utils import timezone
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from posture import scale

register = template.Library()

CAT_LABELS = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
SEVERITY_TONE = {4: "critical", 3: "serious", 2: "warning", 1: "muted", 0: "muted"}
SEVERITY_NAME = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
STATUS_TONE = {"O": "critical", "NR": "warning", "NF": "good", "NA": "muted"}


# --------------------------------------------------------------------------- #
# Icons and small formatters
# --------------------------------------------------------------------------- #
@register.simple_tag
def icon(name: str, cls: str = ""):
    return format_html('<svg class="icon {}" aria-hidden="true" focusable="false"><use href="#i-{}"/></svg>', cls, name)


@register.simple_tag
def info(text, label: str = ""):
    """(5.7) A small (i) beside a short title, with what the title means: shown when it is pointed at or reached with
    the keyboard (js/app.js, data-tip). Titles stay a word or two; the explanation is here. Nothing for an empty text."""
    if not text:
        return ""
    return format_html('<span class="info" tabindex="0" role="img" aria-label="{}" data-tip="{}"{}>'
                       '<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-info"/></svg></span>',
                       text, text, format_html(' data-tip-title="{}"', label) if label else "")


@register.filter
def score(value, digits: int = 1):
    if value is None or value == "":
        return "–"
    return f"{float(value):.{int(digits)}f}"


@register.filter
def percent(value, digits: int = 0):
    """A share between 0 and 1 as a percentage: 0.021 -> '2%'."""
    if value is None or value == "":
        return "–"
    return f"{100.0 * float(value):.{int(digits)}f}%"


@register.filter
def pct(value, digits: int = 1):
    if value is None or value == "":
        return "–"
    return f"{float(value):.{int(digits)}f}%"


@register.filter
def tone(value):
    """The colour of the band a figure from 0 to 100 falls in, on the one grading scale (posture/scale.py)."""
    return scale.tone_for(value)


@register.filter
def add_minus(value, other):
    """`value` less `other`, to a tenth: what an area gives of the points it carries."""
    try:
        return f"{float(value) - float(other):.1f}".rstrip("0").rstrip(".")
    except (TypeError, ValueError):
        return ""


@register.filter
def letter(value):
    """The letter of the band a figure from 0 to 100 falls in: A to F."""
    return scale.letter_for(value)


@register.filter
def rating(value):
    """The word of the band a figure from 0 to 100 falls in: Superior to Unsatisfactory."""
    return scale.rating_for(value)


@register.filter
def rating_tone(label):
    """The colour of a band, from its word."""
    return scale.band_of(label).tone


@register.filter
def cat_label(cat):
    return CAT_LABELS.get(cat, "")


@register.filter
def sev_tone(severity):
    return SEVERITY_TONE.get(severity, "muted")


@register.filter
def sev_name(severity):
    return SEVERITY_NAME.get(severity, "")


@register.filter
def status_tone(status):
    return STATUS_TONE.get(status, "muted")


@register.filter
def verdict_icon(verdict):
    return scale.band_of(verdict).icon



@register.filter
def get(mapping, key):
    try:
        return mapping.get(key)
    except AttributeError:
        return None


@register.filter
def index(sequence, i):
    try:
        return sequence[int(i)]
    except (IndexError, TypeError, ValueError, KeyError):
        return None


@register.filter
def label(key):
    """'asset_created' -> 'Asset created' (for keys of a summary dict)."""
    text = str(key or "").replace("_", " ").strip()
    return text[:1].upper() + text[1:]


@register.filter
def zero_dash(value):
    """Show a muted dash for zero so tables of counts are scannable."""
    if not value:
        return mark_safe('<span class="zero">–</span>')
    return f"{value:,}" if isinstance(value, int) else value


@register.filter
def isodate(value):
    """A day kept as text (2026-03-01), as dates are written elsewhere: 1 Mar 2026."""
    from datetime import date

    try:
        day = date.fromisoformat(str(value)[:10])
    except ValueError:
        return value or ""
    return f"{day.day} {day:%b %Y}"


@register.filter
def days_ago(value):
    """'today', '3 d ago', '2 mo ago' for a date or datetime."""
    if not value:
        return "never"
    if isinstance(value, datetime):
        value = timezone.localtime(value).date() if timezone.is_aware(value) else value.date()
    days = (timezone.localdate() - value).days
    if days <= 0:
        return "today"
    if days == 1:
        return "yesterday"
    if days < 60:
        return f"{days} d ago"
    if days < 730:
        return f"{days // 30} mo ago"
    return f"{days // 365} y ago"


@register.filter
def age_days(value):
    if not value:
        return None
    if isinstance(value, datetime):
        value = timezone.localtime(value).date() if timezone.is_aware(value) else value.date()
    if isinstance(value, date):
        return max(0, (timezone.localdate() - value).days)
    return None


@register.filter
def filesize(num):
    try:
        num = float(num)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024 or unit == "GB":
            return f"{num:.0f} {unit}" if unit in ("B", "KB") else f"{num:.1f} {unit}"
        num /= 1024
    return ""


@register.simple_tag(takes_context=True)
def qs(context, **changes):
    """Current query string with some parameters replaced (None/'' removes one)."""
    params = context["request"].GET.copy()
    for key, value in changes.items():
        if value is None or value == "":
            params.pop(key, None)
        else:
            params[key] = value
    encoded = params.urlencode()
    return f"?{encoded}" if encoded else "?"


@register.filter
def page_numbers(number, pages, around: int = 2) -> list:
    """(5.7) The pages a numbered pager offers: the first, the last and `around` either side of the one shown, in order,
    with None where pages are left out (drawn as "…"). A gap of a single page shows that page instead. One page: none."""
    try:
        number, pages = int(number), int(pages)
    except (TypeError, ValueError):
        return []
    if pages <= 1:
        return []
    number = min(max(number, 1), pages)
    keep = sorted({1, pages, *range(max(1, number - around), min(pages, number + around) + 1)})
    out, last = [], 0
    for n in keep:
        if n - last == 2:
            out.append(n - 1)
        elif n - last > 2:
            out.append(None)
        out.append(n)
        last = n
    return out


@register.simple_tag(takes_context=True)
def pager_links(context, page, base=None, anchor: str = "") -> dict:
    """(5.7) What partials/pager.html draws for a Django Page: the count, Previous, the numbered pages and Next, each with
    its link. A link keeps the other query parameters (as `qs` does) and page 1 drops the parameter; with `base` (a query
    string without the page), the link is that query instead. `anchor` is added to every link, so that the page opens at
    the list rather than at its top."""
    if getattr(page, "paginator", None) is None:
        return {"count": 0, "pages": 0, "numbers": []}
    fragment = f"#{anchor}" if anchor else ""

    def href(n: int) -> str:
        if not base:
            return qs(context, page=n if n > 1 else None) + fragment
        query = "&".join(part for part in (base, f"page={n}" if n > 1 else "") if part)
        return f"?{query}{fragment}"

    paginator = page.paginator
    numbers = [{"number": n, "href": href(n), "current": n == page.number} if n else {} for n in page_numbers(page.number, paginator.num_pages)]
    return {
        "count": paginator.count, "pages": paginator.num_pages, "start": page.start_index(), "end": page.end_index(), "numbers": numbers,
        "previous": href(page.number - 1) if page.has_previous() else "", "next": href(page.number + 1) if page.has_next() else "",
    }


@register.simple_tag(takes_context=True)
def sort_link(context, field: str, label: str):
    """Column header that toggles ascending / descending on `field`."""
    request = context["request"]
    current = request.GET.get("sort", "")
    descending = current == field
    target = f"-{field}" if descending else field
    params = request.GET.copy()
    params["sort"] = target
    params.pop("page", None)
    arrow = ""
    if current == field:
        arrow = " ↑"
    elif current == f"-{field}":
        arrow = " ↓"
    return format_html('<a href="?{}">{}{}</a>', params.urlencode(), label, arrow)


# --------------------------------------------------------------------------- #
# Badges
# --------------------------------------------------------------------------- #
@register.simple_tag
def cat_badge(cat):
    if cat not in CAT_LABELS:
        return ""
    return format_html('<span class="badge cat{}">{}</span>', cat, CAT_LABELS[cat])


@register.simple_tag
def sev_badge(severity):
    return format_html(
        '<span class="badge tone-{}">{}</span>', SEVERITY_TONE.get(severity, "muted"), SEVERITY_NAME.get(severity, "")
    )


@register.simple_tag
def status_badge(status, label=""):
    names = {"O": "Open", "NF": "Not a finding", "NA": "Not applicable", "NR": "Not reviewed"}
    return format_html('<span class="badge tone-{}">{}</span>', STATUS_TONE.get(status, "muted"), label or names.get(status, status))


@register.simple_tag
def grade_badge(grade, value=None):
    """A letter in the colour of its band. Given the figure alone, the letter is read from the scale."""
    band = scale.band_for(value)
    return format_html('<span class="badge tone-{} plain" title="{}"><b>{}</b></span>', band.tone, band.label, grade or band.letter)


@register.simple_tag
def band_chip(value, word: bool = False):
    """The band of any figure from 0 to 100 as a chip: its letter, in its colour, with its word as the title (or
    spelled out beside the letter with `word`). The one way a page says which band a figure is in."""
    band = scale.band_for(value)
    if word:
        return format_html('<span class="band-chip tone-{}"><b>{}</b>{}</span>', band.tone, band.letter, band.label)
    return format_html('<span class="band-chip tone-{}" title="{}"><b>{}</b><span class="sr-only"> {}</span></span>', band.tone, band.label, band.letter, band.label)


@register.filter
def lower_first(value):
    """A sentence's first letter in lower case, to carry it on after a colon."""
    text = str(value or "")
    return text[:1].lower() + text[1:]


@register.simple_tag
def rating_badge(card, standing: bool = True):
    """A scorecard's rating as a badge: its letter and its word, 'B · Commendable'. With `standing`, missing evidence
    is said beside it ('provisional')."""
    verdict = getattr(card, "verdict", "") or scale.NO_DATA
    band = scale.band_of(verdict)
    text = verdict if band is scale.NONE else f"{band.letter} · {band.label}"
    badge = format_html(
        '<span class="badge has-icon tone-{}"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-{}"/></svg>{}</span>',
        band.tone, band.icon, text,
    )
    if not standing or band is scale.NONE:
        return badge
    if getattr(card, "provisional", False):
        return format_html('{} <span class="badge tone-warning" title="A kind of evidence has not been uploaded yet">provisional</span>', badge)
    return badge


# --------------------------------------------------------------------------- #
# Charts
# --------------------------------------------------------------------------- #
@register.inclusion_tag("viz/meter.html")
def meter(value, tone_name: str = "", mark=None, thick: bool = False, label: str = "", mark_label: str = "Target"):
    value = None if value is None else max(0.0, min(100.0, float(value)))
    return {
        "value": value,
        "width": 0 if value is None else round(value, 1),
        "tone": tone_name or scale.tone_for(value),
        "mark": mark,
        "mark_label": mark_label,
        "thick": thick,
        "label": label,
    }


@register.inclusion_tag("viz/segbar.html")
def segbar(segments, tall: bool = False, unit: str = "", show: str = "share"):
    """Part-to-whole bar. segments: [{'label', 'value', 'tone', 'href'?}, ...] (a part with an href is a link)

    Thin by default (sits beside its figures in a table). `tall=True` prints each
    part's share - or its value with show="value" - on the block when it fits.
    """
    total = sum((s.get("value") or 0) for s in segments) or 0
    out = []
    for seg in segments:
        value = seg.get("value") or 0
        if value <= 0:
            continue
        share = 100.0 * value / total if total else 0
        share_text = f"{share:.0f}%"
        amount = f"{value:,.1f}" if isinstance(value, float) and not float(value).is_integer() else f"{int(value):,}"
        text = amount if show == "value" else share_text
        out.append(
            {
                "label": seg["label"],
                "value": value,
                "grow": f"{value:.4f}",
                "tone": seg.get("tone", "muted"),
                "share": share,
                "share_text": share_text,
                "text": text,
                # Print on the block only when the text comfortably fits (~0.6% of width per character + padding).
                "show": tall and share >= 3.5 + 1.1 * len(text),
                "tip": f"{amount}{unit} · {share:.1f}%",
                "href": seg.get("href", ""),        # (5.7) a part that leads to what it counts
            }
        )
    return {"segments": out, "tall": tall, "total": total, "all": segments, "links": any(seg["href"] for seg in out)}


@register.inclusion_tag("viz/hbars.html")
def hbars(rows, label_width: str = "34%", tone_name: str = "s-1", unit: str = ""):
    """Ranked horizontal bars.

    rows: [{'label', 'value', 'href'?, 'sub'?, 'display'?, 'parts'?: [{'value','tone','label'}]}]
    Bars share one scale (the largest row) and one hue unless `parts` splits them.
    """
    peak = max([(r.get("value") or 0) for r in rows] or [0]) or 1
    out = []
    for row in rows:
        value = row.get("value") or 0
        parts = row.get("parts")
        if parts:
            fills = [
                {"width": round(100.0 * (p["value"] or 0) / peak, 2), "tone": p["tone"], "tip": f"{p['value']:,}{unit}", "label": p["label"]}
                for p in parts
                if (p["value"] or 0) > 0
            ]
        else:
            fills = [{"width": round(100.0 * value / peak, 2), "tone": tone_name, "tip": f"{value:,}{unit}", "label": row["label"]}] if value > 0 else []
        out.append({**row, "fills": fills, "display": row.get("display", f"{value:,}{unit}")})
    return {"rows": out, "label_width": label_width}


@register.simple_tag
def sparkline(values, cls: str = "", area: bool = False):
    """Inline SVG sparkline (the SVG stretches to its container; strokes do not scale)."""
    points = [float(v) for v in (values or []) if v is not None]
    cls = re.sub(r"[^A-Za-z0-9 _-]", "", str(cls or ""))  # everything else interpolated below is a number
    if len(points) < 2:
        return mark_safe('<svg class="spark" viewBox="0 0 100 28" preserveAspectRatio="none" aria-hidden="true"></svg>')
    lo, hi = min(points), max(points)
    span = (hi - lo) or 1.0
    step = 100.0 / (len(points) - 1)
    coords = [(round(i * step, 2), round(25 - (v - lo) / span * 22, 2)) for i, v in enumerate(points)]
    line = " ".join(f"{x},{y}" for x, y in coords)
    fill = ""
    if area:
        fill = f'<polygon class="spark-area" points="0,28 {line} 100,28"/>'
    return mark_safe(
        f'<svg class="spark {cls}" viewBox="0 0 100 28" preserveAspectRatio="none" aria-hidden="true">'
        f'{fill}<polyline points="{line}"/></svg>'
    )


@register.inclusion_tag("viz/delta.html")
def delta(value, good: str = "up", suffix: str = "", digits: int = 1, label: str = ""):
    """Signed change with direction and good/bad colouring (good='up' or 'down')."""
    if value is None:
        return {"value": None}
    value = float(value)
    digits = int(digits)  # a template may pass it as text ({% delta x digits=flag|yesno:"1,0" %})
    if abs(value) < 10 ** -digits / 2:
        direction, state = "flat", "flat"
    else:
        direction = "up" if value > 0 else "down"
        state = f"{direction}-{'good' if direction == good else 'bad'}"
    return {
        "value": value,
        "text": f"{value:+.{digits}f}{suffix}" if direction != "flat" else f"0{suffix}",
        "direction": direction,
        "state": state,
        "label": label,
    }


@register.filter
def fmt_decimals(value, digits: int = 0):
    if value is None:
        return "–"
    return f"{float(value):,.{int(digits)}f}"


@register.filter
def control_tone(status):
    from controls.engine import STATUS_TONE as CONTROL_TONE

    return CONTROL_TONE.get(status, "muted")


@register.simple_tag
def control_badge(status, label=""):
    """Control status as a badge: the label always accompanies the colour."""
    from controls.engine import STATUS_LABEL, STATUS_TONE as CONTROL_TONE

    icons = {"satisfied": "circle-check", "partial": "circle-dot", "accepted": "scale", "poam": "flag", "open": "octagon-alert",
             "none": "circle-help", "na": "circle-minus"}
    return format_html(
        '<span class="badge has-icon tone-{}"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-{}"/></svg>{}</span>',
        CONTROL_TONE.get(status, "muted"), icons.get(status, "circle-help"), label or STATUS_LABEL.get(status, status),
    )


@register.filter
def control_label(status) -> str:
    """A control's status in words (controls/engine.py)."""
    from controls.engine import STATUS_LABEL

    return STATUS_LABEL.get(status, status or "")


@register.filter
def reading_label(status) -> str:
    """How the monitoring platform has a control, in words (conmon.models.ControlReading.Status)."""
    from conmon.models import ControlReading

    return dict(ControlReading.Status.choices).get(status, status or "")


@register.filter
def dict_get(mapping, key):
    """mapping[key] for dictionaries with non-string keys (CAT numbers)."""
    try:
        return mapping[key]
    except (KeyError, TypeError, IndexError):
        return None


@register.filter
def signed(value, digits: int = 1):
    if value is None:
        return ""
    return f"{float(value):+.{int(digits)}f}"


@register.filter
def get_item(mapping, key):
    """`{{ row.checks|get_item:key }}`: an entry of a dictionary by a key held in a variable (None when it has none)."""
    try:
        return mapping.get(key)
    except AttributeError:
        return None


# ---- 5.4: a finding closed by the POA&M -------------------------------------------------------------------------------
_ONGOING: dict = {"at": 0.0, "pks": frozenset()}


@register.filter
def poam_ongoing(pk) -> bool:
    """Whether the POA&M item a finding is marked with is an ongoing one: the finding is then documented ("on the
    POA&M"), where an item in status Risk Accepted makes it an accepted risk. Asked once every few seconds, not per row."""
    import time

    from poam.models import PoamItem

    now = time.monotonic()
    if now - _ONGOING["at"] > 5:
        _ONGOING["pks"] = frozenset(PoamItem.objects.filter(status=PoamItem.Status.ONGOING).values_list("pk", flat=True))
        _ONGOING["at"] = now
    return pk in _ONGOING["pks"]
