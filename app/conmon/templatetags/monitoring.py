"""Where the monitoring platform's word is shown beside the review: a card on the dashboard, a line on a control's page.

They are template tags so that the pages they sit on stay as they are: each asks for what it shows, shows nothing when
nothing has been read, and can never take its page down with it.
"""
from __future__ import annotations

import logging

from django import template

register = template.Library()
log = logging.getLogger("rmfready.conmon")


@register.inclusion_tag("conmon/_dashboard_card.html")
def monitoring_card(system):
    """The dashboard's card: how far the platform and the evidence agree, and which assets report."""
    if system is None:
        return {"show": False}
    try:
        from conmon import compare
        from conmon.models import Feed

        if not Feed.objects.filter(enabled=True).exists():
            return {"show": False}
        controls = compare.controls(system)
        coverage = compare.audit_coverage(system)
        if not controls["has_readings"] and not coverage["has_readings"]:
            return {"show": False}
        return {"show": True, "system": system, "controls": controls, "coverage": coverage,
                "newest": max((w for w in (controls["newest"], coverage["newest"]) if w), default=None)}
    except Exception:  # noqa: BLE001 - a second opinion that cannot be shown is left out; the dashboard is not
        log.exception("the monitoring card could not be drawn")
        return {"show": False}


@register.inclusion_tag("conmon/_control_reading.html")
def monitoring_reading(system, control):
    """A control's page: what the platform says of this control, beside what the evidence makes of it."""
    if system is None or control is None:
        return {"reading": None}
    try:
        from conmon import compare

        reading = compare.reading_for(system, control.control_id)
        if reading is None:
            return {"reading": None}
        kind = compare.verdict(getattr(control, "evidence_status", control.status), reading.status)
        answer = compare.answer_of(reading)
        return {"reading": reading, "verdict": compare.VERDICT_LABEL[kind], "tone": compare.VERDICT_TONE[kind],
                "reading_tone": compare.READING_TONE.get(reading.status, "muted"), "differs": kind in (compare.PLATFORM_BETTER, compare.PLATFORM_WORSE),
                "answer": answer if answer["has_more"] else None, "parameters": compare.parameters_of(system, control.control_id) if answer["has_more"] else [],
                "product": reading.feed.product or "The monitoring platform", "counted": bool(getattr(control, "by_monitoring", False)),
                "counts": bool(getattr(control, "monitoring", ""))}
    except Exception:  # noqa: BLE001
        log.exception("the monitoring reading of a control could not be drawn")
        return {"reading": None}
