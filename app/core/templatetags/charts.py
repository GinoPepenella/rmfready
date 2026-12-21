"""`{% echart %}`: render a chart specification from core.charts.

    {% load charts %}
    {% echart spec 260 "STIG compliance by benchmark" %}

Markup: the option as `<script type="application/json">` (Django's json_script escaping keeps it
inert under the Content-Security-Policy `script-src 'self'`), the chart container, the same data
as a table (toggled from the card header), and PNG / CSV export buttons.

A page that draws a chart notes it on the request (`request.rmf_charts`). base.html, whose scripts
come after the page's content, loads the chart library only then: a megabyte of JavaScript that most
pages do not need is not read on every change of tab.
"""
from __future__ import annotations

import uuid

from django import template

register = template.Library()


@register.inclusion_tag("viz/echart.html", takes_context=True)
def echart(context, spec: dict, height: int = 260, label: str = ""):
    if not spec:
        return {"hidden": True}
    table = spec.get("_table") or {"columns": [], "rows": []}
    request = context.get("request")
    if request is not None and not spec.get("_empty"):
        request.rmf_charts = True
    return {
        "hidden": False,
        "chart_id": f"chart-{uuid.uuid4().hex[:10]}",
        "spec": {k: v for k, v in spec.items() if k != "_table"},
        # a chart that knows how tall its content is (a flow with many nodes) says so; 0 leaves it to the chart
        "height": int(height) or int(spec.get("_height") or 260),
        "label": label or "Chart",
        "columns": table.get("columns", []),
        "rows": table.get("rows", []),
        "empty": bool(spec.get("_empty")),
    }
