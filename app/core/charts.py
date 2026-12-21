"""Chart specifications for the vendored Apache ECharts renderer.

Every function returns a plain dict: an ECharts ``option`` plus private keys the template tag and
the browser use and strip before rendering:

* ``_table`` ``{"columns": [...], "rows": [[...], ...]}``: the same numbers as an accessible table
  (every chart has this twin; a tooltip is never the only way to read a value),
* ``_fmt``   ``{"decimals", "unit"}`` for tooltips and axis labels,
* ``_hrefs`` optional link per category (clicking a bar navigates),
* ``_flow``  a flow diagram: the unit its links count, for the tooltip, and the room its side labels may take,
* ``_empty`` nothing to draw.

Colour is never a hex value here. A string starting with ``@`` is a token the browser resolves
from the stylesheet's custom properties, so light and dark themes and print need no server-side
knowledge of colours:

    "@s-1" .. "@s-8"      categorical slots, assigned in this fixed order and never cycled
    "@s-good" "@s-warning" "@s-serious" "@s-critical" "@s-muted"
                          the status scale: used only where the colour *means* good or bad
                          (finding status, severity, control status), always beside a label
    "@seq-1" .. "@seq-7"  one-hue ramp for ordered categories (age bands)

Marks follow one specification everywhere: bars at most 24 px thick with a 4 px rounded data end,
stacked segments separated by a 2 px gap in the surface colour, 2 px lines, hairline solid grid,
a legend whenever there are two or more series and none for one.
"""
from __future__ import annotations

from datetime import date as _date
from typing import Iterable, Sequence

CAT_TONES = {1: "@s-critical", 2: "@s-serious", 3: "@s-warning"}
SEVERITY_TONES = {4: "@s-critical", 3: "@s-serious", 2: "@s-warning", 1: "@s-muted"}
# An ordered ramp (age bands, tiers): light to dark in the light theme, validated as an ordinal ramp.
ORDINAL = ["@seq-3", "@seq-4", "@seq-5", "@seq-6", "@seq-7"]
MAX_SERIES = 8


def tone(cls: str) -> str:
    """'s-1' / 'critical' / '@s-good' -> a colour token."""
    if not cls:
        return "@s-muted"
    if cls.startswith("@"):
        return cls
    if cls.startswith(("s-", "seq-")):
        return "@" + cls
    return "@s-" + cls


def _num(value, decimals: int = 0):
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, float) and decimals == 0 and value.is_integer():
        return int(value)
    return round(value, decimals) if isinstance(value, float) else value


def _base(table: dict, decimals: int = 0, unit: str = "") -> dict:
    return {
        "_table": table,
        "_fmt": {"decimals": decimals, "unit": unit},
        "animationDuration": 250,
        "textStyle": {"fontFamily": "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"},
    }


def _day_label(value) -> str:
    """'2026-08-17' -> '17 Aug' on an axis (the table twin keeps the full date)."""
    text = str(value)
    if len(text) != 10:
        return text
    try:
        day = _date.fromisoformat(text)
    except ValueError:
        return text
    return f"{day.day} {day:%b}"  # not "%-d": that directive is glibc's alone, and Windows refuses it


def _series_tone(series: dict, index: int) -> str:
    return tone(series.get("tone") or f"s-{min(index, MAX_SERIES - 1) + 1}")


# --------------------------------------------------------------------------- #
# Change over time
# --------------------------------------------------------------------------- #
def line(x: Sequence, series: Iterable[dict], *, y_min=None, y_max=None, decimals: int = 0, unit: str = "",
         refs: Iterable[dict] = (), step: bool = False) -> dict:
    """series: [{'name', 'tone'?, 'values': [...], 'area'?: bool, 'dashed'?: bool}]; refs: [{'y', 'label'}] reference lines (targets)."""
    series = list(series)[:MAX_SERIES]
    refs = list(refs)
    multi = len(series) > 1
    few = len(x) <= 45
    out_series = []
    for i, s in enumerate(series):
        colour = _series_tone(s, i)
        item = {
            "name": s["name"],
            "type": "line",
            "data": [_num(v, decimals) for v in s.get("values", [])],
            "showSymbol": few,
            "symbol": "circle",
            "symbolSize": 8,
            "connectNulls": False,
            "step": "end" if step else False,
            "lineStyle": {"width": 2, "color": colour, "join": "round", "cap": "round", "type": "dashed" if s.get("dashed") else "solid"},
            "itemStyle": {"color": colour, "borderColor": "@surface-1", "borderWidth": 2},
            "emphasis": {"focus": "series"},
        }
        if s.get("area") and not multi:
            item["areaStyle"] = {"color": colour, "opacity": 0.10}
        if 1 < len(series) <= 4:
            # Direct labels supplement the legend while they are few; overlapping ones are dropped, not stacked.
            item["endLabel"] = {"show": True, "formatter": "{a}", "color": "@ink-2", "fontSize": 11, "distance": 6}
            item["labelLayout"] = {"hideOverlap": True}
            if item["data"] and item["data"][0] is None:
                item["animation"] = False       # drawing in, the label would start at a point that is not there
        if i == 0 and refs:
            item["markLine"] = {
                "silent": True,
                "symbol": "none",
                "lineStyle": {"type": "dashed", "color": "@ink-3", "width": 1},
                # unlabelled: wherever a label sits on the line some series crosses it; the caption names the line
                "label": {"show": False},
                "data": [{"yAxis": r["y"]} for r in refs],
            }
        out_series.append(item)
    rows = []
    for i, day in enumerate(x):
        rows.append([str(day)] + [_num(s["values"][i], decimals) if i < len(s.get("values", [])) else None for s in series])
    opt = _base({"columns": ["Date"] + [s["name"] for s in series], "rows": list(reversed(rows))}, decimals, unit)
    opt.update({
        # the end labels sit to the right of the plot: leave them the width of the longest name
        "grid": {"left": 8, "right": (20 + 7 * max(len(s["name"]) for s in series)) if 1 < len(series) <= 4 else 30,
                 "top": 34 if multi else 14, "bottom": 6, "containLabel": True},
        "legend": {"show": multi, "top": 0, "left": 0, "icon": "roundRect", "itemWidth": 14, "itemHeight": 3},
        "tooltip": {"trigger": "axis", "axisPointer": {"type": "line"}, "confine": True},
        "xAxis": {"type": "category", "boundaryGap": False, "data": [_day_label(v) for v in x], "axisLabel": {"hideOverlap": True}},
        "yAxis": {"type": "value", "min": y_min, "max": y_max, "splitNumber": 4,
                  "axisLabel": {"formatter": f"{{value}}{unit}" if unit else "{value}"}},
        "series": out_series,
    })
    if not x or not any(v is not None for s in series for v in s.get("values", [])):
        opt["_empty"] = True
    return opt


# --------------------------------------------------------------------------- #
# Magnitude: bars
# --------------------------------------------------------------------------- #
def bar(categories: Sequence[str], series: Iterable[dict], *, stacked: bool = True, horizontal: bool = False, unit: str = "",
        decimals: int = 0, hrefs: Sequence[str] | None = None, y_max=None, colours: Sequence[str] | None = None,
        label_width: int = 150) -> dict:
    """series: [{'name', 'tone'?, 'values': [...]}] aligned with categories.

    One series: every bar takes the same colour (or `colours`, one per category, for an ordered ramp
    or a status scale). Several series: stacked by default, each its own colour, totals at the cap.
    """
    series = [s for s in series if s.get("values") is not None][:MAX_SERIES]
    categories = [str(c) for c in categories]
    totals = [sum((s["values"][i] or 0) for s in series if i < len(s["values"])) for i in range(len(categories))]
    multi = len(series) > 1
    end_radius = [0, 4, 4, 0] if horizontal else [4, 4, 0, 0]
    label_at = "right" if horizontal else "top"
    out_series = []
    for i, s in enumerate(series):
        colour = _series_tone(s, i)
        values = [_num(v, decimals) for v in s["values"]]
        if not multi and colours:
            data = [{"value": v, "itemStyle": {"color": tone(colours[min(j, len(colours) - 1)])}} for j, v in enumerate(values)]
        else:
            data = values
        item = {
            "name": s["name"],
            "type": "bar",
            "data": data,
            "barMaxWidth": 24,
            "emphasis": {"focus": "series" if multi else "none"},
        }
        if multi and stacked:
            item["stack"] = "total"
            # Touching segments are separated by a gap in the surface colour, never by an outline.
            item["itemStyle"] = {"color": colour, "borderColor": "@surface-1", "borderWidth": 1, "borderRadius": 2}
        else:
            item["itemStyle"] = {"color": colour, "borderRadius": end_radius}
            item["label"] = {"show": True, "position": label_at, "fontSize": 11, "color": "@ink-2", "formatter": "{c}" + unit}
            if multi:
                item["barGap"] = "15%"
        out_series.append(item)
    if multi and stacked:
        # Totals on the stack cap: an invisible series that only carries the labels.
        out_series.append({
            "name": "__total__", "type": "bar", "stack": "total", "data": [0 for _ in categories],
            "itemStyle": {"color": "transparent"}, "tooltip": {"show": False}, "silent": True,
            "label": {"show": True, "position": label_at, "fontSize": 11, "color": "@ink-2"},
            "_totals": [_num(t, decimals) for t in totals],
        })
    cat_axis = {"type": "category", "data": categories,
                "axisLabel": {"interval": 0, "hideOverlap": True, "width": label_width if horizontal else 96, "overflow": "truncate"}}
    val_axis = {"type": "value", "max": y_max, "splitNumber": 4, "axisLabel": {"formatter": f"{{value}}{unit}" if unit else "{value}"}}
    if horizontal:
        cat_axis["inverse"] = True
    columns = ["Category"] + [s["name"] for s in series] + (["Total"] if multi else [])
    rows = [
        [c] + [_num(s["values"][i], decimals) if i < len(s["values"]) else None for s in series] + ([_num(totals[i], decimals)] if multi else [])
        for i, c in enumerate(categories)
    ]
    opt = _base({"columns": columns, "rows": rows}, decimals, unit)
    opt.update({
        "grid": {"left": 8, "right": 40 if horizontal else 12, "top": 34 if multi else 22, "bottom": 4, "containLabel": True},
        "legend": {"show": multi, "top": 0, "left": 0, "icon": "roundRect", "itemWidth": 12, "itemHeight": 8, "data": [s["name"] for s in series]},
        "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}, "confine": True},
        "xAxis": val_axis if horizontal else cat_axis,
        "yAxis": cat_axis if horizontal else val_axis,
        "series": out_series,
    })
    if hrefs:
        opt["_hrefs"] = list(hrefs)
    if not categories or not any(totals):
        opt["_empty"] = True
    return opt


# --------------------------------------------------------------------------- #
# Flow: what connects to what, and how much
# --------------------------------------------------------------------------- #
def flow(columns: Sequence[dict], links: Iterable[dict], *, unit: str = "", height_per_node: int = 30) -> dict:
    """A flow between columns of named nodes (a Sankey diagram): who is connected to whom, and by how much.

    columns: [{'title', 'tone', 'nodes': [{'id', 'label', 'name'?, 'figure'?, 'tip'?, 'href'?}]}] from left to right. A
    node's `id` is what the links name and must be unique in the whole diagram; `label` is what is printed beside it
    (kept short by the caller), `figure` the number printed after it, and `name` its name in full for the table.
    links: [{'source', 'target', 'value', 'tone'?}] between nodes of neighbouring columns.

    Each column takes one colour: the columns are the identities here, the nodes are named in text. The first and
    the last column print their names outside the diagram, the others beside their nodes.
    """
    columns = [c for c in columns if c.get("nodes") is not None]
    links = [link for link in links if link.get("value")]
    last = len(columns) - 1
    data, rows = [], []
    labels: dict[str, str] = {}
    column_of: dict[str, int] = {}
    for depth, column in enumerate(columns):
        colour = tone(column.get("tone", "muted"))
        for node in column["nodes"]:
            text = node.get("label") or node["id"]
            labels[node["id"]] = node.get("name") or text
            column_of[node["id"]] = depth
            figure = node.get("figure")
            item = {
                "name": node["id"], "depth": depth, "itemStyle": {"color": colour, "borderWidth": 0},
                "label": {"position": "left" if depth == 0 else "right",
                          # a printed name never contains ECharts' own placeholders
                          "formatter": (text if figure is None else f"{text}  {figure:,}").replace("{", "(").replace("}", ")")},
                "_tip": node.get("tip") or text, "_label": labels[node["id"]],
                # the printed name and its figure apart: in a narrow window the browser cuts the name and keeps the figure
                "_short": text.replace("{", "(").replace("}", ")"), "_figure": "" if figure is None else f"{figure:,}",
            }
            if 0 < depth < last:
                # a name between two bands of links stands on the surface colour, so that the links never run through its letters
                item["label"].update(backgroundColor="@surface-1", padding=[2, 5], borderRadius=3)
            else:
                item["_outer"] = True      # its name stands outside the diagram, in the room the browser gives it
            if node.get("href"):
                item["_href"] = node["href"]
            data.append(item)
    out_links = []
    for link in links:
        if link["source"] not in labels or link["target"] not in labels:
            continue
        side = columns[min(column_of[link["source"]], column_of[link["target"]])]
        out_links.append({"source": link["source"], "target": link["target"], "value": _num(link["value"]),
                          "lineStyle": {"color": tone(link.get("tone") or side.get("link_tone") or side.get("tone", "muted"))}})
        rows.append([columns[column_of[link["source"]]]["title"], labels[link["source"]], labels[link["target"]], _num(link["value"])])
    tallest = max((len(c["nodes"]) for c in columns), default=0)
    opt = _base({"columns": ["Side", "From", "To", unit.capitalize() or "Value"], "rows": rows}, 0, "")
    opt.update({
        "_flow": {"unit": unit, "side": 236},
        "_height": max(260, min(640, 40 + height_per_node * tallest)),
        "tooltip": {"trigger": "item", "confine": True},
        "series": [{
            "type": "sankey", "top": 10, "bottom": 10, "left": 236, "right": 236,
            "nodeWidth": 12, "nodeGap": 9, "draggable": False, "layoutIterations": 0, "nodeAlign": "justify",
            "emphasis": {"focus": "adjacency", "lineStyle": {"opacity": 0.5}},
            "lineStyle": {"opacity": 0.22, "curveness": 0.5},
            "label": {"color": "@ink-1", "fontSize": 11.5},
            "data": data, "links": out_links,
        }],
    })
    if not out_links:
        opt["_empty"] = True
    return opt
