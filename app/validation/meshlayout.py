"""The network map's second layout, "Topology": the network as an engineer draws it (5.4).

The first layout ("Boundary") shows every system in the subnet it sits in. This one shows how the network is built and
what may talk to what:

    an enclave      a boundary of its own, with its name and its counts, placed by what it reaches: the enclave every
                    other one reaches stands at the top in the middle, the others in a row under it, and two that
                    reach each other directly stand side by side
    its devices     in tiers, from the edge inwards: firewalls, routers and core, distribution, access. Each in a slot
                    of its own, wide enough for its name: no word stands on another
    its subnets     one tile each, with what it is and how many systems are on it, under the devices: the systems
                    themselves are a click away (the tile opens the list), not five hundred circles
    the lines       between devices, by what they are (an uplink, a trunk, a pair); from a device to the subnets it
                    serves; and between enclaves, one for each pair that has a route, coloured by what the routes and
                    the rules on file say of it (validation/reach.py): permitted, blocked, or routed with no rules
                    on file

Every line ends on something that is drawn (5.5). A line from a device to a subnet runs down to a level of its own
above the tiles and into the tile from above; to a tile in a lower row it goes down the gap between two columns of
tiles, never behind one. A line that has to pass a row of devices on its way goes down between two of them, never
through one. A line between two enclaves runs from the device that carries it (the device the cable is on, else the
one at the enclave's edge) to the device at the other end: it used to stop at the two frames.

Everything is placed here and drawn by static/js/topology.js as it is given: the picture is the same every time it is
opened.
"""
from __future__ import annotations

import math
import re

SLOT_W, ROW_H = 150, 104            # a device: room for its name under it
TILE_W, TILE_H, TILE_GAP = 178, 62, 14
TILE_DROP = 88                      # from a row of devices down to the tiles under it: its names, then a level for each subnet's line
CLEAR = 40                          # how near a line may pass a device that is not its own
PAD, TITLE = 28, 46
REGION_GAP_X, REGION_GAP_Y = 70, 150
TIER_LABEL = {-1: "Outside", 0: "Boundary", 1: "Routing and core", 2: "Distribution", 3: "Access"}
ASPECT = 1.45                       # the shape of the window the picture is opened in: the rows of enclaves are cut to come near it
PHYSICAL = ("uplink", "trunk", "peer", "external")
STATE_ORDER = {"permitted": 0, "routed": 1, "blocked": 2, "none": 3}


def _tier(node: dict) -> int:
    role, function = node.get("role") or "", (node.get("function") or "").lower()
    if role == "external" or node.get("external"):
        return -1                                       # what is outside every boundary on file: above the firewalls
    if role == "firewall":
        return 0
    if role == "router" or "core" in function or "router" in function:
        return 1
    if "distribution" in function or "aggregation" in function:
        return 2
    return 3


def _natural(text: str) -> list:
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", text.lower())]


def _short(text: str, room: int) -> str:
    return text if len(text) <= room else text[:room - 1] + "…"


def _region(boundary: dict, nodes: list[dict], boxes: list[dict], edges: list[dict]) -> dict:
    """One enclave, placed in its own coordinates (its top left corner is 0, 0)."""
    devices = [node for node in nodes if (node.get("infra") or node.get("role") == "external" or node.get("external")) and not node.get("unknown")]
    tiers: dict[int, list[dict]] = {}
    for node in devices:
        tiers.setdefault(_tier(node), []).append(node)
    inside = {node["id"] for node in devices}
    near: dict[str, set[str]] = {}
    for edge in edges:
        if edge["kind"] in PHYSICAL and edge["a"] in inside and edge["b"] in inside:
            near.setdefault(edge["a"], set()).add(edge["b"])
            near.setdefault(edge["b"], set()).add(edge["a"])
    used = sorted(tiers)
    slot: dict[str, float] = {}
    rows: list[list[dict]] = []
    for index, tier in enumerate(used):
        row = sorted(tiers[tier], key=lambda node: _natural(node["label"]))
        if index:                                       # under what it hangs off, so that the lines run down and do not cross
            row.sort(key=lambda node: (sum(slot[other] for other in near.get(node["id"], ()) if other in slot) /
                                       max(1, sum(1 for other in near.get(node["id"], ()) if other in slot))
                                       if any(other in slot for other in near.get(node["id"], ())) else 1e6, _natural(node["label"])))
        for position, node in enumerate(row):
            slot[node["id"]] = position - (len(row) - 1) / 2
        rows.append(row)
    widest = max((len(row) for row in rows), default=0)
    per_row = max(3, min(6, math.ceil(math.sqrt(max(1, len(boxes)) * 1.8))))
    per_row = max(per_row, min(len(boxes), math.ceil(widest * SLOT_W / (TILE_W + TILE_GAP))))
    tile_rows = math.ceil(len(boxes) / per_row) if boxes else 0
    width = max(widest * SLOT_W, min(len(boxes), per_row) * (TILE_W + TILE_GAP) - TILE_GAP, 320) + 2 * PAD
    at: dict[str, list] = {}
    y = TITLE + 44
    lanes = []
    for index, row in enumerate(rows):
        for node in row:
            at[node["id"]] = [round(width / 2 + slot[node["id"]] * SLOT_W, 1), y, used[index]]
        lanes.append({"y": y, "label": TIER_LABEL[used[index]]})
        y += ROW_H
    # a subnet stands under the device it hangs off, as far as the rows allow: ordered by where that device is
    hangs: dict[str, float] = {}
    for edge in edges:
        for one, other in ((edge["a"], edge["b"]), (edge["b"], edge["a"])):
            if one in at and any(box["id"] == other for box in boxes):
                hangs.setdefault(other, at[one][0])
    ordered = sorted(boxes, key=lambda box: (hangs.get(box["id"], width), _natural(box["label"])))
    tiles = []
    top = y - ROW_H + TILE_DROP if rows else TITLE + 16
    # (one grid for every row of tiles: the gap between two columns then runs from the first row to the last, and a
    # line to a tile further down has a way that passes behind no tile)
    left = (width - (min(per_row, len(ordered)) * (TILE_W + TILE_GAP) - TILE_GAP)) / 2
    for index, box in enumerate(ordered):
        row, column = divmod(index, per_row)
        tiles.append({"id": box["id"], "x": round(left + column * (TILE_W + TILE_GAP), 1), "y": top + row * (TILE_H + TILE_GAP), "w": TILE_W, "h": TILE_H,
                      "label": _short(box["label"], 24), "sub": "  ·  ".join(part for part in (box.get("cidr") or "", f"{box.get('count', 0)} system{'s' if box.get('count', 0) != 1 else ''}") if part),
                      "zone": box.get("zone") or "", "count": box.get("count", 0)})
    height = top + tile_rows * (TILE_H + TILE_GAP) + PAD - (TILE_GAP if tile_rows else 0) + (0 if tile_rows else 10)
    counts = boundary.get("counts") or {}
    return {"id": boundary["id"], "label": boundary["label"], "name": boundary.get("name") or "", "w": round(width, 1), "h": round(height, 1), "at": at, "tiles": tiles, "lanes": lanes,
            "sub": "  ·  ".join(part for part in (f"{counts.get('systems', 0)} systems", f"{len(devices)} network device{'s' if len(devices) != 1 else ''}",
                                                 f"{counts['cat1']} CAT I" if counts.get("cat1") else "", f"{counts['critical']} critical" if counts.get("critical") else "") if part),
            "bad": bool(counts.get("cat1") or counts.get("critical")), "domain": bool(boundary.get("domain"))}


def _elbow(x1: float, y1: float, x2: float, y2: float, lane: float) -> str:
    """Down from the one, across on a lane of its own, down to the other."""
    return f"M{x1} {y1} L{x1} {lane} L{x2} {lane} L{x2} {y2}"


def layout(found: dict, reach: dict | None = None) -> dict:
    """The "Topology" picture of a graph (validation/topology.py `graph`, laid out or not)."""
    boundaries = found.get("boundaries") or []
    if not boundaries:
        return {"width": 0, "height": 0, "regions": [], "at": {}, "tiles": [], "links": [], "flows": [], "matrix": {"order": [], "cells": {}}, "lanes": []}
    nodes_of: dict[str, list[dict]] = {}
    for node in found.get("nodes") or []:
        nodes_of.setdefault(node.get("ato") or "", []).append(node)
    boxes_of: dict[str, list[dict]] = {}
    for box in found.get("boxes") or []:
        boxes_of.setdefault(box.get("ato") or "", []).append(box)
    edges = found.get("edges") or []
    regions = {b["id"]: _region(b, nodes_of.get(b["id"], []), boxes_of.get(b["id"], []), edges) for b in boundaries}
    ato_of = {node["id"]: node.get("ato") or "" for node in found.get("nodes") or []}

    # ---- who reaches whom, between enclaves ---------------------------------------------------------------------
    pairs = (reach or {}).get("pairs") or {}
    system_of = {b["id"]: b.get("system") for b in boundaries}
    ident_of = {system: ident for ident, system in system_of.items()}
    cells: dict[str, dict] = {}
    for (a, b), answer in pairs.items():
        if a in ident_of and b in ident_of:
            # (5.4.1) with the device that decides and its rule, for the panel a cell of the table opens
            cells[f"{ident_of[a]}>{ident_of[b]}"] = {"state": answer["state"], "why": answer.get("why") or "", "path": answer.get("path") or [],
                                                    "by": answer.get("by") or "", "rule": answer.get("rule") or ""}
    cabled: dict[frozenset, list[dict]] = {}
    for edge in edges:
        if edge["kind"] in PHYSICAL and edge.get("cross"):
            a, b = ato_of.get(edge["a"], ""), ato_of.get(edge["b"], "")
            if a and b and a != b and a in regions and b in regions:
                cabled.setdefault(frozenset((a, b)), []).append(edge)

    def joined(a: str, b: str) -> bool:
        return frozenset((a, b)) in cabled or any(cells.get(key, {}).get("state") in ("permitted", "routed") for key in (f"{a}>{b}", f"{b}>{a}"))

    # the enclave the others reach stands in the middle at the top: the one most of them have a way to
    ids = [b["id"] for b in boundaries]
    reached = {ident: sum(1 for other in ids if other != ident and joined(other, ident)) for ident in ids}
    hub = max(ids, key=lambda ident: (reached[ident], regions[ident]["domain"], -ids.index(ident)))
    others = [ident for ident in ids if ident != hub]
    # two that reach each other directly stand side by side; the rest by name
    order: list[str] = []
    left = sorted(others, key=lambda ident: _natural(regions[ident]["label"]))
    while left:
        current = left.pop(0)
        order.append(current)
        friend = next((ident for ident in left if any(cells.get(key, {}).get("state") == "permitted" for key in (f"{current}>{ident}", f"{ident}>{current}"))), None)
        if friend:
            left.remove(friend)
            left.insert(0, friend)

    # ---- placing the enclaves ---------------------------------------------------------------------------------
    def shape(count: int) -> tuple[float, list, list]:
        cut = [order[i:i + count] for i in range(0, len(order), count)]
        widths = [sum(regions[ident]["w"] for ident in row) + REGION_GAP_X * (len(row) - 1) for row in cut]
        tall = regions[hub]["h"] + sum(max(regions[ident]["h"] for ident in row) + REGION_GAP_Y for row in cut)
        return abs(max([regions[hub]["w"]] + widths) / max(1.0, tall) - ASPECT), cut, widths

    # as many enclaves in a row as brings the whole picture nearest the shape of the window: it is then read largest
    _off, rows, row_widths = min((shape(count) for count in range(1, len(order) + 1)), key=lambda found: found[0]) if order else (0, [], [])
    width = max([regions[hub]["w"]] + row_widths) + 2 * 40
    placed: dict[str, tuple[float, float]] = {hub: (round((width - regions[hub]["w"]) / 2, 1), 40)}
    y = 40 + regions[hub]["h"] + REGION_GAP_Y
    for row, row_width in zip(rows, row_widths):
        x = (width - row_width) / 2
        for ident in row:
            placed[ident] = (round(x, 1), y)
            x += regions[ident]["w"] + REGION_GAP_X
        y += max(regions[ident]["h"] for ident in row) + REGION_GAP_Y
    height = y - REGION_GAP_Y + 40

    out_regions, at, tiles, lanes = [], {}, [], []
    for ident in [hub] + order:
        region, (x, top) = regions[ident], placed[ident]
        out_regions.append({"id": ident, "x": x, "y": top, "w": region["w"], "h": region["h"], "label": region["label"], "name": region["name"], "sub": region["sub"],
                            "bad": region["bad"], "hub": ident == hub})
        for node, (nx, ny, tier) in region["at"].items():
            at[node] = [round(x + nx, 1), round(top + ny, 1), tier]
        for tile in region["tiles"]:
            tiles.append({**tile, "x": round(x + tile["x"], 1), "y": round(top + tile["y"], 1), "ato": ident})
        for lane in region["lanes"]:
            lanes.append({"x": x + 12, "y": round(top + lane["y"] - 34, 1), "label": lane["label"]})
    tile_at = {tile["id"]: tile for tile in tiles}

    # ---- the lines inside an enclave ------------------------------------------------------------------------------
    spots = [(x, y, ident) for ident, (x, y, _tier) in at.items()]

    def clear(x: float, upper: float, lower: float, own: set) -> float:
        """An x as near `x` as there is one at which a line runs from `upper` down to `lower` through no device (and no
        device's name) that is not one of its own ends."""
        def taken(candidate: float) -> bool:
            return any(ident not in own and upper < y + 44 and y - 24 < lower and abs(dx - candidate) < CLEAR for dx, y, ident in spots)
        for step in (0, -0.5, 0.5, -0.25, 0.25, -0.75, 0.75, -1, 1, -1.5, 1.5, -2, 2):
            candidate = round(x + step * SLOT_W, 1)
            if not taken(candidate):
                return candidate
        return x

    def line(points: list) -> str:
        kept = [points[0]]
        for point in points[1:]:
            if point != kept[-1]:
                kept.append(point)
        return "M" + " L".join(f"{px} {py}" for px, py in kept)

    links = []
    drops: dict[tuple, int] = {}
    first_top = {}                                      # an enclave -> where its first row of tiles begins
    for tile in tiles:
        first_top[tile["ato"]] = min(first_top.get(tile["ato"], tile["y"]), tile["y"])
    level_of: dict[str, int] = {}                       # a tile -> the level its line runs on, above the tiles of its enclave
    for edge in edges:
        a, b = edge["a"], edge["b"]
        if edge["kind"] not in PHYSICAL:
            continue
        if a in at and b in at and ato_of.get(a) == ato_of.get(b):
            (x1, y1, t1), (x2, y2, t2) = at[a], at[b]
            if t1 == t2:                                # a pair, or two of one tier: a short line between them, over the row
                lift = y1 - 30 - 6 * (abs(x2 - x1) // SLOT_W > 1)
                d = f"M{x1} {y1 - 20} L{x1} {lift} L{x2} {lift} L{x2} {y2 - 20}" if abs(x2 - x1) > SLOT_W + 1 else f"M{min(x1, x2) + 21} {y1} L{max(x1, x2) - 21} {y2}"
            else:
                if y1 > y2:
                    x1, y1, x2, y2 = x2, y2, x1, y1
                key = (round(y1), round(y2))
                drops[key] = drops.get(key, 0) + 1
                lane = y1 + 46 + (drops[key] % 6) * 5       # each on a lane of its own between the two rows
                way = clear(x2, lane, y2 - 21, {a, b})
                if way == x2:
                    d = _elbow(x1, y1 + 21, x2, y2 - 21, lane)
                else:                                   # a row of devices stands between the two: down between two of them
                    low = y2 - 36 - (drops[key] % 3) * 4
                    d = line([(x1, y1 + 21), (x1, lane), (way, lane), (way, low), (x2, low), (x2, y2 - 21)])
            links.append({"id": edge["id"], "kind": edge["kind"], "basis": edge.get("basis") or "", "d": d})
        elif (a in at and b in tile_at) or (b in at and a in tile_at):
            node, tile = (a, tile_at[b]) if a in at else (b, tile_at[a])
            if ato_of.get(node) != tile["ato"]:
                continue                                # (a subnet another enclave's device serves: the line between the enclaves says it)
            x1, y1, _tier_ = at[node]
            if tile["id"] not in level_of:
                level_of[tile["id"]] = sum(1 for other in level_of if tile_at[other]["ato"] == tile["ato"])
            level = first_top[tile["ato"]] - 12 - (level_of[tile["id"]] % 7) * 4
            way = clear(x1, y1 + 21, level, {node})
            points = [(x1, y1 + 21)]
            if way != x1:                               # a row of devices stands between the device and the tiles
                key = (round(y1), "jog")
                drops[key] = drops.get(key, 0) + 1
                jog = y1 + 46 + (drops[key] % 6) * 5
                points += [(x1, jog), (way, jog)]
            points.append((way, level))
            middle = round(tile["x"] + tile["w"] / 2, 1)
            if tile["y"] <= first_top[tile["ato"]] + 1:
                points += [(middle, level), (middle, tile["y"])]
            else:                                       # a tile further down: down the gap beside its column, and in from above
                gap, above = round(tile["x"] - TILE_GAP / 2, 1), tile["y"] - TILE_GAP / 2
                points += [(gap, level), (gap, above), (middle, above), (middle, tile["y"])]
            links.append({"id": edge["id"], "kind": "member", "basis": edge.get("basis") or "", "d": line(points)})

    # ---- the lines between enclaves: one for each pair that is cabled or has a route --------------------------------
    flows = []
    lane_of: dict[float, int] = {}
    region_at = {region["id"]: region for region in out_regions}
    devices_of: dict[str, list[str]] = {}
    for ident in at:
        devices_of.setdefault(ato_of.get(ident, ""), []).append(ident)

    def edge_device(region: str, wanted: str = "", near: float | None = None) -> str:
        """The device a line into an enclave ends on: in its first row of devices (a line from above then crosses no
        other row), the one the cable is on where that is one of them, else the one nearest."""
        mine = devices_of.get(region) or []
        if not mine:
            return ""
        top = min(at[ident][1] for ident in mine)
        row = [ident for ident in mine if at[ident][1] == top and at[ident][2] >= 0] or [ident for ident in mine if at[ident][1] == top]
        if wanted in row:
            return wanted
        middle = near if near is not None else region_at[region]["x"] + region_at[region]["w"] / 2
        return min(row, key=lambda ident: abs(at[ident][0] - middle))

    seen: set[frozenset] = set()
    for a in ids:
        for b in ids:
            pair = frozenset((a, b))
            if a == b or pair in seen:
                continue
            forward, back = cells.get(f"{a}>{b}"), cells.get(f"{b}>{a}")
            states = [cell["state"] for cell in (forward, back) if cell]
            wires = cabled.get(pair, [])
            if not wires and not any(state in ("permitted", "routed") for state in states):
                continue                                # no cable and no way: no line (the table says "blocked" or "no route")
            seen.add(pair)
            best = min(states, key=lambda state: STATE_ORDER[state]) if states else "routed"
            both = len(states) == 2 and states[0] == states[1]
            one, other = region_at[a], region_at[b]
            # the devices the cable between the two is on, where one is on file
            on = {ato_of.get(end): end for wire in wires[:1] for end in (wire["a"], wire["b"]) if end in at}
            if abs(one["y"] - other["y"]) < 1:          # side by side: across, over their tops
                first, second = (one, other) if one["x"] < other["x"] else (other, one)
                count = lane_of.get(("top", one["y"]), 0)
                lane_of[("top", one["y"])] = count + 1
                yy = one["y"] - 30 - count * 16
                left_dev, right_dev = edge_device(first["id"], on.get(first["id"], "")), edge_device(second["id"], on.get(second["id"], ""))
                x1 = at[left_dev][0] + 8 if left_dev else first["x"] + first["w"] - 60
                x2 = at[right_dev][0] - 8 if right_dev else second["x"] + 60
                points = [(x1, at[left_dev][1] - 20 if left_dev else first["y"]), (x1, yy), (x2, yy), (x2, at[right_dev][1] - 20 if right_dev else second["y"])]
                d = line(points)
                lx, ly = (x1 + x2) / 2, yy - 7
            else:
                upper, lower = (one, other) if one["y"] < other["y"] else (other, one)
                target = edge_device(lower["id"], on.get(lower["id"], ""))
                x2 = at[target][0] if target else lower["x"] + lower["w"] / 2
                source = on.get(upper["id"], "") or edge_device(upper["id"], near=x2)
                if source:
                    # out of the enclave above from the device that carries it: down to a level under its row, out
                    # through the side of the frame nearest where it is going, and down beside the frame
                    sx, sy, _tier = at[source]
                    side = -1 if x2 < upper["x"] + upper["w"] / 2 else 1
                    out_n = lane_of.get(("out", upper["id"], side), 0)
                    lane_of[("out", upper["id"], side)] = out_n + 1
                    level = sy + 44 + (out_n % 4) * 5
                    x = round((upper["x"] if side < 0 else upper["x"] + upper["w"]) + side * (16 + out_n * 9), 1)
                    points = [(sx, sy + 21), (sx, level), (x, level)]
                else:
                    x = round(min(max(x2, upper["x"] + 40), upper["x"] + upper["w"] - 40), 1)
                    points = [(x, upper["y"] + upper["h"])]
                # past every row of enclaves that lies between the two: down the gap between two of them, never across one
                between = sorted({region["y"] for region in out_regions if upper["y"] < region["y"] < lower["y"]})
                for top in between:
                    inside = sorted((region for region in out_regions if abs(region["y"] - top) < 1), key=lambda region: region["x"])
                    channels = [inside[0]["x"] - REGION_GAP_X / 2] + [(left["x"] + left["w"] + right["x"]) / 2 for left, right in zip(inside, inside[1:])] \
                        + [inside[-1]["x"] + inside[-1]["w"] + REGION_GAP_X / 2]
                    used = lane_of.get(("gap", top), 0)
                    lane_of[("gap", top)] = used + 1
                    channel = min(channels, key=lambda value: abs(value - x2)) + (used % 5 - 2) * 9
                    lane = top - REGION_GAP_Y / 2 + (used % 5 - 2) * 12
                    points += [(round(x, 1), lane), (round(channel, 1), lane)]
                    x = channel
                used = lane_of.get(("row", lower["y"]), 0)
                lane_of[("row", lower["y"])] = used + 1
                yy = lower["y"] - REGION_GAP_Y / 2 + (used % 5 - 2) * 12
                points += [(round(x, 1), yy), (round(x2, 1), yy), (round(x2, 1), at[target][1] - 21 if target else lower["y"])]
                d = line(points)
                said = lane_of.get(("label", lower["id"]), 0)       # two lines that end at one enclave: their words one above the other
                lane_of[("label", lower["id"])] = said + 1
                lx, ly = x2 + (14 if said else 0) + said * 0, lower["y"] - 14 - said * 17
            ports = [edge.get("label") or "" for edge in wires][:6]
            direct = bool(wires) or hub in (a, b)
            flows.append({"id": f"f:{a}:{b}", "a": a, "b": b, "state": best, "both": both, "d": d, "lx": round(lx, 1), "ly": round(ly, 1), "direct": direct,
                          "ends": [end for end in (on.get(a, ""), on.get(b, "")) if end],
                          "forward": forward or {"state": "none", "why": "", "path": []}, "back": back or {"state": "none", "why": "", "path": []},
                          "cables": len(wires), "ports": [port for port in ports if port]})
    return {"width": round(width, 1), "height": round(height, 1), "regions": out_regions, "at": at, "tiles": tiles, "links": links, "flows": flows, "lanes": lanes,
            "hub": hub, "matrix": {"order": [hub] + order, "labels": {ident: regions[ident]["label"] for ident in ids}, "cells": cells,
                                   "known": bool((reach or {}).get("known")), "filters": (reach or {}).get("filters", 0), "routers": (reach or {}).get("routers", 0)}}
