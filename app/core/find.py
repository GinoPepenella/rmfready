"""The search box in the top bar (5.5): what a person types, and the places it most likely means.

Until 5.5 the box stood in the sidebar and narrowed the sidebar's entries, so it found "Systems" and never "Hardware",
which is a view of a page of Systems. Now it answers with the whole path of every place that fits, most likely first:

    hardware      Systems › Hardware
    poam          POA&M and risk › POA&M           All programs › POA&M
    ac-2          Control AC-2 · Account Management
    V-230221      the rule's page
    prgm1-dc01     the system's page

A click, or Enter, goes there. Two kinds of answer:

    places    the pages, tabs and views of the navigation (core/context.py), for whoever may open them. Every word typed
              has to fit somewhere along the path: the name of the place counts most, then the names above it, then the
              words the navigation lists it under (`find`). A word nothing fits is read as the nearest word that does ("hardwear" is "hardware"): the answer says so.
    things    what is on file: a control, a CCI, a rule by its Vuln ID or STIG ID, a plugin, a CVE, a system by its name
              or address, a program, a STIG, a POA&M item, an inspection item, a deployment. Each is a short query with
              a limit; nothing is read that the person could not open from the pages.

Nothing here writes. Choosing a program is a button that posts to the page every other program switch posts to.
"""
from __future__ import annotations

import difflib
import re

from django.urls import reverse

from .context import NAV, connected
from .permissions import has_role

LIMIT_PLACES = 8
LIMIT_THINGS = 8
_SEP = " › "


def norm(text: str) -> str:
    """Lower case, without the marks a person leaves out when typing: 'POA&M' is 'poam', 'Tenable.sc' is 'tenable sc'."""
    return " ".join(re.sub(r"[^a-z0-9]+", " ", re.sub(r"[&'’]", "", (text or "").lower())).split())


def places(user) -> list[dict]:
    """Every page of the navigation the person may open: {label, path (the entry above it), url, icon, names, called,
    above, words}."""
    have = connected()
    out, seen = [], set()

    def may(node: dict) -> bool:
        return has_role(user, node.get("role", "viewer")) and (not node.get("needs") or node["needs"] in have)

    for group in NAV:
        for item in group["items"]:
            if not may(item):
                continue
            pages = [page for page in item.get("pages", ()) if may(page)] or [item]
            for first, page in enumerate(pages):
                url = reverse(page["name"])
                if url in seen:
                    continue
                seen.add(url)
                # the first page of an entry is what the entry's own name means ("stigs" is STIGs › Summary)
                called = [norm(page["label"]).split()] + ([norm(item["label"]).split()] if first == 0 and page is not item else [])
                above = [] if page is item else [item["label"]]
                words = [page.get("find", "")] + ([item.get("find", "")] if first == 0 and page is not item else [])
                out.append({"label": page["label"], "path": above, "url": url, "icon": item["icon"],
                            "names": [word for name in called for word in name], "called": called,
                            "above": norm(" ".join(above)).split(), "words": norm(" ".join(words)).split()})
    return out


def _fit(word: str, place: dict) -> int:
    """How well one typed word fits a place (0: not at all)."""
    best = 0
    for group, exact, prefix, inside in ((place["names"], 100, 80, 55), (place["above"], 40, 30, 18), (place["words"], 24, 15, 0)):
        for known in group:
            if known == word:
                best = max(best, exact)
            elif known.startswith(word):
                best = max(best, prefix)
            elif inside and len(word) >= 3 and word in known:
                best = max(best, inside)
    return best


def rank(found: list[dict], words: list[str]) -> list[dict]:
    """The places every word fits, the likeliest first."""
    scored = []
    for position, place in enumerate(found):
        fits = [_fit(word, place) for word in words]
        if not fits or not all(fits):
            continue
        score = sum(fits) / len(fits)
        if words in place["called"]:
            score += 30                                     # typed its name, whole
            if words in place["called"][1:]:
                score += 4                                  # ... and it is the name of a whole entry: the entry before a view called the same
        scored.append((-score, len(place["path"]), position, place))
    scored.sort(key=lambda entry: entry[:3])
    return [entry[3] for entry in scored]


def guess(found: list[dict], words: list[str]) -> list[str]:
    """The words typed, each replaced by the nearest word of the navigation where it fits none ("hardwear" → "hardware")."""
    known = sorted({word for place in found for word in place["names"] + place["above"] + place["words"] if len(word) > 2})
    out = []
    for word in words:
        if any(_fit(word, place) for place in found):
            out.append(word)
            continue
        near = difflib.get_close_matches(word, known, n=1, cutoff=0.72) if len(word) > 2 else []
        out.append(near[0] if near else word)
    return out


def _shown(place: dict) -> dict:
    return {"label": place["label"], "path": _SEP.join(place["path"]), "url": place["url"], "icon": place["icon"]}


# --------------------------------------------------------------------------- #
# What is on file
# --------------------------------------------------------------------------- #
_CONTROL = re.compile(r"^([a-z]{2})[\s-]*(\d{1,2})\s*(?:\(\s*(\d{1,2})\s*\))?$", re.I)
_CCI = re.compile(r"^cci[\s-]*(\d{1,6})$", re.I)
_RULE = re.compile(r"^(s?v)-(\d{3,7})(r\d+)?(_rule)?$", re.I)
_CVE = re.compile(r"^cve-\d{4}-\d{3,7}$", re.I)
_ITEM = re.compile(r"^(?:(issm|it|cpso)\s+|item\s+|#)([a-z]?\.?\d{1,3}[a-z]?)$", re.I)


def things(request, text: str) -> list[dict]:
    """What is on file under what was typed, the most particular first."""
    from controls import engine
    from poam.models import PoamItem
    from stigs.models import Benchmark, Rule
    from vulns.models import Plugin

    from .models import Asset

    value = " ".join((text or "").split())[:80]
    scope = request.scope
    system = scope.system
    out: list[dict] = []
    if len(value) < 2:
        return out

    def add(label: str, path: str, url: str, icon: str, **more) -> None:
        if len(out) < LIMIT_THINGS and not any(row.get("url") == url and url for row in out):
            out.append({"label": label, "path": path, "url": url, "icon": icon, **more})

    def control_url(control_id: str) -> str:
        return reverse("control_detail", args=[control_id])

    catalog = engine.catalog(system.revision)["controls"] if system is not None else {}
    control = _CONTROL.match(value)
    if control:
        control_id = f"{control[1].upper()}-{int(control[2])}" + (f"({int(control[3])})" if control[3] else "")
        row = catalog.get(control_id)
        if row is None and catalog:
            control = None                  # "dc01", "ws12": two letters and a number that no control has is a name, looked up below
        else:
            add(f"Control {control_id}", (row.title if row is not None else "Security control") + (" · withdrawn" if row is not None and row.withdrawn else ""),
                control_url(control_id), "shield-check")
            add(f"STIG findings under {control_id}", "ISSO › STIGs › Findings", reverse("stig_findings") + f"?status=all&control={control_id}", "list-checks")
    cci = _CCI.match(value)
    if cci:
        name = f"CCI-{int(cci[1]):06d}"
        add(f"STIG findings for {name}", "ISSO › STIGs › Findings", reverse("stig_findings") + f"?status=all&cci={name}", "list-checks")
    rule = _RULE.match(value)
    if rule:
        number = f"V-{rule[2]}"
        for found in Rule.objects.filter(vuln_num=number).select_related("benchmark")[:3]:
            add(f"{found.vuln_num} · {found.title[:90]}", f"STIG rule · {found.benchmark.title[:60]}", reverse("stig_rule", args=[found.pk]), "list-checks")
        add(f"STIG findings for {number}", "ISSO › STIGs › Findings", reverse("stig_findings") + f"?status=all&q={number}", "list-checks")
    if _CVE.match(value):
        add(f"Vulnerabilities with {value.upper()}", "ISSO › Vulnerabilities › Findings", reverse("vuln_findings") + f"?q={value.upper()}", "bug")
    if value.isdigit() and 4 <= len(value) <= 7:
        plugin = Plugin.objects.filter(plugin_id=int(value)).first()
        if plugin is not None:
            add(f"Plugin {plugin.plugin_id} · {plugin.name[:90]}", "Vulnerability", reverse("vuln_plugin", args=[plugin.plugin_id]), "bug")
    item = _ITEM.match(value)
    if item:
        from readiness.models import Item

        from readiness.services import listed_ids

        rows = Item.objects.filter(number__iexact=item[2], pk__in=listed_ids())       # (5.7) the items the checklist lists
        if item[1]:
            rows = rows.filter(kind=item[1].lower())
        for found in rows[:3]:
            add(f"{found.ref} · {found.text[:90]}", "Inspection item", _item_url(found), "square-check")

    # programs: the switch in the top bar, by name
    needle = value.lower()
    for program in scope.systems:
        if needle in program.acronym.lower() or (len(needle) >= 3 and needle in program.name.lower()):
            if system is not None and program.pk == system.pk:
                continue
            add(f"Switch to {program.acronym}", program.name, "", "landmark", system=program.pk)
    if len(needle) >= 2 and "all programs".startswith(needle):
        add("All programs", "Every program side by side", reverse("portfolio"), "grid")

    # systems, by name or address: the program's own first
    if len(value) >= 2 and not control:
        from django.db.models import Q

        named = Q(hostname__icontains=value) | Q(fqdn__icontains=value) | Q(ip_address__startswith=value)
        first = lambda host: (not host.hostname.lower().startswith(needle), host.hostname)      # noqa: E731
        hosts = sorted(Asset.objects.filter(system=system).filter(named).select_related("system")[:60], key=first) if system is not None else []
        if len(hosts) < 5:                  # ... then the other programs', as far as there is room
            others = Asset.objects.filter(system__in=scope.systems).filter(named)
            hosts += sorted((others.exclude(system=system) if system is not None else others).select_related("system")[:60], key=first)
        for host in hosts[:5]:
            add(host.hostname, " · ".join(part for part in ("System", host.system.acronym, host.ip_address, host.os_label) if part), reverse("asset_detail", args=[host.pk]), "server")

    if len(value) >= 3 and not control and len(out) < LIMIT_THINGS:
        # controls by what they are called
        shown = 0
        for control_id, row in catalog.items():
            if shown >= 3:
                break
            if not row.withdrawn and not row.parent and needle in row.title.lower():
                add(f"Control {control_id}", row.title, control_url(control_id), "shield-check")
                shown += 1
        full = lambda: len(out) >= LIMIT_THINGS             # noqa: E731  (the list is full: nothing more is asked of the database)
        for found in () if full() else Rule.objects.filter(rule_ver__iexact=value).select_related("benchmark")[:2]:
            add(f"{found.vuln_num} · {found.title[:90]}", f"STIG rule · {found.benchmark.title[:60]}", reverse("stig_rule", args=[found.pk]), "list-checks")
        for bench in () if full() else Benchmark.objects.filter(title__icontains=value).order_by("title")[:3]:
            add(bench.title[:100], "STIG · Library", reverse("stig_benchmark", args=[bench.pk]), "list-checks")
        if system is not None and not full():
            from django.db.models import Q

            plans = PoamItem.objects.filter(system=system).filter(Q(title__icontains=value) | Q(emass_id__iexact=value)).only("pk", "title", "emass_id", "row")[:60]
            for plan in [plan for plan in plans if plan.emass_id.lower() == needle or _starts_a_word(plan.title, needle)][:2]:
                add(plan.title[:100], f"POA&M item {plan.emass_id or 'row ' + str(plan.row)} · {system.acronym}", reverse("poam_detail", args=[plan.pk]), "flag")
        from readiness.models import Item
        from readiness.services import listed

        for found in () if full() else [found for found in Item.objects.filter(retired=False, hidden=False, text__icontains=value)[:40]
                                        if _starts_a_word(found.text, needle) and listed(found.kind, found.number)][:2]:
            add(f"{found.ref} · {found.text[:90]}", "Inspection item", _item_url(found), "square-check")
        if system is not None and not full():
            from deployment.models import Deployment

            for deployment in Deployment.objects.filter(system=system, name__icontains=value).only("pk", "name")[:2]:
                add(deployment.name[:100], f"Deployment · {system.acronym}", reverse("deployment_detail", args=[deployment.pk]), "boxes")
        for plugin in () if full() else Plugin.objects.filter(name__icontains=value).only("plugin_id", "name").order_by("-severity", "name")[:2]:
            add(f"Plugin {plugin.plugin_id} · {plugin.name[:90]}", "Vulnerability", reverse("vuln_plugin", args=[plugin.plugin_id]), "bug")
    return out


def _starts_a_word(text: str, needle: str) -> bool:
    """Whether what was typed begins a word of `text` ("map" is in "Map the network", and is not in "bitmap")."""
    return re.search(r"(?<![a-z0-9])" + re.escape(needle), (text or "").lower()) is not None


def _item_url(item) -> str:
    return reverse("readiness") + f"?list={item.kind}&q={item.number}&open={item.number}#item-{item.pk}"


def answer(request, text: str) -> dict:
    """What the box shows for what was typed: {q, places, things, meant}."""
    words = norm(text).split()
    out = {"q": text, "places": [], "things": [], "meant": ""}
    if not (text or "").strip():
        return out
    if words:                       # (a name in other letters than a to z has no word here, and may still be on file)
        known = places(request.user)
        found = rank(known, words)
        if not found:
            nearer = guess(known, words)
            if nearer != words:
                found = rank(known, nearer)
                if found:
                    out["meant"] = " ".join(nearer)
        out["places"] = [_shown(place) for place in found[:LIMIT_PLACES]]
    try:
        out["things"] = things(request, text)
    except Exception:               # a table that is not there yet (first start): the pages are still an answer
        out["things"] = []
    return out
