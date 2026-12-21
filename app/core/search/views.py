"""Advanced search (5.7): the page /search/, reached from the gold button at the bottom of the left menu.

The search box in the top bar (core/find.py) finds a place or one thing by its name and goes there. This page finds
everything on file that answers a question, in every program at once: "is php anywhere?", "who still has
CVE-2024-4577?", "where is SV-230221 open?", "what is on 10.50.30.?". It is a GET form: an address can be bookmarked
and sent to somebody, and it changes nothing.

    no query       the page is nearly blank: the box, examples to click, the kinds to search in
    a query        the answer first (kinds.Software / Vulnerabilities / StigFindings summaries: on how many hosts of
                   how many programs, in which versions, how many open, late, accepted, on the POA&M), then each kind
                   that has something, its first rows and "all N"
    kind=<key>     that kind alone: every row, a page at a time, and its CSV (format=csv)
"""
from __future__ import annotations

from django.contrib import messages
from django.core.paginator import Paginator
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_safe

from core.audit import audit
from core.util import csv_response, stamp

from . import kinds
from . import query as ql

PER_GROUP = 5           # rows of a kind on the overview
PER_PAGE = 50           # rows of a page of one kind
MIN_LENGTH = 2          # characters a search needs, besides its field words' names

EXAMPLES = [
    ("php", "a product: is it anywhere?"),
    ("CVE-2023-48795", "a CVE: who still has it?"),
    ("SV-254373", "a STIG rule: where is it open?"),
    ("10.50.30.", "the start of an address"),
    ("AC-2", "a control"),
    ("software:openssl version:<1.1", "a product older than a version"),
    ("os:alpine", "a distribution: which hosts run it?"),
]
# the kinds whose figures the answer at the top says in its own words (another kind says its summary's "said")
ANSWERED = ("software", "vulns", "stigs", "hosts")
# the field words whose values are words too: what "search everything for ..." keeps of a query that left kinds out
LOOSE = ("software", "host", "ip", "os", "cve", "sv", "plugin", "control")


class Window:
    """A kind's rows as the paginator reads a list: its length, and a slice of it."""

    def __init__(self, found: kinds.Found):
        self.found = found

    def count(self) -> int:
        return self.found.count

    def __len__(self) -> int:
        return self.found.count

    def __getitem__(self, part):
        if isinstance(part, slice):
            return self.found.rows(part.start or 0, part.stop if part.stop is not None else self.found.count)
        return self.found.rows(part, part + 1)[0]


def _programs(request, query: ql.Query) -> tuple[list, object, list[str]]:
    """The programs searched: every active ATO (each account reads every one: core/scope.py), or the one the filter
    or `program:` names. -> (programs, the one chosen or None, notes)."""
    every = list(request.scope.systems)
    wanted = [value for value in query.fields.pop("program", [])] or ([request.GET["program"]] if request.GET.get("program") else [])
    notes = []
    for value in wanted[:1]:
        chosen = next((system for system in every if system.acronym.lower() == value.strip().lower() or str(system.pk) == value.strip()), None)
        if chosen is not None:
            return [chosen], chosen, notes
        notes.append(f"No program is called “{value}”: every program was searched.")
    return every, None, notes


def _filters(request, query: ql.Query) -> tuple[str, str, str, list[str]]:
    """Severity, state and kind: from the controls under the box, or typed as field words (which win, and are then
    shown in the controls and not in the box). -> (severity, state, kind, notes)."""
    notes = []
    typed_severity, typed_state, typed_kind = query.fields.pop("severity", []), query.fields.pop("status", []), query.fields.pop("kind", [])
    severity = ql.severity_key(typed_severity[0]) if typed_severity else ql.severity_key(request.GET.get("severity", ""))
    if typed_severity and not severity:
        notes.append(f"severity:{typed_severity[0]} names no severity: every severity was searched.")
    state = ql.state_key(typed_state[0]) if typed_state else ql.state_key(request.GET.get("state", ""))
    if state is None:
        if typed_state:
            notes.append(f"status:{typed_state[0]} names no state: what is still there was searched.")
        state = ""
    kind = kinds.kind_key(typed_kind[0]) if typed_kind else kinds.kind_key(request.GET.get("kind", ""))
    if typed_kind and not kind:
        notes.append(f"kind:{typed_kind[0]} names no kind: every kind was searched.")
    return severity, state, kind, notes


@require_safe
def page(request):
    query = ql.parse(request.GET.get("q", ""))
    typed_filters = any(query.fields.get(name) for name in ql.FILTERS)
    systems, chosen, notes = _programs(request, query)
    severity, state, kind_key, more = _filters(request, query)
    notes += more
    if typed_filters and not more and request.GET.get("format") != "csv":
        # program:, severity:, status: and kind: typed in the box are what the boxes under it say: the address says them
        # the same way, so that it reads the same whoever it is sent to, and every link on the page keeps them
        params = request.GET.copy()
        params["q"] = query.text()
        for name, value in (("program", chosen.acronym if chosen else ""), ("severity", severity), ("state", state), ("kind", kind_key)):
            if value:
                params[name] = value
            else:
                params.pop(name, None)
        params.pop("page", None)
        return redirect(request.path + "?" + params.urlencode())
    if query.cut:
        notes.append(f"Only the first {ql.MAX_LENGTH} characters and {ql.MAX_TERMS} words were read.")
    for name in query.ignored:
        notes.append(f"{name}: was typed without anything after it, and was left out.")
    typed = query.text()
    searched_text = "".join(query.words) + "".join(value for name, values in query.fields.items() for value in values)
    ctx = kinds.Ctx(request=request, query=query, systems=systems, current=request.scope.system, severity=severity, state=state,
                    now=timezone.now(), summarize=not kind_key)
    context = {
        "q": typed, "kind": kind_key, "severity": severity, "state": state, "program": chosen.acronym if chosen else "",
        "programs": request.scope.systems, "searched": systems, "notes": notes,
        "kinds": kinds.KINDS, "severity_choices": ql.SEVERITY_CHOICES, "state_choices": ql.STATE_CHOICES, "examples": EXAMPLES,
    }
    if not query.searching:
        return render(request, "search/page.html", context)
    if len(searched_text.strip()) < MIN_LENGTH:
        context["too_short"] = True
        return render(request, "search/page.html", context)

    if kind_key == "software" and request.GET.get("format") == "csv" and request.GET.get("table") == "hosts":
        # (5.7) the hosts table: every host that has it, with its program, address, version
        header, rows = kinds.BY_KEY["software"].hosts_csv(ctx)
        audit(request, "export.search", f"Hosts: {typed}"[:200])
        return csv_response(f"search-hosts-{stamp()}.csv", header, rows)
    if kind_key and request.GET.get("format") == "csv":
        kind = kinds.BY_KEY[kind_key]
        found = kind.find(ctx) if not kind.skipped(ctx) else kinds.Found()
        if found.csv is None:                                  # (the pages of the application are not a download)
            params = request.GET.copy()
            params.pop("format", None)
            return redirect(request.path + "?" + params.urlencode())
        header, rows = found.csv()
        audit(request, "export.search", f"{kind.label}: {typed}"[:200])
        return csv_response(f"search-{kind.key}-{stamp()}.csv", header, rows)

    groups, empty, skipped = [], [], []
    for kind in kinds.KINDS:
        why = kind.skipped(ctx)
        if why:
            skipped.append({"kind": kind, "why": why})
            continue
        found = kind.find(ctx)
        entry = {"kind": kind, "found": found, "count": found.count}
        if found.count:
            groups.append(entry)
        else:
            empty.append(entry)
        if kind_key == kind.key:
            context["one"] = entry
    # a tab for each kind that found something (and for the one open), in the order of the kinds
    tabs = [{"kind": entry["kind"], "count": entry["count"]} for entry in sorted(groups + empty, key=lambda entry: kinds.KINDS.index(entry["kind"]))
            if entry["count"] or entry["kind"].key == kind_key]
    loose = [ql._quoted(word) for word in query.words] + [ql._quoted(value) for name in LOOSE for value in query.values(name)]
    context.update({"results": True, "groups": groups, "empty": empty, "skipped": skipped, "tabs": tabs, "total": sum(entry["count"] for entry in groups),
                    # what a field word kept out can be searched for without it
                    "words_only": " ".join(loose) if skipped and loose != [typed] else ""})
    if kind_key:
        one = context.get("one")
        if one is None:                                        # a kind the field words keep out
            context["one_skipped"] = next((entry for entry in skipped if entry["kind"].key == kind_key), None)
        else:
            page_obj = Paginator(Window(one["found"]), PER_PAGE).get_page(request.GET.get("page") or 1)
            context["page"] = page_obj
            if kind_key == "software" and page_obj.number == 1:
                context["by_host"] = kinds.BY_KEY["software"].hosts(ctx)
    else:
        for entry in groups:
            entry["rows"] = entry["found"].rows(0, PER_GROUP)
        context["answer"] = _answer(groups + empty, systems)
        if not any(entry["kind"].key == "software" for entry in skipped):
            # (5.7) the hosts it is on, with their program, address and version, under the answer
            context["by_host"] = kinds.BY_KEY["software"].hosts(ctx, limit=kinds.HOST_ROWS_OVERVIEW)
            context["by_host_overview"] = True
    return render(request, "search/page.html", context)


def _answer(entries: list[dict], systems: list) -> dict:
    """The answer to "is it in my environment": the figures of the kinds that have them (software, scan findings, STIG
    findings, hosts; a kind that lists nothing in the state asked for may still have figures, e.g. only fixed findings),
    and in which of the programs searched it is now."""
    summaries = {entry["kind"].key: entry["found"].summary for entry in entries if entry["found"].summary}
    # a kind added with kinds.register says its own line: summary {"program_ids": {...}, "said": "3 images on 5 hosts"}
    others = [{"kind": entry["kind"], "said": summaries[entry["kind"].key]["said"]} for entry in entries
              if entry["kind"].key in summaries and entry["kind"].key not in ANSWERED and summaries[entry["kind"].key].get("said")]
    programs = set()
    for figures in summaries.values():
        programs |= figures.get("program_ids", set())
    return {"software": summaries.get("software"), "vulns": summaries.get("vulns"), "stigs": summaries.get("stigs"), "hosts": summaries.get("hosts"),
            "listed": {entry["kind"].key: entry["count"] for entry in entries}, "others": others,
            "programs": len(programs), "of": len(systems), "only": systems[0].acronym if len(systems) == 1 else "",
            "names": ", ".join(system.acronym for system in systems if system.pk in programs) if 0 < len(programs) <= 4 else "",
            "any": bool(summaries)}


@require_safe
def go(request):
    """A row of another program than the one selected: make that program the selected one, as following a link to one
    of its pages does (core/scope.py `owned_or_404`), then open the page. Only an address of this site is opened."""
    from core.models import System
    from core.scope import select

    target = (request.GET.get("to") or "").strip()
    if not (target.startswith("/") and not target.startswith("//")
            and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}, require_https=request.is_secure())):
        return redirect("advanced_search")                    # (and no program is selected for an address that is not opened)
    raw = request.GET.get("p", "")
    system = System.objects.filter(pk=int(raw), is_active=True).first() if raw.isdigit() else None
    if system is not None and (request.scope.system is None or request.scope.system.pk != system.pk):
        select(request, system)
        messages.info(request, f"Now working in {system.acronym}: the result you opened belongs to it.")
    return redirect(target)
