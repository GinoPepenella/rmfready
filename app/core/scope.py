"""Which ATO the pages are about.

The portfolio page compares every ATO; every other page shows one. Which one is chosen in the top
bar, kept in the session, and remembered for the person, so that it is the same after they sign in
again.

As long as one active ATO exists there is always a selected one: with nothing chosen yet, the ATO
the person worked in last is taken, else the first on the list. A page about one ATO is therefore
never a dead end that sends its reader back to the portfolio; the top bar says which ATO it shows
and changes it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import wraps
from urllib.parse import parse_qsl, urlencode, urlsplit

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import Resolver404, resolve, reverse

from .models import System

SESSION_KEY = "ato_id"
# Set while the session's ATO is one nobody chose (the first on the list): the first page about one ATO says so, once.
NOTICE_KEY = "ato_unannounced"
# The key under accounts.User.preferences that holds the ATO the person chose last.
PREFERENCE = "ato"

# Pages about one object that belongs to an ATO, and the list each one is reached from. When the ATO is
# changed while such a page is open, the same list of the other ATO is where the work continues.
OWNED_PAGES = {
    "asset_detail": "assets", "poam_detail": "poam", "risk_detail": "risk", "risk_edit": "risk", "risk_delete": "risk", "risk_toggle": "risk",
    "import_job": "imports",
}
# Filters that name an object of one ATO, and the kind of object each names. When the ATO is changed they are
# not carried over (they mean nothing in another ATO); opened by their address, they show the ATO of the object.
OWNED_FILTERS = {
    "asset": "core.Asset", "host": "core.Asset", "acceptance": "risk.RiskAcceptance", "report": "software.SoftwareReport",
    "poam": "poam.PoamItem",
}
# Not carried over either: a position in the old ATO's list.
OWNED_PARAMS = set(OWNED_FILTERS) | {"page"}


@dataclass
class Scope:
    system: System | None
    systems: list[System] = field(default_factory=list)
    # How the session came by its ATO when nobody chose it here: "remembered" (the one the person worked in
    # last), "first" (the first on the list) or "only" (there is just one). Empty once it was chosen.
    defaulted: str = ""

    @property
    def label(self) -> str:
        return self.system.acronym if self.system else "No ATO yet"


def _find(systems: list[System], raw) -> System | None:
    if raw in (None, ""):
        return None
    return next((s for s in systems if str(s.pk) == str(raw)), None)


def resolve_scope(request) -> Scope:
    systems = list(System.objects.filter(is_active=True))
    session = getattr(request, "session", None)
    selected = _find(systems, session.get(SESSION_KEY) if session is not None else None)
    defaulted = ""
    if selected is None and systems:
        # Nothing was chosen in this session, or what was chosen is gone. Every page about one ATO needs one.
        user = getattr(request, "user", None)
        remembered = _find(systems, (getattr(user, "preferences", None) or {}).get(PREFERENCE))
        selected = remembered or systems[0]
        defaulted = "remembered" if remembered is not None else ("only" if len(systems) == 1 else "first")
        if session is not None and getattr(user, "is_authenticated", False):
            # Kept for the session, so that what another session of the same account chooses never moves this one.
            session[SESSION_KEY] = selected.pk
            if defaulted == "first":
                session[NOTICE_KEY] = True
    return Scope(system=selected, systems=systems, defaulted=defaulted)


def _remember(user, system: System) -> None:
    """Note the ATO a person chose, so that their next session starts in it."""
    if not getattr(user, "is_authenticated", False):
        return
    preferences = dict(getattr(user, "preferences", None) or {})
    if preferences.get(PREFERENCE) == system.pk:
        return
    preferences[PREFERENCE] = system.pk
    user.preferences = preferences
    # one column of one row: nothing else of the account is written (request.user is a lazy stand-in for it)
    get_user_model().objects.filter(pk=user.pk).update(preferences=preferences)


def select(request, system: System | None) -> None:
    """Make `system` the ATO the pages are about, for this session and as the person's starting point next time."""
    if system is None:
        request.session.pop(SESSION_KEY, None)
    else:
        request.session[SESSION_KEY] = system.pk
        _remember(getattr(request, "user", None), system)
    request.session.pop(NOTICE_KEY, None)
    request.scope = resolve_scope(request)  # the rest of this request sees the new choice


def _tab_label(request) -> str:
    """The name of the sidebar entry the requested page belongs to."""
    from .context import NAV, place_of

    match = getattr(request, "resolver_match", None)
    section = place_of(getattr(match, "url_name", "") or "")[1]
    for group in NAV:
        for item in group["items"]:
            if item["name"] == section:
                return item["label"]
    return ""


def _is_page_view(request) -> bool:
    """A person opening a page (not a download, and not a script asking for data)."""
    return request.method == "GET" and not request.GET.get("format") and not request.headers.get("X-Requested-With")


def _follow_filter(request) -> None:
    """A list filtered by an object of another ATO (?asset=12 from a bookmark, the Back button, another browser tab)
    shows the ATO that object belongs to, like the object's own page does (`owned_or_404`)."""
    from django.apps import apps

    for name, label in OWNED_FILTERS.items():
        raw = request.GET.get(name, "")
        if not raw.isdigit():
            continue
        owner_id = apps.get_model(label).objects.filter(pk=int(raw)).values_list("system_id", flat=True).first()
        if owner_id is not None and owner_id != request.scope.system.pk:
            owner = System.objects.filter(pk=owner_id, is_active=True).first()
            if owner is not None:
                select(request, owner)
                messages.info(request, f"Now working in {owner.acronym}: the page you opened belongs to it.")
        return  # the first filter that names an object decides


def require_system(view):
    """View decorator for the pages about one ATO.

    There is a selected ATO whenever one exists (see `resolve_scope`), so the page is simply shown. Only
    while no ATO exists at all is there nothing to show: the page then says so in place, under its own
    name, with the way to create the first one. It never bounces to another page.
    """

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        scope = request.scope
        if scope.system is None:
            if request.method in ("GET", "HEAD"):
                return render(request, "core/no_ato.html", {
                    "tab": _tab_label(request), "inactive": System.objects.filter(is_active=False).count(),
                })
            messages.info(request, "There is no ATO yet: create one first.")
            return redirect("portfolio")
        if _is_page_view(request):
            if any(name in request.GET for name in OWNED_FILTERS):
                _follow_filter(request)
                scope = request.scope
            if request.session.pop(NOTICE_KEY, False) and len(scope.systems) > 1:
                messages.info(request, f"Showing {scope.system.acronym}, the first ATO on the list: none had been chosen yet. "
                                       "The ATO box at the top changes it.")
        return view(request, *args, **kwargs)

    return wrapper


def owned_or_404(request, queryset, **lookup):
    """An object that belongs to one ATO, opened by its address: a link, a bookmark, the Back button, another browser tab.

    When it belongs to the selected ATO, that is all. When it belongs to another active ATO, a page view
    follows it: that ATO becomes the selected one and the page says so, instead of answering "not found"
    for something that is there. A request that changes data is never moved to another ATO: it gets the
    404, so nothing is changed in an ATO the page it came from was not showing.
    """
    found = get_object_or_404(queryset, **lookup)
    current = request.scope.system
    if current is not None and found.system_id == current.pk:
        return found
    owner = System.objects.filter(pk=found.system_id, is_active=True).first()
    if owner is None or request.method not in ("GET", "HEAD"):
        raise Http404("That belongs to another ATO.")
    select(request, owner)
    if _is_page_view(request):
        messages.info(request, f"Now working in {owner.acronym}: the page you opened belongs to it.")
    return found


def after_switch(target: str, system: System) -> str:
    """Where the browser goes once the ATO was changed to `system` while the page `target` was open.

    The same page of the other ATO, as far as that means anything there: a page about one asset, POA&M
    item or risk acceptance becomes the list it belongs to, a control the other ATO's catalog revision
    does not have becomes the list of controls, and filters that name an object of the old ATO are dropped.
    """
    parts = urlsplit(target)
    try:
        match = resolve(parts.path)
    except Resolver404:
        return target
    name = match.url_name or ""
    if name in OWNED_PAGES:
        return reverse(OWNED_PAGES[name])
    if name == "control_detail":
        from controls import engine, refdata

        control_id = match.kwargs.get("control_id", "")
        control = engine.catalog(system.revision)["controls"].get(refdata.normalize_control_id(control_id) or control_id)
        if control is None or control.withdrawn:
            return reverse("controls")
    kept = [(key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True) if key not in OWNED_PARAMS]
    return parts.path + ("?" + urlencode(kept) if kept else "")
