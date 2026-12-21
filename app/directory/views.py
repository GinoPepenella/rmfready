"""ISSO → Users: the accounts, groups and Group Policy Objects of the program chosen in the top bar, from Active
Directory and from what the host scans read of its hosts (directory/services.py). Read by every role. Reading the
directory now and giving the program's OUs is for the ISSO and above; the connection is the administrator's."""
from __future__ import annotations

from django.contrib import messages
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from core.audit import audit
from core.permissions import require_role
from core.scope import require_system
from core.util import csv_response, safe_next, stamp

from . import ldapread, services, sync
from .forms import ConnectionForm
from .models import Connection


def _day(moment) -> str:
    return timezone.localtime(moment).strftime("%Y-%m-%d") if moment else ""


def _back(request, fallback: str = "directory_users") -> str:
    return safe_next(request, reverse(fallback))


def _people(request, now, every: bool) -> dict:
    """(5.7) The accounts of the program chosen in the top bar, or of every program the person may open
    (?programs=all): each row carries its program, and its address (by way of selecting that program where it is
    another one)."""
    from urllib.parse import urlencode

    system = request.scope.system
    everywhere = request.GET.get("programs") == "all" and len(request.scope.systems) > 1
    systems = list(request.scope.systems) if everywhere else [system]
    rows, hosts, main = [], 0, None
    for each in systems:
        data = services.people(each, every=every and not everywhere, now=now)
        for row in data["rows"]:
            row.program = each
            url = reverse("directory_account", args=[row.key])
            row.url = url if each.pk == system.pk else reverse("advanced_search_go") + "?" + urlencode({"p": each.pk, "to": url})
        rows += data["rows"]
        hosts += data["hosts"]
        if each.pk == system.pk:
            main = data
    main = dict(main or services.people(system, now=now))
    main.update(rows=rows, hosts=hosts)
    return {"data": main, "everywhere": everywhere, "programs": len(systems), "can_all": len(request.scope.systems) > 1}


@require_system
def users(request):
    system = request.scope.system
    now = timezone.now()
    days = services.window(request.user)
    every = request.GET.get("all") == "1"
    found = _people(request, now, every)
    data = found["data"]
    show = request.GET.get("show", "")
    show = show if show in dict(services.SHOWS) or show in services.MORE_SHOWS else ""
    q = " ".join(request.GET.get("q", "").split())[:120]
    rows = services.filtered(data["rows"], show, days, now, q)
    if q and not rows:
        rows = [row for row in data["rows"] if q.lower() == row.program.acronym.lower()]      # a program's name finds its accounts
    if request.GET.get("format") == "csv":
        return _csv(request, system, rows, now, days, everywhere=found["everywhere"])
    counts = {key: len(services.filtered(data["rows"], key, days, now)) for key, _label in services.SHOWS if key}
    known_ous = []
    if data["connection"] and request.user and getattr(request, "user", None):
        known_ous = sorted({ldapread.parent_dn(dn) for dn in data["connection"].accounts.values_list("dn", flat=True)[:5000]} - {""}, key=str.lower)[:300]
    return render(request, "directory/users.html", {
        "system": system, "data": data, "rows": rows[:2000], "shown": len(rows), "total": len(data["rows"]), "days": days, "choices": services.CHOICES,
        "show": show, "shows": [(key, label, counts.get(key)) for key, label in services.SHOWS], "more_label": services.MORE_SHOWS.get(show, ""),
        "q": q, "filtered": bool(show or q), "now": now, "every": every, "known_ous": known_ous,
        "privileged_total": counts.get("privileged", 0), "everywhere": found["everywhere"], "can_all": found["can_all"],
        "review_count": sum(f["count"] for f in services.worth_a_look(data["rows"], days, now)),
    })


@require_system
def review(request):
    """(5.7) Users → To review: the accounts worth a look, each with how many and what to do (it was on the Users page)."""
    system = request.scope.system
    now = timezone.now()
    days = services.window(request.user)
    every = request.GET.get("all") == "1"
    found = _people(request, now, every)
    return render(request, "directory/review.html", {
        "system": system, "data": found["data"], "facts": services.worth_a_look(found["data"]["rows"], days, now), "days": days, "choices": services.CHOICES,
        "every": every, "everywhere": found["everywhere"], "can_all": found["can_all"], "total": len(found["data"]["rows"]),
    })


def _csv(request, system, rows, now, days, everywhere=False):
    header = ["Program", "Account", "Display name", "Kind", "Enabled", "Last logon", "Last logon on", "Source", f"Days since (inactive after {days})", "Hosts", "Groups",
              "Privileged", "Password last set", "Password never expires", "Locked", "Created", "Distinguished name"]
    out = []
    for row in rows:
        out.append([row.program.acronym, row.name, row.display, row.kind_label, "" if row.enabled is None else ("yes" if row.enabled else "no"), _day(row.last_logon),
                    row.last_host or ("the directory" if row.last_logon else ""), row.last_source, "" if row.days(now) is None else row.days(now),
                    ", ".join(row.where), "; ".join(row.groups), "; ".join(row.privileged), _day(row.password_set),
                    "" if row.never_expires is None else ("yes" if row.never_expires else "no"), "" if row.locked is None else ("yes" if row.locked else "no"),
                    _day(row.created), row.ad.dn if row.ad else ""])
    audit(request, "export.directory_users", "all programs" if everywhere else system.acronym, rows=len(out))
    return csv_response(f"{'all_programs' if everywhere else system.acronym}_users_{stamp()}.csv", header, out)


@require_POST
def window(request):
    """How many days without a logon make an account inactive: this person's choice, kept with their preferences."""
    try:
        # a chip sends its own number beside the box's: the chip pressed is the choice (the box is for any other number)
        days = int(request.POST.get("chip") or request.POST.get("days", ""))
    except ValueError:
        messages.error(request, "Give a number of days.")
        return redirect(_back(request))
    if not 1 <= days <= 3650:
        messages.error(request, "Give a number of days from 1 to 3650.")
        return redirect(_back(request))
    services.set_window(request.user, days)
    return redirect(_back(request))


@require_POST
@require_role("analyst")
def scope(request):
    """The OUs of the directory that hold the program's accounts and computers. Audited, and undone from the history."""
    from core import undo

    system = request.scope.system
    if system is None:
        messages.error(request, "Choose a program first.")
        return redirect("directory_users")
    before = services.scope(system)
    wanted = [line for line in request.POST.get("ous", "").replace(";", "\n").splitlines() if line.strip()]
    bad = [line.strip() for line in wanted if "=" not in line]
    if bad:
        messages.error(request, f"Give each OU as a distinguished name (OU=Program,DC=example,DC=mil): {bad[0][:80]}")
        return redirect(_back(request))
    try:
        with undo.record(request, "directory_scope", f"Directory OUs of {system.acronym}"[:300], system=system, groups=["directory_scope"]):
            after = services.set_scope(system, wanted, request.user.get_username())
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(_back(request))
    audit(request, "directory.scope", system.acronym, before=before, after=after)
    messages.success(request, (f"{len(after)} OU{'s' if len(after) != 1 else ''} of the directory now hold{'s' if len(after) == 1 else ''} the accounts of {system.acronym}."
                               if after else f"No OU is given for {system.acronym}: its page shows the directory accounts seen on its hosts.") + " It can be undone from the history.")
    return redirect(_back(request))


@require_POST
@require_role("analyst")
def read(request):
    from . import hostread

    connection = sync.current(request.scope.system)
    if hostread.through_host(connection):
        # (5.7) read by the scans, through a Windows host: the application never asks it itself
        messages.info(request, f"{connection.name} is read by the scans, through a Windows host: run a scan that reads Active Directory users.")
        return redirect(_back(request))
    if connection is None:
        messages.info(request, "No directory connection is on file yet: an administrator adds it under Administration → Connections → Directory.")
    elif connection.stand_in:
        messages.info(request, f"{connection.name} is a stand-in: what it holds was loaded, and nothing answers at its address. It was not read.")
    else:
        found = sync.run(connection, by=request.user.get_username(), request=request)
        if found["ok"]:
            messages.success(request, f"{connection.name} read: {found['users']} accounts, {found['groups']} groups, {found['gpos']} GPOs.")
        else:
            messages.error(request, f"{connection.name} could not be read: {found['message']}")
    return redirect(_back(request))


@require_system
def groups(request):
    system = request.scope.system
    every = request.GET.get("all") == "1"
    data = services.groups(system, every=every)
    q = " ".join(request.GET.get("q", "").split())[:120].lower()
    directory, hosts_side = data["directory"], data["hosts"]
    if q:
        directory = [g for g in directory if q in (g["name"] + " " + " ".join(g["members"])).lower()]
        hosts_side = [g for g in hosts_side if q in (g["name"] + " " + " ".join(g["members"]) + " " + " ".join(g["hosts"])).lower()]
    if request.GET.get("privileged") == "1":
        directory = [g for g in directory if g["privileged"]]
        hosts_side = [g for g in hosts_side if g["privileged"]]
    return render(request, "directory/groups.html", {"system": system, "data": data, "directory": directory, "hosts_side": hosts_side, "q": request.GET.get("q", "")[:120],
                                                     "privileged": request.GET.get("privileged") == "1", "every": every})


@require_system
def gpo(request):
    system = request.scope.system
    every = request.GET.get("all") == "1"
    data = services.group_policy(system, every=every)
    show = request.GET.get("show", "")
    rows, host_rows = data["rows"], data["hosts"]
    if show == "unlinked":
        rows = [r for r in rows if r["unlinked"]]
    elif show == "off":
        rows = [r for r in rows if r["off"]]
    elif show in ("nogpo", "stale", "older"):
        key = {"nogpo": "none", "stale": "stale", "older": "older"}[show]
        host_rows = [h for h in host_rows if h[key]]
    else:
        show = ""
    return render(request, "directory/gpo.html", {"system": system, "data": data, "rows": rows, "host_rows": host_rows, "show": show, "every": every,
                                                  "stale_days": services.GP_STALE_DAYS})


@require_system
def account(request, key: str):
    system = request.scope.system
    now = timezone.now()
    data = services.people(system, every=True, now=now)
    row = next((p for p in data["rows"] if p.key == key), None)
    if row is None:
        raise Http404("No such account among those of this program.")
    group_names = {}
    if row.ad is not None:
        from .models import DirGroup

        group_names = {g.dn.lower(): g for g in DirGroup.objects.filter(connection=row.ad.connection)}
    ad_groups = [{"name": ldapread.rdn(dn), "dn": dn, "direct": dn in (row.ad.direct if row.ad else []), "privileged": bool(group_names.get(dn.lower()) and group_names[dn.lower()].privileged)}
                 for dn in (row.ad.groups if row.ad else [])]
    return render(request, "directory/account.html", {"system": system, "row": row, "now": now, "days": services.window(request.user), "ad_groups": ad_groups,
                                                      "hosts": sorted(row.hosts, key=lambda h: (h["last_logon"] is None, -(h["last_logon"].timestamp() if h["last_logon"] else 0)))})


# --------------------------------------------------------------------------- #
# Administration → Connections → Directory
# --------------------------------------------------------------------------- #
def _initial() -> dict:
    """A new connection starts from the sign-in's directory settings, where there are any (RMFREADY_LDAP_*)."""
    from django.conf import settings

    raw = settings.LDAP
    base = ",".join(part.strip() for part in (raw.get("USER_BASE") or "").split(",") if part.strip().lower().startswith("dc="))
    return {"uris": " ".join(raw.get("URIS") or []), "base_dn": base, "bind_dn": raw.get("BIND_DN") or "", "start_tls": bool(raw.get("START_TLS")),
            "ca_file": raw.get("CA_CERT_FILE") or ""}


@require_role("admin")
def connection(request):
    from core import secrets

    connections = list(Connection.objects.all())
    chosen = request.GET.get("connection") or request.POST.get("connection") or ""
    current = get_object_or_404(Connection, pk=chosen) if chosen.isdigit() else (connections[0] if connections and chosen != "new" else None)
    form = ConnectionForm(request.POST or None, instance=current, initial=None if current else _initial())
    if request.method == "POST" and form.is_valid():
        saved = form.save(by=request.user.get_username())
        audit(request, "directory.connection_saved", saved.name, address=saved.uris, password_changed=bool(form.cleaned_data.get("password")))
        try:
            found = ldapread.check(saved, secrets.reveal(saved.secret))
            messages.success(request, f"{saved.name} saved, and {found['domain']} answers.")
        except (ldapread.DirectoryError, secrets.SecretError) as exc:
            messages.warning(request, f"{saved.name} saved. It does not answer yet: {exc}")
        if request.POST.get("then") == "read":
            result = sync.run(saved, by=request.user.get_username(), request=request)
            messages.info(request, f"{result['users']} accounts, {result['groups']} groups and {result['gpos']} GPOs read." if result["ok"] else f"Reading failed: {result['message']}")
        return redirect(f"{request.path}?connection={saved.pk}")
    return render(request, "directory/connection.html", {"form": form, "current": current, "connections": connections, "secret_scheme": secrets.scheme()})


@require_POST
@require_role("admin")
def connection_check(request):
    from core import secrets

    current = get_object_or_404(Connection, pk=request.POST.get("connection"))
    target = f"{reverse('directory_connection')}?connection={current.pk}"
    if current.stand_in:
        messages.info(request, f"{current.name} is a stand-in: what it holds was loaded, and nothing answers at its address. It is not contacted.")
        return redirect(target)
    try:
        found = ldapread.check(current, secrets.reveal(current.secret))
        current.status, current.message, current.checked_at = ("ok" if current.synced_at else ""), "", timezone.now()
        messages.success(request, f"{current.name}: {found['domain']} answers, and the read-only account is accepted.")
    except (ldapread.DirectoryError, secrets.SecretError) as exc:
        current.status, current.message, current.checked_at = "failed", str(exc)[:1000], timezone.now()
        messages.error(request, f"{current.name}: {exc}")
    current.save(update_fields=["status", "message", "checked_at"])
    audit(request, "directory.connection_checked", current.name, status=current.status)
    return redirect(target)


@require_POST
@require_role("admin")
def connection_delete(request):
    current = get_object_or_404(Connection, pk=request.POST.get("connection"))
    name, count = current.name, current.accounts.count()
    current.delete()
    audit(request, "directory.connection_deleted", name, accounts=count)
    messages.success(request, f"{name} and the {count} account{'s' if count != 1 else ''} read from it were removed. Nothing was changed in the directory.")
    return redirect("directory_connection")
