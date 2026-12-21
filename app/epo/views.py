"""Trellix ePO: what it holds of the systems of the selected ATO, and the connection to it."""
from __future__ import annotations

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from core.audit import audit
from core.models import Asset
from core.permissions import require_role
from core.util import csv_response, stamp

from . import client, firewall, sync
from .forms import ServerForm
from .models import Endpoint, Server, Sync

SHOWS = [("all", "All"), ("stale", "Not communicating"), ("unmanaged", "Unmanaged"), ("old", "Old content"), ("unencrypted", "Unencrypted"),
         ("nofirewall", "No firewall module")]


def _state(endpoint: Endpoint, now) -> dict:
    """An ePO system as the table shows it: how its agent, its content and its drive stand."""
    age = endpoint.age_days(now)
    if endpoint.managed is False or not endpoint.agent_version:
        agent = ("bad", "Not managed")
    elif age is None:
        agent = ("warn", "No contact time")
    elif not endpoint.communicating(now):
        agent = ("bad", f"No contact, {age} day{'s' if age != 1 else ''}")
    else:
        agent = ("good", "Today" if age == 0 else f"{age} day{'s' if age != 1 else ''} ago")
    content_age = max(0, (now - endpoint.dat_date).days) if endpoint.dat_date else None
    content = ("unknown", "Not reported") if content_age is None else ("good" if content_age <= 30 else "bad", f"{content_age} day{'s' if content_age != 1 else ''} old")
    drive = {"encrypted": ("good", "Encrypted"), "not encrypted": ("bad", "Not encrypted"), "partial": ("warn", "Partly")}.get(endpoint.encryption, ("unknown", "Not reported"))
    return {"endpoint": endpoint, "agent": agent, "content": content, "drive": drive, "age": age, "content_age": content_age}


def page(request):
    """The systems ePO holds: those of the selected ATO, those of no ATO, and the assets ePO has never heard of."""
    system = request.scope.system
    now = timezone.now()
    servers = list(Server.objects.all())
    scope = request.GET.get("scope", "ato" if system is not None else "none")
    show = request.GET.get("show", "all")
    q = (request.GET.get("q") or "").strip()
    endpoints = Endpoint.objects.filter(gone=False).select_related("server", "asset", "system")
    everything = endpoints
    if scope == "none":
        endpoints = endpoints.filter(system=None)
    elif scope == "all":
        pass
    elif system is not None:
        endpoints = endpoints.filter(system=system)
    if q:
        endpoints = endpoints.filter(name__icontains=q) | endpoints.filter(ip_address__icontains=q)
    rows = [_state(endpoint, now) for endpoint in endpoints.order_by("name")[:3000]]
    if show == "stale":
        rows = [row for row in rows if row["agent"][0] == "bad" and row["endpoint"].agent_version]
    elif show == "unmanaged":
        rows = [row for row in rows if row["agent"][1] == "Not managed"]
    elif show == "old":
        rows = [row for row in rows if row["content"][0] == "bad"]
    elif show == "unencrypted":
        rows = [row for row in rows if row["drive"][0] == "bad"]
    elif show == "nofirewall":
        rows = [row for row in rows if firewall.module_of(row["endpoint"]) is None]
    in_ato = [_state(endpoint, now) for endpoint in everything.filter(system=system)] if system is not None else []
    unknown = []
    if system is not None and servers:
        held = set(everything.filter(system=system).values_list("asset_id", flat=True))
        unknown = [asset for asset in Asset.operational.filter(system=system).exclude(kind=Asset.Kind.NETWORK).order_by("hostname") if asset.pk not in held]
    if request.GET.get("format") == "csv":
        audit(request, "export.epo", system.acronym if system else "", rows=len(rows))
        return csv_response(f"{system.acronym if system else 'epo'}_epo_systems_{stamp()}.csv",
                            ["System", "Asset", "ATO", "IP address", "Operating system", "Agent version", "Managed", "Last communication", "Days since", "Products",
                             "Content version", "Content date", "Drive", "System Tree", "Tags", "ePO server"],
                            [[r["endpoint"].name, r["endpoint"].asset.hostname if r["endpoint"].asset else "", r["endpoint"].system.acronym if r["endpoint"].system else "",
                              r["endpoint"].ip_address, f"{r['endpoint'].os_type} {r['endpoint'].os_version}".strip(), r["endpoint"].agent_version,
                              "" if r["endpoint"].managed is None else ("yes" if r["endpoint"].managed else "no"), r["endpoint"].last_update, "" if r["age"] is None else r["age"],
                              "; ".join(f"{name} {version}" for name, version in sorted(r["endpoint"].products.items())), r["endpoint"].dat_version, r["endpoint"].dat_date,
                              r["endpoint"].encryption, r["endpoint"].group_path, r["endpoint"].tags, r["endpoint"].server.name] for r in rows])
    return render(request, "epo/page.html", {
        "system": system, "servers": servers, "rows": rows[:1500], "more": max(0, len(rows) - 1500), "which": scope, "show": show, "shows": SHOWS, "q": q,
        "counts": {"ato": len(in_ato), "none": everything.filter(system=None).count(), "all": everything.count()},
        "good": sum(1 for row in in_ato if row["agent"][0] == "good"), "stale": sum(1 for row in in_ato if row["agent"][0] == "bad" and row["endpoint"].agent_version),
        "unmanaged": sum(1 for row in in_ato if row["agent"][1] == "Not managed"), "old": sum(1 for row in in_ato if row["content"][0] == "bad"),
        "unencrypted": sum(1 for row in in_ato if row["drive"][0] == "bad"), "unknown": unknown[:200], "unknown_count": len(unknown),
        "assets": Asset.operational.filter(system=system).exclude(kind=Asset.Kind.NETWORK).count() if system is not None else 0,
        "last": Sync.objects.first(),
        # which product is the host firewall of this ATO (epo/firewall.py): shown where ePO is connected, and for as
        # long as the choice is ePO, so that it can always be seen and put back
        "host_firewall": _host_firewall(system, servers, now),
    })


def _host_firewall(system, servers, now) -> dict | None:
    if system is None:
        return None
    found = firewall.standing(system, now)
    return found if servers or found["uses_epo"] else None


@require_POST
@require_role("analyst")
def host_firewall(request):
    """Which product is the host firewall of the selected ATO: where the firewall of its hosts is read.

    It says where to look and nothing else (epo/firewall.py). The ISSO and above set it; it is written to the audit log
    with what it was and what it became, and to the history, where it can be undone."""
    from django.urls import reverse

    from core import undo

    system = request.scope.system
    if system is None:
        messages.error(request, "Choose a program first: the host firewall is set for one program.")
        return redirect("epo")
    target = f"{reverse('epo')}#host-firewall"
    wanted = request.POST.get("product", "")
    if wanted not in firewall.NAME:
        messages.error(request, "Choose one of the two products.")
        return redirect(target)
    before = firewall.product(system.pk)
    if wanted == before:
        messages.info(request, f"The host firewall of {system.acronym} is already {firewall.NAME[wanted]}.")
        return redirect(target)
    try:
        with undo.record(request, "host_firewall", f"Host firewall of {system.acronym}: {firewall.NAME[wanted]}"[:300], system=system, groups=["host_firewall"]):
            firewall.choose(system, wanted, request.user.get_username())
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(target)
    audit(request, "epo.host_firewall", system.acronym, before=before, after=wanted)
    messages.success(request, f"Host firewall of {system.acronym}: {firewall.NAME[wanted]}. "
                     + ("The firewall of its hosts is now read from ePO, and from the operating system where ePO lists no firewall module."
                        if wanted == firewall.EPO else "The firewall of its hosts is now read from each host by a host scan.")
                     + " It can be undone from the history.")
    return redirect(target)


@require_POST
@require_role("analyst")
def read(request):
    """Read every enabled server now."""
    for server in Server.objects.filter(enabled=True, stand_in=True):
        messages.info(request, f"{server.name} is a stand-in: its systems were loaded, and nothing answers at its address. It was not read.")
    servers = Server.objects.filter(enabled=True, stand_in=False)
    if not servers:
        if not Server.objects.filter(enabled=True).exists():
            messages.info(request, "No ePO connection is on file yet.")
        return redirect("epo")
    for server in servers:
        record = sync.run(server, by=request.user.get_username(), request=request)
        if record.status == "ok":
            messages.success(request, f"{server.name}: {record.endpoints} system{'s' if record.endpoints != 1 else ''} read, {record.matched} tied to an asset."
                             + (f" {record.message}" if record.message else ""))
        else:
            messages.error(request, f"{server.name} could not be read: {record.message}")
    return redirect("epo")


@require_role("admin")
def connection(request):
    """The connections to ePO: one form, for the one that is chosen or a new one."""
    from core import secrets

    servers = list(Server.objects.all())
    chosen = request.GET.get("server") or request.POST.get("server") or ""
    server = get_object_or_404(Server, pk=chosen) if chosen.isdigit() else (servers[0] if servers and chosen != "new" else None)
    form = ServerForm(request.POST or None, instance=server)
    if request.method == "POST" and form.is_valid():
        saved = form.save(by=request.user.get_username())
        audit(request, "epo.connection_saved", saved.name, kind=saved.kind, address=saved.base_url, password_changed=bool(form.cleaned_data.get("password")))
        try:
            found = sync.check(saved)
            messages.success(request, f"{saved.name} saved, and it answers: {found.get('version') or 'ePO'}.")
        except (client.EpoError, secrets.SecretError) as exc:
            messages.warning(request, f"{saved.name} saved. It does not answer yet: {exc}")
        if request.POST.get("then") == "read":
            record = sync.run(saved, by=request.user.get_username(), request=request)
            messages.info(request, f"{record.endpoints} systems read, {record.matched} tied to an asset." if record.status == "ok" else f"Reading failed: {record.message}")
            return redirect("epo")
        return redirect(f"{request.path}?server={saved.pk}")
    return render(request, "epo/connection.html", {"form": form, "server": server, "servers": servers, "secret_scheme": secrets.scheme(),
                                                   "syncs": Sync.objects.filter(server=server)[:8] if server else []})


@require_POST
@require_role("admin")
def connection_check(request):
    from core import secrets

    server = get_object_or_404(Server, pk=request.POST.get("server"))
    if server.stand_in:
        from django.urls import reverse

        messages.info(request, f"{server.name} is a stand-in: its systems were loaded, and nothing answers at its address. It is not contacted.")
        return redirect(f"{reverse('epo_connection')}?server={server.pk}")
    try:
        found = sync.check(server)
        messages.success(request, f"{server.name} answers: {', '.join(f'{key} {value}' for key, value in found.items() if value not in (None, ''))}.")
    except (client.EpoError, secrets.SecretError) as exc:
        messages.error(request, f"{server.name}: {exc}")
    audit(request, "epo.connection_checked", server.name, status=server.status)
    from django.urls import reverse

    return redirect(f"{reverse('epo_connection')}?server={server.pk}")


@require_POST
@require_role("admin")
def connection_delete(request):
    server = get_object_or_404(Server, pk=request.POST.get("server"))
    name, count = server.name, server.endpoints.count()
    server.delete()
    from core.models import DataVersion

    DataVersion.bump()
    audit(request, "epo.connection_deleted", name, endpoints=count)
    messages.success(request, f"{name} and the {count} system{'s' if count != 1 else ''} read from it were removed. Nothing was changed in ePO.")
    return redirect("epo_connection")
