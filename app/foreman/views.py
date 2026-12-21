"""Foreman: the connection to it (Administration → Connections → Foreman), and reading it."""
from __future__ import annotations

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from core.audit import audit
from core.permissions import require_role

from . import client, sync
from .forms import ServerForm
from .models import Host, Server, Sync


@require_role("admin")
def connection(request):
    """The connections to Foreman: one form, for the one that is chosen or a new one."""
    from core import secrets

    servers = list(Server.objects.all())
    chosen = request.GET.get("server") or request.POST.get("server") or ""
    server = get_object_or_404(Server, pk=chosen) if chosen.isdigit() else (servers[0] if servers and chosen != "new" else None)
    form = ServerForm(request.POST or None, instance=server)
    if request.method == "POST" and form.is_valid():
        saved = form.save(by=request.user.get_username())
        audit(request, "foreman.connection_saved", saved.name, address=saved.base_url, password_changed=bool(form.cleaned_data.get("password")))
        if saved.stand_in:
            messages.success(request, f"{saved.name} saved. It is a stand-in: nothing answers at its address, and it is not contacted.")
        else:
            try:
                found = sync.check(saved)
                messages.success(request, f"{saved.name} saved, and it answers: Foreman {found.get('version') or ''}{' with Katello' if found.get('katello') else ''}.")
            except (client.ForemanError, secrets.SecretError) as exc:
                messages.warning(request, f"{saved.name} saved. It does not answer yet: {exc}")
            if request.POST.get("then") == "read":
                record = sync.run(saved, by=request.user.get_username(), request=request)
                messages.info(request, f"{record.hosts} hosts read, {record.matched} tied to an asset." if record.status == "ok" else f"Reading failed: {record.message}")
        return redirect(f"{request.path}?server={saved.pk}")
    hosts = Host.objects.filter(server=server, gone=False) if server else Host.objects.none()
    return render(request, "foreman/connection.html", {"form": form, "server": server, "servers": servers, "secret_scheme": secrets.scheme(),
                                                       "syncs": Sync.objects.filter(server=server)[:8] if server else [],
                                                       "counts": {"hosts": hosts.count(), "matched": hosts.filter(asset__isnull=False).count(),
                                                                  "registered": hosts.filter(registered=True).count()}})


@require_POST
@require_role("admin")
def connection_check(request):
    from core import secrets

    server = get_object_or_404(Server, pk=request.POST.get("server"))
    if server.stand_in:
        messages.info(request, f"{server.name} is a stand-in: its hosts were loaded, and nothing answers at its address. It is not contacted.")
    else:
        try:
            found = sync.check(server)
            messages.success(request, f"{server.name} answers: Foreman {found.get('version') or ''}{' with Katello' if found.get('katello') else ' (no Katello: no content is managed)'}.")
        except (client.ForemanError, secrets.SecretError) as exc:
            messages.error(request, f"{server.name}: {exc}")
        audit(request, "foreman.connection_checked", server.name, status=server.status)
    return redirect(f"{reverse('foreman_connection')}?server={server.pk}")


@require_POST
@require_role("admin")
def connection_delete(request):
    server = get_object_or_404(Server, pk=request.POST.get("server"))
    name, count = server.name, server.hosts.count()
    server.delete()
    from core.models import DataVersion

    DataVersion.bump()
    audit(request, "foreman.connection_deleted", name, hosts=count)
    messages.success(request, f"{name} and the {count} host{'s' if count != 1 else ''} read from it were removed. Nothing was changed in Foreman.")
    return redirect("foreman_connection")


@require_POST
@require_role("analyst")
def read(request):
    """Read every Foreman server now (from the connection page, or from a deployment's page)."""
    servers = list(Server.objects.filter(enabled=True))
    back = request.POST.get("next") or reverse("foreman_connection")
    if not url_has_allowed_host_and_scheme(back, allowed_hosts={request.get_host()}):
        back = reverse("foreman_connection")
    if not servers:
        messages.info(request, "No Foreman connection is on file yet: an administrator adds it under Administration, Connections, Foreman.")
        return redirect(back)
    for server in servers:
        if server.stand_in:
            messages.info(request, f"{server.name} is a stand-in: it is not contacted.")
            continue
        record = sync.run(server, by=request.user.get_username(), request=request)
        if record.status == "ok":
            messages.success(request, f"{server.name}: {record.hosts} hosts read, {record.matched} tied to an asset.")
        else:
            messages.error(request, f"{server.name} could not be read: {record.message[:300]}")
    return redirect(back)
