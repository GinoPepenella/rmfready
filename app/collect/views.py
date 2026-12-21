"""The pages of scanning: the scans of an ATO and their results, the credentials scans log in with, the host lists
they can be pointed at, the package repositories, and the hardware the hosts reported."""
from __future__ import annotations

from datetime import date

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from core.audit import audit
from core.permissions import can, require_role
from core.scope import require_system
from core.util import csv_response, safe_next, stamp

from . import engine, linux, options, pkghistory, repos, security, targets
from .forms import AccountForm, HostListForm, RepositoryForm, ScopeForm
from .models import Account, HostFacts, HostList, HostSoftware, Pull, PullHost, Repository, Scope, SourceCheck


def _pull_state(pull: Pull | None) -> dict | None:
    if pull is None:
        return None
    return {"id": pull.pk, "status": pull.status, "label": pull.get_status_display(), "finished": pull.finished, "done": pull.done, "total": pull.total,
            "collected": pull.collected, "percent": pull.percent, "message": pull.message, "scope": pull.scope_name}


def target_summary(scope: Scope) -> str:
    """A scan's targets in a few words, for the list of scans."""
    parts = []
    if scope.use_assets:
        parts.append("assets of the ATO")
    if scope.use_hosts and scope.hosts.strip():
        entries = len(targets._tokens(scope.hosts))
        parts.append(f"{entries} address{'es' if entries != 1 else ''}")
    if scope.use_lists:
        parts += [kept.name for kept in scope.host_lists.all()]
    return ", ".join(parts) or "none"


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #
@require_system
@require_role("analyst")
def collect(request):
    """The scans of the ATO: what each goes to, what it logs in with, when it last ran, and the button that runs it."""
    system = request.scope.system
    engine.recover()
    scopes = []
    for scope in Scope.objects.filter(system=system).prefetch_related("credentials", "host_lists"):
        found, problems = targets.expand(scope)
        scopes.append({"scope": scope, "hosts": len(found), "problems": problems, "last": scope.pulls.order_by("-id").first(), "targets": target_summary(scope),
                       "credentials": [account for account in scope.credentials.all()]})
    running = Pull.objects.filter(system=system, status__in=[Pull.Status.QUEUED, Pull.Status.RUNNING]).first()
    facts = HostFacts.objects.filter(system=system)
    return render(request, "collect/collect.html", {
        "system": system, "scopes": scopes, "running": running, "running_state": _pull_state(running),
        "summary": {"hosts": facts.count(), "with_hardware": facts.exclude(hardware_at=None).count(), "with_software": facts.exclude(software_at=None).count(),
                    "assets": system.assets.count()},
        "ssh": bool(linux.ssh_program()), "credentials": Account.objects.count(),
    })


@require_system
@require_role("analyst")
def results(request):
    """Every run of every scan of the ATO, newest first."""
    from core.util import paginate

    system = request.scope.system
    engine.recover()
    running = Pull.objects.filter(system=system, status__in=[Pull.Status.QUEUED, Pull.Status.RUNNING]).first()
    return render(request, "collect/results.html", {
        "system": system, "page": paginate(request, Pull.objects.filter(system=system).order_by("-id"), 50), "running": running,
        "running_state": _pull_state(running),
    })


@require_system
@require_role("analyst")
def scope_edit(request, pk: int | None = None):
    system = request.scope.system
    scope = get_object_or_404(Scope, pk=pk, system=system) if pk else None
    # (5.7) a new scan asked for from a deployment: its systems are the targets, by address (by name where it has none).
    # It is an ordinary scan from there on: the list, the credentials and the rest can be changed before it is saved.
    deployment = _deployment_asked(request, system) if scope is None else None
    initial = None
    if deployment is not None and request.method != "POST":
        where = deployment_targets(deployment)
        initial = {"name": _free_name(system, f"Deployment: {deployment.name}"), "targets": Scope.Targets.HOSTS, "hosts": "\n".join(where)}
    # (5.7) ... or from the Deltas page: the machines of the team's list that no scan has seen
    if initial is None and scope is None and request.method != "POST" and request.GET.get("from") == "deltas":
        from deltas.views import scan_prefill

        initial = scan_prefill(request, system, _free_name)
    # (5.7) a scan asked for from System health ("Scan <program>", a subnet's, the systems ticked): the form opens filled
    # in with what that button scans, and is saved and launched like any other scan, and listed under System health
    health = _health_asked(request, system) if scope is None and deployment is None else None
    if health is not None:
        # aimed again, a health scan is the same scan, not a second one beside it (as the health page's own launch has it)
        scope = Scope.objects.filter(system=system, name=health["initial"]["name"]).first()
        if request.method != "POST":
            initial = health["initial"]
        if scope is not None and not health["initial"]["credentials"]:
            health["initial"]["credentials"] = list(scope.credentials.values_list("pk", flat=True))
    # (5.7) "Scan users for Active Directory" (Users): a scan that reads only the domain's users, groups and GPOs
    directory_only = initial is None and scope is None and request.GET.get("for") == "directory"
    if directory_only and request.method != "POST":
        from validation import services as health_scans

        # a few of the program's Windows hosts: the domain is read through the first one in it that answers
        windows_hosts = [a.ip_address or a.hostname for a in system.assets.filter(os_name__icontains="windows").order_by("hostname")[:200]
                         if a.ip_address or a.hostname][:5]
        initial = {"name": _free_name(system, "Active Directory users"), "software": False, "hardware": False, "security": False, "directory": True,
                   "credentials": [account.pk for account in health_scans.last_credentials(system)]}
        if windows_hosts:
            initial.update(targets=Scope.Targets.HOSTS, hosts="\n".join(windows_hosts))
    form = ScopeForm(request.POST or None, request.FILES or None, instance=scope, system=system, initial=initial)
    form.open_advanced = directory_only
    if request.method == "POST" and form.is_valid():
        saved = form.save()
        hosts = len(targets.expand(saved)[0])
        audit(request, "scan.saved", f"{system.acronym}: {saved.name}", hosts=hosts, schedule=saved.schedule, targets=saved.targets,
              credentials=[account.name for account in saved.credentials.all()])
        made = [f"credential {form.made_credential.name} added" if form.made_credential else "", f"host list {form.made_list.name} added" if form.made_list else ""]
        text = f"{saved.name} saved: {hosts} host{'s' if hosts != 1 else ''}." + "".join(f" {x[0].upper()}{x[1:]}." for x in made if x)
        if request.POST.get("then") == "launch":
            try:
                pull = engine.start(saved, request.user.get_username())
            except engine.CollectError as exc:
                messages.success(request, text)
                messages.error(request, str(exc))
                return redirect("collect_scope", pk=saved.pk)
            audit(request, "scan.launched", f"{system.acronym}: {saved.name}", hosts=pull.total)
            if health is not None:
                from validation import services as health_scans

                health_scans.record(request, system, target=health["target"], subnet=health["subnet_obj"], label=health["label"], pull=pull,
                                    wanted=[line.strip() for line in saved.hosts.splitlines() if line.strip()] if saved.targets == Scope.Targets.HOSTS else [])
            return redirect("collect_pull", pk=pull.pk)
        messages.success(request, text)
        if not saved.credentials.exists():
            messages.warning(request, f"{saved.name} has no credential yet: add one before it is launched.")
        return redirect("collect")
    return render(request, "collect/scope_form.html", {
        "system": system, "form": form, "scan": scope, "assets": system.assets.count(), "deployment": deployment, "health": health,
        "credential_rows": [{"box": box, "account": account} for box, account in zip(form["credentials"], form.fields["credentials"].queryset)],
        "new_open": bool(form["new_username"].value() or form["new_password"].errors or form["new_username"].errors) or not Account.objects.exists(),
        "defaults": options.current(),
    })


@require_POST
@require_system
@require_role("analyst")
def scope_delete(request, pk: int):
    scope = get_object_or_404(Scope, pk=pk, system=request.scope.system)
    audit(request, "scan.deleted", f"{request.scope.system.acronym}: {scope.name}")
    scope.delete()
    messages.success(request, f"{scope.name} was removed. What it collected stays on file.")
    return redirect("collect")


@require_POST
@require_system
@require_role("analyst")
def run(request, pk: int):
    scope = get_object_or_404(Scope, pk=pk, system=request.scope.system)
    try:
        pull = engine.start(scope, request.user.get_username())
    except engine.CollectError as exc:
        messages.error(request, str(exc))
        return redirect("collect")
    audit(request, "scan.launched", f"{scope.system.acronym}: {scope.name}", hosts=pull.total)
    return redirect("collect_pull", pk=pull.pk)


@require_POST
@require_system
@require_role("analyst")
def stop(request, pk: int):
    pull = get_object_or_404(Pull, pk=pk, system=request.scope.system)
    if not pull.finished:
        Pull.objects.filter(pk=pull.pk).update(stop_requested=True)
        audit(request, "scan.stopped", f"{pull.system.acronym}: {pull.scope_name}")
        messages.info(request, "The scan stops after the host it is on.")
    return redirect("collect_pull", pk=pull.pk)


def _health_asked(request, system) -> dict | None:
    """(5.7) What a System health button asks a scan of, worked out as the health scan itself works it out
    (validation/services.aim): {target, label, subnet, subnet_obj, whole, initial}. None when nothing was asked, or
    when there is nothing to scan there (the form then opens empty, and says why)."""
    from validation import services as health_scans
    from validation.models import Run, Subnet

    data = request.POST if request.method == "POST" else request.GET
    target = data.get("health") or ""
    if target not in (Run.Target.ATO, Run.Target.SUBNET, Run.Target.HOSTS):
        return None
    subnet = Subnet.objects.filter(pk=data.get("subnet") or 0, system=system).first() if target == Run.Target.SUBNET else None
    whole = data.get("whole") == "1"
    names = [name for name in data.getlist("host") if name.strip()][:500]
    try:
        target, wanted, label, name = health_scans.aim(system, target=target, subnet=subnet, names=names, whole=whole)
    except health_scans.ValidationError as exc:
        if request.method != "POST":
            messages.warning(request, str(exc))
        return None
    initial = {"name": name[:120], "targets": Scope.Targets.HOSTS, "hosts": "\n".join(wanted),
               "credentials": [account.pk for account in health_scans.last_credentials(system)], "software": True, "hardware": True, "security": True}
    return {"target": target, "label": label, "subnet": subnet.pk if subnet else "", "subnet_obj": subnet, "whole": whole, "names": names if target == Run.Target.HOSTS else [],
            "initial": initial}


def _deployment_asked(request, system):
    """The deployment a new scan was asked for from (?deployment=), where it is one of this ATO's."""
    from deployment.models import Deployment

    pk = request.GET.get("deployment") or ""
    return Deployment.objects.filter(pk=int(pk), system=system).first() if pk.isdigit() else None


def deployment_targets(deployment) -> list[str]:
    """Where the systems of a deployment are reached: each by its address, or by its name where it has none."""
    out = []
    for member in deployment.members.select_related("asset"):
        asset = member.asset
        address = (asset.ip_address or "").split(",")[0].split(";")[0].strip()
        where = address or (asset.fqdn or asset.hostname or "").strip()
        if where and where not in out:
            out.append(where)
    return out


def _free_name(system, wanted: str) -> str:
    """A name for a new scan that no scan of the ATO has yet."""
    wanted = wanted[:112]
    taken = set(Scope.objects.filter(system=system, name__startswith=wanted).values_list("name", flat=True))
    return next(name for name in [wanted] + [f"{wanted} ({n})" for n in range(2, 99)] if name not in taken)


def deployments_of(system, asset_ids) -> list[dict]:
    """The deployments that are bringing in some of these systems, each with how many of them: a scan that read such a
    system is what its checklist reads from."""
    from deployment.models import Member

    found: dict[int, dict] = {}
    for member in Member.objects.filter(deployment__system=system, deployment__cancelled_at=None, approved_at=None,
                                        asset_id__in=[pk for pk in asset_ids if pk]).select_related("deployment"):
        entry = found.setdefault(member.deployment_id, {"deployment": member.deployment, "systems": 0})
        entry["systems"] += 1
    return sorted(found.values(), key=lambda entry: entry["deployment"].name.lower())


@require_system
@require_role("analyst")
def pull_detail(request, pk: int):
    pull = get_object_or_404(Pull, pk=pk, system=request.scope.system)
    hosts = list(pull.hosts.select_related("facts"))
    order = {"refused": 0, "skipped": 1, "no_account": 2, "error": 3, "partial": 4, "closed": 5, "unreachable": 6, "device": 7, "collected": 8}
    hosts.sort(key=lambda h: (order.get(h.status, 9), h.name or h.address))
    counts = {}
    for host in hosts:
        counts[host.get_status_display()] = counts.get(host.get_status_display(), 0) + 1
        host.key_changed = host.kind == "linux" and "SSH key has changed" in host.detail
    return render(request, "collect/pull.html", {"system": pull.system, "pull": pull, "hosts": hosts, "counts": counts, "state": _pull_state(pull),
                                                 "deployments": deployments_of(pull.system, [host.facts.asset_id for host in hosts if host.facts_id and host.facts]),
                                                 "log": pull.log.splitlines()[-400:], "silent": sum(1 for host in hosts if host.status == PullHost.Status.UNREACHABLE),
                                                 "can_discover": can(request.user, "validate")})


# What an answer of a scan is evidence for in the inspection checklist: the evaluator that reads it (readiness/mapping.py).
FEEDS = {"disk": ("dar",), "antivirus": ("av_signatures", "endpoint_security"), "firmware": ("bios",), "time": ("time_sync",), "logging": ("splunk_forwarders",),
         "agent": ("epo_managed", "endpoint_security"), "updates": ("patching",)}
SERVICE_WORDS = {"masvc": "Trellix Agent", "macmnsvc": "Trellix Agent (common services)", "mfemms": "Trellix management service", "mfefire": "Trellix firewall",
                 "mfevtp": "Trellix validation trust protection", "SplunkForwarder": "Splunk Universal Forwarder", "W32Time": "Windows Time", "WinDefend": "Microsoft Defender",
                 "Tenable Nessus Agent": "Nessus Agent", "RemoteRegistry": "Remote Registry", "sshd": "OpenSSH Server", "WinRM": "Windows Remote Management",
                 "MpsSvc": "Windows Firewall", "BDESVC": "BitLocker Drive Encryption Service", "TermService": "Remote Desktop Services", "wuauserv": "Windows Update",
                 "EventLog": "Windows Event Log"}


def _checklist_items(checks: tuple[str, ...]) -> list:
    """The items of the inspection checklist an answer is evidence for."""
    from readiness import mapping
    from readiness.models import Item

    wanted = [key for key, value in mapping.ITEMS.items() if set(value.checks) & set(checks)]
    if not wanted:
        return []
    found = {(item.kind, item.number): item for item in Item.objects.filter(retired=False, kind__in={kind for kind, _n in wanted})}
    return [found[key] for key in wanted if key in found]


def _raw_reading(record: HostFacts) -> list[dict]:
    """What the host answered, as it answered: every fact a page above is worked out from, for whoever wants to check."""
    import json

    raw = record.security or {}
    out = []
    if record.platform == "linux":
        for name, lines in sorted((raw.get("facts") or {}).items()):
            out.append({"name": name, "lines": [str(line) for line in lines][:80]})
        for name, lines in sorted((raw.get("root") or {}).items()):
            if lines:
                out.append({"name": f"as root: {name or 'sudo'}", "lines": [str(line) for line in lines][:80]})
    else:
        values = raw.get("values") or {}
        if values:
            out.append({"name": "registry values", "lines": [f"{key} = {values[key]}" for key in sorted(values)]})
        for name in sorted(raw):
            if name in ("values", "present", "times", "smbios_security", "via", "elevated") or raw[name] in (None, "", [], {}):
                continue
            text = json.dumps(raw[name], indent=1, sort_keys=True, default=str)
            out.append({"name": name.replace("_", " "), "lines": text.splitlines()[:120]})
    return out



# What a maker's firmware prints for an asset tag where nobody entered one.
NO_ASSET_TAG = ("", "no asset tag", "none", "default string", "to be filled by o.e.m.", "not specified", "asset tag", "unknown", "n/a", "0", "no asset information")


@require_system
def host_detail(request, pk: int):
    """Everything a scan read of one host, on one page: the machine, where it sits on the network, its volumes and
    whether they are encrypted, how it is protected, its software, and every scan that went to it."""
    from datetime import datetime, timezone as utc

    from django.db.models import Q

    system = request.scope.system
    record = get_object_or_404(HostFacts.objects.select_related("asset", "account"), pk=pk, system=system)
    answers = security.answers(record)
    from readiness import ties

    for answer in answers:
        answer.items = _checklist_items(FEEDS.get(answer.key, ()))
        answer.controls = ties.control_ids(answer.control)          # each a link to the control's page, where the same fact is added up over the ATO
    kept = HostSoftware.objects.filter(system=system, key=record.key).first()
    q = (request.GET.get("q") or "").strip()
    rows = []
    for row in (kept.rows if kept is not None else []):
        cells = (list(row) + [""] * 10)[:10]
        if q and q.lower() not in f"{cells[0]} {cells[3]} {cells[1]}".lower():
            continue
        installed = None
        if str(cells[6]).isdigit() and int(cells[6]) > 0:
            try:
                installed = datetime.fromtimestamp(int(cells[6]), utc.utc).date()
            except (ValueError, OverflowError, OSError):
                installed = None
        rows.append({"name": cells[0], "version": cells[1], "arch": cells[2], "vendor": cells[3], "summary": cells[4], "installed": installed,
                     "unsigned": record.platform == "linux" and cells[9] == "(none)"})
    rows.sort(key=lambda r: str(r["name"]).lower())
    if request.GET.get("format") == "csv":
        audit(request, "export.host_software", record.shown_name, rows=len(rows))
        return csv_response(f"{system.acronym}_{record.shown_name}_software_{stamp()}.csv", ["Name", "Version", "Architecture", "Vendor", "Description", "Installed"],
                            [[r["name"], r["version"], r["arch"], r["vendor"], r["summary"], r["installed"] or ""] for r in rows])
    names = {value.lower() for value in (record.address, record.key, record.name, record.fqdn) if value}
    history = list(PullHost.objects.filter(pull__system=system).filter(Q(facts=record) | Q(address__in=names) | Q(name__in=names) | Q(moved_to__in=names))
                   .select_related("pull").order_by("-id")[:25])
    standing = None
    if record.asset_id:
        from readiness import hosts as readiness_hosts

        standing = next((view for view in readiness_hosts.views(system) if view.asset.pk == record.asset_id), None)
    raw = record.security or {}
    services = [{"name": name, "label": SERVICE_WORDS.get(name, ""), **value} for name, value in sorted((raw.get("services") or {}).items()) if isinstance(value, dict)]
    if record.platform == "linux":
        for line in (raw.get("facts") or {}).get("svc", []):
            parts = str(line).split()
            if parts:
                services.append({"name": parts[0], "label": "", "status": parts[1] if len(parts) > 1 else "", "start": parts[2] if len(parts) > 2 else ""})
    details = dict(record.details or {})
    if details.get("uptime"):
        details["up_days"] = round(int(details["uptime"]) / 86400, 1)
    if details.get("booted"):
        details["booted_text"] = str(details["booted"])[:16].replace("T", " ")
    if str(details.get("asset_tag") or "").strip().lower() in NO_ASSET_TAG:
        details["asset_tag"] = ""                         # what a maker's firmware prints where nobody entered one

    def size(value) -> str:
        """A size as a host gave it: a number of bytes (Windows), or already in words (lsblk's "60.6G")."""
        from django.template.defaultfilters import filesizeformat

        if isinstance(value, (int, float)) or str(value).isdigit():
            return filesizeformat(int(value)) if int(value) else ""
        return str(value or "")

    volumes = [{**volume, "size_text": size(volume.get("size")), "free_text": size(volume.get("free")) if volume.get("free") else ""}
               for volume in (record.storage or {}).get("volumes") or [] if isinstance(volume, dict)]
    disks = [{"name": str(disk.get("name") or ""), "model": str(disk.get("model") or ""), "serial": str(disk.get("serial") or ""), "bus": str(disk.get("bus") or ""),
              "size_text": size(disk.get("size"))} for disk in (record.storage or {}).get("disks") or [] if isinstance(disk, dict)]
    return render(request, "collect/host.html", {
        "system": system, "record": record, "asset": record.asset, "answers": answers, "software": rows[:1500], "software_total": len(kept.rows) if kept is not None else 0,
        "software_shown": len(rows), "software_at": kept.collected_at if kept is not None else None, "package_kind": kept.package_kind if kept is not None else "", "q": q,
        "history": history, "standing": standing, "virtual": security.is_virtual(record.manufacturer, record.model), "network": record.network or [],
        "volumes": volumes, "disks": disks, "details": details, "services": services,
        "administrators": raw.get("administrators") or [], "raw": _raw_reading(record), "elevated": raw.get("elevated"), "via_powershell": raw.get("via") == "powershell",
        # (5.7) what `yum history` / `dnf history` list (Windows: Get-HotFix), read without running either (collect/pkghistory.py)
        "packages": pkghistory.for_page(record) if raw else None,
        "bitlocker_policy": sorted((raw.get("fve") or {}).items()),
    })


@require_POST
@require_system
@require_role("analyst")
def forget_key(request, pk: int):
    """Trust the SSH key a host shows now: what was remembered of its old one is dropped (a host that was rebuilt)."""
    if getattr(request.user, "role", "") not in ("issm", "admin"):
        # a changed key can also be somebody in between, who would be sent the scan account's password
        raise PermissionDenied("An ISSM or an administrator trusts a host's new SSH key.")
    host = get_object_or_404(PullHost, pk=pk, pull__system=request.scope.system)
    port = host.pull.scope.ssh_port if host.pull.scope else targets.SSH_PORT
    dropped = linux.forget_host_key(engine.work_dir(), host.address, port)
    audit(request, "scan.host_key_forgotten", host.address, dropped=dropped)
    messages.success(request, f"{host.address}: its new SSH key is taken as its key at the next scan.")
    return redirect("collect_pull", pk=host.pull_id)


@require_system
@require_role("analyst")
def status(request):
    pull = Pull.objects.filter(system=request.scope.system, pk=request.GET.get("pull") or 0).first()
    if pull is None:
        raise Http404
    return JsonResponse({"pull": _pull_state(pull)})


# --------------------------------------------------------------------------- #
# Host lists
# --------------------------------------------------------------------------- #
@require_system
@require_role("analyst")
def host_lists(request):
    system = request.scope.system
    rows = [{"list": kept, "scans": kept.scopes.count()} for kept in HostList.objects.filter(system=system)]
    return render(request, "collect/host_lists.html", {"system": system, "rows": rows})


@require_system
@require_role("analyst")
def host_list_edit(request, pk: int | None = None):
    system = request.scope.system
    kept = get_object_or_404(HostList, pk=pk, system=system) if pk else None
    form = HostListForm(request.POST or None, request.FILES or None, instance=kept, system=system)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        if kept is None:
            saved.created_by = request.user.get_username()
        saved.save()
        audit(request, "scan.host_list_saved", f"{system.acronym}: {saved.name}", hosts=saved.count, file=saved.filename)
        messages.success(request, f"{saved.name} saved: {saved.count} host{'s' if saved.count != 1 else ''}.")
        return redirect("collect_lists")
    return render(request, "collect/host_list_form.html", {"system": system, "form": form, "list": kept})


@require_POST
@require_system
@require_role("analyst")
def host_list_delete(request, pk: int):
    kept = get_object_or_404(HostList, pk=pk, system=request.scope.system)
    audit(request, "scan.host_list_deleted", f"{request.scope.system.acronym}: {kept.name}")
    kept.delete()
    messages.success(request, f"{kept.name} was removed.")
    return redirect("collect_lists")


# --------------------------------------------------------------------------- #
# Hardware
# --------------------------------------------------------------------------- #
HARDWARE_COLUMNS = [("Name", "name"), ("Full name", "fqdn"), ("Address", "address"), ("Platform", "platform"), ("Manufacturer", "manufacturer"), ("Model", "model"),
                    ("Model version", "model_version"), ("Serial number", "serial"), ("Hardware ID", "hardware_id"), ("Chassis", "chassis"), ("Firmware", "firmware_label"),
                    ("Secure Boot", "secure_label"), ("Firmware vendor", "bios_vendor"), ("Firmware version", "bios_version"), ("Firmware date", "bios_date"),
                    ("Operating system", "os_name"), ("OS version", "os_version"), ("OS build", "os_build"), ("Architecture", "arch"),
                    ("Software titles", "software_count"), ("Collected", "collected")]


SECURITY_COLUMNS = list(security.MATRIX) + [key for key in ("tpm", "selinux", "fips", "audit", "updates") if key not in security.MATRIX]


def _hardware_rows(system, request=None):
    rows = HostFacts.objects.filter(system=system).select_related("asset")
    q = (request.GET.get("q") or "").strip() if request else ""
    secure = (request.GET.get("secure") or "") if request else ""
    platform = (request.GET.get("platform") or "") if request else ""
    if q:
        from django.db.models import Q

        rows = rows.filter(Q(name__icontains=q) | Q(fqdn__icontains=q) | Q(address__icontains=q) | Q(manufacturer__icontains=q) | Q(model__icontains=q) |
                           Q(serial__icontains=q) | Q(hardware_id__icontains=q) | Q(os_name__icontains=q))
    if secure in HostFacts.SecureBoot.values:
        rows = rows.filter(secure_boot=secure)
    if platform in ("linux", "windows"):
        rows = rows.filter(platform=platform)
    return rows, q, secure, platform


def protection(system, rows) -> dict:
    """How the machines are protected, for the table under them: one line per machine whose security settings a scan
    read, with what Splunk receives from it where a connection says so."""
    from conmon import compare

    from epo.firewall import Readers

    arriving = compare.log_answers(system)
    readers = Readers()
    lines = []
    for row in rows:
        found = security.answers(row, readers)
        if not found:
            continue
        lines.append({"row": row, "cells": security.matrix(row, found), "splunk": arriving["by_asset"].get(row.asset_id) if row.asset_id else None})
    return {"lines": lines, "labels": [security.LABEL[key] for key in security.MATRIX], "splunk": arriving["has_readings"],
            "unread": sum(1 for row in rows if not row.security), "firewall": readers.of(system.pk)}


@require_system
def hardware(request):
    system = request.scope.system
    rows, q, secure, platform = _hardware_rows(system, request)
    everything = HostFacts.objects.filter(system=system)
    by_secure = {key: everything.filter(secure_boot=key).count() for key in HostFacts.SecureBoot.values}
    models_ = {}
    for maker, model in everything.exclude(model="").values_list("manufacturer", "model"):
        models_[(maker, model)] = models_.get((maker, model), 0) + 1
    if request.GET.get("format") == "csv":
        audit(request, "export.hardware", system.acronym, rows=rows.count())
        out = []
        for row in rows:
            extra = {"firmware_label": {"uefi": "UEFI", "bios": "Legacy BIOS"}.get(row.firmware, ""), "secure_label": row.get_secure_boot_display(),
                     "collected": timezone.localtime(row.collected_at).strftime("%Y-%m-%d %H:%M")}
            out.append([extra[field] if field in extra else ("" if getattr(row, field) is None else getattr(row, field)) for _label, field in HARDWARE_COLUMNS])
        return csv_response(f"{system.acronym}_hardware_{stamp()}.csv", [label for label, _f in HARDWARE_COLUMNS], out)
    shown_rows = list(rows[:2000])
    return render(request, "collect/hardware.html", {
        "system": system, "rows": shown_rows, "security_read": everything.exclude(security={}).count(),
        "total": everything.count(), "shown": rows.count(), "q": q, "secure": secure, "platform": platform,
        "by_secure": by_secure, "secure_choices": HostFacts.SecureBoot.choices,
        "models": sorted(({"maker": maker, "model": model, "count": count} for (maker, model), count in models_.items()), key=lambda m: (-m["count"], m["model"]))[:12],
        "platforms": {key: everything.filter(platform=key).count() for key in ("windows", "linux")},
        "assets_without": system.assets.exclude(pk__in=everything.exclude(asset=None).values("asset_id")).count(),
    })


# (5.7) The security settings a scan read: a view of its own beside the hardware (Systems → Inventory).
SECURITY_SHOWS = [("", "All"), ("no", "Failing"), ("unread", "Not read")]        # (5.7) chips named in a word or two; what each holds: SECURITY_SHOWS_ABOUT
SECURITY_SHOWS_ABOUT = "Failing: a machine with an answer that is not as it should be (red). Not read: one with an answer that could not be read."


@require_system
def security_settings(request):
    from epo.firewall import Readers

    system = request.scope.system
    everything = HostFacts.objects.filter(system=system)
    rows, q, _secure, platform = _hardware_rows(system, request)
    show = request.GET.get("show") or ""
    if show not in dict(SECURITY_SHOWS):
        show = ""
    if request.GET.get("format") == "csv":
        audit(request, "export.security_settings", system.acronym, rows=rows.count())
        out, readers = [], Readers()
        for row in rows:
            by_key = {answer.key: answer for answer in security.answers(row, readers)}
            if not by_key:
                continue
            out.append([row.shown_name, row.fqdn, row.address, row.platform, timezone.localtime(row.security_at).strftime("%Y-%m-%d %H:%M") if row.security_at else ""]
                       + [by_key[key].value if key in by_key else "" for key in SECURITY_COLUMNS])
        return csv_response(f"{system.acronym}_security_settings_{stamp()}.csv",
                            ["Name", "Full name", "Address", "Platform", "Read"] + [security.LABEL[key] for key in SECURITY_COLUMNS], out)
    table = protection(system, list(rows[:2000]))
    lines = table["lines"]
    counts = {"no": sum(1 for line in lines if any(a and a.state == security.BAD for a in line["cells"])),
              "unread": sum(1 for line in lines if any(a and a.state == security.UNKNOWN for a in line["cells"]))}
    if show == "no":
        lines = [line for line in lines if any(a and a.state == security.BAD for a in line["cells"])]
    elif show == "unread":
        lines = [line for line in lines if any(a and a.state == security.UNKNOWN for a in line["cells"])]
    # each column: on how many of the machines it applies to is it as it should be
    columns = []
    for index, key in enumerate(security.MATRIX):
        cells = [line["cells"][index] for line in table["lines"] if line["cells"][index] is not None]
        asked = [a for a in cells if a.state != security.NA]
        columns.append({"key": key, "label": security.LABEL[key], "good": sum(1 for a in asked if a.state == security.GOOD), "asked": len(asked),
                        "bad": sum(1 for a in asked if a.state == security.BAD), "look": sum(1 for a in asked if a.state == security.WARN),
                        "read": sum(1 for a in asked if a.state != security.UNKNOWN)})
    return render(request, "collect/security_settings.html", {
        "system": system, "protection": {**table, "lines": lines}, "columns": columns, "total": everything.count(), "read": len(table["lines"]),
        "shown": len(lines), "q": q, "platform": platform, "show": show, "shows": [(key, label, counts.get(key)) for key, label in SECURITY_SHOWS], "shows_about": SECURITY_SHOWS_ABOUT,
        "assets_without": system.assets.exclude(pk__in=everything.exclude(asset=None).values("asset_id")).count(),
    })


# --------------------------------------------------------------------------- #
# Credentials (5.7: a page of Scans, kept by whoever runs the scans: the ISSO and above. A credential serves the scans
# of every program; a password is never shown back, and every change is in the audit log.)
# --------------------------------------------------------------------------- #
@require_role("analyst")
def accounts(request):
    rows = [{"account": account, "scans": account.scopes.count(), "programs": account.scopes.values("system").distinct().count()} for account in Account.objects.all()]
    return render(request, "collect/accounts.html", {"rows": rows, "options": options.current()})


@require_role("analyst")
def account_edit(request, pk: int | None = None):
    account = get_object_or_404(Account, pk=pk) if pk else None
    form = AccountForm(request.POST or None, instance=account)
    back = safe_next(request, "")
    if request.method == "POST" and form.is_valid():
        saved = form.save()
        audit(request, "credential.saved", saved.name, login=saved.username, kind=saved.kind, password_changed=bool(form.cleaned_data.get("password")),
              as_root=saved.elevation, su_to=saved.elevation_user, su_password_changed=bool(form.cleaned_data.get("elevation_password")))
        messages.success(request, f"{saved.name} saved.")
        if request.POST.get("then") == "test":
            return redirect(f"{_url('collect_try')}?credential={saved.pk}")
        return redirect(back or "collect_accounts")
    return render(request, "collect/account_form.html", {"form": form, "account": account, "next": back})


def _url(name: str) -> str:
    from django.urls import reverse

    return reverse(name)


@require_POST
@require_role("analyst")
def account_delete(request, pk: int):
    account = get_object_or_404(Account, pk=pk)
    audit(request, "credential.deleted", account.name, login=account.username)
    account.delete()
    messages.success(request, f"{account.name} was removed, with its stored password.")
    return redirect("collect_accounts")


@require_POST
@require_role("analyst")
def account_clear(request, pk: int):
    """Somebody has looked at a credential that was stopped: logins with it may be made again."""
    account = get_object_or_404(Account, pk=pk)
    Account.objects.filter(pk=pk).update(failures=0, stopped="")
    audit(request, "credential.cleared", account.name, failures=account.failures, stopped=account.stopped)
    messages.success(request, f"{account.name} is used again. Test it on one host before the next scan.")
    return redirect("collect_accounts")


@require_role("analyst")
def try_host(request):
    """Test a credential: one login to one host, every step shown; nothing is kept."""
    steps, address = [], ""
    chosen = Account.objects.filter(pk=request.GET.get("credential") or 0).first()
    if request.method == "POST":
        address = (request.POST.get("host") or "").strip()
        chosen = Account.objects.filter(pk=request.POST.get("account") or 0).first()
        found, problems = targets.parse(address)
        if chosen is None:
            messages.error(request, "Choose the credential to log in with.")
        elif problems or len(found) != 1:
            messages.error(request, "Give one host: an address or a name.")
        else:
            try:
                steps = engine.try_host(found[0].address, chosen)
            except engine.CollectError as exc:
                messages.error(request, str(exc))
            audit(request, "credential.tested", found[0].address, credential=chosen.name)
    return render(request, "collect/try.html", {"steps": steps, "host": address, "chosen": chosen, "accounts": Account.objects.all()})


# --------------------------------------------------------------------------- #
# How every scan behaves (Settings > Scanning)
# --------------------------------------------------------------------------- #
@require_POST
@require_role("admin")
def scan_settings(request):
    from django.urls import reverse

    wanted, problems = options.from_post(request.POST)
    target = reverse("settings_page") + "#scanning"
    if problems:
        for text in problems:
            messages.error(request, text)
        return redirect(target)
    before = options.current()
    options.save(wanted)
    if not wanted.lockout or wanted.stop_after > before.stop_after:
        # the limit is gone or higher: what was stopped at the old one may be used again
        Account.objects.exclude(stopped="").filter(stopped__startswith="Refused").update(stopped="", failures=0)
    audit(request, "settings.scanning_saved", "scanning", accept_banner=wanted.accept_banner, timeout=wanted.timeout, lockout=wanted.lockout,
          stop_after=wanted.stop_after, reset_host=wanted.reset_host, reset_hosts=wanted.reset_hosts)
    messages.success(request, "Scanning settings saved. They apply from the next scan.")
    return redirect(target)


# --------------------------------------------------------------------------- #
# Package repositories, and where an ATO's packages came from
# --------------------------------------------------------------------------- #
@require_role("admin")
def repositories(request):
    repos.recover()
    if request.method == "POST":
        kept, refused = repos.set_trusted_keys(request.POST.get("keys", ""))
        audit(request, "collect.trusted_keys_saved", "signing keys", keys=kept)
        if refused:
            messages.warning(request, "Not a key id (8 to 40 hexadecimal characters), left out: " + ", ".join(refused[:8]))
        messages.success(request, f"{len(kept)} signing key{'' if len(kept) == 1 else 's'} trusted besides those seen on the repositories' packages. "
                                  "Every ATO's packages are being judged again.")
        repos.start([])                 # reads nothing; works the answers out again
        return redirect("collect_repos")
    rows = list(Repository.objects.all())
    return render(request, "collect/repos.html", {
        "rows": rows, "syncing": any(r.status == Repository.Status.SYNCING for r in rows), "trusted": repos.trusted_keys(),
        "checks": SourceCheck.objects.select_related("system").order_by("system__acronym"),
        "linux_hosts": HostSoftware.objects.filter(platform="linux").count(),
    })


@require_role("admin")
def repo_edit(request, pk: int | None = None):
    repo = get_object_or_404(Repository, pk=pk) if pk else None
    before = repo.source if repo else ""
    form = RepositoryForm(request.POST or None, instance=repo)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        if not pk:
            saved.created_by = request.user.get_username()
        moved = bool(pk) and before.strip() != saved.source.strip()
        if moved:                       # another place: the list held for the old one says nothing about it
            repos.forget(before)
            saved.packages, saved.synced_at, saved.status, saved.message = 0, None, "", ""
        saved.save()
        audit(request, "collect.repository_saved", saved.name, source=saved.source, enabled=saved.enabled)
        if saved.enabled and (not pk or moved or saved.synced_at is None):
            repos.start([saved])
            messages.success(request, f"{saved.name} saved. It is being read now.")
        else:
            repos.start([])             # switched on or off, or renamed: the answers are worked out again
            messages.success(request, f"{saved.name} saved.")
        return redirect("collect_repos")
    return render(request, "collect/repo_form.html", {"form": form, "repo": repo})


@require_POST
@require_role("admin")
def repo_delete(request, pk: int):
    repo = get_object_or_404(Repository, pk=pk)
    audit(request, "collect.repository_deleted", repo.name, source=repo.source)
    repos.forget(repo.source)
    repo.delete()
    repos.start([])
    messages.success(request, f"{repo.name} was removed, with the package list held for it.")
    return redirect("collect_repos")


@require_POST
@require_role("analyst")
def repo_sync(request, pk: int | None = None):
    """Read one repository again, or every one that is switched on."""
    chosen = [get_object_or_404(Repository, pk=pk)] if pk else list(Repository.objects.filter(enabled=True))
    back = safe_next(request, "")
    if not chosen:
        messages.error(request, "There is no repository to read: add one under Scans, Package repositories.")
    elif repos.busy():
        messages.info(request, "The repositories are being read already.")
    else:
        repos.start(chosen)
        audit(request, "collect.repositories_read", ", ".join(r.name for r in chosen)[:200], count=len(chosen))
        messages.success(request, (f"{chosen[0].name} is being read." if len(chosen) == 1 else f"{len(chosen)} repositories are being read.")
                         + " The packages of every ATO are judged again when it ends.")
    return redirect(back or ("collect_repos" if request.user.role == "admin" else "collect_sources"))


def _source_rows(kept: SourceCheck | None, request) -> tuple[list[dict], str, str]:
    result = request.GET.get("result", "")
    result = result if result in (repos.OUTSIDE, repos.REVIEW) else ""
    q = (request.GET.get("q") or "").strip().lower()
    rows = list(kept.findings) if kept else []
    if result:
        rows = [row for row in rows if row["result"] == result]
    if q:
        rows = [row for row in rows if q in row["name"].lower() or q in (row.get("vendor") or "").lower() or q in (row.get("key") or "").lower()
                or q in (row.get("owner") or "").lower() or any(q in host.lower() for host in row.get("hosts", []))]
    return rows, result, q


@require_system
def sources(request):
    """Where the packages on the ATO's Linux hosts came from, as last worked out."""
    from core.util import paginate

    system = request.scope.system
    repos.recover()
    kept = SourceCheck.objects.filter(system=system).first()
    rows, result, q = _source_rows(kept, request)
    if request.GET.get("format") == "csv":
        audit(request, "export.package_sources", system.acronym, rows=len(rows))
        return csv_response(f"package-sources-{system.acronym}-{stamp()}.csv",
                            ["Result", "Package", "Version", "Arch", "Vendor", "Signing key", "Key owner", "Why", "The repositories offer", "Hosts", "Host names",
                             "First installed", "Built", "Build host"],
                            ([repos.LABELS[row["result"]], row["name"], row["version"], row["arch"], row.get("vendor", ""),
                              "unsigned" if row.get("unsigned") else row.get("key", ""), row.get("owner", ""), row["why"], "; ".join(row.get("offered", [])),
                              len(row.get("hosts", [])), "; ".join(row.get("hosts", [])), row.get("first", ""), row.get("built", ""), row.get("buildhost", "")] for row in rows))
    enabled = list(Repository.objects.filter(enabled=True))
    linux_hosts = HostSoftware.objects.filter(system=system, platform="linux").count()
    page = paginate(request, rows, 50)
    for row in page:                    # the days as days, for the page to write them as it writes every other
        for key in ("first", "built"):
            try:
                row[f"{key}_day"] = date.fromisoformat(row[key]) if row.get(key) else None
            except ValueError:
                row[f"{key}_day"] = None
    return render(request, "collect/sources.html", {
        "system": system, "check": kept, "page": page, "result": result, "q": q, "labels": repos.LABELS,
        "repositories": enabled, "syncing": any(r.status == Repository.Status.SYNCING for r in enabled), "linux_hosts": linux_hosts,
        "never_read": [r for r in enabled if r.synced_at is None and r.status != Repository.Status.SYNCING],
        "unread": [r for r in enabled if r.status == Repository.Status.FAILED],
        "share": round(kept.matched * 100 / kept.packages) if kept and kept.packages else None,
    })
