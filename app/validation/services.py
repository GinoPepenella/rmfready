"""System health (the page that was called System validation until 5.6), worked out: the ATOs as a tree, the systems of
one by subnet, what is open on each, and the health scans.

Nothing here is kept that is kept elsewhere. The systems and what protects them come from `readiness.hosts` (which
joins the host scans, ePO, the checklists and the vulnerability scans), the checks from the readiness checklist's items
that are marked for it (`validate` in readiness/mapping.py), and a health scan is a host scan (`collect`) that this
page aims: at a subnet, at chosen systems, or at the whole ATO.
"""
from __future__ import annotations

import ipaddress

from django.db.models import Count, Q
from django.utils import timezone

from collect import engine
from collect.models import Account, Pull, Scope
from core.audit import audit
from core.models import System
from readiness import hosts

from .models import Run, Subnet

SCOPE_PREFIX = "Health: "              # how the scans this page starts are named where scans are listed
OLD_SCOPE_PREFIX = "Validation: "      # ... and how they were named until 5.6 (rename_scopes)
MAX_SUBNET_SCAN = 1024          # addresses a "whole subnet" scan may name


class ValidationError(Exception):
    """Something a person can act on."""


# --------------------------------------------------------------------------- #
# The network map: off until a person switches it on
# --------------------------------------------------------------------------- #
# The picture of the enclave (validation/topology.py) is the most expensive thing the application works out: every
# system of every ATO it draws, joined to every source, laid out, and sent to the browser as one document. Nothing asks
# for it unless the person looking has switched the map on, and switching it off drops what was worked out. The choice
# is kept with the person (accounts.User.preferences) and is off for everybody who never made one.
MAP_KEY = "network_map"


def map_enabled(user) -> bool:
    return bool((getattr(user, "preferences", None) or {}).get(MAP_KEY))


def set_map(user, on: bool) -> None:
    if not getattr(user, "is_authenticated", False):
        return
    from django.contrib.auth import get_user_model

    preferences = dict(getattr(user, "preferences", None) or {})
    if bool(preferences.get(MAP_KEY)) == bool(on):
        return
    if on:
        preferences[MAP_KEY] = True
    else:
        preferences.pop(MAP_KEY, None)
    user.preferences = preferences
    # one column of one row: nothing else of the account is written (request.user is a lazy stand-in for it)
    get_user_model().objects.filter(pk=user.pk).update(preferences=preferences)


# --------------------------------------------------------------------------- #
# The ATOs as a tree
# --------------------------------------------------------------------------- #
def ancestors(system: System) -> list[System]:
    """The ATOs a boundary sits inside, nearest first (never more than a handful; a loop ends the walk)."""
    out, seen, current = [], {system.pk}, system.parent_ato
    while current is not None and current.pk not in seen:
        out.append(current)
        seen.add(current.pk)
        current = current.parent_ato
    return out


def root_of(system: System) -> System:
    found = ancestors(system)
    return found[-1] if found else system


def tree(systems: list[System], selected: System | None = None) -> list[dict]:
    """Every active ATO under the domain it belongs to: [{system, depth, summary, selected, children}] in drawing order."""
    by_id = {system.pk: system for system in systems}
    children: dict[int | None, list[System]] = {}
    for system in systems:
        parent = system.parent_id if system.parent_id in by_id and system.parent_id != system.pk else None
        children.setdefault(parent, []).append(system)
    out: list[dict] = []

    def walk(system: System, depth: int, seen: set[int]) -> None:
        if system.pk in seen:
            return
        seen.add(system.pk)
        rows = hosts.views(system)
        below = sorted(children.get(system.pk, []), key=lambda s: s.acronym)
        out.append({"system": system, "depth": depth, "summary": hosts.summary(rows), "selected": selected is not None and system.pk == selected.pk,
                    "children": len(below), "subnets": system.subnets.count()})
        for child in below:
            walk(child, depth + 1, seen)

    seen: set[int] = set()
    for top in sorted(children.get(None, []), key=lambda s: (not children.get(s.pk), s.acronym)):
        walk(top, 0, seen)
    for system in systems:                                       # anything a loop kept out
        walk(system, 0, seen)
    return out


# --------------------------------------------------------------------------- #
# The systems of one ATO
# --------------------------------------------------------------------------- #
def groups(system: System, rows: list[hosts.HostView]) -> list[dict]:
    """The systems under the subnet each is on (the subnets in name order, then those on none)."""
    subnets = list(Subnet.objects.filter(system=system))
    by_subnet: dict[int | None, list[hosts.HostView]] = {}
    for view in rows:
        by_subnet.setdefault(view.subnet.pk if view.subnet is not None else None, []).append(view)
    out = []
    for subnet in subnets:
        found = by_subnet.get(subnet.pk, [])
        out.append({"subnet": subnet, "rows": found, "summary": hosts.summary(found)})
    loose = by_subnet.get(None, [])
    if loose or not subnets:
        out.append({"subnet": None, "rows": loose, "summary": hosts.summary(loose)})
    return out


def last_tries(system: System, rows: list[hosts.HostView]) -> dict[int, object]:
    """For the systems a scan tried and did not read: the newest such row of a scan (asset id -> collect.PullHost), where
    nothing has read the system since. Its status and its words say why: no answer at the address, a login refused, no
    credential for that kind of host. A network device is not logged in to, and is not listed for that."""
    from collect.models import PullHost

    by_key: dict[str, hosts.HostView] = {}
    for view in rows:
        for key in {(view.asset.ip_address or "").strip().lower(), view.name.lower(), (view.asset.fqdn or "").lower()} - {""}:
            by_key.setdefault(key, view)
    out: dict[int, object] = {}
    tried = (PullHost.objects.filter(pull__system=system).exclude(status__in=[PullHost.Status.COLLECTED, PullHost.Status.PARTIAL, PullHost.Status.DEVICE, PullHost.Status.SKIPPED])
             .select_related("pull").order_by("-pull__created_at", "-pk")[:5000])
    for row in tried:
        view = by_key.get((row.address or "").lower()) or by_key.get((row.name or "").lower())
        if view is None or view.asset.pk in out:
            continue
        read = view.facts.collected_at if view.facts is not None else None
        out[view.asset.pk] = row if read is None or row.pull.created_at > read else None
    return {asset: row for asset, row in out.items() if row is not None}


# What the page calls a standing in its address (?show=...), and the verdict it is (readiness/hosts.py). The verdicts'
# own names are accepted as well: they were the page's words until 5.6, and a kept link still carries them.
SHOW_VERDICT = {"healthy": "ready", "attention": "blocked", "unverified": "unverified", "ready": "ready", "blocked": "blocked"}
SHOW_NAME = {"ready": "healthy", "blocked": "attention"}


def filtered(rows: list[hosts.HostView], *, show: str = "", kind: str = "", subnet: str = "", q: str = "", cat1: bool = False) -> list[hosts.HostView]:
    out = rows
    if show in SHOW_VERDICT:
        out = [view for view in out if view.verdict == SHOW_VERDICT[show]]
    elif show == "stale":
        out = [view for view in out if view.stale]
    elif show == "unread":
        out = [view for view in out if view.facts is None and not view.is_network and not view.is_appliance and not view.stale]
    if kind == "network":
        out = [view for view in out if view.is_network]
    elif kind in ("server", "workstation"):
        out = [view for view in out if not view.is_network and view.asset.kind == kind]
    if subnet == "none":
        out = [view for view in out if view.subnet is None]
    elif subnet.isdigit():
        out = [view for view in out if view.subnet is not None and view.subnet.pk == int(subnet)]
    if cat1:
        out = [view for view in out if view.cat1 or view.critical]
    if q:
        needle = q.lower()
        out = [view for view in out if needle in view.name.lower() or needle in (view.asset.ip_address or "").lower() or needle in (view.asset.os_name or "").lower()]
    return out


def cat1_items(system: System, limit: int = 12) -> dict:
    """What is open at the top severity: the CAT I STIG rules and the critical vulnerabilities, each with how many hosts."""
    from stigs.models import Finding
    from vulns.models import VulnFinding

    rules = list(Finding.objects.filter(system=system, status=Finding.Status.OPEN, severity=1, counted=True, accepted=False)
                 .values("rule_id", "rule__vuln_num", "rule__rule_ver", "rule__title", "rule__benchmark__title")
                 .annotate(hosts=Count("asset", distinct=True)).order_by("-hosts", "rule__vuln_num"))
    plugins = list(VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, severity=4, accepted=False, counted=True)
                   .values("plugin__plugin_id", "plugin__name", "plugin__known_exploited")
                   .annotate(hosts=Count("asset", distinct=True)).order_by("-plugin__known_exploited", "-hosts"))
    return {"rules": rules[:limit], "rules_more": max(0, len(rules) - limit), "rule_count": len(rules),
            "plugins": plugins[:limit], "plugins_more": max(0, len(plugins) - limit), "plugin_count": len(plugins)}


# --------------------------------------------------------------------------- #
# Health scans
# --------------------------------------------------------------------------- #
def rename_scopes() -> int:
    """Give the scans this page started before 5.6 the name they are started under now ("Validation: X" becomes
    "Health: X"), so that the list of scans says what the page says. Run when the application starts after an update
    (the bootstrap command); it finds nothing the second time. Returns how many names were changed."""
    done = 0
    for scope in Scope.objects.filter(name__startswith=OLD_SCOPE_PREFIX):
        name = (SCOPE_PREFIX + scope.name[len(OLD_SCOPE_PREFIX):])[:120]
        if Scope.objects.filter(system_id=scope.system_id, name=name).exists():
            continue                      # one of that name is there already: the older one keeps its name
        scope.name = name
        scope.save(update_fields=["name"])
        done += 1
    for pull in Pull.objects.filter(scope_name__startswith=OLD_SCOPE_PREFIX).only("pk", "scope_name"):
        pull.scope_name = (SCOPE_PREFIX + pull.scope_name[len(OLD_SCOPE_PREFIX):])[:120]
        pull.save(update_fields=["scope_name"])
        done += 1
    return done


def credentials_for(system: System) -> list[Account]:
    """The credentials a health scan logs in with: those the ATO's own scans already use, else every usable one."""
    used = list(Account.objects.filter(scopes__system=system).distinct())
    found = used or list(Account.objects.all())
    return [account for account in found if account.ready and account.usable]


def addresses_of(subnet: Subnet, rows: list[hosts.HostView], whole: bool) -> list[str]:
    """What a scan of a subnet names: the systems on file there, or every address of it."""
    if whole:
        network = subnet.network
        if network is None:
            raise ValidationError(f"{subnet.cidr} is not a subnet.")
        if network.num_addresses > MAX_SUBNET_SCAN:
            raise ValidationError(f"{subnet} has {network.num_addresses:,} addresses: scan the systems on file in it, or split it into subnets of at most {MAX_SUBNET_SCAN:,}.")
        return [str(network)]
    return [view.asset.ip_address or view.asset.fqdn or view.asset.hostname for view in rows if view.subnet is not None and view.subnet.pk == subnet.pk and logged_in_to(view)]


def logged_in_to(view: hosts.HostView) -> bool:
    """Is this a machine a health scan logs in to? A computer that something has seen in the last three months.

    Not a network device and not an appliance (a hypervisor, a filer, a vCenter): a login there is only refused, and a
    refused login counts against the credential. Not a machine nothing has seen for months either: it is most likely
    gone, and what it leaves is a time-out. One that is selected by name is tried all the same."""
    return not view.is_network and not view.is_appliance and not view.stale


def aim(system: System, *, target: str, subnet: Subnet | None = None, names: list[str] | None = None, whole: bool = False) -> tuple[str, list[str], str, str]:
    """What a health scan names: (its target as Run says it, the addresses it logs in to, a label for people, the name of
    its scan). Raises ValidationError in words when there is nothing to scan there."""
    rows = hosts.views(system)
    if target == Run.Target.SUBNET:
        if subnet is None:
            raise ValidationError("Choose the subnet to scan.")
        wanted = addresses_of(subnet, rows, whole)
        label = f"{subnet.name} ({subnet.cidr})" + (", every address" if whole else "")
        name = f"{SCOPE_PREFIX}{subnet.name}"
    elif target == Run.Target.HOSTS:
        chosen = {name.strip().lower() for name in names or [] if name.strip()}
        found = [view for view in rows if view.name.lower() in chosen and not view.is_network and not view.is_appliance]
        wanted = [view.asset.ip_address or view.asset.fqdn or view.asset.hostname for view in found]
        label = ", ".join(view.name for view in found[:4]) + (f" and {len(found) - 4} more" if len(found) > 4 else "")
        name = f"{SCOPE_PREFIX}chosen systems"
    else:
        target = Run.Target.ATO
        wanted = [view.asset.ip_address or view.asset.fqdn or view.asset.hostname for view in rows if logged_in_to(view)]
        label = f"every computer of {system.acronym}"
        name = f"{SCOPE_PREFIX}{system.acronym}"
    wanted = [where for where in wanted if where]
    if not wanted:
        raise ValidationError("There is no system to scan there: a network device, a hypervisor or a filer is not logged in to, and no computer that anything has seen "
                              "lately is on file in it. Scan every address of the subnet to find what is on it.")
    return target, wanted, label, name


def last_credentials(system: System) -> list[Account]:
    """(5.7) The credentials a scan of this program is offered first: those of the last scan of it that logged in to
    something, else those its health scans use (credentials_for)."""
    for pull in Pull.objects.filter(system=system).exclude(scope=None).select_related("scope").order_by("-id")[:10]:
        used = [account for account in pull.scope.credentials.all() if account.ready and account.usable]
        if used:
            return used
    return credentials_for(system)


def record(request, system: System, *, target: str, subnet: Subnet | None, wanted: list[str], label: str, pull) -> Run:
    """Note a scan that was launched as a health scan, so that System health lists it with what it found."""
    run = Run.objects.create(system=system, target=target, subnet=subnet, hosts="\n".join(wanted), label=label[:160], pull=pull, started_by=request.user.get_username())
    audit(request, "validation.scan", f"{system.acronym}: {label}"[:255], hosts=pull.total)
    return run


def start_scan(request, system: System, *, target: str, subnet: Subnet | None = None, names: list[str] | None = None, whole: bool = False) -> Run:
    """Aim a host scan and launch it. Raises ValidationError in words when it cannot start. (5.7: System health's
    buttons open the scan form filled in with what is worked out here, `aim`; this launches without the form.)"""
    target, wanted, label, name = aim(system, target=target, subnet=subnet, names=names, whole=whole)
    accounts = credentials_for(system)
    if not accounts:
        raise ValidationError("No credential is on file for a scan to log in with. Add one under Scans, Credentials.")
    scope, _created = Scope.objects.get_or_create(system=system, name=name[:120], defaults={"targets": Scope.Targets.HOSTS})
    scope.targets, scope.hosts = Scope.Targets.HOSTS, "\n".join(wanted)
    scope.software = scope.hardware = scope.security = True
    scope.save()
    scope.credentials.set(accounts)
    try:
        pull = engine.start(scope, request.user.get_username())
    except engine.CollectError as exc:
        raise ValidationError(str(exc)) from exc
    return record(request, system, target=target, subnet=subnet, wanted=wanted, label=label, pull=pull)


def settle(system: System) -> None:
    """Note on every health scan that has finished what the page showed when it had: once, the first time it is seen."""
    for run in Run.objects.filter(system=system, result={}).select_related("pull")[:10]:
        if run.pull is None or not run.pull.finished:
            continue
        rows = hosts.views(system)
        wanted = {line.strip().lower() for line in run.hosts.splitlines() if line.strip()}
        if run.target != Run.Target.ATO and wanted:
            nets = []
            for line in wanted:
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    continue

            def named(view) -> bool:
                keys = {view.name.lower(), (view.asset.ip_address or "").lower(), (view.asset.fqdn or "").lower()}
                if keys & wanted:
                    return True
                try:
                    address = ipaddress.ip_address(view.asset.ip_address)
                except ValueError:
                    return False
                return any(address in net for net in nets if net.num_addresses > 1)

            rows = [view for view in rows if named(view)]
        summary = hosts.summary(rows)
        run.result = {"systems": summary["total"], "ready": summary["ready"], "blocked": summary["blocked"], "unverified": summary["unverified"],
                      "cat1": summary["cat1"], "critical": summary["critical"], "scanned": run.pull.collected, "asked": run.pull.total,
                      "status": run.pull.status, "at": timezone.now().isoformat(),
                      "checks": {key: [column["good"], column["bad"], column["unknown"]] for key, column in summary["columns"].items()}}
        run.save(update_fields=["result"])


def runs(system: System, limit: int = 8) -> list[Run]:
    settle(system)
    return list(Run.objects.filter(system=system).select_related("pull", "subnet")[:limit])


def running(system: System) -> Pull | None:
    return (Pull.objects.filter(system=system, status__in=[Pull.Status.QUEUED, Pull.Status.RUNNING])
            .filter(Q(scope__name__startswith=SCOPE_PREFIX) | Q(scope__name__startswith=OLD_SCOPE_PREFIX)).first())
