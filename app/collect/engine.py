"""A scan: which hosts, with which credentials, one login at a time, and what is kept of the answers.

How a host is spoken to is worked out during the scan, not asked beforehand: a host that answers on SSH is a Linux
host and is read over SSH; one that answers on SMB (or whose SSH server is Windows' own) is a Windows host and is read
over SMB. The credentials added to the scan that are for that kind of host are then tried, the one the host accepted
last time first, until one is accepted.

Lockout protection (Settings > Scanning; the Software Baseline Tool's rules, kept here):

  * one login is in flight at a time, whichever credential it is made with, and one password is sent per login;
  * a credential that is refused `stop_after` times in a row, without any host having accepted it, is used nowhere
    else: it stays stopped until its password is entered again (or somebody says to use it again);
  * with a reset host switched on, every credential is logged in with there first: that proves the stored password
    before it goes anywhere else. If the reset host refuses it, it is used nowhere else in the scan; when a credential
    reaches the limit later, the reset host is asked whether the password is still right;
  * a host that says the account is locked out, disabled or expired stops that credential at once;
  * a refusal that is not about the password (the account may not log in to that host, NTLM is off there) is not
    counted, and anything unclear is.

With lockout protection switched off nothing stops a credential: every host is tried with it.
"""
from __future__ import annotations

import dataclasses
import logging
import re
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone as dt_timezone
from pathlib import Path

from django.conf import settings
from django.db import close_old_connections, transaction
from django.utils import timezone

from core.models import Asset, looks_like_ip, normalize_hostname
from core import secrets as vault

from . import linux, options, probe as asking, security, smbios, targets, windows, winssh
from .models import Account, HostFacts, HostSoftware, Pull, PullHost, Scope
from .swb import swb_rpm, swb_win

log = logging.getLogger("rmfready.collect")
PROGRAM = "Pulled from the hosts"       # the software report a scan keeps up to date (one per platform)
MAX_CHANGES = 20000
STALE = timedelta(minutes=10)           # a pull whose worker has not been heard of for this long was cut off
PROBES = 64                             # hosts asked at a time whether they answer (no login: logins go out one at a time)
DIAGNOSED = 48                          # hosts that answered on neither SSH nor SMB that are asked whether anything is there at all
# What a scan does not log in to, by what is on file of it: a refused login on a switch or a hypervisor is a failed login
# for the account all the same, and nothing a Linux or a Windows host is asked means anything to it.
NOT_HOSTS = {"switch": "a switch", "router": "a router", "firewall": "a firewall", "network": "a network device", "hypervisor": "a hypervisor (ESXi takes no scan account)",
             "storage": "a storage system", "vmanager": "a virtualization manager's appliance", "nac": "a network access control appliance"}
MAX_COUNTED = 9999                      # refusals in a row that are still counted (with lockout protection off nothing stops at any number)
_running = threading.Lock()
from core.models import NOT_A_NAME  # noqa: E402 - what a host calls itself when nobody named it


class CollectError(RuntimeError):
    """A pull that cannot be started; the message is for the person."""


def work_dir() -> Path:
    folder = Path(settings.DATA_DIR) / "collect"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def host_key(name: str, address: str) -> str:
    return normalize_hostname(name) or (address or "").strip().lower()


# --------------------------------------------------------------------------- #
# Accounts
# --------------------------------------------------------------------------- #
def secret_of(account: Account) -> str:
    try:
        return vault.reveal(account.secret)
    except vault.SecretError as exc:
        raise CollectError(f"The password of {account.name} cannot be read back ({exc}). Enter it again.") from exc


def credentials_for(scope: Scope, kind: str) -> list[Account]:
    """The credentials added to a scan that are for hosts of this kind and have something to log in with, by name."""
    return [account for account in scope.credentials.all().order_by("name") if account.serves(kind) and account.ready]


def net_timeout(scope: Scope | None, opts: options.Options | None = None) -> int:
    """How long a host gets to answer a connection: the scan's own, else the one set under Settings."""
    return int(getattr(scope, "timeout", None) or (opts or options.current()).timeout)


class Guard:
    """One credential in one scan: may it still be sent, and what a login's outcome does to that.

    A credential a host has accepted in this scan is proven: its password is right, so a refusal elsewhere says the
    account is not known on that host, not that the password is wrong, and does not stop it. Until then every refusal
    counts, and at the limit the credential stops (or, with a reset host, that host is asked first)."""

    def __init__(self, account: Account, say, opts: options.Options | None = None):
        self.account = account
        self.say = say
        self.opts = opts or options.current()
        self.halted = ""            # why nothing more is sent with it in this scan
        self.proven = False         # a host has accepted it in this scan
        self.sudo_refusals = 0      # hosts on which sudo did not take its password in this scan
        self.reset_host = ""        # the reset host that speaks for it, when there is one

    def _room(self) -> bool:
        return not self.opts.lockout or self.proven or self.account.failures < self.opts.stop_after

    def may_send(self) -> bool:
        return not self.halted and not self.account.stopped and self._room()

    def at_limit(self) -> bool:
        return not self.halted and not self.account.stopped and not self._room()

    def why_not(self) -> str:
        return self.halted or self.account.stopped or (
            f"{self.account.name} was refused {self.account.failures} time{'s' if self.account.failures != 1 else ''} in a row: check its password under Credentials.")

    def _fresh(self) -> None:
        """The count as it is on file now: somebody may have changed the credential, or tested it, since this scan read it."""
        try:
            self.account.refresh_from_db(fields=["failures", "stopped"])
        except Account.DoesNotExist:
            self.halted = self.halted or "The credential was removed while the scan was running."

    def succeeded(self) -> None:
        self._fresh()
        self.proven = True
        if self.account.pk is None or not Account.objects.filter(pk=self.account.pk).exists():
            return
        if self.account.failures or self.account.stopped:
            self.account.failures, self.account.stopped = 0, ""
        self.account.last_ok_at = timezone.now()
        self.account.save(update_fields=["failures", "stopped", "last_ok_at"])

    def failed(self, *, fatal: bool = False, reason: str = "") -> None:
        self._fresh()
        account = self.account
        if not Account.objects.filter(pk=account.pk).exists():
            return
        account.last_failed_at = timezone.now()
        if fatal:
            account.failures = min(account.failures + 1, MAX_COUNTED)
            account.stopped = (reason or "A host says the account is locked out, disabled or expired.")[:300]
            self.halted = account.stopped
        elif self.proven:
            pass                    # the password is right: this host does not know the account
        else:
            account.failures = min(account.failures + 1, MAX_COUNTED)
            if not self._room() and not self.reset_host:
                account.stopped = (f"Refused {account.failures} times in a row. It is not used again until its password is entered again (Credentials).")[:300]
                self.halted = account.stopped
        account.save(update_fields=["failures", "last_failed_at", "stopped"])
        if not self.proven or fatal:
            self.say(f"{account.name}: a login was refused ({account.failures} in a row)" + (f". {self.halted}" if self.halted else ""))

    def halt(self, reason: str, *, keep: bool = False) -> None:
        """Stop using it in this scan; with `keep`, until somebody has looked at it."""
        self.halted = reason
        if keep and Account.objects.filter(pk=self.account.pk).exists():
            self.account.stopped = reason[:300]
            self.account.save(update_fields=["stopped"])


def login_only(account: Account, address: str, kind: str = "", ssh_port: int = targets.SSH_PORT, timeout: int | None = None,
               opts: options.Options | None = None, via: str = "") -> tuple[bool, object, str]:
    """One login and nothing else, on a reset host (or any host, to test a credential).
    Returns (accepted, the reading, the kind of host it turned out to be)."""
    opts = opts or options.current()
    timeout = timeout or opts.timeout
    secret = secret_of(account)
    if not kind:
        wanted = "auto" if account.kind == Account.Kind.BOTH else account.kind
        found = targets.probe(address, ssh_port, wanted, timeout)
        kind, via = found.kind or ("linux" if wanted == "linux" else "windows"), found.via
    if kind == "linux":
        reading = linux.run(address, account.username, secret, key_file=account.key_file, port=ssh_port, work_dir=work_dir(), login_only=True, timeout=45,
                            connect_timeout=timeout, accept=opts.accept_banner)
    elif via == "winssh" or (account.key_file and not secret):
        reading = winssh.run(address, account.username, account.domain, secret, key_file=account.key_file, port=ssh_port, work_dir=work_dir(), login_only=True,
                             timeout=45, connect_timeout=timeout, accept=opts.accept_banner)
    else:
        reading = windows.run(address, account.username, account.domain, secret, login_only=True, timeout=max(20, timeout))
    return reading.ok, reading, kind


# --------------------------------------------------------------------------- #
# Starting and running
# --------------------------------------------------------------------------- #
def recover() -> int:
    """Pulls a process that is gone left as running: marked as cut off, so that the next can start."""
    cutoff = timezone.now() - STALE
    stale = Pull.objects.filter(status__in=[Pull.Status.QUEUED, Pull.Status.RUNNING]).filter(heartbeat_at__lt=cutoff) | \
        Pull.objects.filter(status__in=[Pull.Status.QUEUED, Pull.Status.RUNNING], heartbeat_at__isnull=True, created_at__lt=cutoff)
    return stale.update(status=Pull.Status.FAILED, finished_at=timezone.now(), message="RMF Ready was stopped while this scan was running.")


def busy() -> Pull | None:
    recover()
    return Pull.objects.filter(status__in=[Pull.Status.QUEUED, Pull.Status.RUNNING]).first()


def pending_at(system, address: str, name: str = ""):
    """The one system a deployment is bringing in at this address, when the name the machine gives is not the name of
    any record of the ATO (None otherwise: a machine that is on file under its own name is that record)."""
    if not address:
        return None
    key = normalize_hostname(name or "")
    if key and not looks_like_ip(key) and Asset.objects.filter(system=system, hostname=key).exists():
        return None
    found = list(Asset.objects.filter(system=system, lifecycle=Asset.Lifecycle.ONBOARDING, ip_address=address,
                                      memberships__deployment__cancelled_at=None, memberships__approved_at=None).distinct()[:2])
    return found[0] if len(found) == 1 else None


def start(scope: Scope, username: str = "", *, inline: bool | None = None) -> Pull:
    """Queue a run of a scan and start working it. One scan runs at a time."""
    other = busy()
    if other is not None:
        raise CollectError(f"A scan is already running ({other.scope_name or 'another scan'}): wait for it, or stop it.")
    found, _problems = targets.expand(scope)
    if not found:
        raise CollectError("This scan has no host to go to: " + (
            "this ATO has no asset on file yet. Set its targets to IP addresses or a host list." if scope.targets == Scope.Targets.ASSETS
            else "list addresses or names, or add a host list."))
    if not any(account.ready for account in scope.credentials.all()):
        raise CollectError("No credential is added to this scan: open the scan and add one.")
    if not (scope.software or scope.hardware or scope.security or getattr(scope, "directory", False)):
        raise CollectError("Select what to read: the installed software, the hardware, the security settings, Active Directory users, or all of them.")
    pull = Pull.objects.create(system=scope.system, scope=scope, scope_name=scope.name, username=username, total=len(found), heartbeat_at=timezone.now())
    if inline if inline is not None else getattr(settings, "RUNNER_INLINE", False):
        _work(pull.pk)
    else:
        threading.Thread(target=_work, args=(pull.pk,), name=f"rmfready-pull-{pull.pk}", daemon=True).start()
    return pull


class _Pulse:
    """Keeps a pull's heartbeat while its worker lives, whatever the worker is waiting for (hundreds of hosts that do
    not answer, a repository's package list coming down): otherwise a pull that is only slow would be taken for one
    that was cut off."""

    EVERY = 45.0

    def __init__(self, pull_id: int):
        self.pull_id = pull_id
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._beat, name=f"rmfready-pull-{pull_id}-pulse", daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def beat(self) -> int:
        return Pull.objects.filter(pk=self.pull_id, status__in=[Pull.Status.QUEUED, Pull.Status.RUNNING]).update(heartbeat_at=timezone.now())

    def _beat(self) -> None:
        while not self._stop.wait(self.EVERY):
            try:
                self.beat()
            except Exception:  # noqa: BLE001 - a beat that is missed is made up for by the next
                log.debug("pull %s: a heartbeat could not be written", self.pull_id, exc_info=True)
            finally:
                close_old_connections()


def _work(pull_id: int) -> None:
    close_old_connections()
    try:
        with _running, _Pulse(pull_id):
            run(pull_id)
    except Exception as exc:  # noqa: BLE001 - whatever stops a pull, it must not be left "running"
        log.exception("pull %s failed", pull_id)
        Pull.objects.filter(pk=pull_id).update(status=Pull.Status.FAILED, finished_at=timezone.now(), message=f"The scan stopped on an error: {exc.__class__.__name__}: {exc}"[:400])
    finally:
        close_old_connections()


def run(pull_id: int) -> None:
    pull = Pull.objects.select_related("scope", "system").get(pk=pull_id)
    scope, system = pull.scope, pull.system
    opts = options.current()
    timeout = net_timeout(scope, opts)
    lines: list[str] = []

    def say(text: str) -> None:
        lines.append(f"{timezone.localtime():%H:%M:%S}  {text}")
        log.info("scan %s: %s", pull_id, text)

    def beat(**fields) -> None:
        Pull.objects.filter(pk=pull_id).update(heartbeat_at=timezone.now(), log="\n".join(lines)[-200000:], **fields)

    found, problems = targets.expand(scope)
    for text in problems:
        say(text)
    beat(status=Pull.Status.RUNNING, started_at=timezone.now(), total=len(found), message="Looking which hosts answer")
    say(f"{len(found)} host(s) in {scope.name}; reading " + ", ".join(x for x, on in (("the installed software", scope.software), ("the hardware", scope.hardware),
                                                                                      ("the security settings", scope.security),
                                                                                      ("Active Directory users", getattr(scope, "directory", False))) if on)
        + f"; network timeout {timeout} seconds")

    # which hosts answer, and as what: no login yet
    allow_ssh = scope.windows_ssh != Scope.WindowsSsh.NEVER
    probes: dict[str, targets.Probe] = {}

    def probe(target) -> None:
        probes[target.address] = targets.probe(target.address, scope.ssh_port, "auto", timeout, windows_ssh=allow_ssh)

    _together([threading.Thread(target=probe, args=(t,), daemon=True) for t in found])
    not_hosts = {**named_hypervisors(found), **not_logged_in(system, found)}
    moved = look_again(found, probes, scope, timeout, allow_ssh, say)
    # a host that answers on neither is asked whether anything is there at all (one that answered and cannot be read has said why)
    silence = why_silent([t for t in found if not probes[moved.get(t.address, t.address)].there and t.address not in not_hosts], probes, scope, timeout)
    kinds = {t.address: probes[moved.get(t.address, t.address)].kind for t in found}
    over_ssh = sum(1 for t in found if probes[moved.get(t.address, t.address)].via == "winssh")
    say(f"{sum(1 for k in kinds.values() if k == 'linux')} answer on SSH (Linux), {sum(1 for k in kinds.values() if k == 'windows') - over_ssh} on SMB (Windows), "
        + (f"{over_ssh} as Windows on their own SSH server only, " if over_ssh else "") + f"{sum(1 for k in kinds.values() if not k)} on neither")

    guards: dict[int, Guard] = {}
    candidates: dict[str, list[Account]] = {kind: credentials_for(scope, kind) for kind in ("linux", "windows")}
    for kind, accounts in candidates.items():
        if kind in kinds.values():
            name = "Linux" if kind == "linux" else "Windows"
            say(f"credentials for {name} hosts: " + ", ".join(a.name for a in accounts) if accounts else f"{name} hosts: no credential for them is added to this scan")
    reset_kinds: dict[str, str] = {}
    reset_via: dict[str, str] = {}
    for address in opts.reset_targets():
        asked = targets.probe(address, scope.ssh_port, "auto", timeout, windows_ssh=allow_ssh)
        reset_kinds[address], reset_via[address] = asked.kind, asked.via
    for kind, accounts in candidates.items():
        for account in accounts:
            if account.pk in guards or kind not in kinds.values():
                continue
            guard = guards[account.pk] = Guard(account, say, opts)
            if account.stopped:
                guard.halt(account.stopped)
                say(f"{account.name}: not used. {guard.halted}")
                continue
            if opts.lockout and account.failures >= opts.stop_after:
                # the limit is lower than when it was last refused: the count is what it is, and one login may show it is right
                Account.objects.filter(pk=account.pk).update(failures=max(0, opts.stop_after - 1))
                account.failures = max(0, opts.stop_after - 1)
            guard.reset_host = next((address for address, its_kind in reset_kinds.items() if its_kind and account.serves(its_kind)), "")
            if guard.reset_host:
                accepted, reading, _kind = login_only(account, guard.reset_host, reset_kinds[guard.reset_host], scope.ssh_port, timeout, opts, reset_via[guard.reset_host])
                if accepted:
                    guard.succeeded()
                    say(f"{account.name}: the reset host {guard.reset_host} accepted it")
                elif getattr(reading, "counted", False) or getattr(reading, "fatal", False):
                    guard.failed(fatal=getattr(reading, "fatal", False), reason=reading.detail)
                    guard.halt(f"The reset host {guard.reset_host} refused it, so it is used nowhere else. Enter its password again (Credentials).", keep=True)
                    say(f"{account.name}: {guard.halted}")
                else:
                    say(f"{account.name}: the reset host {guard.reset_host} could not be reached ({reading.detail}); going on, and it is asked again "
                        "if the credential is refused")

    # what each host accepted last time: that credential is tried first, and a refusal of it is explained
    before: dict[str, HostFacts] = {}
    for facts in HostFacts.objects.filter(system=system).exclude(account=None).select_related("account"):
        for key in {facts.key, (facts.address or "").lower(), (facts.name or "").lower(), (facts.fqdn or "").lower()} - {""}:
            before[key] = facts

    collected = 0
    counts: Counter = Counter()
    for index, listed in enumerate(found, 1):
        pull.refresh_from_db(fields=["stop_requested"])
        if pull.stop_requested:
            say("stopped on request")
            break
        target = dataclasses.replace(listed, address=moved[listed.address]) if listed.address in moved else listed
        found_as = probes.get(target.address) or targets.Probe()
        kind = found_as.kind
        started = time.monotonic()
        row = PullHost(pull=pull, address=listed.address, name=listed.name, kind=kind, moved_to=target.address if target is not listed else "")
        accounts = candidates.get(kind, []) if kind else []
        known = before.get(target.address.lower()) or before.get(listed.address.lower()) or before.get((target.name or "").lower())
        if known is not None and known.account_id in {a.pk for a in accounts}:
            accounts = sorted(accounts, key=lambda a: a.pk != known.account_id)
        if listed.address in not_hosts:
            row.kind, row.status, row.detail = "", PullHost.Status.DEVICE, not_hosts[listed.address][:500]
        elif found_as.device:
            row.status, row.detail = PullHost.Status.DEVICE, found_as.why[:500]
        elif not kind:
            there, words = silence.get(listed.address, (found_as.there, ""))
            row.status = PullHost.Status.CLOSED if there else PullHost.Status.UNREACHABLE
            hint = "" if there else seen_elsewhere(system, listed)         # kept whole: it is the part that says what to do
            row.detail = (words or found_as.why or "No answer")[:500 - len(hint)] + hint
        elif not accounts:
            row.status = PullHost.Status.NO_ACCOUNT
            row.detail = f"A {'Linux' if kind == 'linux' else 'Windows'} host, and no {'Linux' if kind == 'linux' else 'Windows'} credential is added to this scan."
        else:
            beat(done=index - 1, collected=collected, message=f"{target.name or target.address} ({index} of {len(found)})")
            tried, skipped = [], []
            for account in accounts:
                guard = guards.setdefault(account.pk, Guard(account, say, opts))
                if not guard.may_send():
                    skipped.append(guard.why_not())
                    continue
                tried.append(account.name)
                row.status, row.detail = "", ""
                if _one(scope, system, target, kind, account, guard, row, say, opts, timeout, known, found_as):
                    tried = [account.name]      # the one the host accepted
                    break
                if row.status != PullHost.Status.REFUSED:
                    break               # not read for a reason another credential would not change (no answer, a changed key)
            row.account = ", ".join(tried)[:80]
            if not tried:
                row.status, row.detail = PullHost.Status.SKIPPED, skipped[0][:500]
            elif row.status == PullHost.Status.REFUSED and len(tried) > 1:
                row.detail = (f"None of {len(tried)} credentials was accepted. The last: " + row.detail)[:500]
        if row.moved_to and row.status in (PullHost.Status.COLLECTED, PullHost.Status.PARTIAL):
            row.detail = (f"Read at {row.moved_to}: the address on file, {listed.address}, did not answer, and the resolver gives this one for {listed.name}. "
                          + row.detail).strip()[:500]
        row.seconds = round(time.monotonic() - started, 1)
        row.save()
        counts[row.status] += 1
        if row.status in (PullHost.Status.COLLECTED, PullHost.Status.PARTIAL):
            collected += 1
        if row.status not in (PullHost.Status.COLLECTED,):
            say(f"{target.name or target.address}: {row.get_status_display()}" + (f": {row.detail}" if row.detail else ""))
    beat(done=min(len(found), sum(counts.values())), collected=collected, message="Putting the software baseline together")
    built = {}
    if scope.software and collected:
        built = rebuild_software(system)
        for platform, info in built.items():
            say(f"software baseline ({platform}): {info.get('titles', 0)} titles on {info.get('hosts', 0)} host(s)"
                + (f", {info.get('changes', 0)} change(s) since the scan before" if info.get("changes") else ""))
    if scope.software and collected:
        try:
            from . import repos

            repos.after_pull(system, say)       # where the packages came from, when there is a repository to hold them against
        except Exception as exc:  # noqa: BLE001 - a repository that misbehaves does not undo a scan that worked
            log.exception("scan %s: the packages could not be held against the repositories", pull_id)
            say(f"package sources: not worked out ({exc.__class__.__name__}: {exc})")
    if getattr(scope, "directory", False):
        state = scope.__dict__.get("_directory") or {}
        if not state.get("done"):
            # (5.7) said once, at the end: why the directory was not read
            say("Active Directory: not read. " + (f"The last host: {state['last']}." if state.get("last") else
                "Its domain is found by a Windows host the scan logs in to, and none was read."))
    summary = {"counts": {key: counts[key] for key in counts}, "software": built, "kinds": dict(Counter(k or "none" for k in kinds.values()))}
    message = f"{collected} of {len(found)} host{'s' if len(found) != 1 else ''} scanned" + ("" if collected == len(found) else f"; {len(found) - collected} not")
    say(message)
    final = Pull.Status.STOPPED if pull.stop_requested else Pull.Status.DONE
    Pull.objects.filter(pk=pull_id).update(status=final, finished_at=timezone.now(), heartbeat_at=timezone.now(), done=sum(counts.values()), collected=collected,
                                           message=message[:400], summary=summary, log="\n".join(lines)[-200000:])
    if collected:
        # (5.7) what was read is in every figure built from it (System health, the inspection checklist, the lines of a
        # deployment's checklist), whatever the scan read: those are built again. (Only a scan that read software did
        # this before, by way of the software baseline.)
        from core.models import DataVersion

        DataVersion.bump()
    if scope.period is not None:        # a scan was just run, by hand or not: the next one by itself is a whole period from now
        Scope.objects.filter(pk=scope.pk).update(next_run_at=timezone.now() + scope.period)


def _together(workers: list, at_once: int = PROBES) -> None:
    """Run threads, `at_once` of them at a time, to their end."""
    for batch in range(0, len(workers), at_once):
        for worker in workers[batch:batch + at_once]:
            worker.start()
        for worker in workers[batch:batch + at_once]:
            worker.join()


def not_logged_in(system, found) -> dict[str, str]:
    """The targets a scan does not log in to because of what they are: {address: why}.

    Only for hosts that are listed because they are assets of the ATO: a switch, a firewall, a hypervisor, a filer are
    assets like any other, and a scan of "the assets of this ATO" must not send them a login. What a person typed into
    the scan, or put on a host list, is tried as asked."""
    wanted = {target.asset: target for target in found if target.origin == "asset" and target.asset}
    if not wanted:
        return {}
    from readiness import hosts

    out: dict[str, str] = {}
    try:
        views = hosts.views(system)
    except Exception:  # noqa: BLE001 - what is on file about the assets must not stop a scan
        log.exception("the assets of %s could not be read to see which are devices", system)
        return {}
    for view in views:
        target = wanted.get(view.asset.pk)
        if target is None or not (view.is_network or view.is_appliance):
            continue
        what = NOT_HOSTS.get(view.role, "a network device" if view.is_network else "an appliance")
        out[target.address] = (f"{what[0].upper()}{what[1:]}, by what is on file of it: not logged in to. Its software and firmware are read from its own output "
                               "(System verification, Network evidence). To have it tried all the same, name it in the scan's own list of addresses.")
    return out


# A name that says the machine is VMware's own: an ESXi host or a vCenter appliance. (A Hyper-V host is a Windows host
# and a Proxmox one a Linux host: those are read like any other.)
VMWARE_NAMES = re.compile(r"esx|vcenter|vcsa")


def named_hypervisors(found) -> dict[str, str]:
    """The targets a scan does not log in to because their name says they are VMware's (esx, esxi, vcenter): {address: why}.

    An ESXi host answers a scan without credentials and is no computer a host scan reads; with its SSH server on it
    looks like a Linux host, and a login with the scan's credential is refused there, which counts against the
    credential. Its name is often all that says what it is, and it is enough not to send it a password."""
    out = {}
    for target in found:
        name = (target.name or ("" if looks_like_ip(target.address) else target.address)).lower()
        if name and VMWARE_NAMES.search(name):
            out[target.address] = (f"VMware's, by its name ({target.name or target.address}): not logged in to. An ESXi host or a vCenter appliance is not read by a host "
                                   "scan; what is known of it comes from its STIG checklist, its vulnerability scan and vCenter. (A computer that only has such a name is "
                                   "tried when the scan lists it by its address.)")
    return out


def look_again(found, probes, scope, timeout, allow_ssh, say) -> dict[str, str]:
    """A host that does not answer at its address on file and has a name is asked for by that name: an address handed
    out by DHCP changes, a name does not. {the address on file: the address it answers at now}.

    Nothing is asked of any address but the ones the resolver gives for the name."""
    silent = [t for t in found if not probes[t.address].there and t.name and looks_like_ip(t.address) and not looks_like_ip(t.name)][:PROBES * 2]
    moved: dict[str, str] = {}

    def ask(target) -> None:
        for address in asking.resolve(target.name, min(float(timeout), 5.0)):
            if address == target.address or address.startswith("127."):
                continue
            again = targets.probe(address, scope.ssh_port, "auto", timeout, windows_ssh=allow_ssh)
            if again.there:
                probes[address] = again
                moved[target.address] = address
                return

    _together([threading.Thread(target=ask, args=(t,), daemon=True) for t in silent])
    for target in silent:
        if target.address in moved:
            say(f"{target.name}: its address on file, {target.address}, does not answer; the resolver gives {moved[target.address]}, which does. It is read there.")
    return moved


def seen_elsewhere(system, target) -> str:
    """What to add of a host nothing answers for: where the network evidence on file saw it since (validation/correlate).
    Nothing is asked of that address here: a person decides whether it is the same machine."""
    try:
        from validation import correlate

        found = correlate.where_is(system, asset=target.asset, name=target.name, was=target.address)
    except Exception:  # noqa: BLE001 - a hint that cannot be worked out is left out; the scan's own answer stands
        log.debug("could not ask where %s was seen since", target.address, exc_info=True)
        return ""
    if found is None:
        return ""
    address, by, when = found
    return f" It was seen at {address} since ({by}, {timezone.localtime(when):%d %b %Y}): scan that address, or correct the one on file."


def why_silent(silent, probes, scope, timeout) -> dict[str, tuple[bool, str]]:
    """For the hosts that answer on neither SSH nor SMB: is anything at the address at all, and what to tell the
    person ({address: (there, words)}). Asked of the first DIAGNOSED of them only: a scan of every address of a subnet
    names hundreds that are simply not in use."""
    out: dict[str, tuple[bool, str]] = {}

    def ask(target) -> None:
        try:
            out[target.address] = asking.describe_silence(target.address, scope.ssh_port, min(float(timeout), 2.5))
        except Exception:  # noqa: BLE001 - a question that fails leaves the host as it was: no answer
            log.debug("could not ask whether anything is at %s", target.address, exc_info=True)

    asked = [t for t in silent if looks_like_ip(t.address) or t.address][:DIAGNOSED]
    _together([threading.Thread(target=ask, args=(t,), daemon=True) for t in asked])
    for target in silent[DIAGNOSED:]:
        out[target.address] = (False, probes[target.address].why or "No answer")
    return out


def _read_windows(scope, target, account, secret, found_as, timeout, opts, say):
    """Read a Windows host: (the reading, how it was read).

    Over SMB where the host answers there (no command runs on it). Over its own SSH server, with PowerShell, where SMB
    does not answer; where SMB let the account in and the registry could not be read (Remote Registry is disabled on
    Windows 10 and 11 as installed, and a local administrator is filtered over the network); or first, where the scan
    says to prefer it. A second way is only tried where the first was not a refusal of the credential: a password
    one way refuses is not sent the other way."""
    where = target.name or target.address
    never = scope.windows_ssh == Scope.WindowsSsh.NEVER
    can_ssh = found_as.windows_ssh and not never
    key_only = bool(account.key_file and not secret)

    def over_ssh():
        return winssh.run(target.address, account.username, account.domain, secret, key_file=account.key_file, port=scope.ssh_port, software=scope.software,
                          hardware=scope.hardware, work_dir=work_dir(), user_installs=scope.user_installs, store=scope.store_apps, connect_timeout=timeout,
                          accept=opts.accept_banner, security=scope.security)

    def over_smb():
        return windows.run(target.address, account.username, account.domain, secret, name=target.name, software=scope.software, hardware=scope.hardware,
                           user_installs=scope.user_installs, store=scope.store_apps, timeout=max(20, timeout), security=scope.security)

    if key_only and not can_ssh:
        reading = windows.Reading(detail="This credential holds an SSH key and no password. A Windows host is read over SMB with a password, or over its own "
                                         "OpenSSH Server, which this host does not offer.")
        reading.not_applicable = True
        return reading, ""
    first_ssh = can_ssh and (key_only or not found_as.smb or scope.windows_ssh == Scope.WindowsSsh.PREFER)
    if first_ssh:
        reading = over_ssh()
        if (reading.ok and reading.raw is not None) or reading.counted or reading.fatal or key_only or not found_as.smb:
            return reading, "winssh"
        say(f"{where}: not read over SSH ({reading.detail or 'PowerShell did not answer'}); reading it over SMB")
        return over_smb(), "smb"
    reading = over_smb()
    registry_shut = reading.ok and reading.data is None and reading.raw is None and (scope.software or scope.hardware)
    if can_ssh and (registry_shut or reading.unreachable):
        say(f"{where}: {reading.detail or 'its registry could not be read over SMB'}; reading it over its own SSH server instead")
        again = over_ssh()
        if again.ok and again.raw is not None:
            return again, "winssh"
        if registry_shut:
            reading.detail = (reading.detail + " Over SSH: " + (again.detail or "PowerShell did not answer") + ".").strip()[:500]
    return reading, "smb"


def _one(scope, system, target, kind, account, guard, row, say, opts=None, timeout=None, known=None, found_as=None) -> bool:
    """Log in to one host with one credential, read it, and keep what it answered. Fills in the PullHost row.
    Returns whether the host accepted the credential (whatever could then be read of it)."""
    opts = opts or options.current()
    timeout = timeout or net_timeout(scope, opts)
    found_as = found_as or targets.Probe(kind=kind, via="ssh" if kind == "linux" else "smb", smb=kind == "windows")
    try:
        secret = secret_of(account)
    except CollectError as exc:
        guard.halt(str(exc))
        row.status, row.detail = PullHost.Status.REFUSED, str(exc)[:500]       # (refused: the next credential is tried)
        return False
    if kind == "linux":
        root = elevation_plan(scope, account, known, guard, opts, say, target)
        # (with the security settings, the container engines of the host are listed too: containers/hostscan.py)
        reading = linux.run(target.address, account.username, secret, key_file=account.key_file, port=scope.ssh_port, software=scope.software,
                            hardware=scope.hardware, work_dir=work_dir(), connect_timeout=timeout, accept=opts.accept_banner, security=scope.security,
                            containers=scope.security, **root)
        via = "ssh"
    else:
        reading, via = _read_windows(scope, target, account, secret, found_as, timeout, opts, say)
    row.via = via
    for note in reading.notes:
        say(f"{target.name or target.address}: {note}")
    if not reading.ok:
        if getattr(reading, "not_applicable", False):
            row.status, row.detail = PullHost.Status.REFUSED, reading.detail[:500]      # nothing was sent: the next credential is tried
            return False
        if reading.counted or getattr(reading, "fatal", False):
            guard.failed(fatal=getattr(reading, "fatal", False), reason=reading.detail)
            row.status = PullHost.Status.REFUSED
            if guard.at_limit() and guard.reset_host:
                # refused as often as is allowed: the reset host says whether the password is still right
                accepted, again, _kind = login_only(account, guard.reset_host, "", scope.ssh_port, timeout, opts)
                if accepted:
                    guard.succeeded()
                    say(f"{account.name}: the reset host {guard.reset_host} still accepts it; going on")
                else:
                    if getattr(again, "counted", False):
                        guard.failed(reason=again.detail)
                    guard.halt(f"Refused {account.failures} times in a row, and the reset host {guard.reset_host} did not accept it either. It is not used "
                               "again until its password is entered again (Credentials).", keep=True)
        elif reading.detail.startswith("The login was refused"):
            row.status = PullHost.Status.REFUSED        # not about the password (the account may not log in to this host): not counted
        else:
            row.status = PullHost.Status.UNREACHABLE if reading.unreachable else PullHost.Status.ERROR
        row.detail = (reading.detail + accepted_before(known, account))[:500] if row.status == PullHost.Status.REFUSED and reading.counted else reading.detail[:500]
        return False
    guard.succeeded()
    now = timezone.now()
    extra = getattr(reading, "extra", None) or {}
    if kind == "linux":
        facts = linux.hardware(reading.facts)
        told = smbios.from_sys(((reading.security or {}).get("root") or {}).get("machine"))      # (what only root may read there)
        facts["serial"], facts["hardware_id"] = facts["serial"] or told["serial"], facts["hardware_id"] or told["hardware_id"]
        if not scope.hardware:
            facts = {key: value for key, value in facts.items() if key in linux.IDENTITY}
        os_name = (reading.os.get("name") if reading.os else "") or facts.get("os_name", "")
        os_version = (reading.os.get("version") if reading.os else "") or facts.get("os_version", "")
        if reading.os and reading.os.get("name") not in (None, "", "Unknown"):
            facts.update(os_name=reading.os["name"], os_version=reading.os.get("version", ""))
            if reading.os.get("arch") and not facts.get("arch"):
                facts["arch"] = reading.os["arch"]
        rows = reading.rows if scope.software else None
        listed = scope.software and reading.package_kind in ("rpm", "deb") and bool(rows)
        name, fqdn = facts.get("name", ""), facts.get("fqdn", "")
        source = "ssh"
        adapters = linux.network(reading.inventory) if scope.hardware else []
        more = linux.details(reading.inventory) if scope.hardware else {}
        storage = {"volumes": security.linux_volumes(reading.security), "disks": security.linux_disks(reading.security)} if scope.security and reading.security else {}
    else:
        facts = windows.hardware(reading.raw, reading.data, reading.names) if (scope.hardware or reading.data or reading.raw) else {}
        if extra and scope.hardware:
            chassis = str(extra.get("chassis") or "").split(",")[0]
            facts["serial"] = smbios.serial(extra.get("serial")) or facts.get("serial", "")
            facts["hardware_id"] = smbios.uuid(extra.get("hardware_id")) or facts.get("hardware_id", "")
            facts["chassis"] = linux.CHASSIS.get(int(chassis), "") if chassis.isdigit() else ""
        if not scope.hardware:
            facts = {key: value for key, value in facts.items() if key in linux.IDENTITY}
        os_name, os_version = facts.get("os_name", ""), facts.get("os_version", "")
        rows = None
        if scope.software and reading.data is not None:
            rows, _counts = swb_win.software_rows(reading.data, facts.get("arch", ""), "components", scope.store_apps, scope.user_installs)
        listed = bool(rows)
        name, fqdn = facts.get("name", ""), facts.get("fqdn", "")
        source = "ssh-powershell" if via == "winssh" else "smb-registry"
        if reading.detail:
            say(f"{target.name or target.address}: {reading.detail}")
        adapters = list(extra.get("network") or []) if scope.hardware else []
        more = {key: extra[key] for key in ("cpu", "memory", "processors", "booted", "installed", "domain", "domain_joined", "asset_tag", "account", "elevated")
                if extra.get(key) not in (None, "", 0)} if extra and scope.hardware else {}
        storage = windows_storage(reading, extra) if scope.security or extra else {}
    if (name or "").lower() in NOT_A_NAME or (fqdn or "").lower() in NOT_A_NAME:
        # a machine nobody named: "localhost" tells no two of them apart, so it is kept as what it was reached at
        name = fqdn = ""
        facts["name"] = facts["fqdn"] = ""
    name = name or (target.name.split(".")[0] if target.name and not looks_like_ip(target.name) else "")
    address = target.address if looks_like_ip(target.address) else ""
    key = host_key(name or target.name, target.address)
    # the adapter the host was reached on says which of its MAC addresses is the one the network sees it by
    mac = next((item.get("mac", "") for item in adapters if any(str(value).split("/")[0] == address for value in item.get("addresses", []))), "") if address else ""
    mac = mac or next((item.get("mac", "") for item in adapters if item.get("mac") and item.get("gateways")), "")
    with transaction.atomic():
        # (5.7) A system a deployment is bringing in was typed in by a person, with the address it will have. A scan
        # that reaches that address reads that system, whatever name the machine gives itself: the record keeps the
        # name it was given, and the scan says both. (Elsewhere an address never joins two machines that each have a
        # name: Asset.resolve.)
        pending = pending_at(system, address, name or target.name)
        if pending is not None:
            say(f"{target.name or target.address}: read as {pending.hostname}, which a deployment is bringing in at {address}"
                + (f" (the machine calls itself {name})." if name and name.lower() != pending.hostname.lower() else "."))
            asset, _created = Asset.resolve(system, hostname=pending.hostname, fqdn=fqdn if fqdn and fqdn.split(".")[0].lower() == pending.hostname.lower() else "",
                                            ip=address, mac=mac, os_name=" ".join(x for x in (os_name, os_version) if x),
                                            serial=facts.get("serial", ""), hardware_id=facts.get("hardware_id", ""))
        else:
            asset, _created = Asset.resolve(system, hostname=name or target.name, fqdn=fqdn or (target.name if "." in target.name else ""), ip=address, mac=mac,
                                            os_name=" ".join(x for x in (os_name, os_version) if x),
                                            serial=facts.get("serial", ""), hardware_id=facts.get("hardware_id", ""))
        record = HostFacts.objects.filter(system=system, key=key).first() or (HostFacts.objects.filter(system=system, key=target.address.lower()).first() if key != target.address.lower() else None)
        if record is None and row.moved_to:
            record = HostFacts.objects.filter(system=system, key=row.address.lower()).first()     # kept under the address it had
        if record is None:
            record = HostFacts(system=system, key=key)
        record.key, record.asset, record.platform, record.source, record.collected_at = key, asset, kind, source, now
        record.account = account if account.pk and Account.objects.filter(pk=account.pk).exists() else None
        record.address = address or record.address
        got_hardware = scope.hardware and bool(facts.get("manufacturer") or facts.get("model") or facts.get("firmware") or facts.get("secure_boot") not in (None, "", "unknown"))
        for field, value in facts.items():
            if value or field in ("secure_boot",):
                setattr(record, field, str(value)[:HostFacts._meta.get_field(field).max_length or 255])
        if got_hardware:
            record.hardware_at = now
        if listed:
            record.software_count, record.software_at = len(rows), now
        if scope.security:
            keep_security(record, reading, kind, account, guard, say, target.name or target.address, now, known)
            if kind == "linux":
                row.root = security.root_summary(record.security, account.elevation)
        containers_read = None
        if scope.security and kind == "linux" and getattr(reading, "containers", None) is not None:
            from containers import hostscan

            record.save()                   # (a host seen for the first time has no row yet for its containers to belong to)
            containers_read = hostscan.keep(record, reading.containers, now)
        # where it sits and what it is made of: kept from the reading that says it (a reading over SMB says neither,
        # and does not take away what one over SSH said before)
        if adapters:
            record.network = adapters
        if storage:
            record.storage = storage
        if more:
            record.details = more
        record.save()
        row.facts = record
        if scope.security:
            # (5.7) the ports the host listens on, as its own login read them (Scans → Ports)
            from ports import listening

            listening.keep(record, kind, now)
        if key != target.address.lower():
            # a host first kept under its address (it had not said its name then) is the same host under its name
            under_address = HostSoftware.objects.filter(system=system, key=target.address.lower())
            if HostSoftware.objects.filter(system=system, key=key).exists():
                under_address.delete()
            else:
                under_address.update(key=key)
        if listed:
            kept = HostSoftware.objects.filter(system=system, key=key).first() or HostSoftware(system=system, key=key)
            fresh = [list(row_) for row_ in rows]
            if kept.pk and kept.rows:
                kept.previous_rows, kept.previous_at = kept.rows, kept.collected_at
            kept.rows, kept.platform, kept.os_name, kept.os_version, kept.collected_at = fresh, kind, os_name, os_version, now
            kept.package_kind = getattr(reading, "package_kind", "") if kind == "linux" else ""
            kept.keys = dict(getattr(reading, "keys", None) or {}) if kind == "linux" else {}
            kept.save()
    if containers_read:
        say(f"{name or target.name or target.address}: {hostscan.summary(containers_read)}")
    if getattr(scope, "directory", False) and kind == "windows" and reading.ok:
        # (5.7) Active Directory, once per scan: from its domain controller, found by what this host said of its domain
        directory_through(scope, system, target, account, secret, timeout, opts, say, name, reading=reading, via=via)
    row.name = name or row.name
    row.software = len(rows) if listed else None
    row.hardware = bool(got_hardware)
    missing = [what for what, want, got in (("software", scope.software, listed), ("hardware", scope.hardware, got_hardware)) if want and not got]
    if missing and len(missing) == int(scope.software) + int(scope.hardware):
        row.status, row.detail = PullHost.Status.ERROR, (reading.detail or "; ".join(reading.notes) or "The host answered, but gave nothing that could be read.")[:500]
    elif missing:
        row.status, row.detail = PullHost.Status.PARTIAL, (f"Its {missing[0]} was not read: " + (reading.detail or "; ".join(reading.notes) or "the host did not give it"))[:500]
    else:
        row.status = PullHost.Status.COLLECTED
    return True


def windows_storage(reading, extra: dict) -> dict:
    """The volumes and disks of a Windows host as they are kept (HostFacts.storage): every fixed volume with whether
    BitLocker protects it where PowerShell was told, else only what the registry says of the system drive."""
    raw = getattr(reading, "security", None) or {}
    told = security.windows_volumes(raw)
    sizes = {str(item.get("id", "")).upper(): item for item in extra.get("volumes") or []}
    volumes = []
    if told:
        for volume in told:
            size = sizes.get(volume["mount"].upper(), {})
            volumes.append({"mount": volume["mount"], "fs": size.get("fs", ""), "size": size.get("size", 0), "free": size.get("free", 0), "label": size.get("label", ""),
                            "encrypted": volume["encrypted"], "how": volume["how"]})
    else:
        boot = str((raw.get("values") or {}).get("bitlocker.BootStatus", "")).strip()
        for ident, size in sizes.items():
            volumes.append({"mount": ident, "fs": size.get("fs", ""), "size": size.get("size", 0), "free": size.get("free", 0), "label": size.get("label", ""),
                            "encrypted": None, "how": ""})
        if boot in ("0", "1") and not volumes:
            volumes.append({"mount": "System drive", "fs": "", "size": 0, "free": 0, "label": "", "encrypted": boot == "1",
                            "how": "BitLocker, as Windows started" if boot == "1" else "not protected by BitLocker when Windows started"})
    disks = [dict(item) for item in extra.get("disks") or []]
    return {"volumes": volumes, "disks": disks} if volumes or disks else {}


def _last_root(known, account) -> dict:
    """What the last scan of this host with this credential said of reading as root ({} when nothing)."""
    told = ((getattr(known, "security", None) or {}).get("sudo") or {}) if known is not None else {}
    if not isinstance(told, dict) or told.get("account") != account.pk:
        return {}
    # a mark made with another way to root (the credential has changed how it gets there since) says nothing now
    if told.get("how", "sudo") != account.elevation:
        return {}
    try:
        at = datetime.fromisoformat(told.get("at", ""))
    except (TypeError, ValueError):
        return {}
    moments = [moment for moment in (account.secret_changed_at, account.elevation_changed_at, account.created_at) if moment is not None]
    changed = max(moments) if moments else None
    return {} if changed and changed > at else told


def sudo_refused(known, account) -> bool:
    """Did sudo (or su) on this host refuse this credential's password, as it still is? Then it is not sent there again."""
    return _last_root(known, account).get("state") == "refused"


def elevation_plan(scope, account, known, guard, opts, say, target) -> dict:
    """(5.7) How this login reads what only root can, as linux.run is told: {sudo, how, su_user, su_secret, tty}.

    A password sudo or su asks for is sent to a host once: where it was refused it is not sent again (a refusal is a
    failed login there), and after a few refusals in one scan it is sent to no further host. sudo then still runs
    where it asks for no password; su asks for one always, and so is not run at all."""
    if not scope.security or account.elevation == Account.Elevation.NONE:
        return {"sudo": ""}
    how = account.elevation
    held = sudo_refused(known, account) or guard.sudo_refusals >= max(1, opts.stop_after)
    if how in (Account.Elevation.SUDO, Account.Elevation.SUDO_SU):
        last = _last_root(known, account)
        return {"sudo": "free" if held else "password", "how": how, "tty": last.get("state") == "tty"}
    if not account.elevation_ready:
        say(f"{target.name or target.address}: {account.name} uses su and has no password for it: root's settings were not read")
        return {"sudo": ""}
    if held:
        return {"sudo": ""}
    try:
        su_secret = vault.reveal(account.elevation_secret)
    except vault.SecretError:
        say(f"{account.name}: the password su asks for cannot be read back: enter it again (Scans, Credentials)")
        return {"sudo": ""}
    return {"sudo": "password", "how": how, "su_user": account.elevation_user, "su_secret": su_secret}


DIRECTORY_TRIES = 3                     # Windows hosts a scan asks for Active Directory before it stops asking


def directory_through(scope, system, target, account, secret, timeout, opts, say, name="", *, reading=None, via="") -> None:
    """(5.7) Read Active Directory once per scan (directory/hostread.py): from a domain controller of the domain this
    Windows host is in, as the scan's own account; and, only where no controller answers and the host was read over
    SSH, through the host's PowerShell. Nothing it does changes what the host's own reading found."""
    state = scope.__dict__.setdefault("_directory", {"done": False, "tries": 0, "last": ""})
    if state["done"] or state["tries"] >= DIRECTORY_TRIES:
        return
    from directory import hostread

    where = name or target.name or target.address
    names = dict(getattr(reading, "names", None) or {})
    domain = hostread.joined(names)
    named = (getattr(scope, "directory_server", "") or "").strip()
    if not domain and not named:
        state["last"] = state["last"] or f"{where}: not in a domain"
        return
    state["tries"] += 1
    try:
        found = hostread.read_dc(target.address, account, secret, names=names, named=named, timeout=max(5, min(timeout, 15)))
        if not found["ok"] and via == "winssh":
            say(f"{where}: Active Directory: no domain controller answered this server ({found['message'][:300]}); asking through this host's PowerShell")
            found = hostread.read_through(target.address, account, secret, port=scope.ssh_port, work_dir=work_dir(), connect_timeout=timeout,
                                          accept=opts.accept_banner)
        if not found["ok"]:
            state["last"] = f"{where}: {found['message']}"
            say(f"{where}: Active Directory: not read: {found['message'][:600]}")
            if found.get("refused"):
                state["tries"] = DIRECTORY_TRIES      # a domain controller refused the account: not sent again in this scan
            return
        connection, counts = hostread.keep(found, host=where, scan=scope.name, system=system)
        state["done"] = True
        facts = found["facts"]
        say(f"Active Directory {hostread.domain_of(facts.get('base', ''))}: {counts['users']} users, {counts['groups']} groups, {counts['gpos']} GPOs, "
            f"read from {facts.get('dc') or where} ({facts.get('how') or 'PowerShell on ' + where}) as {facts.get('who') or account.username}: Users")
        for note in (found["data"] or {}).get("notes") or []:
            say(f"Active Directory: {note}")
    except Exception as exc:  # noqa: BLE001 - the directory is read beside the host, never instead of it
        log.exception("scan of %s: Active Directory could not be read by way of %s", scope.name, where)
        state["last"] = f"{where}: {exc.__class__.__name__}"
        say(f"{where}: Active Directory: not read ({exc.__class__.__name__}: {str(exc)[:200]})")


def keep_security(record, reading, kind, account, guard, say, where, now, known=None) -> bool:
    """Keep how a host is protected, as this scan read it (HostFacts.security), with how reading as root went."""
    raw = getattr(reading, "security", None)
    if not raw:
        return False
    raw = dict(raw)
    if kind == "linux":
        state, words = security.sudo_state(raw)
        before = ((getattr(known, "security", None) or {}).get("sudo") or {}) if known is not None else {}
        mark = {"state": state, "account": account.pk, "at": now.isoformat(), "how": account.elevation}
        if state == "refused":
            guard.sudo_refusals += 1
            mark["says"] = words[:200]
            which = "su" if account.uses_su else "sudo"
            say(f"{where}: {which} did not take the password of {account.name}. It is not tried on this host again until that password is entered again.")
        elif state in ("needs", "off") and sudo_refused(known, account):
            mark = before                   # refused before, and so not sent this time: that is still how it stands
        raw["sudo"] = mark
    record.security, record.security_at = raw, now
    return True


def accepted_before(known, account) -> str:
    """What to add to a refusal by a host that took this very credential before, with the password it still has: the
    password is then not what is wrong."""
    if known is None or known.account_id != account.pk or not known.collected_at:
        return ""
    changed = account.secret_changed_at or account.created_at
    if changed and changed > known.collected_at:
        return ""
    return (f" This host accepted this credential on {timezone.localtime(known.collected_at):%d %b %Y at %H:%M} and its password here has not changed "
            "since: the account is probably locked on the host after failed logins (on Linux: faillock --user NAME --reset), or its password was "
            "changed there.")


# --------------------------------------------------------------------------- #
# The software baseline, from what the hosts listed
# --------------------------------------------------------------------------- #
def _day(epoch: str):
    try:
        return datetime.fromtimestamp(int(epoch), dt_timezone.utc).date() if str(epoch).isdigit() and int(epoch) > 0 else None
    except (ValueError, OverflowError, OSError):
        return None


def rebuild_software(system) -> dict:
    """Make the ATO's software baseline reflect what its hosts listed: one report per platform, built the way the
    baseline tool's workbook is read (software/parsers.py), so the Software baseline pages show it like any other."""
    from software.parsers import ParsedReport
    from software.services import import_report

    names = {f.key: f.shown_name for f in HostFacts.objects.filter(system=system)}
    addresses = {f.key: f.address for f in HostFacts.objects.filter(system=system)}
    out = {}
    for platform in ("linux", "windows"):
        hosts = list(HostSoftware.objects.filter(system=system, platform=platform))
        if not hosts:
            continue
        titles: dict[tuple[str, str], dict] = {}
        flags, changes = [], []
        for host in hosts:
            shown = names.get(host.key, host.key)
            os_label = " ".join(x for x in (host.os_name, host.os_version) if x)
            seen_here = set()
            for name, version, arch, vendor, summary, license_, installed, _built, _buildhost, sigkey in ((tuple(r) + ("",) * 10)[:10] for r in host.rows):
                row_key = (name.strip().lower(), (vendor or "").strip().lower())
                entry = titles.setdefault(row_key, {"name": name, "vendor": vendor or "", "versions": set(), "hosts": [], "os": set(), "license": "",
                                                    "purpose": "", "first": None})
                entry["versions"].add(version)
                if row_key not in seen_here:
                    seen_here.add(row_key)
                    entry["hosts"].append(shown)
                    if os_label:
                        entry["os"].add(os_label)
                entry["license"] = entry["license"] or (license_ or "")
                entry["purpose"] = entry["purpose"] or (summary or "")
                day = _day(installed)
                if day and (entry["first"] is None or day < entry["first"]):
                    entry["first"] = day
                if platform == "linux" and sigkey == swb_rpm.UNSIGNED:
                    flags.append({"kind": "unsigned", "host": shown[:255], "ip": addresses.get(host.key, "")[:255], "name": name[:200], "version": version[:120],
                                  "arch": (arch or "")[:20], "vendor": (vendor or "")[:200], "signature": "unsigned", "detail": "The package carries no signature."})
            if host.previous_at and len(changes) < MAX_CHANGES:
                before = {(r[0], r[2]): r for r in host.previous_rows}
                after = {(r[0], r[2]): r for r in host.rows}
                for key in sorted(set(before) | set(after)):
                    old, new = before.get(key), after.get(key)
                    if old is None:
                        kind, version, previous = "added", new[1], ""
                    elif new is None:
                        kind, version, previous = "removed", old[1], ""
                    elif old[1] != new[1]:
                        kind, version, previous = "updated", new[1], old[1]
                    else:
                        continue
                    row = new or old
                    changes.append({"change": kind, "hosts": shown[:255], "name": row[0][:200], "version": version[:120], "previous_version": previous[:120],
                                    "vendor": (row[3] or "")[:200], "os_name": os_label[:200]})
        total = len(hosts)
        rows = []
        for entry in sorted(titles.values(), key=lambda e: e["name"].lower()):
            versions = sorted(v for v in entry["versions"] if v)
            rows.append({
                "name": entry["name"][:200], "vendor": entry["vendor"][:200], "versions": "; ".join(versions), "software_type": "Package" if platform == "linux" else "Application",
                "host_count": len(entry["hosts"]), "host_share": round(len(entry["hosts"]) / total, 4), "version_drift": len(versions) > 1,
                "os_versions": "; ".join(sorted(entry["os"])), "license": entry["license"][:200], "in_service": entry["first"], "approval_status": "",
                "end_of_life": None, "purpose": entry["purpose"], "hostnames": "; ".join(sorted(entry["hosts"])),
            })
        parsed = ParsedReport(
            titles=rows, common=[(r["name"], r["vendor"]) for r in rows if total > 1 and r["host_count"] == total], flags=flags, changes=changes[:MAX_CHANGES],
            summary={"hosts": total, "titles": len(rows), "source": "Pulled from the hosts by RMF Ready", "collected": timezone.localtime().strftime("%Y-%m-%d %H:%M")},
            title=f"Software pulled from the {'Linux' if platform == 'linux' else 'Windows'} hosts of {system.acronym}", program=PROGRAM, platform=platform,
            generated_at=timezone.now(), hosts=total, sections=["titles", "common", "changes", "unsigned"] if platform == "linux" else ["titles", "common", "changes"])
        result = import_report(parsed, system=system, filename="")
        out[platform] = {"titles": len(rows), "hosts": total, "changes": len(changes), "unsigned": len(flags), "new_report": result.get("new_report", False)}
    try:
        from core.models import DataVersion

        DataVersion.bump()
    except Exception:  # noqa: BLE001 - the cached figures are refreshed by the next change at the latest
        pass
    return out


# --------------------------------------------------------------------------- #
# Trying a host, and the schedule
# --------------------------------------------------------------------------- #
def try_host(address: str, account: Account, kind: str = "") -> list[dict]:
    """Test a credential on one host and say every step: what answers, the login, what the host calls itself, its
    hardware, the first of its software. Keeps nothing. One login is made (it is counted like any other)."""
    steps: list[dict] = []
    opts = options.current()

    def step(what: str, ok: bool | None, detail: str = "") -> None:
        steps.append({"what": what, "ok": ok, "detail": detail})

    tries_ssh, tries_smb = account.serves("linux") and kind != "windows", account.serves("windows") and kind != "linux"
    wanted = kind or ("auto" if account.kind == Account.Kind.BOTH else account.kind)
    found = targets.probe(address, targets.SSH_PORT, wanted, opts.timeout)
    answered = bool(found.banner) or found.kind == "linux" or found.windows_ssh
    step("SSH (port 22)", (None if found.windows_ssh and found.via != "winssh" else True) if answered else (False if tries_ssh else None),
         (f"answers: {found.banner}" if found.banner else "answers") + (". Windows' own SSH server" if found.windows_ssh else "") if answered
         else (f"no answer within {opts.timeout} seconds" if tries_ssh or tries_smb else "not tried"))
    if found.kind != "linux":
        step("SMB (port 445)", found.smb if tries_smb else None,
             "answers" if found.smb else (f"no answer within {opts.timeout} seconds" if tries_smb else "not tried: this credential is for Linux"))
    if found.device:
        step("The host is", False, found.why)
        return steps
    if not found.kind:
        there, words = asking.describe_silence(address, targets.SSH_PORT, min(float(opts.timeout), 3.0))
        step("Is anything at this address", there, words if not found.there else found.why)
        return steps
    step("The host is", True, {"ssh": "Linux, read over SSH", "smb": "Windows, read over SMB",
                               "winssh": "Windows, read over its own SSH server with PowerShell (SMB does not answer on it)"}.get(found.via, found.kind))
    if account.stopped:
        step("Login", False, account.stopped)
        return steps
    if busy() is not None or not _running.acquire(blocking=False):
        raise CollectError("A scan is running: one login is in flight at a time, so test the credential when it has ended.")
    try:
        return _try_login(address, account, found, steps, step, opts)
    finally:
        _running.release()


class _Whole:
    """What a test of a credential reads: what a scan with everything selected would."""

    software = hardware = user_installs = True
    security = False
    store_apps = "apps"
    ssh_port = targets.SSH_PORT
    windows_ssh = Scope.WindowsSsh.FALLBACK


class _WholeSecure(_Whole):
    security = True


def _try_login(address: str, account: Account, found, steps: list[dict], step, opts=None) -> list[dict]:
    opts = opts or options.current()
    guard = Guard(account, lambda text: None, opts)
    secret = secret_of(account)
    if found.kind == "linux":
        # (5.7) the way to root is tried too, where the credential has one: one read-only command as root
        root = elevation_plan(_WholeSecure, account, None, guard, opts, lambda text: None, targets.Target(address, ""))
        reading = linux.run(address, account.username, secret, key_file=account.key_file, work_dir=work_dir(), timeout=120, connect_timeout=opts.timeout,
                            accept=opts.accept_banner, security=bool(root.get("sudo")), **root)
        if not reading.ok:
            if reading.counted:
                guard.failed(reason=reading.detail)
            step("Login over SSH", False, reading.detail)
            return steps
        guard.succeeded()
        step("Login over SSH", True, f"accepted for {account.username}")
        facts = linux.hardware(reading.facts)
        step("What the host calls itself", bool(facts["name"]), facts["fqdn"] or facts["name"])
        step("Machine", bool(facts["manufacturer"] or facts["model"]), " · ".join(x for x in (facts["manufacturer"], facts["model"], facts["model_version"]) if x) or "not reported")
        told = smbios.from_sys(((reading.security or {}).get("root") or {}).get("machine"))
        serial, hwid = facts["serial"] or told["serial"], facts["hardware_id"] or told["hardware_id"]
        step("Serial number and hardware ID", bool(serial or hwid),
             " · ".join(x for x in (serial, hwid) if x) or "not read: Linux tells them only to root (give the credential a way to root)")
        step("Firmware and Secure Boot", facts["secure_boot"] != "unknown", f"{ {'uefi': 'UEFI', 'bios': 'legacy BIOS'}.get(facts['firmware'], 'not reported') }; Secure Boot: {HostFacts.SecureBoot(facts['secure_boot']).label}")
        os_text = " ".join(x for x in ((reading.os or {}).get("name") or facts["os_name"], (reading.os or {}).get("version") or facts["os_version"]) if x and x != "Unknown")
        step("Operating system", bool(os_text), os_text or "not reported")
        adapters = linux.network(reading.inventory)
        if adapters:
            step("Network", True, "; ".join(f"{item['name']} {', '.join(item['addresses'])}" + (f" via {item['gateways'][0]}" if item["gateways"] else "") for item in adapters[:4]))
        step("Installed software", bool(reading.rows), f"{len(reading.rows)} packages ({reading.package_kind}); the first: " + ", ".join(f"{r.name} {r.version}" for r in reading.rows[:4]) if reading.rows else "; ".join(reading.notes) or "none listed")
        if root.get("sudo"):
            state, _words = security.sudo_state(reading.security)
            step(f"Run as root ({security.HOW_WORDS.get(account.elevation, 'sudo')})", state == "ok",
                 security.root_summary(reading.security, account.elevation) or "nothing came back from it")
        elif account.elevation != Account.Elevation.NONE and not account.elevation_ready:
            step("Run as root", False, "su asks for a password and the credential has none for it")
    else:
        said: list[str] = []
        target = targets.Target(address, "" if looks_like_ip(address) else address)
        reading, via = _read_windows(_Whole, target, account, secret, found, opts.timeout, opts, said.append)
        how = "SSH" if via == "winssh" else "SMB"
        if not reading.ok and not reading.data and not reading.raw:
            if reading.counted or reading.fatal:
                guard.failed(fatal=reading.fatal, reason=reading.detail)
            step(f"Login over {how}", False if (reading.counted or reading.fatal or reading.unreachable or "refused" in reading.detail.lower()) else None, reading.detail)
            return steps
        guard.succeeded()
        for line in said:
            step("Note", None, line)
        step(f"Login over {how}", True, f"accepted for {account.username} ({'PowerShell' if via == 'winssh' else reading.dialect})")
        facts = windows.hardware(reading.raw, reading.data, reading.names)
        step("What the host calls itself", bool(facts["name"]), facts["fqdn"] or facts["name"])
        if reading.detail:
            step("Remote Registry" if via == "smb" else "PowerShell", False, reading.detail)
        step("Machine", bool(facts["manufacturer"] or facts["model"]), " · ".join(x for x in (facts["manufacturer"], facts["model"], facts["model_version"]) if x) or "not reported")
        serial = smbios.serial((reading.extra or {}).get("serial")) or facts["serial"]
        hwid = smbios.uuid((reading.extra or {}).get("hardware_id")) or facts["hardware_id"]
        step("Serial number and hardware ID", bool(serial or hwid), " · ".join(x for x in (serial, hwid) if x) or "its firmware holds none")
        step("Firmware and Secure Boot", facts["secure_boot"] != "unknown", f"{ {'uefi': 'UEFI', 'bios': 'legacy BIOS'}.get(facts['firmware'], 'not reported') }; Secure Boot: {HostFacts.SecureBoot(facts['secure_boot']).label}")
        step("Operating system", bool(facts["os_name"]), " ".join(x for x in (facts["os_name"], facts["os_version"], f"(build {facts['os_build']})" if facts["os_build"] else "") if x) or "not reported")
        adapters = (reading.extra or {}).get("network") or []
        if adapters:
            step("Network", True, "; ".join(f"{', '.join(item['addresses'][:1])}" + (f" via {item['gateways'][0]}" if item["gateways"] else "") for item in adapters[:4]))
        rows = swb_win.software_rows(reading.data, facts["arch"])[0] if reading.data else []
        step("Installed software", bool(rows), f"{len(rows)} programs; the first: " + ", ".join(f"{r.name} {r.version}".strip() for r in rows[:4]) if rows else "none listed")
        for note in reading.notes:
            step("Note", None, note)
    return steps


def tick() -> int:
    """Start the scan whose schedule says it is time (one at a time; the next waits for the next look)."""
    if busy() is not None:
        return 0
    due = Scope.objects.exclude(schedule=Scope.Schedule.MANUAL).filter(next_run_at__lte=timezone.now()).order_by("next_run_at").first()
    if due is None or due.period is None:
        return 0
    # The next one is set before this one starts: a pull that fails, or a program that is closed in the middle of one,
    # must not be followed by another at once (every pull is logins, and logins are what lock accounts out).
    Scope.objects.filter(pk=due.pk).update(next_run_at=timezone.now() + due.period)
    try:
        start(due, "schedule")
    except CollectError as exc:
        log.info("the scheduled scan %s was not started: %s", due.name, exc)
        return 0
    return 1
