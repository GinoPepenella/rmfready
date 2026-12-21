"""A port scan: which ports of a program's hosts accept a connection from where RMF Ready runs.

TCP only, and only a plain connection, closed as soon as it is made: no packet is crafted, nothing is sent over the
connection, no login is tried. RMF Ready makes the connections itself, a few hundred at a time; no other program is
started (5.9: the nmap program is not part of the product). What is asked
is always a list of hosts this program wrote out itself and a list of ports it parsed: never words from a form.

What answers is kept as `Observation` rows of the scan (source "scan"); a host scanned again has its rows replaced.
A port that something on the way answers for every address (a web proxy taking every connection to 80 and 443:
collect/probe.intercepted) is not taken as open.
"""
from __future__ import annotations

import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

from collect import probe, targets as collect_targets

from .models import Observation, PortScan
from .services import ports_of, service_of

log = logging.getLogger("rmfready.ports")
MAX_HOSTS = 1024                # one scan
MAX_HOSTS_ALL = 64              # one scan of every port: 64 hosts are 4 million connections
AT_ONCE = 256                   # connections open at the same time (the built-in scan)
TIMEOUT = 1.5                   # seconds a port gets to accept
STALE = timedelta(minutes=10)
_running = threading.Lock()


class ScanError(RuntimeError):
    """A port scan that cannot be started; the message is for the person."""


def tool() -> dict:
    return {"name": "builtin", "path": "", "label": "RMF Ready's own scan (a full TCP connection to each port)"}


# --------------------------------------------------------------------------- #
# Starting
# --------------------------------------------------------------------------- #
def recover() -> int:
    cutoff = timezone.now() - STALE
    stale = PortScan.objects.filter(status__in=[PortScan.Status.QUEUED, PortScan.Status.RUNNING], heartbeat_at__lt=cutoff)
    return stale.update(status=PortScan.Status.FAILED, finished_at=timezone.now(), message="RMF Ready was stopped while this port scan was running.")


def busy() -> PortScan | None:
    recover()
    return PortScan.objects.filter(status__in=[PortScan.Status.QUEUED, PortScan.Status.RUNNING]).first()


def hosts_of_assets(system) -> list[tuple[str, str]]:
    """The program's systems as (address, name): the address on file, else the name."""
    out, seen = [], set()
    for asset in system.assets.all().order_by("hostname"):
        address = (asset.ip_address or "").split(",")[0].split(";")[0].strip()
        try:
            address = str(ipaddress.ip_address(address)) if address else ""
        except ValueError:
            address = ""
        name = (asset.hostname or asset.fqdn or "").strip()
        where = address or (asset.fqdn or asset.hostname or "").strip()
        if where and where.lower() not in seen:
            seen.add(where.lower())
            out.append((where, name))
    return out


def hosts_of_scope(scope) -> tuple[list[tuple[str, str]], list[str]]:
    found, problems = collect_targets.expand(scope)
    return [(target.address, target.name) for target in found], problems


def hosts_of_text(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    found, problems = collect_targets.parse(text)
    return [(target.address, target.name) for target in found], problems


def start(system, hosts: list[tuple[str, str]], *, name: str, port_set: str, port_list: str = "", username: str = "", inline: bool | None = None) -> PortScan:
    """Queue a port scan of these hosts and start working it. One runs at a time."""
    if busy() is not None:
        raise ScanError("A port scan is already running: wait for it, or stop it.")
    if port_set not in PortScan.PortSet.values:
        port_set = PortScan.PortSet.COMMON
    ports = ports_of(port_set, port_list)
    if not ports:
        raise ScanError("Name the ports to ask: 22, 443, 8000-8100.")
    if not hosts:
        raise ScanError("No host to ask: the program has no system with an address or a name, or none was typed.")
    limit = MAX_HOSTS_ALL if len(ports) > 20000 else MAX_HOSTS
    if len(hosts) > limit:
        raise ScanError(f"{len(hosts):,} hosts: one scan of {'every port' if limit == MAX_HOSTS_ALL else 'these ports'} asks at most {limit:,}. Ask them a few at a time.")
    lines = "\n".join(f"{address} {label}".strip() for address, label in hosts)
    scan = PortScan.objects.create(system=system, name=name[:160], targets=lines, port_set=port_set, port_list=port_list[:500] if port_set == "list" else "",
                                   tool=tool()["name"], started_by=username[:150], total=len(hosts), ports=len(ports), heartbeat_at=timezone.now())
    if inline if inline is not None else getattr(settings, "RUNNER_INLINE", False):
        _work(scan.pk)
    else:
        threading.Thread(target=_work, args=(scan.pk,), name=f"rmfready-ports-{scan.pk}", daemon=True).start()
    return scan


def _work(pk: int) -> None:
    close_old_connections()
    try:
        with _running:
            run(pk)
    except Exception as exc:  # noqa: BLE001 - whatever stops a scan, it must not be left "running"
        log.exception("port scan %s failed", pk)
        PortScan.objects.filter(pk=pk).update(status=PortScan.Status.FAILED, finished_at=timezone.now(), message=f"The scan stopped on an error: {exc.__class__.__name__}: {exc}"[:400])
    finally:
        close_old_connections()


# --------------------------------------------------------------------------- #
# Running
# --------------------------------------------------------------------------- #
def _targets(scan: PortScan) -> list[tuple[str, str]]:
    out = []
    for line in scan.targets.splitlines():
        address, _, label = line.strip().partition(" ")
        if address:
            out.append((address, label.strip()))
    return out


def run(pk: int) -> None:
    scan = PortScan.objects.select_related("system").get(pk=pk)
    hosts = _targets(scan)
    ports = ports_of(scan.port_set, scan.port_list)
    lines: list[str] = []
    state = {"done": 0, "found": 0, "beat": time.monotonic()}

    def say(text: str) -> None:
        lines.append(f"{timezone.localtime():%H:%M:%S}  {text}")
        log.info("port scan %s: %s", pk, text)

    def beat(**fields) -> None:
        PortScan.objects.filter(pk=pk).update(heartbeat_at=timezone.now(), log="\n".join(lines)[-100000:], done=state["done"], found=state["found"], **fields)
        state["beat"] = time.monotonic()

    def stopped() -> bool:
        if time.monotonic() - state["beat"] > 4:
            beat()
        return PortScan.objects.filter(pk=pk, stop_requested=True).exists()

    how = tool()
    beat(status=PortScan.Status.RUNNING, started_at=timezone.now(), tool=how["name"], message=f"Asking {len(hosts)} host(s)")
    say(f"{len(hosts)} host(s), {len(ports):,} port(s) each ({scan.get_port_set_display()}); with {how['label']}")
    fake = probe.intercepted(2.0)
    if fake:
        say(f"ports {', '.join(str(port) for port in sorted(fake))} are answered for every address by something on the way (a proxy): they are not taken as open")
    results: dict[str, list[dict]] = {}
    for address, _label in hosts:
        if stopped():
            break
        results[address] = [{"port": port, "service": ""} for port in _connect_all(address, ports, stopped)]
        state["done"] += 1
        state["found"] += bool(results[address])
        beat(message=f"{state['done']} of {len(hosts)} asked")
    for address in results:
        results[address] = [item for item in results[address] if item["port"] not in fake]
    halted = PortScan.objects.filter(pk=pk, stop_requested=True).exists()
    kept = keep(scan, hosts, results)
    for address, label in hosts:
        if address in results:
            open_ = results[address]
            say(f"{label or address}" + (f" ({address})" if label and label != address else "") + ": "
                + (", ".join(str(item["port"]) for item in open_[:30]) + ("…" if len(open_) > 30 else "") if open_ else "no port open"))
    state["found"] = sum(1 for value in results.values() if value)
    message = f"{state['found']} of {len(hosts)} host{'s' if len(hosts) != 1 else ''} with a port open; {kept} open port{'s' if kept != 1 else ''} in all"
    say(message + (" (stopped on request)" if halted else ""))
    beat(status=PortScan.Status.STOPPED if halted else PortScan.Status.DONE, finished_at=timezone.now(), message=message[:400])
    if results:
        from core.models import DataVersion

        DataVersion.bump()


def _connect_all(address: str, ports: list[int], stopped) -> list[int]:
    """The ports of one host that accept a connection (the built-in scan)."""
    found: list[int] = []
    lock = threading.Lock()

    def ask(port: int) -> None:
        if collect_targets.answers(address, port, TIMEOUT):
            with lock:
                found.append(port)

    with ThreadPoolExecutor(max_workers=min(AT_ONCE, max(1, len(ports)))) as pool:
        for start_at in range(0, len(ports), AT_ONCE * 4):
            if stopped():
                break
            list(pool.map(ask, ports[start_at:start_at + AT_ONCE * 4]))
    return sorted(found)


def keep(scan: PortScan, hosts: list[tuple[str, str]], results: dict[str, list[dict]]) -> int:
    """Keep what the scan found: each host that was asked has its rows of earlier scans replaced. Returns the number of
    open ports kept."""
    from .compare import asset_index

    now = timezone.now()
    find = asset_index(scan.system)
    names = dict(hosts)
    total = 0
    for address, found in results.items():
        earlier = {row.port: row for row in Observation.objects.filter(system=scan.system, source=Observation.Source.SCAN, host=address.lower(), protocol="tcp")}
        asset = find(address) or find(names.get(address, ""))
        keep_ids = []
        for item in found:
            row = earlier.get(item["port"]) or Observation(system=scan.system, source=Observation.Source.SCAN, host=address.lower(), protocol="tcp", port=item["port"],
                                                           first_seen=now)
            row.name = (names.get(address) or (asset.hostname if asset else "") or address)[:255]
            row.address = address if _is_ip(address) else (row.address or "")
            row.asset = asset
            row.scan = scan
            # what the port usually is, in words
            row.service = service_of("tcp", item["port"]) or ("" if item.get("service") in (None, "", "unknown") else item["service"][:120])
            row.exposed = True
            row.last_seen = now
            row.save()
            keep_ids.append(row.pk)
            total += 1
        Observation.objects.filter(system=scan.system, source=Observation.Source.SCAN, host=address.lower()).exclude(pk__in=keep_ids).delete()
    return total


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False
