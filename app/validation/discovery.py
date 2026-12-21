"""Asking a network what is on it.

By the questions RMF Ready asks itself (collect/probe.py): which addresses answer, on which ports, and what the servers
on them say of themselves before any login. No login is made to anything, and no other program is started (5.9: the
nmap program is not part of the product; an nmap result brought in as a file is still read, validation/netparse/nmap.py).

What is asked is always a list of networks and addresses a person typed or selected, parsed here and written out
again: never words from a form.

What answered is kept as network evidence (validation.models.Evidence) and read like an nmap result that was brought
in as a file: it is where the picture of the enclave learns what is there now, and what is there and on no list.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import threading
import time
from datetime import timedelta

from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

from collect import probe
from collect.targets import _tokens

from . import evidence as keeping
from .models import Discovery
from .netparse.common import Parsed

log = logging.getLogger("rmfready.discovery")
MAX_ADDRESSES = 4096                    # one run: a /20's worth. A larger network is several runs
STALE = timedelta(minutes=10)
# What a host is tried on: enough to find a machine of any kind an enclave holds whichever of them it keeps open.
FIND_PORTS = (22, 23, 53, 80, 88, 111, 135, 139, 389, 443, 445, 902, 3389, 5985, 8443, 9100)
_running = threading.Lock()


class DiscoveryError(RuntimeError):
    """A discovery that cannot be started; the message is for the person."""


# --------------------------------------------------------------------------- #
# What to ask with
# --------------------------------------------------------------------------- #
def tool() -> dict:
    """What a discovery is made with."""
    return {"name": "builtin", "label": "RMF Ready's own questions", "version": "", "privileged": False, "path": ""}


def networks_of(text: str) -> tuple[list, list[str]]:
    """What a person typed as networks: (the networks, each once and none inside another; what could not be read).

    10.1.20.0/24 · 10.1.20.17 · 10.1.20.10-10.1.20.40 · 10.1.20.10-40. A name is not taken: a discovery is of networks."""
    found, problems = [], []
    for token in _tokens(text):
        ranged = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$", token)
        try:
            if ranged:
                first = ipaddress.IPv4Address(ranged.group(1))
                tail = ranged.group(2)
                last = ipaddress.IPv4Address(tail if "." in tail else ".".join(ranged.group(1).split(".")[:3] + [tail]))
                if last < first:
                    problems.append(f"{token}: the range ends before it starts")
                    continue
                found.extend(ipaddress.summarize_address_range(first, last))
            else:
                found.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            problems.append(f"{token}: not a subnet (10.1.20.0/24), an address or a range of addresses")
    found = [network for network in found if network.version == 4] if found else found
    kept = []
    for network in sorted(set(found), key=lambda item: (item.prefixlen, int(item.network_address))):
        if not any(network.subnet_of(other) for other in kept):
            kept.append(network)
    return sorted(kept, key=lambda item: int(item.network_address)), problems


def addresses_of(networks: list) -> list[str]:
    out: list[str] = []
    for network in networks:
        out.extend(str(address) for address in (network.hosts() if network.num_addresses > 2 else network))
    return out


# --------------------------------------------------------------------------- #
# Starting and running
# --------------------------------------------------------------------------- #
def recover() -> int:
    cutoff = timezone.now() - STALE
    stale = Discovery.objects.filter(status__in=[Discovery.Status.QUEUED, Discovery.Status.RUNNING]).filter(heartbeat_at__lt=cutoff) | \
        Discovery.objects.filter(status__in=[Discovery.Status.QUEUED, Discovery.Status.RUNNING], heartbeat_at__isnull=True, created_at__lt=cutoff)
    return stale.update(status=Discovery.Status.FAILED, finished_at=timezone.now(), message="RMF Ready was stopped while this discovery was running.")


def busy() -> Discovery | None:
    recover()
    return Discovery.objects.filter(status__in=[Discovery.Status.QUEUED, Discovery.Status.RUNNING]).first()


def start(system, text: str, depth: str = Discovery.Depth.PORTS, username: str = "", *, inline: bool | None = None) -> Discovery:
    """Queue a discovery of the networks named and start working it. One runs at a time."""
    other = busy()
    if other is not None:
        raise DiscoveryError("A discovery is already running: wait for it, or stop it.")
    networks, problems = networks_of(text)
    if problems:
        raise DiscoveryError("; ".join(problems[:4]) + ".")
    if not networks:
        raise DiscoveryError("Name the networks to ask: a subnet (10.1.20.0/24), an address, or a range of addresses.")
    total = sum(max(1, network.num_addresses - (2 if network.num_addresses > 2 else 0)) for network in networks)
    if total > MAX_ADDRESSES:
        raise DiscoveryError(f"{total:,} addresses: one discovery asks at most {MAX_ADDRESSES:,}. Ask the subnets a few at a time.")
    if depth not in Discovery.Depth.values:
        depth = Discovery.Depth.PORTS
    run_ = Discovery.objects.create(system=system, networks="\n".join(str(network) for network in networks), depth=depth, tool=tool()["name"], started_by=username[:150],
                                    total=total, heartbeat_at=timezone.now())
    if inline if inline is not None else getattr(settings, "RUNNER_INLINE", False):
        _work(run_.pk)
    else:
        threading.Thread(target=_work, args=(run_.pk,), name=f"rmfready-discovery-{run_.pk}", daemon=True).start()
    return run_


def _work(pk: int) -> None:
    close_old_connections()
    try:
        with _running:
            run(pk)
    except Exception as exc:  # noqa: BLE001 - whatever stops a discovery, it must not be left "running"
        log.exception("discovery %s failed", pk)
        Discovery.objects.filter(pk=pk).update(status=Discovery.Status.FAILED, finished_at=timezone.now(), message=f"The discovery stopped on an error: {exc.__class__.__name__}: {exc}"[:400])
    finally:
        close_old_connections()


def run(pk: int) -> None:
    found = Discovery.objects.select_related("system").get(pk=pk)
    networks, _problems = networks_of(found.networks)
    lines: list[str] = []
    state = {"done": 0, "up": 0, "beat": time.monotonic()}

    def say(text: str) -> None:
        lines.append(f"{timezone.localtime():%H:%M:%S}  {text}")
        log.info("discovery %s: %s", pk, text)

    def beat(**fields) -> None:
        Discovery.objects.filter(pk=pk).update(heartbeat_at=timezone.now(), log="\n".join(lines)[-100000:], done=state["done"], found=state["up"], **fields)
        state["beat"] = time.monotonic()

    def stopped() -> bool:
        if time.monotonic() - state["beat"] > 5:
            beat()
        return Discovery.objects.filter(pk=pk, stop_requested=True).exists()

    how = tool()
    skip = probe.intercepted(2.0)
    beat(status=Discovery.Status.RUNNING, started_at=timezone.now(), tool=how["name"], message="Asking " + ", ".join(str(network) for network in networks)[:300])
    say(f"{found.total:,} address(es) of {', '.join(str(network) for network in networks)}; with {how['label']}")
    if skip:
        say(f"ports {', '.join(str(port) for port in sorted(skip))} are answered for every address by a proxy on this network: they are not taken as a sign that a host is there")
    hosts: list[dict] = []
    words = how["label"]
    addresses = addresses_of(networks)

    def each(seen) -> None:
        state["done"] += 1
        if seen.up:
            state["up"] += 1
        if time.monotonic() - state["beat"] > 4:
            beat(message=f"{state['done']:,} of {len(addresses):,} asked, {state['up']} answered")

    deep = found.depth == Discovery.Depth.PORTS
    for seen in probe.sweep(addresses, ports=tuple(probe.PORTS) if deep else FIND_PORTS, timeout=2.0, deep=deep, each=each, stop=stopped):
        if seen.up:
            hosts.append(from_seen(seen))
    halted = Discovery.objects.filter(pk=pk, stop_requested=True).exists()
    up = [host for host in hosts if host.get("state") == "up"]
    facts = {"tool": words, "args": "", "networks": [str(network) for network in networks], "hosts": hosts, "asked": found.total}
    kept = None
    if not halted or up:
        parsed = Parsed(kind="sweep", facts=facts, captured_at=timezone.now())
        digest = hashlib.sha256(json.dumps([found.pk, found.networks, len(hosts)], sort_keys=True).encode("utf-8") + str(time.time()).encode("ascii")).hexdigest()
        outcome = keeping.bring_in(found.system, b"", f"Discovery of {', '.join(str(network) for network in networks)}"[:255], found.started_by, sha256=digest, parsed=parsed)
        kept = outcome.evidence
    message = f"{len(up)} of {found.total:,} address{'es' if found.total != 1 else ''} answered"
    for host in sorted(up, key=lambda item: ipaddress.ip_address(item["address"]))[:400]:
        say(f"{host['address']}: {', '.join(host.get('names') or []) or 'no name'}; {host.get('os') or 'not told what it is'}"
            + (f"; ports {', '.join(str(port['port']) for port in host.get('ports', [])[:12])}" if host.get("ports") else ""))
    say(message + (" (stopped on request)" if halted else ""))
    state["done"] = found.total if not halted else state["done"]
    state["up"] = len(up)
    beat(status=Discovery.Status.STOPPED if halted else Discovery.Status.DONE, finished_at=timezone.now(), message=message[:400], evidence=kept)


def from_seen(seen) -> dict:
    """What the discovery heard of an address, in the shape an nmap result is kept in."""
    names = [name for name in dict.fromkeys([seen.name, seen.dns]) if name]
    ports = []
    for port in seen.ports:
        product = ""
        if port == 22:
            product = seen.ssh.replace("SSH-2.0-", "")
        elif port == 902:
            product = seen.vmware[:60]
        elif port in seen.http:
            product = " ".join(part for part in (seen.http[port].get("server", ""), seen.http[port].get("title", "")) if part)[:80]
        elif port in seen.tls:
            product = "certificate for " + (seen.tls[port].get("subject") or ", ".join(seen.tls[port].get("names", [])[:2]))
        ports.append({"port": port, "proto": "tcp", "service": probe.PORTS.get(port, ""), "product": product, "version": "", "extra": ""})
    return {"address": seen.address, "state": "up", "reason": "ping" if seen.ping and not seen.ports else "port", "mac": "", "vendor": "", "names": [name.lower() for name in names],
            "ports": ports, "os": seen.os, "os_accuracy": 0, "os_type": "", "os_family": "", "hops": [], "distance": None, "smb_name": seen.smb.get("computer", ""),
            "kind": seen.kind, "role": seen.role, "why": seen.why[:6]}


def suggested(system) -> list[dict]:
    """The networks of an ATO a discovery can be aimed at with a tick: its subnets on file, with when each was last asked."""
    from . import correlate
    from .models import Subnet

    asked: dict[str, object] = {}
    for scan in correlate.for_system(system).scans:
        for network in scan["networks"]:
            if network not in asked or scan["when"] > asked[network]:
                asked[network] = scan["when"]
    out = []
    for subnet in Subnet.objects.filter(system=system):
        network = subnet.network
        if network is None or network.version != 4 or network.num_addresses > MAX_ADDRESSES:
            continue
        when = asked.get(subnet.cidr)
        out.append({"subnet": subnet, "cidr": subnet.cidr, "asked": when, "days": (timezone.now() - when).days if when else None,
                    "addresses": max(1, network.num_addresses - 2)})
    return out
