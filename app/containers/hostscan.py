"""The names of the containers on a Linux host, as a host scan reads them. Names, and nothing else.

It is part of the one login a scan makes (collect/linux.py). What it runs on the host:

    podman ps -a / docker ps -a     with a format that prints the names only
    podman --version, docker --version, ps -eo user,comm      which engines are there
    a person's own (rootless) Podman list, containers.json, from which only the names are taken

Nothing is started, stopped, pulled, inspected or written. Podman is asked only where root has a store already, so a
host on which it was never used is not made to create one.

A person can put anything they like into their own containers.json, or make it a link to a file they may not read.
So root never opens it: `setpriv` turns into that person first. What it holds comes back on one line behind our own
mark, printed with printf, so it cannot pass for something else the scan says about the host.
"""
from __future__ import annotations

import json
import re

MARK = "__RMF_CTR__"
TIME_LIMIT = 40                     # seconds one command gets
LIST_LIMIT = 2_000_000              # bytes read of one person's list
NAMES_LIMIT = 5000                  # containers kept of one host
ROOT_STORE = "/var/lib/containers/storage"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}")          # what Podman and Docker accept as a name
ENGINE_PROCESSES = {"conmon": "podman", "dockerd": "docker", "containerd": "containerd", "crio": "cri-o"}

_SETUP = f't=; command -v timeout >/dev/null 2>&1 && t="timeout {TIME_LIMIT}"'
# `docker` may be Podman under another name (the package podman-docker): then there is no Docker to ask
_IS_DOCKER = 'command -v docker >/dev/null 2>&1 && ! docker --version 2>/dev/null | grep -qi podman'


def _say(words: str) -> str:
    return f'printf "%s\\n" "{MARK} {words}"'


def _dq(text: str) -> str:
    """`text` as it has to stand inside a pair of double quotes in `sh`."""
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")


def _names(engine: str, owner: str) -> str:
    return f'$t {engine} ps -a --format "{{{{.Names}}}}" 2>/dev/null | while read -r x; do {_say(f"name {engine} {owner} $x")}; done'


def _docker(owner: str) -> str:
    return f'if {_IS_DOCKER}; then if $t docker ps -q >/dev/null 2>&1; then {_say("asked docker")}; {_names("docker", owner)}; fi; fi'


def _own_list(home: str, owner: str, as_person: str = "") -> str:
    """The container list of one person's rootless Podman, read as that person (`as_person`: how root becomes them)."""
    return (f'for f in "{home}"/.local/share/containers/storage/*-containers/containers.json; do [ -f "$f" ] && '
            f'{_say(f"list {owner} $($t {as_person}head -c {LIST_LIMIT} {chr(34)}$f{chr(34)} 2>/dev/null | tr -d {chr(34)}{chr(92)}r{chr(92)}n{chr(34)})")}; done')


def root_script() -> str:
    """What root reads: its own Podman containers, Docker's, and as each person the list of theirs."""
    return "; ".join([
        _SETUP,
        _say("root 1"),
        # where root's store is: graphroot in storage.conf, else Podman's default
        'g=$(grep -h -e ^graphroot /etc/containers/storage.conf /usr/share/containers/storage.conf 2>/dev/null | head -1); '
        f'g=/${{g#*/}}; g=${{g%%[!/a-zA-Z0-9._-]*}}; [ "$g" != / ] || g={ROOT_STORE}',
        f'if command -v podman >/dev/null 2>&1; then {_say("asked podman")}; if [ -d "$g" ]; then {_names("podman", "root")}; fi; fi',
        _docker("root"),
        'if command -v setpriv >/dev/null 2>&1; then { getent passwd 2>/dev/null || cat /etc/passwd; } | while IFS=: read -r n p q i c h s; do '
        '[ "$q" = 0 ] && continue; [ -d "$h/.local/share/containers/storage" ] || continue; '
        + _own_list("$h", "$n", "setpriv --reuid $q --regid $i --clear-groups ") + "; done; fi",
    ])


def user_part(with_root: bool) -> list[str]:
    """The parts of the scan's one line that run as the account that logged in. `with_root`: what root reads is asked
    for elsewhere in the line (collect/linux.security_part); without it, an account that is root reads it here."""
    parts = [
        _SETUP,
        'u=$(id -un 2>/dev/null); i=$(id -u 2>/dev/null)',
        _say("who $u $i"),
        f'for e in podman docker; do command -v $e >/dev/null 2>&1 && {_say("have $e $($e --version 2>/dev/null | head -1)")}; done',
        f'ps -eo user:32=,comm= 2>/dev/null | while read -r a b; do case "$b" in conmon|dockerd|containerd|crio) {_say("proc $a $b")};; esac; done',
        'if [ "$i" != 0 ]; then ' + _own_list("$HOME", "$u") + "; " + _docker("root") + "; fi",
    ]
    if not with_root:
        parts.append('if [ "$i" = 0 ]; then ' + root_script() + "; fi")
    parts.append(_say("end 1"))
    return parts


def root_part() -> str:
    """What root reads, as it is added to the command sudo runs inside a pair of double quotes."""
    return "; " + _dq(root_script())


def _own_names(text: str) -> list[str]:
    """The names in a person's containers.json. Anything else in it is left alone."""
    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        return []
    names = []
    for row in rows if isinstance(rows, list) else []:
        listed = row.get("names") if isinstance(row, dict) else None
        names += [name for name in listed if isinstance(name, str)] if isinstance(listed, list) else []
    return names


def parse(lines: list[str] | None) -> dict | None:
    """The lines a host printed behind our mark -> {account, as_root, engines, containers, unread}. None when the host
    printed nothing of it (the scan did not ask, or the host's shell could not)."""
    if not lines:
        return None
    account, as_root = "", False
    engines: dict[str, str] = {}
    processes: dict[str, set] = {}
    asked: set[str] = set()
    found: dict[tuple, dict] = {}

    def add(engine: str, owner: str, name: str) -> None:
        if NAME.fullmatch(name) and len(found) < NAMES_LIMIT:
            found.setdefault((engine, owner, name), {"engine": engine, "owner": owner[:150], "name": name})

    for line in lines:
        kind, _, rest = line.partition(" ")
        first, _, more = rest.partition(" ")
        if kind == "who":
            account, as_root = first[:150], as_root or more.strip() == "0"
        elif kind == "root":
            as_root = True
        elif kind == "have" and first in ("podman", "docker"):
            engine = "podman" if "podman" in more.lower() else first
            version = re.search(r"\d+(\.\d+)+", more)
            engines.setdefault(engine, version.group(0)[:20] if version else "")
        elif kind == "proc":
            engine = ENGINE_PROCESSES.get(more.strip())
            if engine:
                processes.setdefault(engine, set()).add(first)
        elif kind == "asked":
            asked.add(first)
        elif kind == "name" and first in ("podman", "docker"):
            owner, _, names = more.partition(" ")
            for name in re.split(r"[\s,\[\]]+", names):
                add(first, owner, name)
        elif kind == "list":
            asked.add(f"podman of {first}")
            for name in _own_names(more):
                add("podman", first, name)

    unread = []
    if "podman" in engines and "podman" not in asked:
        unread.append("Root's Podman containers were not read: use a scan account with sudo.")
    if "docker" in engines and "docker" not in asked:
        unread.append("Docker did not answer, so its containers were not read" + ("." if as_root else ": use a scan account with sudo."))
    others = sorted(who for who in processes.get("podman", ()) if who != "root" and f"podman of {who}" not in asked)
    if others:
        unread.append(f"Containers of {', '.join(others[:10])} are running and were not read.")
    for engine, label in (("containerd", "containerd"), ("cri-o", "CRI-O")):
        if engine in processes and not (engine == "containerd" and "docker" in engines):        # (Docker runs on containerd)
            unread.append(f"{label} runs on this host (Kubernetes): its containers are not read.")
    return {
        "account": account, "as_root": as_root, "unread": unread,
        "engines": [{"engine": engine, "version": version} for engine, version in sorted(engines.items())],
        "containers": sorted(found.values(), key=lambda c: (c["name"].lower(), c["engine"], c["owner"])),
    }


def keep(record, lines: list[str] | None, now) -> dict | None:
    """Keep what a scan read on the host `record` (collect.HostFacts) in place of what the last one read. Where this
    scan read nothing of containers, what is on file stays."""
    from .models import Reading

    read = parse(lines)
    if read is None:
        return None
    if read["engines"] or read["containers"] or read["unread"]:
        Reading.objects.update_or_create(facts=record, defaults={**read, "system": record.system, "read_at": now})
    else:
        Reading.objects.filter(facts=record).delete()
    return read


def summary(read: dict) -> str:
    """One line for the scan's log."""
    count = len(read["containers"])
    return f"{count} container{'s' if count != 1 else ''}" + (f"; {' '.join(read['unread'])}" if read["unread"] else "")
