"""The package repositories the organization installs from, and where the packages on the hosts came from.

An RPM database does not record where a package was installed from. What can be told is whether the repositories
offer that very build (name, version, release, architecture and build time), and, when they do not, what the package
is signed with. Both the reading of a repository (its repodata, over https or from a folder) and the judging of a
package are the Software Baseline Tool's own code (collect/swb/swb_source.py, its "RPM source check"),
called here unchanged:

    In the repositories   the same build as a package a repository offers
    Likely from outside   the same version but another build (rebuilt or altered), or not offered and unsigned or
                          signed with a key that is on no package of the repositories
    To review             not offered, but signed with a trusted key: a version since removed from the repositories,
                          or install media

What it cannot show: a package copied in by hand that is identical to one in a repository (it is the same package).

RMF Ready keeps the repositories (Repository, in the administrator console), reads them in the background, and keeps
the result for each ATO (SourceCheck) so that the pages and the ISSM review open at once.
"""
from __future__ import annotations

import logging
import os
import threading
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone
from pathlib import Path

from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

from core.models import Setting

from .models import HostFacts, HostSoftware, Repository, SourceCheck
from .swb import swb_rpm, swb_source

log = logging.getLogger("rmfready.collect")

TRUSTED_KEYS = "collect.trusted_keys"       # core.Setting: signing keys trusted besides those seen on the repositories' packages
STALE = timedelta(hours=24)                 # a list older than this is read again before a pull is held against it
CUT_OFF = timedelta(minutes=45)             # a reading that has not ended by then was cut off (the program was closed)
MAX_FINDINGS = 4000
MATCHED, OUTSIDE, REVIEW = "matched", "outside", "review"
RESULTS = {swb_source.OUTSIDE: OUTSIDE, swb_source.REVIEW: REVIEW}
LABELS = {MATCHED: "In the repositories", OUTSIDE: "Likely from outside", REVIEW: "To review"}
_reading = threading.Lock()


# --------------------------------------------------------------------------- #
# The tool's code, as it is driven from here
# --------------------------------------------------------------------------- #
_tool_decompressed = swb_source._decompressed


def _decompressed(path):
    """As the tool's, and a package list compressed with zstd (what createrepo_c writes since 1.0) is read by Python
    itself where it can (3.14 and later): the tool calls the `zstd` program, which a Windows computer does not have."""
    with open(path, "rb") as handle:
        magic = handle.read(4)
    if magic == b"\x28\xb5\x2f\xfd":
        try:
            from compression import zstd
        except ImportError:
            return _tool_decompressed(path)
        return zstd.open(path, "rb")
    return _tool_decompressed(path)


swb_source._decompressed = _decompressed


def _inside(url, base):
    """As the tool's (a package list must lie under the repository that names it), and right for a repository that is
    the root of its server too: the tool compares with "//" there, which nothing starts with, and so refuses
    http://server/ with "points outside the repository"."""
    import posixpath
    from urllib.parse import urlsplit

    u, b = urlsplit(url), urlsplit(base)
    root = posixpath.normpath(b.path or "/").rstrip("/") + "/"
    return (u.scheme, u.netloc) == (b.scheme, b.netloc) and (posixpath.normpath(u.path or "/") + "/").startswith(root)


swb_source._inside = _inside


def plain(text: str) -> str:
    """The tool's words with "the repositories" where it says Foreman (the server it was written for)."""
    return (text or "").replace("Foreman packages", "the repositories' packages").replace("Foreman", "the repositories")


def in_words(text: str) -> str:
    """What a server or the network said, with what to do about it in front where that is known."""
    import re

    lowered = text.lower()
    if "certificate_verify_failed" in lowered or "certificate verify failed" in lowered:
        why = re.search(r"certificate verify failed: ([^(\[]+)", text)
        return ("The server's certificate is not trusted by this computer" + (f" ({why.group(1).strip()})" if why else "") + ". Name the authority that issued "
                "it under Certificate authority file, or have it added to this computer's trusted authorities. [" + text.split(": [SSL", 1)[0][:300] + "]")
    if "getaddrinfo failed" in lowered or "name or service not known" in lowered or "nodename nor servname" in lowered or "name resolution" in lowered:
        return "No server of that name was found: check the address. [" + text[:300] + "]"
    if "timed out" in lowered:
        return "The server did not answer in time. [" + text[:300] + "]"
    if "connection refused" in lowered or "actively refused" in lowered:
        return "The server refused the connection: check the address and its port. [" + text[:300] + "]"
    return text


def cache_dir() -> Path:
    folder = Path(settings.DATA_DIR) / "collect" / "repos"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


class RepoProblem(ValueError):
    """A repository that cannot be used as it is named; the message is for the person."""


def is_address(source: str) -> bool:
    return (source or "").strip().lower().startswith(("http://", "https://", "mirrorlist+", "metalink+"))


def source_key(source: str) -> str:
    """What a repository's list is kept under, and what the tool is handed for it: an address as it is, a folder or
    file as this computer names it (a share by its UNC name, an NFS export by where it is mounted). Nothing is opened
    here: the list that was read stays the repository's list while its folder or its share cannot be reached."""
    from core import paths

    text = (source or "").strip()
    if not text or is_address(text):
        return text
    try:
        return paths.normalize(text).fs
    except paths.PathProblem:
        return text


def tool_source(source: str) -> str:
    """`source_key`, for a repository that is about to be read: with whether it can be. Raises RepoProblem with the
    reason when it cannot (no such folder, a server that may not read there, an address that names no server)."""
    from urllib.parse import urlsplit

    from core import paths
    from ingest import folders

    text = (source or "").strip()
    if not text:
        raise RepoProblem("Give the repository's address, or a folder or file on this computer.")
    if is_address(text):
        address = text.split("+", 1)[1] if text.lower().startswith(("mirrorlist+", "metalink+")) else text
        parts = urlsplit(address)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise RepoProblem("That address has no server name: it should look like https://server/path/to/the/repository/")
        if parts.username or parts.password:
            raise RepoProblem("Do not put a login in the address: it is not kept encrypted. A repository that needs one takes a client certificate.")
        return text
    try:
        location = paths.normalize(text)
    except paths.PathProblem as exc:
        raise RepoProblem(str(exc)) from exc
    try:
        folders.permitted(location)     # a server reads folders only from where its administrator allowed (as for imports)
    except paths.PathProblem as exc:
        if getattr(settings, "IMPORT_ROOTS", []):
            raise RepoProblem(str(exc)) from exc
        raise RepoProblem("This server reads no folder of its own until its administrator names where it may (RMFREADY_IMPORT_ROOTS in the "
                          "server's configuration): give the repository's address instead.") from exc
    try:
        paths.check(location)
    except paths.PathProblem as exc:
        raise RepoProblem(str(exc)) from exc
    return location.fs


def trusted_keys() -> list[str]:
    return [str(key) for key in (Setting.get(TRUSTED_KEYS, []) or []) if str(key).strip()]


def set_trusted_keys(text: str) -> tuple[list[str], list[str]]:
    """Keep the key ids a person typed (any separators). Returns (kept, what was not a key id)."""
    import re

    kept, refused = [], []
    for token in re.split(r"[\s,;]+", text or ""):
        key = token.strip().lower().removeprefix("0x")
        if not key:
            continue
        if re.fullmatch(r"[0-9a-f]{8,40}", key):
            if key not in kept:
                kept.append(key)
        else:
            refused.append(token)
    Setting.put(TRUSTED_KEYS, kept)
    return kept, refused


def forget(source: str) -> None:
    """Drop the list held for a source (a repository that was removed, or whose address was changed)."""
    for key in {source_key(source), (source or "").strip()}:
        try:
            os.remove(swb_source.cache_file(str(cache_dir()), key))
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Reading the repositories
# --------------------------------------------------------------------------- #
def sync(repo: Repository) -> bool:
    """Read one repository's package list into this computer's copy. On any failure the list read before is kept."""
    now = timezone.now()
    try:
        source = tool_source(repo.source)
        tls = {"ca": repo.ca_file.strip(), "cert": repo.client_cert.strip(), "key": repo.client_key.strip()}
        count = swb_source.refresh_source(source, str(cache_dir()), tls)
    except (RepoProblem, swb_source.SourceError) as exc:
        message = in_words(plain(str(exc)))
    except Exception as exc:  # noqa: BLE001 - whatever a server or a file does, the repository must not be left "being read"
        log.exception("the repository %s could not be read", repo.name)
        message = f"{exc.__class__.__name__}: {exc}"
    else:
        Repository.objects.filter(pk=repo.pk).update(status=Repository.Status.OK, packages=count, synced_at=timezone.now(), checked_at=now, message="")
        return True
    kept = " The list read before is still used." if Repository.objects.filter(pk=repo.pk).exclude(synced_at=None).exists() else ""
    Repository.objects.filter(pk=repo.pk).update(status=Repository.Status.FAILED, checked_at=now, message=(message[:700] + kept))
    return False


def recover() -> int:
    """Readings a process that is gone left as running."""
    return Repository.objects.filter(status=Repository.Status.SYNCING, checked_at__lt=timezone.now() - CUT_OFF).update(
        status=Repository.Status.FAILED, message="RMF Ready was stopped while this repository was being read. Read it again.")


def busy() -> bool:
    recover()
    return Repository.objects.filter(status=Repository.Status.SYNCING).exists()


def start(repos=None, *, inline: bool | None = None) -> int:
    """Read these repositories (every one that is switched on, when none is named) and then work out every ATO's
    packages again, in the background. Returns how many are being read."""
    chosen = list(Repository.objects.filter(enabled=True)) if repos is None else list(repos)
    ids = [repo.pk for repo in chosen]
    Repository.objects.filter(pk__in=ids).update(status=Repository.Status.SYNCING, checked_at=timezone.now(), message="")
    if inline if inline is not None else getattr(settings, "RUNNER_INLINE", False):
        _work(ids)
    else:
        threading.Thread(target=_work, args=(ids,), name="rmfready-repositories", daemon=True).start()
    return len(ids)


def _work(ids: list[int]) -> None:
    close_old_connections()
    try:
        with _reading:
            for repo in Repository.objects.filter(pk__in=ids):
                sync(repo)
            refresh_checks()
    except Exception:  # noqa: BLE001
        log.exception("reading the repositories failed")
        Repository.objects.filter(pk__in=ids, status=Repository.Status.SYNCING).update(status=Repository.Status.FAILED, message="Reading stopped on an error (see the program's log).")
    finally:
        close_old_connections()


def catalog():
    """What the repositories that are switched on offer, from the lists held here (None when there is no repository)."""
    sources = [source_key(repo.source) for repo in Repository.objects.filter(enabled=True)]
    return swb_source.Catalog(str(cache_dir()), sources) if sources else None


# --------------------------------------------------------------------------- #
# Holding an ATO's packages against them
# --------------------------------------------------------------------------- #
def inventories(system) -> list:
    """The RPM-based hosts of an ATO as the tool's check takes them (its HostInventory), from what they last listed."""
    names = {facts.key: facts.shown_name for facts in HostFacts.objects.filter(system=system)}
    out = []
    for host in HostSoftware.objects.filter(system=system, platform="linux"):
        rows = [(tuple(row) + ("",) * 10)[:10] for row in host.rows]
        if host.package_kind == "deb" or (not host.package_kind and not any(row[7] for row in rows)):
            continue                    # a Debian host: its packages are not RPMs, and no RPM repository says anything about them
        inventory = swb_source.HostInventory()
        inventory.path = host.key       # what the tool tells hosts apart by
        inventory.host = names.get(host.key, host.key)
        inventory.os = " ".join(x for x in (host.os_name, host.os_version) if x)
        inventory.collected = int(host.collected_at.timestamp()) if host.collected_at else 0
        inventory.keys = {str(key).lower(): str(owner) for key, owner in (host.keys or {}).items()}
        inventory.rows = [(str(r[0]), str(r[1]), str(r[2]), str(r[3] or ""), str(r[6] or ""), str(r[7] or ""), str(r[8] or ""), str(r[9] or "")) for r in rows if r[0]]
        if inventory.rows:
            out.append(inventory)
    return out


def _when(epoch: str):
    try:
        return datetime.fromtimestamp(int(epoch), dt_timezone.utc).date().isoformat() if str(epoch).isdigit() and int(epoch) > 0 else ""
    except (ValueError, OverflowError, OSError):
        return ""


def check(system, held=None) -> SourceCheck | None:
    """Work out where the packages on an ATO's hosts came from and keep the answer. None (and nothing kept) when
    there is no repository to hold them against or no host that listed RPMs."""
    held = held if held is not None else catalog()
    if held is not None and not any(status["fetched"] for status in held.status):
        held = None                     # not one list was ever read: nothing to hold a package against, and nothing is said of any
    found = inventories(system) if held is not None else []
    if held is None or not found:
        SourceCheck.objects.filter(system=system).delete()
        return None
    result = swb_source.run_check(found, held, trusted_keys())
    findings = [{
        "result": RESULTS[f["result"]], "name": f["name"], "version": f["version"], "arch": f["arch"], "vendor": f["vendor"] or "",
        "key": "" if f["key"] == swb_rpm.UNSIGNED else (f["key"] or ""), "unsigned": f["key"] == swb_rpm.UNSIGNED, "owner": f["owner"] or "",
        "why": plain(f["why"]), "hosts": sorted({inv.host for inv in f["hosts"]}, key=str.lower), "first": _when(f["first"]), "built": _when(f["built"]),
        "buildhost": f["buildhost"] or "", "offered": list(f["foreman"]),
    } for f in result["findings"]]
    sources = [{"name": repo.name, "packages": repo.packages, "synced": repo.synced_at.isoformat() if repo.synced_at else "", "status": repo.status}
               for repo in Repository.objects.filter(enabled=True)]
    by_os = [{"os": name, "hosts": row["hosts"], "packages": row["packages"], "matched": row["matched"],
              "share": round(row["matched"] * 100 / row["packages"]) if row["packages"] else 0} for name, row in sorted(result["by_os"].items())]
    keys = [{"key": "" if k["key"] in ("", swb_rpm.UNSIGNED) else k["key"], "unsigned": k["key"] == swb_rpm.UNSIGNED, "unknown": k["key"] == "",
             "owner": k["owner"] or "", "packages": len(k["packages"]), "hosts": len(k["hosts"]), "trusted": bool(k["trusted"])} for k in result["keys"]]
    counts = result["counts"]
    kept, _made = SourceCheck.objects.update_or_create(system=system, defaults={
        "ran_at": timezone.now(), "hosts": result["hosts"], "packages": sum(row["packages"] for row in result["by_os"].values()),
        "matched": counts.get("In Foreman", 0), "outside": sum(1 for f in findings if f["result"] == OUTSIDE), "review": sum(1 for f in findings if f["result"] == REVIEW),
        "findings": findings[:MAX_FINDINGS], "truncated": max(0, len(findings) - MAX_FINDINGS), "keys": keys[:400],
        "warnings": [plain(text) for text in result["warnings"]], "sources": sources, "by_os": by_os,
    })
    return kept


def refresh_checks() -> int:
    """Every ATO whose hosts listed packages, held against the repositories as they are now."""
    from core.models import System

    held = catalog()
    done = 0
    wanted = set(HostSoftware.objects.filter(platform="linux").values_list("system_id", flat=True))
    for system in System.objects.filter(pk__in=wanted):
        if check(system, held) is not None:
            done += 1
    SourceCheck.objects.exclude(system_id__in=wanted).delete()
    return done


def after_pull(system, say) -> SourceCheck | None:
    """At the end of a pull that listed software: read again the repositories whose list is old, then hold the
    ATO's packages against them. A repository that cannot be read is said, and the list read before is used."""
    if not Repository.objects.filter(enabled=True).exists():
        SourceCheck.objects.filter(system=system).delete()
        return None
    if not inventories(system):
        return None
    cutoff = timezone.now() - STALE
    with _reading:                      # (a reading that is under way in the background is waited for)
        repos = list(Repository.objects.filter(enabled=True))
        for repo in repos:
            if repo.synced_at is None or repo.synced_at < cutoff:
                Repository.objects.filter(pk=repo.pk).update(status=Repository.Status.SYNCING, checked_at=timezone.now(), message="")
                read = sync(repo)
                repo.refresh_from_db()
                say(f"repository {repo.name}: read again, {repo.packages:,} packages" if read else f"repository {repo.name}: could not be read ({repo.message})")
        kept = check(system)
    if kept is not None:
        read = sum(1 for repo in repos if repo.synced_at is not None)
        say(f"package sources: {kept.packages:,} installed packages on {kept.hosts} host(s) held against {read} repositor{'y' if read == 1 else 'ies'}: "
            f"{kept.outside} likely from outside, {kept.review} to review"
            + ("" if read == len(repos) else f" ({len(repos) - read} repositor{'y was' if len(repos) - read == 1 else 'ies were'} never read: what only they offer counts as offered by none)"))
    else:
        say("package sources: not one repository could be read, so nothing was judged (Scans, Package repositories, says why)")
    return kept
