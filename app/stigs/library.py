"""DISA's SRG-STIG library as reference data.

DISA republishes every STIG and SRG as one archive each quarter (U_SRG-STIG_Library_<Month>_<Year>.zip).
A release of RMF Ready carries the library that was current when it was built, reduced to what maps
a rule to a control: for every benchmark its identity and release, and for every rule its numbers, its
severity, its title and the CCIs it cites (app/refdata/stig_library.json.gz, tools/build_stig_library.py).
Loading it puts every STIG in the STIG library before a single checklist is uploaded: every rule is
known with its CCIs, and so with the controls it speaks to, and every benchmark's newest release is
known, so a checklist evaluated against an older one is flagged.

When DISA publishes the next library, upload its .zip on the STIG library page, or on the server run
`manage.py stig_library <the .zip>`. Either way the benchmarks in it are read with the same parser
as any uploaded STIG; a newer release becomes the newest known, its rules and their CCIs replace the
older ones, and every figure that depends on them is worked out again.
"""
from __future__ import annotations

import gzip
import hashlib
import json
from functools import lru_cache
from pathlib import Path

from django.conf import settings
from django.utils import timezone

from core.models import DataVersion, Setting

from .archive import NOTHING_FOUND, LibraryError, is_library_name, iter_archive, library_label, read_archive  # noqa: F401 (this module's interface)
from .parsers import ParsedFinding, ParsedStig

LIBRARY_FILE = Path(settings.BASE_DIR) / "refdata" / "stig_library.json.gz"
# What a vendor publishes itself in the same format (VMware's STIG Readiness Guides): tools/build_vendor_library.py
VENDOR_FILE = Path(settings.BASE_DIR) / "refdata" / "vendor_library.json.gz"
STATE_KEY = "stig_library"
SEVERITY = {"h": "high", "m": "medium", "l": "low"}


# --------------------------------------------------------------------------- #
# The library bundled with this release
# --------------------------------------------------------------------------- #
@lru_cache(maxsize=4)
def bundled_info(path: Path = LIBRARY_FILE) -> dict:
    """Name and size of a bundled library, without loading its rules ({} when the file is missing)."""
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return {}
    return {"library": payload.get("library", ""), "label": payload.get("label", ""), "built": payload.get("built", ""),
            "publisher": payload.get("publisher", ""), "source": payload.get("source", ""),
            "benchmarks": len(payload.get("benchmarks", [])), "rules": sum(len(b.get("rules", [])) for b in payload.get("benchmarks", [])),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _bundled_stigs(path: Path = LIBRARY_FILE) -> list[ParsedStig]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        payload = json.load(fh)
    stigs = []
    for b in payload["benchmarks"]:
        findings = [
            ParsedFinding(vuln_num=vuln, rule_id=rule_id, rule_ver=rule_ver, group_title=group, title=title,
                          severity=SEVERITY.get(sev, "medium"), ccis=[f"CCI-{int(n):06d}" for n in ccis])
            for vuln, rule_id, rule_ver, group, sev, title, ccis in b["rules"]
        ]
        stigs.append(ParsedStig(stig_id=b["id"], title=b["title"], version=b["v"], release=b["r"], release_info=b.get("info", ""),
                                findings=findings, id_reliable=True, publisher=b.get("pub", "")))
    return stigs


def load_bundled(force: bool = False) -> dict:
    """Put the bundled library in the STIG library, once per release of the file. Returns what was done."""
    info = bundled_info()
    if not info:
        return {"status": "missing"}
    state = Setting.get(STATE_KEY, {}) or {}
    if not force and state.get("bundled_sha256") == info["sha256"]:
        return {"status": "current", **info}
    summary = register(_bundled_stigs())
    # An uploaded library that is newer than the bundled one stays the one on record.
    newer_on_file = state.get("source") == "uploaded" and _order(state.get("label", "")) > _order(info["label"])
    state["bundled_sha256"] = info["sha256"]
    if not newer_on_file:
        state.update({"source": "bundled", "library": info["library"], "label": info["label"], "loaded_at": timezone.now().isoformat(),
                      "by": "", "benchmarks": summary["benchmarks"], "rules": summary["rules"], "created": summary["created"],
                      "updated": summary["updated"], "new_rules": summary["new_rules"]})
    Setting.put(STATE_KEY, state)
    DataVersion.bump()
    return {"status": "loaded", **info, **summary}


def load_vendor(force: bool = False) -> dict:
    """Put the bundled vendor library (VMware's STIG Readiness Guides) in the STIG library, once per release of the file.

    A benchmark is only ever moved forward: one that was uploaded here in a newer release than the bundled one stays
    as it is (stigs/services.py register_benchmarks).
    """
    info = bundled_info(VENDOR_FILE)
    if not info:
        return {"status": "missing"}
    state = Setting.get(STATE_KEY, {}) or {}
    if not force and state.get("vendor_sha256") == info["sha256"]:
        return {"status": "current", **info}
    summary = register(_bundled_stigs(VENDOR_FILE))
    state = Setting.get(STATE_KEY, {}) or {}
    state["vendor_sha256"] = info["sha256"]
    state["vendor"] = {"library": info["library"], "label": info["label"], "publisher": info["publisher"], "loaded_at": timezone.now().isoformat(),
                       "benchmarks": summary["benchmarks"], "rules": summary["rules"], "created": summary["created"], "updated": summary["updated"]}
    Setting.put(STATE_KEY, state)
    DataVersion.bump()
    return {"status": "loaded", **info, **summary}


_MONTHS = {m: i for i, m in enumerate(["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
                                       "november", "december"], start=1)}


def _order(label: str) -> tuple[int, int]:
    """'October 2026' -> (2026, 10), so that two library names can be told older from newer."""
    parts = (label or "").split()
    if len(parts) == 2 and parts[1].isdigit():
        return int(parts[1]), _MONTHS.get(parts[0].lower(), 0)
    return (0, 0)


# --------------------------------------------------------------------------- #
# Registering benchmarks, and keeping note of the library they came from
# --------------------------------------------------------------------------- #
def register(stigs) -> dict:
    """Add benchmarks to the STIG library, one at a time as they are handed over. Returns the totals of what changed."""
    from .services import cci_pks, register_benchmarks

    pks = cci_pks()
    totals = {"benchmarks": 0, "rules": 0, "new_rules": 0, "created": 0, "updated": 0, "older": 0, "unmapped": 0, "names": []}
    # one call per benchmark keeps each in its own short transaction, and lets `stigs` be a generator
    for stig in stigs:
        if not stig.findings:
            continue
        for entry in register_benchmarks([stig], pks)["benchmarks"]:
            totals["benchmarks"] += 1
            totals["rules"] += entry["rules"]
            totals["new_rules"] += entry["new_rules"]
            totals["unmapped"] += entry["unmapped"]
            totals["created"] += 1 if entry.get("created") else 0
            totals["updated"] += 1 if entry.get("updated") else 0
            totals["older"] += 0 if entry.get("newest") else 1
            if entry.get("updated") and len(totals["names"]) < 60:
                totals["names"].append(f"{entry['stig']} {entry.get('was', '')} -> {entry['version']}".replace("  ", " "))
    return totals


def note_import(filename: str, totals: dict, username: str = "") -> dict:
    """Record that a library archive was imported: which one, when, by whom, and what it changed."""
    state = Setting.get(STATE_KEY, {}) or {}
    state.update({"source": "uploaded", "library": Path(filename or "").name[:200], "label": library_label(filename),
                  "loaded_at": timezone.now().isoformat(), "by": username[:150], "benchmarks": totals.get("benchmarks", 0),
                  "rules": totals.get("rules", 0), "created": totals.get("created", 0), "updated": totals.get("updated", 0),
                  "new_rules": totals.get("new_rules", 0), "changes": list(totals.get("names", []))[:60]})
    Setting.put(STATE_KEY, state)
    return state


def status() -> dict:
    """What the STIG library page says about the library on file."""
    from .models import Benchmark, Checklist

    state = dict(Setting.get(STATE_KEY, {}) or {})
    loaded = state.get("loaded_at")
    if loaded:
        try:
            from datetime import datetime

            state["loaded"] = datetime.fromisoformat(loaded)
        except ValueError:
            state["loaded"] = None
    state["bundled"] = bundled_info()
    state["vendor_bundled"] = bundled_info(VENDOR_FILE)
    state["benchmarks_on_file"] = Benchmark.objects.count()
    state["outdated_checklists"] = sum(1 for c in Checklist.objects.select_related("benchmark").only(
        "version", "release", "benchmark__latest_version", "benchmark__latest_release") if c.is_outdated)
    return state


# --------------------------------------------------------------------------- #
# Importing a library archive from disk (what `manage.py stig_library` runs)
# --------------------------------------------------------------------------- #
def import_archive(path, username: str = "cli") -> dict:
    """Read a library archive from disk into the STIG library and bring every figure in line with it.

    The archive is worked through one benchmark at a time, so DISA's whole library needs little memory.
    """
    stats: dict = {}
    totals = register(iter_archive(path, stats))
    if not totals["benchmarks"]:
        raise LibraryError(NOTHING_FOUND)
    name = Path(path).name
    if is_library_name(name) or totals["benchmarks"] >= 50:
        note_import(name, totals, username)
    after_change()
    return {**totals, **stats, "library": name, "label": library_label(name)}


def after_change() -> None:
    """The library changed: the built-in capabilities mapped from its benchmarks follow the newest releases, and release
    figures, rule-to-control links and today's snapshots are worked out again."""
    try:
        from controls.refdata import sync_capabilities

        sync_capabilities()
    except Exception:  # the mappings as they were stay in force; the next start brings them in line
        import logging

        logging.getLogger(__name__).exception("could not bring the capability catalog in line with the library")
    DataVersion.bump()
    try:
        from posture.services import refresh_snapshots

        refresh_snapshots()
    except Exception:  # a trend point must never make a library import fail
        import logging

        logging.getLogger(__name__).exception("could not refresh the posture snapshots after a library import")
