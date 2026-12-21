"""A whole program in one folder: a folder (or an archive) for each ATO.

An ISSO imports one boundary's evidence at a time (ingest/views.py). An ISSM is handed everything at once: a share, a
drive or a disc with a folder per ATO, each holding that ATO's checklists, scans, POA&M export and whatever else was
gathered. This module looks at such a folder, says which of its folders belongs to which ATO, and queues one import
per ATO, each exactly the import an ISSO would have started from that folder (every level of it, archives opened).
Nothing in the folder is changed, moved or deleted.

A folder belongs to an ATO when it is named as the ATO is (its acronym or its name, however punctuated), or when its
name begins with the ATO's acronym as a word of its own: "PRGM2", "prgm2", "PRGM2 2026-11", "PRGM2_scans.zip".
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from core.models import System

from .pipeline import ARCHIVE_EXTENSIONS

MAX_ENTRIES = 400
NEW, SKIP = "new", "skip"
_ACRONYM_OK = re.compile(r"[^A-Za-z0-9_.-]+")


@dataclass
class Entry:
    name: str                       # as it is named in the folder
    path: str                       # as it is handed to the import
    kind: str                       # folder | archive | loose (the files that lie directly in the program folder)
    system: System | None = None    # the ATO it was matched to
    files: int = 0                  # loose: how many files


@dataclass
class Plan:
    path: str = ""                  # the program folder, as it is shown
    entries: list = field(default_factory=list)
    hidden: int = 0                 # entries beyond what is listed
    problems: list = field(default_factory=list)

    @property
    def matched(self) -> int:
        return sum(1 for entry in self.entries if entry.system is not None)


def key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (text or "").lower())


def _stem(name: str) -> str:
    """A name without what makes it an archive: PRGM2.tar.gz -> PRGM2."""
    lowered = name.lower()
    for ending in (".tar.gz", ".tar.bz2", ".tar.xz"):
        if lowered.endswith(ending):
            return name[:-len(ending)]
    base, ext = os.path.splitext(name)
    return base if ext.lower() in ARCHIVE_EXTENSIONS else name


def is_archive(name: str) -> bool:
    return _stem(name) != name


def match(name: str, systems) -> System | None:
    """The ATO a folder or archive of this name belongs to, or None when it is none's or more than one's."""
    stem = _stem(name)
    wanted = key(stem)
    if not wanted:
        return None
    exact = [s for s in systems if wanted in (key(s.acronym), key(s.name)) or (s.package_id and wanted == key(s.package_id))]
    if len(exact) == 1:
        return exact[0]
    if exact:
        return None
    # the acronym as the first word: "PRGM2 2026-11", "PRGM2_scans", "prgm2-nov"; the longest acronym that fits wins
    begins = [s for s in systems if re.match(rf"^{re.escape(s.acronym)}(?![A-Za-z0-9])", stem.strip(), re.IGNORECASE)]
    if not begins:
        return None
    longest = max(len(s.acronym) for s in begins)
    best = [s for s in begins if len(s.acronym) == longest]
    return best[0] if len(best) == 1 else None


def look(path: str, systems=None) -> Plan:
    """What a program folder holds, a level deep. Raises PathProblem when it cannot be opened (or may not be, on a server)."""
    from core import paths

    from .folders import permitted

    location = paths.normalize(path)
    permitted(location)
    if paths.check(location) != "dir":
        raise paths.PathProblem(f"{location.shown} is one file, not a folder: import it into its ATO from the ISSO view (Import).")
    systems = list(System.objects.filter(is_active=True)) if systems is None else list(systems)
    plan = Plan(path=location.shown)
    folders, archives, loose = [], [], 0
    try:
        with os.scandir(location.fs) as listing:
            for item in listing:
                if item.name.startswith((".", "~$")) or item.name in ("System Volume Information", "$RECYCLE.BIN", "lost+found"):
                    continue
                try:
                    if item.is_dir():
                        folders.append(item.name)
                    elif item.is_file():
                        if is_archive(item.name):
                            archives.append(item.name)
                        else:
                            loose += 1
                except OSError:
                    plan.problems.append(f"{item.name} could not be looked at.")
    except OSError as exc:
        raise paths.PathProblem(paths.explain(exc, location.shown)) from exc
    separator = "\\" if ("\\" in location.shown and "/" not in location.shown) else "/"

    def inside(name: str) -> str:
        return location.shown.rstrip("\\/") + separator + name

    listed = [(name, "folder") for name in sorted(folders, key=str.lower)] + [(name, "archive") for name in sorted(archives, key=str.lower)]
    for name, kind in listed[:MAX_ENTRIES]:
        plan.entries.append(Entry(name=name, path=inside(name), kind=kind, system=match(name, systems)))
    plan.hidden = max(0, len(listed) - MAX_ENTRIES)
    if loose:
        plan.entries.append(Entry(name="", path=location.shown, kind="loose", files=loose))
    return plan


def suggestion(name: str, taken_acronyms: set[str], taken_names: set[str]) -> tuple[str, str]:
    """(acronym, name) for a new ATO made of a folder: what the folder is called, as far as an acronym may be."""
    stem = _stem(name).strip()
    acronym = _ACRONYM_OK.sub("-", stem).strip("-_.")[:40].rstrip("-_.") or "ATO"
    if not re.match(r"^[A-Za-z0-9]", acronym):
        acronym = ("A" + acronym)[:40]
    base, number = acronym, 2
    while acronym.lower() in taken_acronyms:
        tail = f"-{number}"
        acronym, number = base[:40 - len(tail)] + tail, number + 1
    title = stem[:160] or acronym
    base, number = title, 2
    while title.lower() in taken_names:
        tail = f" ({number})"
        title, number = base[:160 - len(tail)] + tail, number + 1
    return acronym, title
