"""Reading a STIG archive: DISA's quarterly SRG-STIG library, one product's .zip, or a single XCCDF file.

Kept apart from stigs/library.py because it touches no database: tools/build_stig_library.py reads the
library with exactly this code when a release is built, and the server reads it with the same code when
a newer library is imported.
"""
from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

from .parsers import ChecklistParseError, ParsedStig, parse_xccdf

LIBRARY_NAME = re.compile(r"SRG[-_ ]?STIG[-_ ]?Library[-_ ]*([A-Za-z]+)[-_ ]*(\d{4})", re.I)
MAX_DEPTH = 3
MAX_MEMBERS = 20000
MAX_BYTES = 8 * 1024**3


class LibraryError(ValueError):
    """A library archive that cannot be read, with a reason a person can act on."""


def library_label(filename: str) -> str:
    """'U_SRG-STIG_Library_October_2026(1).zip' -> 'October 2026' ('' when the name does not say)."""
    found = LIBRARY_NAME.search(filename or "")
    return f"{found.group(1).capitalize()} {found.group(2)}" if found else ""


def is_library_name(filename: str) -> bool:
    return bool(LIBRARY_NAME.search(filename or ""))


NOTHING_FOUND = ("No STIG benchmark (XCCDF) was found in the file. Give DISA's U_SRG-STIG_Library_<Month>_<Year>.zip, "
                 "a STIG's .zip, or its -xccdf.xml.")


def iter_archive(path, stats: dict | None = None):
    """Yield every benchmark in a STIG archive: DISA's whole library, one product's .zip, or a single XCCDF file.

    One XCCDF file is read at a time, nested archives included; nothing is written to disk and the archive is
    never held whole. `stats` (archives, files, unreadable) is filled in as the reading goes.
    """
    path = Path(path)
    stats = stats if stats is not None else {}
    for key in ("archives", "files", "unreadable"):
        stats.setdefault(key, 0)
    budget = {"members": 0, "bytes": 0}

    def take(blob: bytes, name: str):
        stats["files"] += 1
        try:
            _results, found = parse_xccdf(io.BytesIO(blob), name)
        except ChecklistParseError:
            stats["unreadable"] += 1
            return []
        return found

    def walk(zf: zipfile.ZipFile, depth: int):
        stats["archives"] += 1
        for member in zf.infolist():
            if member.is_dir():
                continue
            budget["members"] += 1
            budget["bytes"] += member.file_size
            if budget["members"] > MAX_MEMBERS or budget["bytes"] > MAX_BYTES:
                raise LibraryError("The archive is larger than a STIG library can be; it was not read.")
            lower = member.filename.lower()
            if lower.endswith(".zip"):
                if depth >= MAX_DEPTH:
                    continue
                try:
                    inner = zipfile.ZipFile(io.BytesIO(zf.read(member)))
                except zipfile.BadZipFile:
                    stats["unreadable"] += 1
                    continue
                with inner:
                    yield from walk(inner, depth + 1)
            elif lower.endswith(".xml") and "xccdf" in lower:
                yield from take(zf.read(member), member.filename.rsplit("/", 1)[-1])

    with open(path, "rb") as fh:
        head = fh.read(4)
    if head[:2] == b"PK":
        try:
            with zipfile.ZipFile(path) as zf:
                yield from walk(zf, 0)
        except zipfile.BadZipFile as exc:
            raise LibraryError(f"Not a readable ZIP archive: {exc}") from exc
    else:
        yield from take(path.read_bytes(), path.name)


def read_archive(path) -> tuple[list[ParsedStig], dict]:
    """Every benchmark of a STIG archive at once, with the reading's figures (what a release build needs)."""
    stats: dict = {}
    found = list(iter_archive(path, stats))
    if not found:
        raise LibraryError(NOTHING_FOUND)
    return found, stats
