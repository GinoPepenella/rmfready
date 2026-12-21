"""Opening the archives evidence arrives in: .zip, .tar (plain, or compressed with gzip, bzip2 or xz) and a single file
compressed on its own (`scan.nessus.gz`).

An archive is recognised by its first bytes, like every other file. Its members are handed out one at a time as open
streams; nothing is ever written to a path a member names, and the caller copies what it wants under a name of its own
(`pipeline.store`). 7-Zip and RAR archives are recognised so that the import can say what they are: reading them needs
a program this one does not carry, so they have to be unpacked first.
"""
from __future__ import annotations

import bz2
import gzip
import lzma
import os
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass
from typing import Callable, Iterator

ZIP, TAR, GZIP, BZIP2, XZ, SEVENZIP, RAR = "zip", "tar", "gzip", "bzip2", "xz", "7z", "rar"
READABLE = (ZIP, TAR, GZIP, BZIP2, XZ)
LABEL = {ZIP: ".zip", TAR: ".tar", GZIP: "gzip", BZIP2: "bzip2", XZ: "xz", SEVENZIP: "7-Zip", RAR: "RAR"}
# What a compressed single file is called once the compression's own suffix is taken off.
_SUFFIXES = {GZIP: (".gz", ".gzip"), BZIP2: (".bz2", ".bzip2"), XZ: (".xz", ".lzma")}
_TAR_SHORT = {".tgz": ".tar", ".tbz2": ".tar", ".tbz": ".tar", ".txz": ".tar"}


class ArchiveProblem(ValueError):
    """An archive that cannot be read, for a reason worth telling the person."""


# What reading a member raises when the archive is corrupt or ends early (each format has its own).
DAMAGED = (EOFError, tarfile.TarError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, gzip.BadGzipFile, OSError)


def archive_format(head: bytes) -> str | None:
    """What kind of archive begins with these bytes (None: not an archive). A workbook is a .zip too: the caller
    tells them apart before it asks."""
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return ZIP
    if head[:2] == b"\x1f\x8b":
        return GZIP
    if head[:3] == b"BZh" and head[3:4].isdigit():
        return BZIP2
    if head[:6] == b"\xfd7zXZ\x00":
        return XZ
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return SEVENZIP
    if head[:7] in (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01"):
        return RAR
    if len(head) >= 265 and head[257:262] == b"ustar":
        return TAR
    return None


@dataclass
class Member:
    name: str                     # the member's path inside the archive, with forward slashes
    size: int | None              # as the archive declares it; None where the format does not say (a compressed stream)
    encrypted: bool
    open: Callable[[], object]    # an open binary stream of the member's content; read it before asking for the next member
    modified: float | None = None  # when the file was last changed, as the archive records it (seconds since 1970); None: it does not say


def _stripped(name: str, fmt: str) -> str:
    base = os.path.basename(name.replace("\\", "/")) or "file"
    lower = base.lower()
    for suffix in _SUFFIXES[fmt]:
        if lower.endswith(suffix) and len(base) > len(suffix):
            return base[: -len(suffix)]
    return base + ".unpacked"


def _zip_time(info: zipfile.ZipInfo) -> float | None:
    """A .zip keeps a file's time as the wall-clock time of whoever packed it, and 1 January 1980 when it was given none."""
    if info.date_time[0] <= 1980:
        return None
    try:
        return time.mktime((*info.date_time, 0, 0, -1))
    except (OverflowError, ValueError):
        return None


def _zip_members(path) -> Iterator[Member]:
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveProblem(f"Not a readable .zip archive: {exc}") from exc
    with archive as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            yield Member(name=info.filename.replace("\\", "/"), size=info.file_size, encrypted=bool(info.flag_bits & 0x1),
                         open=lambda info=info: zf.open(info), modified=_zip_time(info))


def _tar_members(path) -> Iterator[Member]:
    try:
        archive = tarfile.open(path, mode="r:*")
    except (tarfile.TarError, OSError, EOFError, lzma.LZMAError) as exc:
        raise ArchiveProblem(f"Not a readable .tar archive: {exc}") from exc
    with archive as tf:
        try:
            for info in tf:
                if not info.isfile():
                    continue        # folders, links and devices: only plain files hold evidence
                yield Member(name=info.name.replace("\\", "/"), size=info.size, encrypted=False,
                             open=lambda info=info: tf.extractfile(info), modified=float(info.mtime) if info.mtime and info.mtime > 0 else None)
        except (tarfile.TarError, OSError, EOFError, lzma.LZMAError) as exc:
            raise ArchiveProblem(f"The .tar archive is damaged or cut short: {exc}") from exc


def _is_tar(path) -> bool:
    try:
        with tarfile.open(path, mode="r:*") as tf:
            tf.next()
        return True
    except (tarfile.TarError, OSError, EOFError, lzma.LZMAError):
        return False


def members(path, fmt: str, name: str = "") -> Iterator[Member]:
    """The files inside the archive at `path`. `name` is what the archive is called (for a single compressed file,
    its own name without the compression suffix is the member's)."""
    if fmt == ZIP:
        yield from _zip_members(path)
    elif fmt == TAR or (fmt in (GZIP, BZIP2, XZ) and _is_tar(path)):
        yield from _tar_members(path)
    elif fmt in (GZIP, BZIP2, XZ):
        opener = {GZIP: gzip.open, BZIP2: bz2.open, XZ: lzma.open}[fmt]
        inner = _stripped(name or str(path), fmt)
        lower = os.path.splitext(name.lower())[1]
        if lower in _TAR_SHORT:   # called .tgz, and still not a tar inside: say what was found
            raise ArchiveProblem(f"The file is compressed, but what is inside is not a .tar archive ({name}).")
        yield Member(name=inner, size=None, encrypted=False, open=lambda: opener(path, "rb"))
    elif fmt in (SEVENZIP, RAR):
        raise ArchiveProblem(f"A {LABEL[fmt]} archive cannot be opened here. Unpack it (or repack it as a .zip) and import the result.")
    else:
        raise ArchiveProblem("Not an archive.")


class Prefixed:
    """A stream whose first bytes were already read to see what it is: gives them back first, then the rest.

    A member of a compressed archive can only be read forwards, so it is looked at and copied in one pass.
    """

    def __init__(self, head: bytes, rest):
        self._head, self._rest = head, rest

    def read(self, size: int = -1) -> bytes:
        if self._head:
            if size is None or size < 0:
                out, self._head = self._head + self._rest.read(), b""
                return out
            out, self._head = self._head[:size], self._head[size:]
            return out
        return self._rest.read(size)

    def close(self) -> None:
        close = getattr(self._rest, "close", None)
        if close:
            close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
