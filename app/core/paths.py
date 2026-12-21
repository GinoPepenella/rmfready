"""A place as a person names it, turned into a path the file system opens.

People paste what they have: a drive letter, a share (`\\\\fileserver\\scans\\2026`), an address copied from a browser
or a ticket (`smb://fileserver/scans/2026`, `file:///C:/Evidence`), an NFS export (`nfs://filer/export/acas` or
`filer:/export/acas`), often between the quotation marks Windows puts around a copied path. All of them name a folder
this computer can already reach: the program opens it with the access of the person who is signed in. It never asks
for, stores or sends a share's credentials.

The functions take `windows` explicitly so that both behaviours can be tested on either platform.
"""
from __future__ import annotations

import ntpath
import os
import posixpath
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

IS_WINDOWS = sys.platform == "win32"
# Windows refuses a path longer than 260 characters unless it is written in the extended form.
LONG_PATH = 240
_DRIVE = re.compile(r"^[A-Za-z]:")
_NFS_COLON = re.compile(r"^([A-Za-z0-9][A-Za-z0-9.\-]*):(/.*)$")
_ENV_WIN = re.compile(r"%([A-Za-z_][A-Za-z0-9_()]*)%")


class PathProblem(ValueError):
    """A place that cannot be opened, said in words the person can act on."""


@dataclass(frozen=True)
class Location:
    shown: str   # as it is displayed and stored: the plain form a person recognises
    fs: str      # as it is handed to the file system (the extended form, on Windows, when the path is long)

    def __str__(self) -> str:
        return self.shown


def _strip(raw: str) -> str:
    text = (raw or "").strip()
    while len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    return text


def _expand(text: str, windows: bool, environ) -> str:
    if windows:
        text = _ENV_WIN.sub(lambda m: environ.get(m.group(1), environ.get(m.group(1).upper(), m.group(0))), text)
    else:
        text = re.sub(r"\$(\w+)|\$\{(\w+)\}", lambda m: environ.get(m.group(1) or m.group(2), m.group(0)), text)
    if text == "~" or text.startswith(("~/", "~\\")):
        home = environ.get("USERPROFILE" if windows else "HOME", "")
        if home:
            text = home + text[1:]
    return text


def _unc(host: str, parts: str) -> str:
    """\\\\host\\share\\rest from a host and a slash-separated remainder."""
    rest = [p for p in parts.replace("\\", "/").split("/") if p]
    return "\\\\" + "\\".join([host, *rest])


def _posix_mount_for(host: str, export: str, mounts: list[tuple[str, str]]) -> str | None:
    """Where `host:/export...` is mounted on this (POSIX) machine: the longest export that is a prefix of it."""
    wanted = posixpath.normpath("/" + export.strip("/"))
    best = None
    for source, target in mounts:
        m = _NFS_COLON.match(source)
        if not m or m.group(1).lower() != host.lower():
            continue
        exported = posixpath.normpath(m.group(2))
        if wanted == exported or wanted.startswith(exported.rstrip("/") + "/"):
            if best is None or len(exported) > len(best[0]):
                best = (exported, target)
    if best is None:
        return None
    return posixpath.normpath(best[1] + "/" + wanted[len(best[0]):])


def _read_mounts() -> list[tuple[str, str]]:
    try:
        with open("/proc/mounts", encoding="utf-8", errors="replace") as fh:
            return [(parts[0], parts[1].replace("\\040", " ")) for parts in (line.split() for line in fh) if len(parts) >= 2]
    except OSError:
        return []


def _gvfs_share(host: str, share: str, rest: str) -> str | None:
    """A share the desktop session mounted (Files > Other Locations): where GVFS exposes it."""
    try:
        base = Path(f"/run/user/{os.getuid()}/gvfs")
    except AttributeError:
        return None
    if not base.is_dir():
        return None
    for entry in base.iterdir():
        name = entry.name.lower()
        if name.startswith("smb-share:") and f"server={host.lower()}" in name and f"share={share.lower()}" in name:
            return str(entry / rest) if rest else str(entry)
    return None


def normalize(raw: str, *, windows: bool | None = None, environ=None, mounts: list[tuple[str, str]] | None = None) -> Location:
    """The folder or file `raw` names. Raises PathProblem when it names nothing this computer can open."""
    windows = IS_WINDOWS if windows is None else windows
    environ = os.environ if environ is None else environ
    text = _strip(raw)
    if not text:
        raise PathProblem("Type or choose the folder to import from.")
    text = _expand(text, windows, environ)
    lowered = text.lower()

    if lowered.startswith("file:"):
        parts = urlsplit(text)
        path = unquote(parts.path)
        if parts.netloc and parts.netloc.lower() != "localhost":
            text = _unc(parts.netloc, path) if windows else "//" + parts.netloc + path
        elif windows:
            text = path.lstrip("/") if _DRIVE.match(path.lstrip("/")) else path
        else:
            text = path
    elif lowered.startswith(("smb://", "cifs://")):
        parts = urlsplit(text)
        host, path = parts.hostname or "", unquote(parts.path)
        if not host or not path.strip("/"):
            raise PathProblem("An smb:// address needs a server and a share: smb://server/share/folder.")
        if windows:
            text = _unc(host, path)
        else:
            share, _, rest = path.strip("/").partition("/")
            found = _gvfs_share(host, share, rest)
            if found is None:
                raise PathProblem(f"The share //{host}/{share} is not mounted on this computer. Mount it (or open it once in Files), "
                                  "then give the folder it is mounted on.")
            text = found
    elif lowered.startswith("nfs://") or (_NFS_COLON.match(text) and not (windows and _DRIVE.match(text) and len(text.split(":")[0]) == 1)):
        if lowered.startswith("nfs://"):
            parts = urlsplit(text)
            host, export = parts.hostname or "", unquote(parts.path)
        else:
            m = _NFS_COLON.match(text)
            host, export = m.group(1), m.group(2)
        if not host or not export.strip("/"):
            raise PathProblem("An NFS address needs a server and an export: nfs://server/export/folder.")
        if windows:
            text = _unc(host, export)   # Client for NFS reaches an export by its UNC name
        else:
            found = _posix_mount_for(host, export, _read_mounts() if mounts is None else mounts)
            if found is None:
                raise PathProblem(f"The export {host}:{export} is not mounted on this computer. Mount it, then give the folder it is mounted on.")
            text = found

    if windows:
        text = text.replace("/", "\\")
        if text.startswith("\\\\?\\"):
            text = text[4:]
            if text.upper().startswith("UNC\\"):
                text = "\\\\" + text[4:]
        if not (text.startswith("\\\\") or _DRIVE.match(text)):
            raise PathProblem(f"“{text}” is not a full path. Give a drive and a folder (D:\\Evidence) or a share (\\\\server\\share\\folder).")
        shown = ntpath.normpath(text)
        if _DRIVE.match(shown) and len(shown) == 2:
            shown += "\\"
        fs = shown
        if len(shown) >= LONG_PATH:
            fs = "\\\\?\\UNC\\" + shown[2:] if shown.startswith("\\\\") else "\\\\?\\" + shown
        return Location(shown=shown, fs=fs)

    if text.startswith("//"):
        # a share written with forward slashes means something only on Windows
        host, _, rest = text[2:].partition("/")
        share, _, more = rest.partition("/")
        found = _gvfs_share(host, share, more) if host and share else None
        if found is None:
            raise PathProblem(f"The share {text} is not mounted on this computer. Mount it, then give the folder it is mounted on.")
        text = found
    if not text.startswith("/"):
        raise PathProblem(f"“{text}” is not a full path: it has to start at the root (/mnt/evidence/2026).")
    shown = posixpath.normpath(text)
    return Location(shown=shown, fs=shown)


# Windows error numbers a share answers with, in words (WinError on OSError).
_WIN_ERRORS = {
    5: "Windows denied access to it. Open it once in File Explorer to sign in to the share, or ask its owner for read access.",
    53: "The server was not found on the network. Check the server name and that this computer is connected.",
    64: "The connection to the server was lost. Try again when the network is steady.",
    67: "The server has no share by that name.",
    86: "The password Windows has for this share is not accepted any more. Open the share once in File Explorer to sign in again.",
    1219: "Windows is already connected to that server under another account. Disconnect that connection, or use the same account.",
    1326: "The share refused the account Windows offered. Open it once in File Explorer and sign in with an account that may read it.",
    1231: "The network location cannot be reached.",
    1908: "No sign-in server could be reached to check the account.",
}


def explain(exc: OSError, shown: str) -> str:
    """Why a place could not be read, for the person who named it."""
    code = getattr(exc, "winerror", None)
    if code in _WIN_ERRORS:
        return f"{shown} could not be opened. {_WIN_ERRORS[code]}"
    if isinstance(exc, FileNotFoundError):
        return f"{shown} does not exist, or the drive or share it is on is not connected."
    if isinstance(exc, PermissionError):
        return f"{shown} could not be opened: this account has no permission to read it."
    if isinstance(exc, NotADirectoryError):
        return f"{shown} is not a folder."
    return f"{shown} could not be opened: {exc.strerror or exc}"


def check(location: Location) -> str:
    """'dir' or 'file' for a place that can be read; raises PathProblem with the reason otherwise."""
    try:
        if os.path.isdir(location.fs):
            os.scandir(location.fs).close()   # proves it can be listed, not only that it exists
            return "dir"
        if os.path.isfile(location.fs):
            with open(location.fs, "rb"):
                pass
            return "file"
        os.stat(location.fs)                  # raises with the real reason (not found, access denied, no such server)
    except OSError as exc:
        raise PathProblem(explain(exc, location.shown)) from exc
    raise PathProblem(f"{location.shown} is neither a folder nor a file.")
