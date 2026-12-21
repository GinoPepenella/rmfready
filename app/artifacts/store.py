"""Where the original of every artifact lies, and what is looked at before a file is let in.

A file is kept under the name of its own SHA-256, in a folder of the data directory that nothing serves and nothing
executes from (`settings.EVIDENCE_DIR`). The name a person gave it is a column in the database and never a path. Two
artifacts with the same content share one file. A file is written once and never changed.

A device's configuration holds secrets of its own (password hashes, community strings, keys). Such a file is sealed
where it lies, by the means the installation protects a stored credential with (core/secrets.py): the installation's key
in the container deployment. Where the installation has
no such key the file lies as it is, as safe as the data folder, and the artifact says so (`sealed` is False).

What is looked at before a file is accepted (`inspect`): its size, that it is not a program or a script, that an
archive is not passed off as evidence, and what it is by its first bytes rather than by its name. The readers
themselves are the ones Import uses (ingest/pipeline.py): the same hardened XML parser, the same limits.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings

CHUNK = 1024 * 1024
# What a file that is evidence for a person to read may be called. (What the application reads is told by its content.)
DOCUMENT_EXTENSIONS = {".pdf", ".docx", ".doc", ".xlsx", ".xlsm", ".xls", ".pptx", ".ppt", ".vsdx", ".vsd", ".drawio", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                       ".txt", ".log", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".md", ".rtf", ".odt", ".ods", ".cfg", ".conf", ".config", ".out", ".cli",
                       ".ckl", ".cklb", ".nessus", ".audit", ".yaml", ".yml", ".msg", ".eml"}
# The first bytes of what is never evidence: a program, a library, an installer, a script that names its interpreter.
EXECUTABLE = ((b"MZ", "a Windows program"), (b"\x7fELF", "a Linux program"), (b"\xca\xfe\xba\xbe", "a program"), (b"\xcf\xfa\xed\xfe", "a macOS program"),
              (b"\xfe\xed\xfa\xce", "a macOS program"), (b"\xfe\xed\xfa\xcf", "a macOS program"), (b"#!", "a script"), (b"\xd0\xcf\x11\xe0MSI", "an installer"))
SCRIPT_EXTENSIONS = {".exe", ".dll", ".msi", ".bat", ".cmd", ".com", ".scr", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh", ".bash", ".py",
                     ".pl", ".rb", ".jar", ".apk", ".app", ".bin", ".so", ".dylib", ".lnk", ".reg", ".iso", ".img"}
ARCHIVE_SIGNATURES = (b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c", b"Rar!")
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".xlsm", ".pptx", ".vsdx", ".odt", ".ods", ".drawio"}       # (zip containers that are documents)
# What a file with a given ending has to begin with, where the ending promises a format: a picture that is not one is
# refused rather than kept under a name that says something else.
SIGNATURES = {".pdf": (b"%PDF-",), ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",), ".gif": (b"GIF87a", b"GIF89a"),
              ".docx": (b"PK\x03\x04",), ".xlsx": (b"PK\x03\x04",), ".xlsm": (b"PK\x03\x04",), ".pptx": (b"PK\x03\x04",), ".vsdx": (b"PK\x03\x04",),
              ".doc": (b"\xd0\xcf\x11\xe0",), ".xls": (b"\xd0\xcf\x11\xe0",), ".ppt": (b"\xd0\xcf\x11\xe0",), ".vsd": (b"\xd0\xcf\x11\xe0",)}


class Refused(ValueError):
    """A file that is not accepted as evidence, with the reason in words."""


@dataclass
class Looked:
    kind: str            # an artifacts.Artifact.Kind value the content shows, or '' where only a person can say
    detected: bool


def root() -> Path:
    path = Path(settings.EVIDENCE_DIR)
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def max_bytes() -> int:
    return int(getattr(settings, "MAX_UPLOAD_MB", 2048)) * 1024 * 1024


def display_name(name: str) -> str:
    """A file's name as it is shown: the last part of what the browser sent, without control characters."""
    base = os.path.basename((name or "upload").replace("\\", "/"))
    base = re.sub(r"[\x00-\x1f\x7f]", "", base).strip() or "upload"
    return base[:255]


def inspect(head: bytes, name: str, size: int) -> Looked:
    """What a file is, by its first bytes; raises Refused for what is not evidence."""
    from ingest import pipeline

    if size <= 0:
        raise Refused("The file is empty.")
    if size > max_bytes():
        raise Refused(f"The file is larger than {max_bytes() // (1024 * 1024):,} MB.")
    extension = os.path.splitext(name.lower())[1]
    for signature, what in EXECUTABLE:
        if head.startswith(signature):
            raise Refused(f"The file is {what}, not evidence: it is not kept.")
    if extension in SCRIPT_EXTENSIONS:
        raise Refused(f"A {extension} file is a program or a script, not evidence: it is not kept. Upload what it produced.")
    found = pipeline.sniff(head, name)
    if found == pipeline.ZIP and extension not in OFFICE_EXTENSIONS:
        raise Refused("An archive is not kept as one artifact: upload the files inside it, so that each is read, dated and tied to its system. "
                      "(Import takes a whole archive for an ATO.)")
    if any(head.startswith(signature) for signature in ARCHIVE_SIGNATURES) and extension not in OFFICE_EXTENSIONS:
        raise Refused("An archive is not kept as one artifact: upload the files inside it.")
    readable = {pipeline.CKL: "ckl", pipeline.CKLB: "cklb", pipeline.XCCDF: "xccdf", pipeline.INSPEC: "inspec", pipeline.NESSUS: "nessus", pipeline.NETWORK: "network"}
    if found in readable:
        return Looked(readable[found], True)
    if found == pipeline.SHEET and extension in (".csv", ".tsv") and _scan_export(head):
        return Looked("nessuscsv", True)
    if extension and extension not in DOCUMENT_EXTENSIONS:
        raise Refused(f"A {extension} file is not a kind of evidence that is kept: a checklist, a scan, a configuration, a report, a document or a picture is.")
    wanted = SIGNATURES.get(extension)
    if wanted and not any(head.startswith(signature) for signature in wanted):
        raise Refused(f"The file is named {extension} and is not one: its content is something else.")
    return Looked("", False)


def _scan_export(head: bytes) -> bool:
    """Is a CSV the export of scan results (Nessus, Tenable.sc)? By its header row, as Import tells it."""
    try:
        first = head.split(b"\n", 1)[0].decode("utf-8", "replace").lower()
    except Exception:  # noqa: BLE001
        return False
    return "plugin" in first and ("severity" in first or "risk" in first) and ("host" in first or "ip address" in first or "dns name" in first)


def put(fileobj, *, seal: bool = False) -> tuple[str, int, str, bool]:
    """Keep a file: (where it lies under the root, its size, its SHA-256, whether it is sealed there).

    The content is written beside its place first and moved into it whole, so a file that is there is complete. A file
    that is to be sealed is read into memory (a configuration is small; `netparse.MAX_BYTES` bounds it before this is
    called)."""
    folder = root()
    digest = hashlib.sha256()
    size = 0
    chunks = fileobj.chunks() if hasattr(fileobj, "chunks") else iter(lambda: fileobj.read(CHUNK), b"")
    handle, temporary = tempfile.mkstemp(prefix="incoming-", dir=folder)
    try:
        with os.fdopen(handle, "wb") as out:
            for chunk in chunks:
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes():
                    raise Refused(f"The file is larger than {max_bytes() // (1024 * 1024):,} MB.")
                digest.update(chunk)
                out.write(chunk)
        name = digest.hexdigest()
        sealed = False
        if seal:
            from core import secrets

            plain = Path(temporary).read_bytes()
            stored = secrets.protect_bytes(plain)
            sealed = secrets.sealed_bytes(stored)
            if sealed:
                Path(temporary).write_bytes(stored)
        relative = Path(name[:2]) / name[2:4] / (name + (".sealed" if sealed else ""))
        target = folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            os.unlink(temporary)                         # the same content is on file already: one copy serves both
        else:
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
        return str(relative), size, name, sealed
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def path_of(artifact) -> Path | None:
    if not artifact.stored_path:
        return None
    path = (root() / artifact.stored_path).resolve()
    if root().resolve() not in path.parents:              # (a stored path is one this module made: this only refuses a row somebody tampered with)
        return None
    return path if path.is_file() else None


def read(artifact) -> bytes:
    """The original's bytes, unsealed. Raises FileNotFoundError when the file is gone, SecretError when it cannot be unsealed here."""
    path = path_of(artifact)
    if path is None:
        raise FileNotFoundError(artifact.name)
    data = path.read_bytes()
    if artifact.sealed:
        from core import secrets

        return secrets.reveal_bytes(data)
    return data


def copy_to(artifact, target: Path) -> None:
    """Put the original, as it was uploaded, at `target` for a reader to open (the import's own working folder). A file
    that is not sealed is linked rather than copied where the file system allows it: a scan of some hundred megabytes is
    then not written a second time."""
    path = path_of(artifact)
    if path is None:
        raise FileNotFoundError(artifact.name)
    target.parent.mkdir(parents=True, exist_ok=True)
    if artifact.sealed:
        target.write_bytes(read(artifact))
        os.chmod(target, 0o600)
        return
    try:
        os.link(path, target)
    except OSError:
        shutil.copyfile(path, target)


def remove(artifact) -> bool:
    """Delete the original of a withdrawn artifact, unless another artifact holds the same content. True when it is gone."""
    from .models import Artifact

    path = path_of(artifact)
    if path is None:
        return True
    if Artifact.objects.filter(stored_path=artifact.stored_path, withdrawn_at__isnull=True).exclude(pk=artifact.pk).exists():
        return False
    try:
        path.unlink()
    except OSError:
        return False
    return True


def usage() -> tuple[int, int]:
    """(files, bytes) the repository holds on disk."""
    files = size = 0
    for path in root().rglob("*"):
        if path.is_file() and not path.name.startswith("incoming-"):
            files += 1
            size += path.stat().st_size
    return files, size
