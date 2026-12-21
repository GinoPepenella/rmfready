"""Keeping a credential the program has to remember (the token of a monitoring connection).

On Windows the value is handed to the Data Protection API: Windows encrypts it with a key that belongs to the person
who is signed in, so the stored form is of no use to another account or on another computer, and the program holds no
key of its own to lose. Nothing here implements cryptography.

On a server (the container deployment) the value is sealed with a key of the installation's own: RMFREADY_SECRETS_KEY,
or the file RMFREADY_SECRETS_KEY_FILE names, which the setup makes and keeps outside the database. AES-256-CBC by the
system's OpenSSL (the `openssl` program, so the cipher is the operating system's and follows its FIPS mode) under a key
made for that one value, with an HMAC-SHA-256 over the result that is checked before anything is decrypted. A copy of the
database alone, a dump or a backup, therefore gives no credential away. Still no compiled dependency is added.

Without such a key (a development machine) the value is only kept out of plain sight and is as safe as the database file
it lies in. `scheme()` says which of the three applies, so that the page asking for a credential can say so too.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import shutil
import subprocess
import sys

DPAPI, PLAIN, SEALED = "dpapi", "plain", "ossl"
_ENTROPY = b"RMF Ready stored credential v1"


class SecretError(RuntimeError):
    """A stored credential that cannot be read back (saved by another Windows account, or on another computer)."""


def _master() -> bytes | None:
    """The installation's key for stored credentials, or None where none is configured."""
    text = os.environ.get("RMFREADY_SECRETS_KEY", "").strip()
    path = os.environ.get("RMFREADY_SECRETS_KEY_FILE", "").strip()
    if not text and path:
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read().strip()
        except OSError as exc:
            raise SecretError(f"The key for stored credentials could not be read from {path}: {exc.strerror or exc}.") from exc
    if not text:
        return None
    if len(text) < 32:
        raise SecretError("RMFREADY_SECRETS_KEY is too short to protect anything: it has to be at least 32 characters (the setup generates one).")
    return hashlib.sha256(text.encode("utf-8")).digest()


def _openssl() -> str | None:
    return shutil.which("openssl")


def scheme() -> str:
    if sys.platform == "win32":
        return DPAPI
    try:
        return SEALED if _master() is not None and _openssl() else PLAIN
    except SecretError:
        return PLAIN


def _aes(data: bytes, key: bytes, iv: bytes, decrypt: bool) -> bytes:
    """AES-256-CBC by the system's OpenSSL. The key on its command line is the key of this one value (`_seal`), which is
    no more than what the account that runs the program can read of its own environment anyway."""
    command = [_openssl() or "openssl", "enc", "-aes-256-cbc", "-nosalt", "-K", key.hex(), "-iv", iv.hex()] + (["-d"] if decrypt else [])
    try:
        done = subprocess.run(command, input=data, capture_output=True, timeout=20, check=False)  # noqa: S603 - a fixed program and arguments
    except (OSError, subprocess.SubprocessError) as exc:
        raise SecretError(f"OpenSSL could not be run to {'read back' if decrypt else 'protect'} a stored credential ({exc}).") from exc
    if done.returncode != 0:
        raise SecretError(f"OpenSSL could not {'read back' if decrypt else 'protect'} a stored credential: {done.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return done.stdout


def _keys(master: bytes, iv: bytes) -> tuple[bytes, bytes]:
    """(the key this one value is encrypted with, the key its seal is made with)."""
    return hmac.new(master, b"rmfready stored credential: encrypt" + iv, hashlib.sha256).digest(), hmac.new(master, b"rmfready stored credential: seal", hashlib.sha256).digest()


def _seal(raw: bytes, master: bytes) -> bytes:
    iv = os.urandom(16)
    key, mac_key = _keys(master, iv)
    body = iv + _aes(raw, key, iv, decrypt=False)
    return body + hmac.new(mac_key, body, hashlib.sha256).digest()


def _unseal(blob: bytes, master: bytes) -> bytes:
    if len(blob) < 16 + 16 + 32:
        raise SecretError("The stored credential is damaged; enter it again.")
    body, tag = blob[:-32], blob[-32:]
    iv = body[:16]
    key, mac_key = _keys(master, iv)
    if not hmac.compare_digest(tag, hmac.new(mac_key, body, hashlib.sha256).digest()):
        raise SecretError("The stored credential was sealed with another key than this installation's (RMFREADY_SECRETS_KEY changed, or the "
                          "database came from another installation); enter it again.")
    return _aes(body[16:], key, iv, decrypt=True)


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(raw: bytes) -> Blob:
        buffer = ctypes.create_string_buffer(raw, len(raw))
        return Blob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    source, entropy, out = blob(data), blob(_ENTROPY), Blob()
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN: never put a prompt in front of the person
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(source), "RMF Ready", ctypes.byref(entropy), None, None, flags, ctypes.byref(out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(source), None, ctypes.byref(entropy), None, None, flags, ctypes.byref(out))
    if not ok:
        raise SecretError(f"Windows could not {'protect' if protect else 'read back'} the stored credential (error {ctypes.get_last_error()}).")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, wintypes.HLOCAL))


def protect(plain: str) -> str:
    """The form in which a credential is stored. '' stays ''."""
    if not plain:
        return ""
    raw = plain.encode("utf-8")
    how = scheme()
    if how == DPAPI:
        return f"{DPAPI}:{base64.b64encode(_dpapi(raw, True)).decode('ascii')}"
    if how == SEALED:
        return f"{SEALED}:{base64.b64encode(_seal(raw, _master())).decode('ascii')}"
    return f"{PLAIN}:{base64.b64encode(raw).decode('ascii')}"


def reveal(stored: str) -> str:
    """The credential back from its stored form. Raises SecretError when this account cannot read it."""
    if not stored:
        return ""
    kind, _, body = stored.partition(":")
    try:
        raw = base64.b64decode(body.encode("ascii"), validate=True)
    except Exception as exc:
        raise SecretError("The stored credential is damaged; enter it again.") from exc
    if kind == DPAPI:
        if scheme() != DPAPI:
            raise SecretError("The credential was saved on a Windows computer and cannot be read here; enter it again.")
        return _dpapi(raw, False).decode("utf-8")
    if kind == SEALED:
        master = _master()
        if master is None:
            raise SecretError("The credential was sealed with this installation's key, and no key is configured now (RMFREADY_SECRETS_KEY); "
                              "restore the key, or enter the credential again.")
        return _unseal(raw, master).decode("utf-8")
    if kind == PLAIN:
        return raw.decode("utf-8")
    raise SecretError("The stored credential is in a form this version does not know; enter it again.")


# --------------------------------------------------------------------------- #
# A file, not a credential: evidence that holds secrets of its own (artifacts/store.py)
# --------------------------------------------------------------------------- #
_FILE_MAGIC = b"RMFREADY-SEALED-1\n"


def protect_bytes(raw: bytes) -> bytes:
    """A file's bytes in the form in which they are kept on disk: protected like a stored credential, by the same means
    (Windows' Data Protection API, or the installation's key through the system's OpenSSL). Where the installation has
    neither, the bytes are returned as they are, and `sealed_bytes` says so of them."""
    how = scheme()
    if how == DPAPI:
        return _FILE_MAGIC + b"dpapi\n" + _dpapi(raw, True)
    if how == SEALED:
        return _FILE_MAGIC + b"ossl\n" + _seal(raw, _master())
    return raw


def sealed_bytes(stored: bytes) -> bool:
    return stored.startswith(_FILE_MAGIC)


def reveal_bytes(stored: bytes) -> bytes:
    """A file's bytes back from the form `protect_bytes` gave them. Raises SecretError when they cannot be read here."""
    if not stored.startswith(_FILE_MAGIC):
        return stored
    how, _, body = stored[len(_FILE_MAGIC):].partition(b"\n")
    if how == b"dpapi":
        if scheme() != DPAPI:
            raise SecretError("The file was protected on a Windows computer and cannot be read here.")
        return _dpapi(body, False)
    if how == b"ossl":
        master = _master()
        if master is None:
            raise SecretError("The file was sealed with this installation's key, and no key is configured now (RMFREADY_SECRETS_KEY): restore the key.")
        try:
            return _unseal(body, master)
        except SecretError as exc:
            raise SecretError(str(exc).replace("stored credential", "stored file").replace("; enter it again.", ".")) from exc
    raise SecretError("The file is protected in a form this version does not know.")


def is_sealed(stored: str) -> bool:
    """Whether a stored credential is encrypted (by Windows, or with the installation's key) rather than only encoded."""
    return (stored or "").partition(":")[0] in (DPAPI, SEALED)


def reseal(stored: str) -> str:
    """A stored credential in the form this installation protects them with now ('' stays ''): what a value saved before
    a key was configured is brought up to."""
    if not stored or stored.partition(":")[0] == scheme():
        return stored
    return protect(reveal(stored))
