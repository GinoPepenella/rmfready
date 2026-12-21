"""Connections this program makes to other servers (Splunk, ePO, Foreman, Tenable.sc, a package repository, the directory).

One way for all of them:

  * the server's certificate is always checked, against the authorities the system trusts, every PEM file in the CA folder
    (settings.CA_DIR: the certs folder beside docker-compose.yml) and the file named on the connection;
  * a redirect is not followed: it would carry the password or the token to another address;
  * an answer is read up to a size and for a time, and so is a whole reading: a server that sends without end, or a byte
    a minute, does not fill the memory or hold the worker.

A server that breaks a limit gives a URLError, which each client already turns into words for the person.
"""
from __future__ import annotations

import logging
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from django.conf import settings

log = logging.getLogger("rmfready.outgoing")

CHUNK = 256 * 1024
MAX_ANSWER = 64 * 1024 ** 2         # one answer that is kept in memory
MAX_VALUES = 5_000_000              # values in the JSON of a whole reading: each takes far more memory than it has letters
MAX_SECONDS = 3600                  # a whole reading
WHERE = ("Put the certificate of the authority that issued it (PEM) in the certs folder beside docker-compose.yml "
         "(/etc/rmfready/ca in the container) and try again")


def tls_context(ca_file: str = "") -> ssl.SSLContext:
    """How a server's certificate is checked. Raises OSError (ssl.SSLError is one) when `ca_file` cannot be read."""
    context = ssl.create_default_context()
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    folder = Path(settings.CA_DIR)
    for path in sorted(folder.glob("*")) if folder.is_dir() else []:
        if path.suffix.lower() in (".pem", ".crt", ".cer"):
            try:
                context.load_verify_locations(cafile=path)
            except OSError as exc:                  # one bad file must not stop every connection
                log.warning("%s is not a certificate in PEM form and is left out: %s", path, exc)
    return context


def ldap_tls(ca_file: str = "", valid_names: list[str] | None = None):
    """The same for ldap3, which makes a context of its own and takes the authorities as data."""
    from ldap3 import Tls

    authorities = b"".join(tls_context(ca_file).get_ca_certs(binary_form=True))
    return Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=authorities or None, valid_names=valid_names)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None             # the 3xx is the answer: no client takes it for what it asked for


def send(method: str, url: str, headers: dict, body: bytes | None, timeout: float, context):
    """Send one request and return the open answer, whatever its status (an HTTPError can be read like any other)."""
    if urllib.parse.urlsplit(url).scheme not in ("https", "http"):
        raise urllib.error.URLError("only https addresses are asked")
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    handlers = [urllib.request.HTTPSHandler(context=context)] if context is not None else []
    try:
        return urllib.request.build_opener(_NoRedirect, *handlers).open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return exc


def moved(host: str) -> str:
    """What to say of an answer that sends the request on to another address."""
    return f"{host} sends the request on to another address, which is not followed (it would take the password or token with it). Give the address it sends to"


def chunks(reply, most: int, seconds: float = MAX_SECONDS):
    """An answer as it arrives, up to `most` bytes and `seconds`. (The socket's own timeout only ends a silence.)"""
    end, size = time.monotonic() + seconds, 0
    while chunk := reply.read1(CHUNK):
        size += len(chunk)
        if size > most:
            raise urllib.error.URLError(f"it sent more than {most // 1024 ** 2:,} MB in one answer")
        if time.monotonic() > end:
            raise urllib.error.URLError(f"its answer was not complete after {round(seconds / 60)} minutes")
        yield chunk


def read(reply, most: int | None = None) -> bytes:
    return b"".join(chunks(reply, most or MAX_ANSWER))


def lines(reply, most: int | None = None):
    """The lines of an answer as they arrive. One line is at most MAX_ANSWER long."""
    rest = b""
    for chunk in chunks(reply, most or 4 * MAX_ANSWER):
        *whole, rest = (rest + chunk).split(b"\n")
        yield from whole
        if len(rest) > MAX_ANSWER:
            raise urllib.error.URLError("it sent a line without an end")
    if rest:
        yield rest


class Budget:
    """What a whole reading (one client, many requests) may take."""

    def __init__(self):
        self.end, self.values = time.monotonic() + MAX_SECONDS, 0

    def spend(self, body: bytes) -> None:
        """Count an answer before its JSON is read."""
        self.values += body.count(b",") + body.count(b"[") + body.count(b"{")
        if self.values > MAX_VALUES:
            raise urllib.error.URLError(f"it sent more than {MAX_VALUES:,} values")
        if time.monotonic() > self.end:
            raise urllib.error.URLError(f"reading it took longer than {MAX_SECONDS // 60} minutes")
