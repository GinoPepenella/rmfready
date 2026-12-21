"""Reading Foreman (and Red Hat Satellite) through its API, version 2: read-only GETs, nothing else.

    GET /api/status                         that the login works, and Foreman's version
    GET /katello/api/ping                   whether Katello (content management) is there: Satellite, or Foreman with Katello
    GET /api/hosts?per_page=…&page=…        every host the account may see, page by page, with what Katello adds to a host:
                                            its content view, lifecycle environment and content source, its errata, and its
                                            subscription facet (registered, last check-in)
    GET /api/hosts/:id                      a host whose list entry holds no content facet (an older Katello lists less)

The user name and password (or a personal access token in place of the password) go in a Basic Authorization header,
over https. Nothing is sent but those requests.
"""
from __future__ import annotations

import base64
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from core import outgoing
from epo.client import clean_url as _clean_url
from epo.client import parse_time as _parse_time

USER_AGENT = "RMF-Ready"
PAGE = 250
MAX_HOSTS = 50000
MAX_DETAILS = 300                   # hosts asked one by one at most, for what their list entry does not hold


class ForemanError(Exception):
    """Something a person can act on: the address, the account, the certificate, a permission."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


@dataclass
class Response:
    status: int
    body: bytes = b""


def _default_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: int, context) -> Response:
    with outgoing.send(method, url, headers, body, timeout, context) as reply:
        return Response(status=reply.status, body=outgoing.read(reply))


def clean_url(raw: str) -> str:
    """What a person typed, as the address requests go to: 'foreman.example.mil' -> 'https://foreman.example.mil'."""
    from epo.client import EpoError

    try:
        return _clean_url(raw)
    except EpoError as exc:
        raise ForemanError(str(exc)) from exc


def platform_of(os_name: str) -> str:
    text = (os_name or "").lower()
    if "windows" in text:
        return "windows"
    if any(word in text for word in ("linux", "red hat", "rhel", "rocky", "centos", "alma", "oracle", "suse", "ubuntu", "debian", "fedora")):
        return "linux"
    return ""


@dataclass
class Reading:
    version: str = ""
    katello: bool = False
    hosts: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def parse_time(value):
    """A time as Foreman writes it ('2026-12-08 10:11:12 UTC', or ISO 8601)."""
    if isinstance(value, str) and value.strip().endswith(" UTC"):
        value = value.strip()[:-4].replace(" ", "T", 1) + "+00:00"
    return _parse_time(value)


def _facet(entry: dict, name: str) -> dict:
    value = entry.get(name)
    return value if isinstance(value, dict) else {}


def host_entry(entry: dict) -> dict:
    """One host of Foreman's answer, as RMF Ready keeps it."""
    content, subscription = _facet(entry, "content_facet_attributes"), _facet(entry, "subscription_facet_attributes")
    environments = content.get("content_view_environments") if isinstance(content.get("content_view_environments"), list) else []
    view = content.get("content_view_name") or (_facet(content, "content_view").get("name") or "")
    stage = content.get("lifecycle_environment_name") or (_facet(content, "lifecycle_environment").get("name") or "")
    if environments and not view:
        names = [((item.get("content_view") or {}).get("name") or "") for item in environments if isinstance(item, dict)]
        stages = [((item.get("lifecycle_environment") or {}).get("name") or "") for item in environments if isinstance(item, dict)]
        view, stage = ", ".join(name for name in names if name), stage or ", ".join(name for name in stages if name)
    errata = content.get("errata_counts") if isinstance(content.get("errata_counts"), dict) else {}
    source = content.get("content_source_name") or (_facet(content, "content_source").get("name") or "")
    upgradable = content.get("upgradable_package_count")
    return {
        "id": int(entry.get("id") or 0), "name": str(entry.get("name") or ""), "ip": str(entry.get("ip") or ""), "mac": str(entry.get("mac") or ""),
        "os": str(entry.get("operatingsystem_name") or entry.get("operatingsystem_title") or ""), "organization": str(entry.get("organization_name") or ""),
        "location": str(entry.get("location_name") or ""), "hostgroup": str(entry.get("hostgroup_title") or entry.get("hostgroup_name") or ""),
        "lifecycle_environment": str(stage or ""), "content_view": str(view or ""), "content_source": str(source or ""),
        "registered": bool(subscription.get("uuid") or content.get("uuid") or subscription.get("registered_at")),
        "registered_at": parse_time(subscription.get("registered_at")), "last_checkin": parse_time(subscription.get("last_checkin")),
        "last_report": parse_time(entry.get("last_report")), "subscription_status": str(entry.get("subscription_status_label") or ""),
        "global_status": str(entry.get("global_status_label") or ""),
        "errata": {key: int(errata.get(key) or 0) for key in ("security", "bugfix", "enhancement") if key in errata},
        "upgradable": int(upgradable) if isinstance(upgradable, (int, float)) or (isinstance(upgradable, str) and upgradable.isdigit()) else None,
        "has_content": bool(content), "raw": {key: entry.get(key) for key in ("id", "name", "ip", "mac", "operatingsystem_name", "hostgroup_title", "organization_name",
                                                                              "location_name", "global_status_label", "subscription_status_label", "last_report", "comment")},
    }


@dataclass
class Client:
    base_url: str
    username: str = ""
    password: str = field(default="", repr=False)
    ca_file: str = ""
    timeout: int = 60
    transport: object = None
    budget: outgoing.Budget = field(default_factory=outgoing.Budget, repr=False)

    def __post_init__(self):
        self.base_url = clean_url(self.base_url)

    def _context(self, url: str):
        if not url.startswith("https://"):
            return None
        try:
            return outgoing.tls_context(self.ca_file)
        except OSError as exc:
            raise ForemanError(f"The certificate authority file {self.ca_file} could not be read: {exc}.") from exc

    def get(self, path: str, **query):
        """GET one address of the API and return what it answered, read as JSON. The only request this client makes."""
        url = f"{self.base_url}{path}" + (("?" + urllib.parse.urlencode(query)) if query else "")
        host = urllib.parse.urlsplit(url).netloc
        token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json", "Authorization": f"Basic {token}"}
        try:
            reply = (self.transport or _default_transport)("GET", url, headers, None, self.timeout, self._context(url))
            self.budget.spend(reply.body)
        except ssl.SSLCertVerificationError as exc:
            raise ForemanError(_untrusted(host, exc)) from exc
        except ssl.SSLError as exc:
            raise ForemanError(f"A secure connection to {host} could not be made ({exc.reason or exc}). Check the address.") from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise ForemanError(_untrusted(host, reason)) from exc
            if isinstance(reason, socket.gaierror):
                raise ForemanError(f"The server name {host} was not found. Check the address.") from exc
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise ForemanError(f"{host} did not answer within {self.timeout} seconds.") from exc
            if isinstance(reason, ConnectionRefusedError):
                raise ForemanError(f"{host} refused the connection. Check the address and the port.") from exc
            raise ForemanError(f"{host} could not be reached: {reason}.") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise ForemanError(f"{host} did not answer within {self.timeout} seconds.") from exc
        except OSError as exc:
            raise ForemanError(f"{host} could not be reached: {exc}.") from exc
        if 300 <= reply.status < 400:
            raise ForemanError(outgoing.moved(host) + ".", reply.status)
        if reply.status == 401:
            raise ForemanError("Foreman refused the user name and password (or token).", 401)
        if reply.status == 403:
            raise ForemanError(f"Foreman does not let this account read {path}: give it the Viewer role over the hosts' organizations and locations.", 403)
        if reply.status == 404:
            raise ForemanError(f"{self.base_url} answers, and not as Foreman's API does (no {path} there). Check the address.", 404)
        if reply.status >= 400:
            raise ForemanError(f"Foreman answered {path} with HTTP {reply.status}.", reply.status)
        try:
            return json.loads(reply.body.decode("utf-8", "replace") or "null")
        except ValueError as exc:
            raise ForemanError(f"{self.base_url} answered {path} with something that is not JSON. Check the address: it is Foreman's web interface.") from exc

    def version(self) -> str:
        found = self.get("/api/status")
        return str((found or {}).get("version") or "") if isinstance(found, dict) else ""

    def katello(self) -> bool:
        try:
            self.get("/katello/api/ping")
            return True
        except ForemanError as exc:
            if exc.status in (404,):
                return False
            raise

    def check(self) -> dict:
        """Log in and say what answered: {'version', 'katello'}."""
        return {"version": self.version(), "katello": self.katello()}

    def read(self) -> Reading:
        out = Reading(version=self.version())
        try:
            out.katello = self.katello()
        except ForemanError as exc:
            out.notes.append(f"Whether Katello is there could not be asked: {exc}")
        page = 1
        while len(out.hosts) < MAX_HOSTS:
            found = self.get("/api/hosts", per_page=PAGE, page=page, thin="false")
            results = (found or {}).get("results") if isinstance(found, dict) else None
            if not isinstance(results, list):
                raise ForemanError("Foreman's list of hosts came back in a form this program does not read.")
            out.hosts += [host_entry(entry) for entry in results if isinstance(entry, dict) and entry.get("id")]
            total = int((found or {}).get("subtotal") or (found or {}).get("total") or 0)
            if not results or len(out.hosts) >= total or len(results) < PAGE:
                break
            page += 1
        if len(out.hosts) >= MAX_HOSTS:
            out.notes.append(f"Only the first {MAX_HOSTS:,} hosts were read.")
        return out

    def detail(self, host_id: int) -> dict:
        found = self.get(f"/api/hosts/{int(host_id)}")
        return host_entry(found) if isinstance(found, dict) else {}


def _untrusted(host: str, exc) -> str:
    return (f"The certificate of {host} is not trusted by this computer ({getattr(exc, 'verify_message', '') or exc}). Foreman and Satellite install with a "
            "certificate of their own authority: name that authority's file on the connection (on Satellite, /etc/pki/katello/certs/katello-server-ca.crt).")
