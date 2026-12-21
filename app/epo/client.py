"""Trellix ePolicy Orchestrator, as far as reading what it knows of the endpoints needs it.

Two kinds of server are spoken to, and both are only ever read:

  ePO on-premises   its Web API ("remote commands"): https://<server>:8443/remote/<command>?<arguments>&:output=json,
                    with a user name and password (HTTP Basic). The answer is the text "OK:" followed by JSON; a failure
                    is "Error <n>:" followed by a sentence. What is asked for:
                        epo.getVersion          the server's version (and that the login works)
                        core.listTables         the tables its queries can read, which differ with the products checked in
                        core.executeQuery       the systems (EPOLeafNode, EPOComputerProperties, EPOBranchNode), the products
                                                on each (EPOProductPropertyProducts), the Endpoint Security content
                                                (AM_CustomProps) and what an encryption product reports, where there is one
                    The account needs no more than a read-only permission set over the System Tree and the queries.

  Trellix ePO SaaS  the Trellix API: a token from the IAM service for a client ID and secret (client credentials), then
                    GET /epo/v2/devices, a page at a time, with the token and the API key.

Which tables and columns a server offers depends on its version and on the extensions checked in to it, so nothing
beyond the systems themselves is assumed: `core.listTables` is asked first, an optional query that the server refuses
is noted in `notes` and the reading goes on without it.

Nothing but the standard library is used. `transport` can be replaced: the tests answer from memory (tests/fakes/epo.py).
"""
from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone

from core import outgoing

USER_AGENT = "RMF-Ready"
IAM_TOKEN_URL = "https://iam.cloud.trellix.com/iam/v1.1/token"
CLOUD_SCOPE = "epo.device.r epo.tags.r"
PAGE = 200

# The systems, as ePO's own query language names their columns. Every one of these tables is part of ePO itself.
LEAF_COLUMNS = (
    "EPOLeafNode.AutoID", "EPOLeafNode.NodeName", "EPOLeafNode.AgentGUID", "EPOLeafNode.AgentVersion", "EPOLeafNode.LastUpdate",
    "EPOLeafNode.ManagedState", "EPOLeafNode.Tags", "EPOLeafNode.os",
    "EPOComputerProperties.ComputerName", "EPOComputerProperties.DomainName", "EPOComputerProperties.IPHostName", "EPOComputerProperties.IPAddress",
    "EPOComputerProperties.NetAddress", "EPOComputerProperties.OSType", "EPOComputerProperties.OSVersion", "EPOComputerProperties.OSBuildNum",
    "EPOComputerProperties.OSPlatform", "EPOComputerProperties.UserName",
    "EPOBranchNode.NodeTextPath2",
)
# Optional readings: (the table that has to be there, the columns asked for). A server without the table is not asked.
PRODUCT_COLUMNS = ("EPOProductPropertyProducts.ParentID", "EPOProductPropertyProducts.ProductCode", "EPOProductPropertyProducts.ProductVersion",
                   "EPOProductPropertyProducts.Hotfix")
CONTENT_COLUMNS = ("AM_CustomProps.ParentID", "AM_CustomProps.ManifestVersion", "AM_CustomProps.AVCMGRbComplianceStatus", "AM_CustomProps.V2DATVersion",
                   "AM_CustomProps.V2DATDate", "AM_CustomProps.AMCoreContentDate", "AM_CustomProps.V2EngineVersion")
# What the product codes ePO lists on a system stand for (the code's leading letters; the digits after it are a version).
PRODUCT_NAMES = [
    ("EPOAGENT", "Trellix Agent"), ("ENDP_AM", "Endpoint Security Threat Prevention"), ("ENDP_GS", "Endpoint Security Platform"),
    ("ENDP_FW", "Endpoint Security Firewall"), ("ENDP_WP", "Endpoint Security Web Control"), ("ENDP_ATP", "Endpoint Security Adaptive Threat Protection"),
    ("TIEMODULE", "Threat Intelligence Exchange"), ("DLPAGENT", "Data Loss Prevention"), ("UDLP", "Data Loss Prevention"), ("NDLP", "Data Loss Prevention"),
    ("EEADMIN", "Drive Encryption"), ("EEPC", "Drive Encryption"), ("MEE", "Drive Encryption"), ("MNE", "Management of Native Encryption"),
    ("FRP", "File and Removable Media Protection"), ("EEFF", "File and Removable Media Protection"), ("VIRUSCAN", "VirusScan Enterprise"),
    ("SOLIDCOR", "Application Control"), ("HOSTIPS", "Host Intrusion Prevention"), ("PCR", "Policy Auditor"), ("MAR", "Active Response"),
    ("EDR", "Endpoint Detection and Response"), ("MVEDR", "Endpoint Detection and Response"), ("LYNXSHLD", "Endpoint Security for Linux Threat Prevention"),
    ("ENDPTP", "Endpoint Security for Linux Threat Prevention"), ("ENDPFW", "Endpoint Security for Linux Firewall"),
]
# Tables an encryption product adds, and how each says a system's drive is encrypted: (table, columns, the column that
# joins it to a system, how a row reads). Drive Encryption first (it encrypts), then Management of Native Encryption
# (it reports BitLocker and FileVault).
ENCRYPTION_SOURCES = [
    ("EPE_SystemProperties", ("EPE_SystemProperties.LeafNodeId", "EPE_SystemProperties.State"), "EPE_SystemProperties.LeafNodeId", "state"),
    ("MNE_SystemProperties", ("MNE_SystemProperties.LeafNodeId", "MNE_SystemProperties.ComplianceStatus", "MNE_SystemProperties.EncryptionStatus"),
     "MNE_SystemProperties.LeafNodeId", "mne"),
]


class EpoError(Exception):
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


def clean_url(raw: str, default_port: int | None = None) -> str:
    """What a person typed, as the address requests are sent to: 'epo.example.mil' -> 'https://epo.example.mil:8443'.

    A path, a query or a fragment copied from the browser ("/core/orionSplashScreen.do") is dropped. http is taken only for
    this computer itself, where the stand-in server answers: a password must not cross the network unencrypted."""
    text = (raw or "").strip()
    if not text:
        raise EpoError("No address was given.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urllib.parse.urlsplit(text)
        parts.port                                  # a port that is no number is found out here, not at the first request
    except ValueError as exc:
        raise EpoError(f"{raw} is not an address this program can read ({exc}).") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise EpoError(f"{raw} is not an address this program can read: it has to begin with https:// and name a server.")
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise EpoError("The address has to start with https:// : a password must not cross the network unencrypted.")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    port = parts.port or default_port
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def _untrusted(host: str, exc) -> str:
    return (f"The certificate of {host} is not trusted ({getattr(exc, 'verify_message', '') or exc}). ePO installs with a certificate of its own "
            f"authority, which can be exported from it (Server Settings, Server Certificate). {outgoing.WHERE}.")


def parse_time(value) -> datetime | None:
    """A time as ePO writes it ('2026-11-20T10:11:12-05:00', '2026-11-20 10:11:12', milliseconds since 1970)."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
        number = float(value)
        if number > 10_000_000_000:
            number /= 1000.0
        try:
            return datetime.fromtimestamp(number, dt_timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip().replace("Z", "+00:00")
    for candidate in (text, text.replace(" ", "T", 1)):
        try:
            found = datetime.fromisoformat(candidate)
            return found if found.tzinfo else found.replace(tzinfo=dt_timezone.utc)
        except ValueError:
            continue
    for pattern in ("%m/%d/%Y %H:%M:%S", "%m/%d/%y %I:%M:%S %p", "%Y%m%d%H%M%S", "%m/%d/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, pattern).replace(tzinfo=dt_timezone.utc)
        except ValueError:
            continue
    return None


def product_name(code: str) -> str:
    """'ENDP_AM_1070' -> 'Endpoint Security Threat Prevention' ('' for a code this program has no name for)."""
    upper = (code or "").upper()
    for prefix, name in PRODUCT_NAMES:
        if upper.startswith(prefix):
            return name
    return ""


def platform_of(os_type: str, os_platform: str = "") -> str:
    text = f"{os_type} {os_platform}".lower()
    if "windows" in text:
        return "windows"
    if any(word in text for word in ("linux", "red hat", "rhel", "rocky", "centos", "ubuntu", "suse", "debian", "oracle")):
        return "linux"
    if "mac" in text or "os x" in text:
        return "mac"
    return ""


@dataclass
class Reading:
    """What one reading of a server brought back."""

    version: str = ""
    endpoints: list[dict] = field(default_factory=list)
    tables: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)       # what could not be read, in sentences


# --------------------------------------------------------------------------- #
# What the two kinds of server share
# --------------------------------------------------------------------------- #
@dataclass
class _Base:
    base_url: str
    username: str = ""
    password: str = field(default="", repr=False)
    ca_file: str = ""
    timeout: int = 60
    transport: object = None
    budget: outgoing.Budget = field(default_factory=outgoing.Budget, repr=False)

    def _context(self, url: str):
        if not url.startswith("https://"):
            return None
        try:
            return outgoing.tls_context(self.ca_file)
        except OSError as exc:
            raise EpoError(f"The certificate authority file {self.ca_file} could not be read: {exc}.") from exc

    def _request(self, method: str, url: str, headers: dict, body: bytes | None = None) -> Response:
        host = urllib.parse.urlsplit(url).netloc
        try:
            reply = (self.transport or _default_transport)(method, url, {"User-Agent": USER_AGENT, **headers}, body, self.timeout, self._context(url))
            self.budget.spend(reply.body)
            if 300 <= reply.status < 400:
                raise EpoError(outgoing.moved(host) + ".", reply.status)
            return reply
        except ssl.SSLCertVerificationError as exc:
            raise EpoError(_untrusted(host, exc)) from exc
        except ssl.SSLError as exc:
            raise EpoError(f"A secure connection to {host} could not be made ({exc.reason or exc}). Check the address and the port.") from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise EpoError(_untrusted(host, reason)) from exc
            if isinstance(reason, socket.gaierror):
                raise EpoError(f"The server name in {url.split('/remote/')[0]} was not found. Check the address.") from exc
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise EpoError(f"{host} did not answer within {self.timeout} seconds.") from exc
            if isinstance(reason, ConnectionRefusedError):
                raise EpoError(f"{host} refused the connection. Check the port: ePO's console and Web API answer on 8443 unless that was changed.") from exc
            raise EpoError(f"{host} could not be reached: {reason}.") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise EpoError(f"{host} did not answer within {self.timeout} seconds.") from exc
        except OSError as exc:
            raise EpoError(f"{host} could not be reached: {exc}.") from exc


# --------------------------------------------------------------------------- #
# ePO on-premises: remote commands
# --------------------------------------------------------------------------- #
@dataclass
class OnPrem(_Base):
    def __post_init__(self):
        self.base_url = clean_url(self.base_url, 8443)

    def command(self, name: str, **arguments):
        """Run one remote command and return what it answered, read as JSON."""
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]*", name):
            raise EpoError(f"{name} is not the name of a remote command.")
        query = urllib.parse.urlencode({**arguments, ":output": "json"})
        token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        reply = self._request("POST", f"{self.base_url}/remote/{name}", {
            "Authorization": f"Basic {token}", "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded",
        }, query.encode("ascii"))
        text = reply.body.decode("utf-8", "replace").strip()
        if reply.status in (401, 403):
            raise EpoError("ePO refused the user name and password." if reply.status == 401 else
                           f"ePO does not let this account run {name}: its permission set has to allow it (a read-only set over the System Tree and the queries is enough).",
                           reply.status)
        if reply.status == 404:
            raise EpoError(f"{self.base_url} answers, and not as ePO's Web API does (no /remote/{name} there). Check the address: it is the console's, with its port.", 404)
        if text.startswith("OK:"):
            payload = text[3:].strip()
            if not payload:
                return None
            try:
                return json.loads(payload)
            except ValueError:
                return payload                                  # a command that answers in a sentence (epo.getVersion on some versions)
        if text.lower().startswith("error"):
            head, _, rest = text.partition(":")
            raise EpoError(f"ePO answered {name} with an error: {(rest.strip() or head)[:300]}", reply.status)
        if reply.status >= 400:
            raise EpoError(f"ePO answered {name} with HTTP {reply.status}: {text[:200]}", reply.status)
        raise EpoError(f"{self.base_url} answered {name} with something that is not ePO's ({text[:80]!r}). Check the address.", reply.status)

    def query(self, target: str, columns, where: str = "", join: str = "") -> list[dict]:
        arguments = {"target": target, "select": "(select " + " ".join(columns) + ")"}
        if where:
            arguments["where"] = where
        if join:
            arguments["joinTables"] = join
        found = self.command("core.executeQuery", **arguments)
        return found if isinstance(found, list) else []

    def version(self) -> str:
        found = self.command("epo.getVersion")
        return str(found).strip() if found is not None else ""

    def tables(self) -> list[str]:
        try:
            found = self.command("core.listTables")
        except EpoError:
            return []
        names = []
        for row in found if isinstance(found, list) else []:
            name = row.get("target") or row.get("name") or row.get("databaseType") if isinstance(row, dict) else str(row)
            if name:
                names.append(str(name))
        return names

    def check(self) -> dict:
        """Log in and say what answered: {'version', 'tables'}."""
        return {"version": self.version(), "tables": len(self.tables())}

    def read(self) -> Reading:
        out = Reading(version=self.version(), tables=self.tables())
        rows = self.query("EPOLeafNode", LEAF_COLUMNS, join="EPOComputerProperties,EPOBranchNode")
        by_id: dict[str, dict] = {}
        for row in rows:
            entry = _onprem_endpoint(row)
            if entry["name"]:
                by_id[str(row.get("EPOLeafNode.AutoID", "")) or entry["name"]] = entry
                out.endpoints.append(entry)
        has = {name.lower() for name in out.tables}

        def optional(table: str, what: str, run):
            if has and table.lower() not in has:
                out.notes.append(f"{what}: this server has no {table} table (the product is not checked in to it).")
                return
            try:
                run()
            except EpoError as exc:
                out.notes.append(f"{what} could not be read: {exc}")

        def products():
            for row in self.query("EPOProductPropertyProducts", PRODUCT_COLUMNS):
                entry = by_id.get(str(row.get("EPOProductPropertyProducts.ParentID", "")))
                code = str(row.get("EPOProductPropertyProducts.ProductCode") or "")
                name = product_name(code)
                if entry is None or not name:
                    continue
                version = str(row.get("EPOProductPropertyProducts.ProductVersion") or "").strip()
                hotfix = str(row.get("EPOProductPropertyProducts.Hotfix") or "").strip()
                entry["products"][name] = version + (f" (hotfix {hotfix})" if hotfix and hotfix not in ("0", "None") else "")
                entry["product_codes"][name] = code

        def content():
            for row in self.query("AM_CustomProps", CONTENT_COLUMNS):
                entry = by_id.get(str(row.get("AM_CustomProps.ParentID", "")))
                if entry is None:
                    continue
                entry["dat_version"] = str(row.get("AM_CustomProps.ManifestVersion") or row.get("AM_CustomProps.V2DATVersion") or "").strip()
                entry["dat_date"] = parse_time(row.get("AM_CustomProps.AMCoreContentDate") or row.get("AM_CustomProps.V2DATDate"))
                entry["engine_version"] = str(row.get("AM_CustomProps.V2EngineVersion") or "").strip()

        optional("EPOProductPropertyProducts", "The products on each system", products)
        optional("AM_CustomProps", "Endpoint Security content (AMCore)", content)
        for table, columns, join_column, how in ENCRYPTION_SOURCES:
            if has and table.lower() not in has:
                continue
            try:
                for row in self.query(table, columns):
                    entry = by_id.get(str(row.get(join_column, "")))
                    if entry is not None and not entry["encryption"]:
                        entry["encryption"], entry["encryption_detail"] = _encryption(row, table, how)
            except EpoError as exc:
                out.notes.append(f"Drive encryption ({table}) could not be read: {exc}")
        return out


def _onprem_endpoint(row: dict) -> dict:
    def get(name: str) -> str:
        value = row.get(name)
        return "" if value is None else str(value).strip()

    name = get("EPOLeafNode.NodeName") or get("EPOComputerProperties.ComputerName")
    os_type = get("EPOComputerProperties.OSType") or get("EPOLeafNode.os")
    managed = row.get("EPOLeafNode.ManagedState")
    return {
        "key": get("EPOLeafNode.AgentGUID") or name.lower(), "name": name, "domain": get("EPOComputerProperties.DomainName"),
        "fqdn": get("EPOComputerProperties.IPHostName"), "ip_address": get("EPOComputerProperties.IPAddress"),
        "mac_address": get("EPOComputerProperties.NetAddress"), "os_type": os_type,
        "os_version": " ".join(part for part in (get("EPOComputerProperties.OSVersion"), get("EPOComputerProperties.OSBuildNum")) if part),
        "platform": platform_of(os_type, get("EPOComputerProperties.OSPlatform")), "user_name": get("EPOComputerProperties.UserName"),
        "group_path": get("EPOBranchNode.NodeTextPath2"), "tags": get("EPOLeafNode.Tags"), "agent_guid": get("EPOLeafNode.AgentGUID"),
        "agent_version": get("EPOLeafNode.AgentVersion"), "managed": None if managed in (None, "") else str(managed).strip().lower() in ("1", "true", "managed"),
        "last_update": parse_time(row.get("EPOLeafNode.LastUpdate")), "products": {}, "product_codes": {}, "dat_version": "", "dat_date": None,
        "engine_version": "", "encryption": "", "encryption_detail": "", "raw": {k: v for k, v in row.items() if v not in (None, "")},
    }


def _encryption(row: dict, table: str, how: str) -> tuple[str, str]:
    """('encrypted' | 'not encrypted' | 'partial' | '', what the product said) from a row of an encryption product's table."""
    words = " ".join(str(value) for key, value in row.items() if not key.endswith("LeafNodeId") and value not in (None, "")).strip()
    low = words.lower()
    product = "Drive Encryption" if how == "state" else "Management of Native Encryption"
    if not low:
        return "", ""
    if re.search(r"not encrypted|unencrypted|decrypted|not compliant|non-?compliant|inactive|disabled|\b0\b", low) and not re.search(r"\bencrypted\b(?!.*not)", low.replace("not encrypted", "")):
        return "not encrypted", f"{product}: {words}"
    if re.search(r"partial|in progress|encrypting", low):
        return "partial", f"{product}: {words}"
    if re.search(r"encrypted|compliant|active|enabled|\b1\b", low):
        return "encrypted", f"{product}: {words}"
    return "", f"{product}: {words}"


# --------------------------------------------------------------------------- #
# Trellix ePO SaaS: the API
# --------------------------------------------------------------------------- #
@dataclass
class Cloud(_Base):
    api_key: str = field(default="", repr=False)
    token_url: str = ""
    scope: str = ""
    _token: str = field(default="", repr=False)

    def __post_init__(self):
        self.base_url = clean_url(self.base_url or "https://api.manage.trellix.com")
        self.token_url = (self.token_url or IAM_TOKEN_URL).strip()
        if not self.token_url.startswith("https://"):
            raise EpoError("The token address has to begin with https://.")
        self.scope = (self.scope or CLOUD_SCOPE).strip()

    def _login(self) -> None:
        basic = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": self.scope}).encode("ascii")
        reply = self._request("POST", self.token_url, {"Authorization": f"Basic {basic}", "x-api-key": self.api_key, "Accept": "application/json",
                                                       "Content-Type": "application/x-www-form-urlencoded"}, body)
        try:
            found = json.loads(reply.body.decode("utf-8", "replace") or "{}")
        except ValueError:
            found = {}
        if reply.status in (400, 401, 403) or not found.get("access_token"):
            said = found.get("error_description") or found.get("message") or found.get("error") or f"HTTP {reply.status}"
            raise EpoError(f"Trellix did not issue a token for this client ID and secret ({str(said)[:200]}). Check them, the API key and the scopes.", reply.status)
        self._token = str(found["access_token"])

    def _get(self, url: str) -> dict:
        if not self._token:
            self._login()
        reply = self._request("GET", url, {"Authorization": f"Bearer {self._token}", "x-api-key": self.api_key, "Accept": "application/vnd.api+json",
                                           "Content-Type": "application/vnd.api+json"})
        if reply.status == 401:
            raise EpoError("Trellix refused the token it issued: the scopes of the client do not cover reading devices (epo.device.r).", 401)
        if reply.status == 403:
            raise EpoError("Trellix refused the request: check the API key and that the client may read devices.", 403)
        if reply.status == 429:
            raise EpoError("Trellix is limiting requests from this client just now. Read again later.", 429)
        if reply.status >= 400:
            raise EpoError(f"Trellix answered HTTP {reply.status}: {reply.body.decode('utf-8', 'replace')[:200]}", reply.status)
        try:
            return json.loads(reply.body.decode("utf-8", "replace") or "{}")
        except ValueError as exc:
            raise EpoError(f"{self.base_url} answered with something that is not the Trellix API's. Check the address.") from exc

    def check(self) -> dict:
        found = self._get(f"{self.base_url}/epo/v2/devices?page%5Blimit%5D=1")
        return {"version": "Trellix ePO SaaS", "devices": (found.get("meta") or {}).get("totalResourceCount")}

    def read(self) -> Reading:
        out = Reading(version="Trellix ePO SaaS")
        url = f"{self.base_url}/epo/v2/devices?page%5Blimit%5D={PAGE}"
        seen = 0
        while url and seen < 2000:                               # 2000 pages of 200: far beyond any enclave, and an end to a loop
            seen += 1
            found = self._get(url)
            for item in found.get("data") or []:
                entry = _cloud_endpoint(item)
                if entry["name"]:
                    out.endpoints.append(entry)
            following = (found.get("links") or {}).get("next")
            url = urllib.parse.urljoin(self.base_url + "/", following) if following else ""
            if url and not url.startswith(self.base_url + "/"):       # never follow a link that leaves the server that was configured
                out.notes.append("The device list named a next page on another server; it was not followed.")
                break
        out.notes.append("The products on each device and their content dates are not part of the SaaS device list: a host scan reads them from the hosts.")
        return out


def _cloud_endpoint(item: dict) -> dict:
    a = item.get("attributes") or {}

    def get(*names) -> str:
        for name in names:
            value = a.get(name)
            if value not in (None, ""):
                return str(value).strip()
        return ""

    name = get("name", "computerName", "nodeName")
    managed = a.get("managed", a.get("managedState"))
    os_type = get("osType", "osPlatform")
    return {
        "key": get("agentGuid") or str(item.get("id") or name).lower(), "name": name, "domain": get("domainName"), "fqdn": get("ipHostName", "dnsName"),
        "ip_address": get("ipAddress"), "mac_address": get("macAddress", "netAddress"), "os_type": os_type,
        "os_version": " ".join(part for part in (get("osVersion"), get("osBuildNumber", "osBuildNum")) if part), "platform": platform_of(os_type, get("osPlatform")),
        "user_name": get("userName"), "group_path": get("nodePath", "nodeTextPath"), "tags": get("tags"), "agent_guid": get("agentGuid"),
        "agent_version": get("agentVersion"), "managed": None if managed in (None, "") else str(managed).strip().lower() in ("1", "true", "managed"),
        "last_update": parse_time(a.get("lastUpdate")), "products": {}, "product_codes": {}, "dat_version": "", "dat_date": None, "engine_version": "",
        "encryption": "", "encryption_detail": "", "raw": {k: v for k, v in a.items() if v not in (None, "")},
    }


def for_server(server, password: str, api_key: str = "", transport=None):
    """The client for a stored connection (epo.models.Server), with its credentials already read back."""
    common = {"base_url": server.base_url, "username": server.username, "password": password, "ca_file": server.ca_file,
              "timeout": server.timeout or 60, "transport": transport}
    if server.kind == "cloud":
        return Cloud(api_key=api_key, token_url=server.token_url, scope=server.scope, **common)
    return OnPrem(**common)
