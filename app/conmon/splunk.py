"""Splunk's REST interface, as far as reading what Qmulos keeps there needs it.

Qmulos Q-Compliance, Q-Audit and Q-BA2 are Splunk applications. Their records are reached the way their own pages reach
them: the KV store (`/servicesNS/nobody/<app>/storage/collections/...`) for the systems, controls and assessments, the
search interface for everything that is computed from indexed events, and the saved searches and the alerts they fire.
The address is Splunk's *management* port (8089 unless it was changed), not the web interface: `resolve` finds it
from whatever a person typed (the name of the server, or the address of its web page copied from a browser).

Only reading is done here: every request is a GET, or the POST that runs a search. Nothing is written to the platform.

Authentication is an authentication token (Settings > Tokens in Splunk; sent as `Authorization: Bearer`), which is the
form to prefer: it is made for one purpose, can be given a read-only role and an expiry, and is revoked without
touching anybody's password. A user name and password work too (a session key is asked for and used).

The server's certificate is always checked, and no redirect is followed (core/outgoing.py).

Nothing but the standard library is used. `transport` can be replaced: the tests answer from memory, with no server.
"""
from __future__ import annotations

import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from core import outgoing

USER_AGENT = "RMF-Ready"
PAGE = 1000             # rows asked of the KV store at a time
DEFAULT_MAX_ROWS = 50000


class SplunkError(Exception):
    """Something a person can act on: the address, the token, the certificate, a permission."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


@dataclass
class Response:
    status: int
    body: bytes = b""
    lines: object = None        # an iterator of lines, for a response that is read as it arrives


def _default_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: int, context, stream: bool) -> Response:
    reply = outgoing.send(method, url, headers, body, timeout, context)
    if stream and reply.status == 200:
        def lines():
            with reply:
                yield from outgoing.lines(reply)
        return Response(status=reply.status, lines=lines())
    with reply:
        return Response(status=reply.status, body=outgoing.read(reply))


def _messages(body: bytes) -> str:
    """What Splunk says went wrong, from the body of an error reply."""
    try:
        found = json.loads(body.decode("utf-8", "replace")).get("messages") or []
        return "; ".join(str(m.get("text", "")).strip() for m in found if m.get("text"))[:400]
    except (ValueError, AttributeError):
        return body.decode("utf-8", "replace").strip()[:200]


@dataclass
class Splunk:
    base_url: str
    token: str = field(default="", repr=False)
    username: str = ""
    password: str = field(default="", repr=False)
    ca_file: str = ""
    timeout: int = 60
    transport: object = None
    budget: outgoing.Budget = field(default_factory=outgoing.Budget, repr=False)
    _session_key: str = field(default="", repr=False)

    def __post_init__(self):
        self.base_url = clean_url(self.base_url)
        self.transport = self.transport or _default_transport

    # ---- plumbing ------------------------------------------------------------
    def _context(self):
        if not self.base_url.startswith("https://"):
            return None
        try:
            return outgoing.tls_context(self.ca_file)
        except OSError as exc:
            raise SplunkError(f"The certificate authority file {self.ca_file} could not be read: {exc}.") from exc

    def _headers(self) -> dict:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        elif self._session_key:
            headers["Authorization"] = f"Splunk {self._session_key}"
        return headers

    def _send(self, method: str, path: str, params: dict | None = None, data: dict | None = None, stream: bool = False) -> Response:
        if not self.token and not self._session_key and not path.endswith("/auth/login"):
            self._login()
        query = urllib.parse.urlencode({"output_mode": "json", **(params or {})})
        url = f"{self.base_url}{path}?{query}"
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        headers = self._headers()
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        host = urllib.parse.urlsplit(self.base_url).netloc
        try:
            reply = self.transport(method, url, headers, body, self.timeout, self._context(), stream)
            self.budget.spend(reply.body)
        except ssl.SSLCertVerificationError as exc:
            raise SplunkError(_untrusted(host, exc)) from exc
        except ssl.SSLError as exc:
            raise SplunkError(f"A secure connection to {host} could not be made ({exc.reason or exc}). Check that the address is the "
                              "management port and that it speaks HTTPS.") from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise SplunkError(_untrusted(host, reason)) from exc
            if isinstance(reason, socket.gaierror):
                raise SplunkError(f"The server name in {self.base_url} was not found. Check the address.") from exc
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise SplunkError(f"{host} did not answer within {self.timeout} seconds.") from exc
            if isinstance(reason, ConnectionRefusedError):
                raise SplunkError(f"{host} refused the connection. Check the port: Splunk's management port is 8089 unless it was changed.") from exc
            raise SplunkError(f"{host} could not be reached: {reason}.") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise SplunkError(f"{host} did not answer within {self.timeout} seconds.") from exc
        except OSError as exc:
            raise SplunkError(f"{host} could not be reached: {exc}.") from exc
        if 300 <= reply.status < 400:
            raise SplunkError(outgoing.moved(host) + ", or Splunk's management port (8089).", reply.status)
        if reply.status == 401:
            if self.token:
                why = token_problem(self.token)
                raise SplunkError("Splunk did not accept the token" + (f": {why}" if why else ". It may have been revoked or switched off: make a new "
                                  "one under Settings > Tokens in Splunk, or sign in with a user name and password."), 401)
            raise SplunkError("Splunk did not accept the user name and password.", 401)
        if reply.status == 403:
            raise SplunkError(f"The account may not read this ({_messages(reply.body) or path}). Its role needs read access to the Qmulos "
                              "apps, their KV store collections and the indexes behind them.", 403)
        if reply.status == 404:
            if _is_web_page(reply.body) or path.endswith(("/auth/login", "/server/info")):
                raise SplunkError(f"{host} is Splunk's web page, not the port its data is read from. Use the management port of the same server "
                                  f"(8089 unless it was changed): https://{urllib.parse.urlsplit(self.base_url).hostname}:8089", 404)
            raise SplunkError(f"Splunk has nothing at {path}." + (f" {_messages(reply.body)}" if reply.body else ""), 404)
        if reply.status >= 400:
            raise SplunkError(f"Splunk answered {reply.status}: {_messages(reply.body) or 'no reason given'}", reply.status)
        return reply

    def _json(self, path: str, params: dict | None = None):
        reply = self._send("GET", path, params)
        try:
            return json.loads(reply.body.decode("utf-8", "replace") or "null")
        except ValueError as exc:
            raise SplunkError(f"The reply from {path} is not what Splunk's management port sends. Check that the address is not the "
                              "web interface (port 8000).") from exc

    def _entries(self, path: str, params: dict | None = None) -> list[dict]:
        data = self._json(path, {"count": 0, **(params or {})})
        return list((data or {}).get("entry") or []) if isinstance(data, dict) else []

    def _login(self) -> None:
        if not (self.username and self.password):
            raise SplunkError("The connection has no token and no user name with a password.")
        reply = self._send("POST", "/services/auth/login", data={"username": self.username, "password": self.password})
        try:
            self._session_key = json.loads(reply.body.decode("utf-8", "replace"))["sessionKey"]
        except (ValueError, KeyError, TypeError) as exc:
            raise SplunkError("Splunk did not return a session for that user name and password.") from exc

    # ---- what there is ---------------------------------------------------------
    def server_info(self) -> dict:
        entries = self._entries("/services/server/info")
        content = (entries[0].get("content") or {}) if entries else {}
        return {"version": str(content.get("version", "")), "server": str(content.get("serverName", "")),
                "product": str(content.get("product_type", "") or "splunk"), "os": str(content.get("os_name", ""))}

    def whoami(self) -> dict:
        entries = self._entries("/services/authentication/current-context")
        content = (entries[0].get("content") or {}) if entries else {}
        return {"username": str(content.get("username", "")), "roles": list(content.get("roles") or [])}

    def apps(self) -> list[dict]:
        out = []
        for entry in self._entries("/services/apps/local"):
            content = entry.get("content") or {}
            out.append({"name": entry.get("name", ""), "label": str(content.get("label", "")), "version": str(content.get("version", "")),
                        "author": str(content.get("author", "")), "description": str(content.get("description", ""))[:300],
                        "disabled": bool(content.get("disabled"))})
        return out

    def collections(self, app: str) -> list[dict]:
        """The KV store collections an app defines: [{name, fields}]."""
        out = []
        for entry in self._entries(f"/servicesNS/nobody/{_seg(app)}/storage/collections/config"):
            acl = entry.get("acl") or {}
            if acl.get("app") not in (None, "", app):
                continue        # the listing also shows collections other apps share globally
            content = entry.get("content") or {}
            fields = sorted(key[6:] for key in content if key.startswith("field."))
            out.append({"name": entry.get("name", ""), "fields": fields})
        return out

    def collection_rows(self, app: str, name: str, max_rows: int = DEFAULT_MAX_ROWS) -> tuple[list[dict], bool]:
        """The records of a KV store collection, and whether there were more than `max_rows`."""
        rows: list[dict] = []
        while len(rows) < max_rows:
            want = min(PAGE, max_rows - len(rows))
            page = self._json(f"/servicesNS/nobody/{_seg(app)}/storage/collections/data/{_seg(name)}", {"limit": want, "skip": len(rows)})
            if not isinstance(page, list):
                raise SplunkError(f"The collection {name} did not return a list of records.")
            rows.extend(row for row in page if isinstance(row, dict))
            if len(page) < want:
                return rows, False
        return rows, True

    def indexes(self) -> list[dict]:
        """The indexes Splunk keeps its records in, with how long each keeps them: what answers "are audit records
        retained as long as they must be". [{index, kind, events, size_mb, limit_mb, kept_days, oldest, newest, disabled}]"""
        out = []
        for entry in self._entries("/services/data/indexes", {"datatype": "all"}):
            content = entry.get("content") or {}

            def number(key):
                try:
                    return float(content.get(key))
                except (TypeError, ValueError):
                    return None

            seconds = number("frozenTimePeriodInSecs")
            out.append({"index": entry.get("name", ""), "kind": str(content.get("datatype", "event")), "events": int(number("totalEventCount") or 0),
                        "size_mb": int(number("currentDBSizeMB") or 0), "limit_mb": int(number("maxTotalDataSizeMB") or 0),
                        "kept_days": round(seconds / 86400) if seconds else None, "oldest": str(content.get("minTime") or ""),
                        "newest": str(content.get("maxTime") or ""), "disabled": _truthy(content.get("disabled"))})
        return out

    def saved_searches(self, app: str) -> list[dict]:
        out = []
        for entry in self._entries(f"/servicesNS/-/{_seg(app)}/saved/searches", {"search": f"eai:acl.app={app}"}):
            content = entry.get("content") or {}
            out.append({"name": entry.get("name", ""), "search": str(content.get("search", "")), "description": str(content.get("description", ""))[:300],
                        "scheduled": _truthy(content.get("is_scheduled")), "disabled": _truthy(content.get("disabled")),
                        "alert": bool(content.get("alert_type") and content.get("alert_type") != "always") or _truthy(content.get("alert.track")),
                        "severity": str(content.get("alert.severity", ""))})
        return out

    def datamodels(self, app: str) -> list[str]:
        return [entry.get("name", "") for entry in self._entries(f"/servicesNS/-/{_seg(app)}/datamodel/model")
                if (entry.get("acl") or {}).get("app") in (None, "", app)]

    def fired_alerts(self, max_rows: int = 2000) -> list[dict]:
        """The alerts that fired and are still on record, newest first: [{name, severity, fired_at, count, app}]."""
        out = []
        for group in self._entries("/servicesNS/-/-/alerts/fired_alerts"):
            name = group.get("name", "")
            if name in ("", "-"):
                continue
            for entry in self._entries(f"/servicesNS/-/-/alerts/fired_alerts/{_seg(name)}"):
                content = entry.get("content") or {}
                out.append({"name": str(content.get("savedsearch_name") or name), "severity": content.get("severity", ""),
                            "fired_at": content.get("trigger_time", ""), "count": content.get("triggered_alerts", 1),
                            "app": (entry.get("acl") or {}).get("app", ""), "sid": content.get("sid", "")})
                if len(out) >= max_rows:
                    return out
        return out

    def search(self, spl: str, earliest: str = "-24h", latest: str = "now", max_rows: int = DEFAULT_MAX_ROWS) -> tuple[list[dict], bool]:
        """Run a search and return its result rows, and whether there were more than `max_rows`."""
        spl = spl.strip()
        if not spl:
            raise SplunkError("The search is empty.")
        if not spl.startswith(("|", "search ")):
            spl = "search " + spl
        data = {"search": spl, "earliest_time": earliest or "-24h", "latest_time": latest or "now", "preview": "false"}
        try:
            reply = self._send("POST", "/services/search/v2/jobs/export", data=data, stream=True)
        except SplunkError as exc:
            if exc.status != 404:
                raise
            reply = self._send("POST", "/services/search/jobs/export", data=data, stream=True)   # before Splunk 9
        rows: list[dict] = []
        truncated = False
        lines = iter(reply.lines if reply.lines is not None else reply.body.splitlines())
        while True:
            try:
                raw = next(lines, None)
                self.budget.spend(raw or b"")
            except OSError as exc:          # it broke off, or sent more than is taken
                raise SplunkError(f"The search was cut off: {getattr(exc, 'reason', '') or exc}.") from exc
            if raw is None:
                break
            raw = raw.strip()
            if not raw:
                continue
            try:
                item = json.loads(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw)
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            for message in item.get("messages") or []:
                if str(message.get("type", "")).upper() in ("FATAL", "ERROR"):
                    raise SplunkError(f"The search failed: {str(message.get('text', ''))[:400]}")
            result = item.get("result")
            if isinstance(result, dict) and not item.get("preview"):
                if len(rows) >= max_rows:
                    truncated = True
                    break
                rows.append(result)
        close = getattr(lines, "close", None)
        if close:
            close()
        return rows, truncated

    def saved_search_rows(self, app: str, name: str, earliest: str = "-24h", max_rows: int = DEFAULT_MAX_ROWS) -> tuple[list[dict], bool]:
        """Run a saved search by name (as the platform defines it) and return its rows."""
        quoted = name.replace("\\", "\\\\").replace('"', '\\"')
        return self.search(f'| savedsearch "{quoted}"', earliest=earliest, max_rows=max_rows)


def _is_web_page(body: bytes) -> bool:
    start = (body or b"")[:400].lstrip().lower()
    return start.startswith((b"<!doctype html", b"<html"))


def is_token(text: str) -> bool:
    """Is this a Splunk authentication token and not a password? A token is a JSON Web Token: three parts joined by
    dots, the first of which says in JSON how the token is signed. A token is sometimes pasted where a password is
    asked for, beside a user name: it is then still a token, and Splunk takes it only as one."""
    import base64

    parts = (text or "").strip().split(".")
    if len(parts) != 3 or not all(parts):
        return False
    try:
        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
    except (ValueError, TypeError):
        return False
    return isinstance(header, dict) and "alg" in header


def token_problem(token: str) -> str:
    """Why Splunk will not take this token, where the token itself says so: it is not valid yet, or no longer ('' when
    it does not say). A Splunk token is three parts; the middle one says in plain JSON who it is for, from when (`nbr`)
    and until when (`exp`). Nothing is checked here that Splunk does not check: this only reads what the token says."""
    import base64
    import time

    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        return ""
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError):
        return ""
    if not isinstance(claims, dict):
        return ""
    now = time.time()

    def day(stamp) -> str:
        return time.strftime("%d %b %Y at %H:%M UTC", time.gmtime(float(stamp)))

    try:
        if claims.get("nbr") and float(claims["nbr"]) > now + 60:
            return (f"it is not valid yet. Splunk accepts it from {day(claims['nbr'])} (its “Not Before” date). Make a token whose Not Before is "
                    "empty, or sign in with a user name and password until then.")
        if claims.get("exp") and float(claims["exp"]) < now:
            return f"it expired on {day(claims['exp'])}. Make a new one under Settings > Tokens in Splunk."
    except (TypeError, ValueError):
        return ""
    return ""


def _untrusted(host: str, error) -> str:
    why = getattr(error, "verify_message", "") or getattr(error, "reason", "") or (error.args[-1] if error.args else "") or "it could not be verified"
    return f"The certificate of {host} is not trusted ({why}). {outgoing.WHERE}."


def _seg(text: str) -> str:
    """One segment of a REST path."""
    return urllib.parse.quote(str(text), safe="")


def _truthy(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes")


MANAGEMENT_PORT = 8089
WEB_PORTS = (8000, 443, 80, 8443)


def candidates(raw: str) -> list[str]:
    """The addresses to try for what a person typed, likeliest first. People copy the address of Splunk's web page
    (port 8000) from their browser; the data is read from the management port of the same server (8089)."""
    base = clean_url(raw)
    parts = urllib.parse.urlsplit(base)
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    management = f"https://{host}:{MANAGEMENT_PORT}"
    if parts.port is None or parts.port in WEB_PORTS:
        return [management, base] if base != management else [base]
    return [base] if parts.port == MANAGEMENT_PORT else [base, management]


def probe(base_url: str, *, ca_file: str = "", timeout: int = 15, transport=None) -> tuple[str, str]:
    """What answers at an address, asked without signing in: ("management" | "web" | "other" | "none", why).

    Splunk's management port answers an unsigned request with 401 (and says it is Splunk's); its web page answers with
    a page or a redirect to one."""
    client = Splunk(base_url, ca_file=ca_file, timeout=timeout, transport=transport)
    url = f"{client.base_url}/services/server/info?output_mode=json"
    try:
        reply = client.transport("GET", url, {"User-Agent": USER_AGENT, "Accept": "application/json"}, None, timeout, client._context(), False)
    except ssl.SSLCertVerificationError as exc:
        return "untrusted", _untrusted(urllib.parse.urlsplit(client.base_url).netloc, exc)
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            return "untrusted", _untrusted(urllib.parse.urlsplit(client.base_url).netloc, exc.reason)
        return "none", str(exc.reason)
    except (OSError, ssl.SSLError) as exc:
        return "none", str(exc)
    if reply.status == 401:
        return "management", ""
    if reply.status == 200 and not _is_web_page(reply.body):
        return "management", ""
    if _is_web_page(reply.body) or reply.status in (301, 302, 303, 307, 308, 404):
        return "web", "Splunk's web page"
    return "other", f"answered {reply.status}"


def resolve(raw: str, *, ca_file: str = "", timeout: int = 15, transport=None) -> tuple[str, str]:
    """The management address behind what was typed -> (the address to use, a note when it is not the one typed).
    Raises SplunkError, in words a person can act on, when none of the candidates is Splunk's management port."""
    tried = []
    typed = clean_url(raw)
    for address in candidates(raw):
        kind, why = probe(address, ca_file=ca_file, timeout=timeout, transport=transport)
        if kind == "management":
            note = "" if address == typed else f"Splunk's data is read from its management port, so {address} is used (not {urllib.parse.urlsplit(typed).netloc})."
            return address, note
        if kind == "untrusted":
            raise SplunkError(why)
        tried.append((address, kind, why))
    host = urllib.parse.urlsplit(typed).hostname
    if any(kind == "web" for _address, kind, _why in tried):
        raise SplunkError(f"Splunk's web page answers on {host}, but its management port ({MANAGEMENT_PORT}) does not answer from this computer. "
                          f"That port is what its data is read from: have it opened to this computer (or give the port it was moved to).")
    address, kind, why = tried[0]
    if kind == "none":
        raise SplunkError(f"{urllib.parse.urlsplit(address).netloc} could not be reached ({why}). Check the address, and that port {MANAGEMENT_PORT} "
                          "is open from this computer.")
    raise SplunkError(f"{urllib.parse.urlsplit(address).netloc} answers, but not as Splunk's management port ({why}). Check the address.")


def clean_url(raw: str) -> str:
    """The management address as it is used: scheme, host and port, nothing after."""
    text = (raw or "").strip().rstrip("/")
    if text and "://" not in text:
        text = "https://" + text
    parts = urllib.parse.urlsplit(text)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise SplunkError("Give the address of the Splunk server: its name or IP address, for example splunk.example.mil.")
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SplunkError("The address has to start with https:// : a token must not cross the network unencrypted.")
    port = f":{parts.port}" if parts.port else ""
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{parts.scheme}://{host}{port}"
