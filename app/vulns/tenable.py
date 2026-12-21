"""Tenable Security Center (Tenable.sc, ACAS) over its REST interface: which scans it runs, and their results.

What is read, and how it gets to an ATO

    GET  /rest/system                       is this Tenable.sc, and which version
    GET  /rest/currentUser                  who the API keys are
    GET  /rest/scan                         the active scans: the scans somebody set up, with their schedules
    GET  /rest/scanResult                   the results those scans (and scans run by hand) produced
    POST /rest/scanResult/<id>/download     one result, as the .nessus file Tenable.sc keeps of it

A result is *pulled*: its .nessus file is downloaded and kept in this program's data folder. It needs no ATO for
that. It is *applied* to an ATO by importing that file, the way an uploaded .nessus file is imported (ingest/pipeline.py),
optionally only some of its hosts: one Tenable.sc serves many programs, and a scan of a whole network holds the hosts
of several ATOs. A result that was pulled and applied to nothing is *held*: it is applied later, to an ATO that may
not exist yet today.

Which results are pulled by themselves: those of the active scans somebody *follows* (`ScScan.hold`, or a route to an
ATO: `ScRoute`). Each time new results are looked for, the newest finished result of every followed scan is pulled
once, and applied to every ATO the scan is routed to.

Only reading is done on Tenable.sc: every request is a GET, or the POST that asks for a result's file. Authentication
is by API keys (`x-apikey: accesskey=...; secretkey=...;`), which an administrator of Tenable.sc allows under System,
Configuration, Security, and each user then generates for themselves. The address is the one of its web page.

Nothing but the standard library is used. `transport` can be replaced: the tests answer from memory, with no server.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone as dt_timezone
from pathlib import Path

from django.conf import settings
from django.utils import timezone

from core import outgoing

log = logging.getLogger("rmfready.tenable")

USER_AGENT = "RMF-Ready"
CHUNK = 256 * 1024
MAX_FILE = 4 * 1024 ** 3            # a result's file larger than this is not what is meant
SCAN_FIELDS = "id,name,description,status,type,policy,repository,schedule,owner,ipList,assets,modifiedTime"
RESULT_FIELDS = "id,name,description,status,importStatus,repository,scan,owner,startTime,finishTime,totalIPs,scannedIPs,downloadAvailable,resultType,running"
FINISHED = ("completed", "partial")


class TenableError(Exception):
    """Something a person can act on: the address, the keys, the certificate, a permission."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


@dataclass
class Response:
    status: int
    body: bytes = b""
    written: int = 0            # bytes written to the sink, for a response that was saved as it arrived


def _default_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: int, context, sink=None) -> Response:
    with outgoing.send(method, url, headers, body, timeout, context) as reply:
        if sink is None or reply.status != 200:
            return Response(status=reply.status, body=outgoing.read(reply))
        written = 0
        for chunk in outgoing.chunks(reply, MAX_FILE):
            written += sink.write(chunk)
        return Response(status=reply.status, written=written)


def clean_url(raw: str) -> str:
    """The address as it is used: scheme, host and port, nothing after (people paste the address of a page)."""
    text = (raw or "").strip()
    if text and "://" not in text:
        text = "https://" + text
    parts = urllib.parse.urlsplit(text)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise TenableError("Give the address of Tenable.sc: its name or IP address, for example acas.example.mil.")
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise TenableError("The address has to start with https:// : API keys must not cross the network unencrypted.")
    port = f":{parts.port}" if parts.port else ""
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{parts.scheme}://{host}{port}"


def _untrusted(host: str, error) -> str:
    why = getattr(error, "verify_message", "") or getattr(error, "reason", "") or (error.args[-1] if error.args else "") or "it could not be verified"
    return f"The certificate of {host} is not trusted ({why}). {outgoing.WHERE}."


@dataclass
class TenableSc:
    base_url: str
    access_key: str = ""
    secret_key: str = field(default="", repr=False)
    ca_file: str = ""
    timeout: int = 60
    transport: object = None
    budget: outgoing.Budget = field(default_factory=outgoing.Budget, repr=False)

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
            raise TenableError(f"The certificate authority file {self.ca_file} could not be read: {exc}.") from exc

    def _send(self, method: str, path: str, params: dict | None = None, payload: dict | None = None, sink=None, timeout: int | None = None) -> Response:
        if not (self.access_key and self.secret_key):
            raise TenableError("The connection has no API keys: enter the access key and the secret key.")
        query = ("?" + urllib.parse.urlencode(params)) if params else ""
        url = f"{self.base_url}/rest/{path.lstrip('/')}{query}"
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json", "x-apikey": f"accesskey={self.access_key}; secretkey={self.secret_key};"}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        host = urllib.parse.urlsplit(self.base_url).netloc
        try:
            reply = self.transport(method, url, headers, body, timeout or self.timeout, self._context(), sink)
            self.budget.spend(reply.body)
        except ssl.SSLCertVerificationError as exc:
            raise TenableError(_untrusted(host, exc)) from exc
        except ssl.SSLError as exc:
            raise TenableError(f"A secure connection to {host} could not be made ({exc.reason or exc}).") from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise TenableError(_untrusted(host, reason)) from exc
            if isinstance(reason, socket.gaierror):
                raise TenableError(f"The server name in {self.base_url} was not found. Check the address.") from exc
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise TenableError(f"{host} did not answer within {timeout or self.timeout} seconds.") from exc
            if isinstance(reason, ConnectionRefusedError):
                raise TenableError(f"{host} refused the connection. Check the address and the port (443 unless it was changed).") from exc
            raise TenableError(f"{host} could not be reached: {reason}.") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise TenableError(f"{host} did not answer within {timeout or self.timeout} seconds.") from exc
        except OSError as exc:
            raise TenableError(f"{host} could not be reached: {exc}.") from exc
        if 300 <= reply.status < 400:
            raise TenableError(outgoing.moved(host) + ".", reply.status)
        if reply.status >= 400:
            said = _error_text(reply.body)
            if reply.status in (401, 403):
                raise TenableError("Tenable.sc did not accept the API keys" + (f" ({said})" if said else "") + ". Check both keys, that the user they belong to "
                                   "is not locked, and that API keys are allowed (System, Configuration, Security: “Allow API Keys”).", reply.status)
            if reply.status == 404:
                raise TenableError(f"{host} has nothing at /rest/{path.lstrip('/')}: " + (said or "this does not look like Tenable.sc. Check the address."), 404)
            raise TenableError(f"Tenable.sc answered {reply.status}: {said or 'no reason given'}", reply.status)
        return reply

    def _get(self, path: str, params: dict | None = None):
        """The `response` part of what Tenable.sc answers a GET with."""
        reply = self._send("GET", path, params)
        try:
            data = json.loads(reply.body.decode("utf-8", "replace") or "null")
        except ValueError as exc:
            raise TenableError("The reply is not what Tenable.sc sends. Check that the address is the one of its web page.") from exc
        if not isinstance(data, dict) or "response" not in data:
            raise TenableError("The reply is not what Tenable.sc sends. Check that the address is the one of its web page.")
        if data.get("error_code") not in (0, "0", None):
            raise TenableError(f"Tenable.sc says: {str(data.get('error_msg') or data.get('error_code')).strip()[:300]}")
        return data["response"]

    # ---- what there is ---------------------------------------------------------
    def system(self) -> dict:
        found = self._get("system")
        found = found if isinstance(found, dict) else {}
        return {"version": str(found.get("version", "")), "build": str(found.get("buildID", "")), "acas": _truthy(found.get("ACAS"))}

    def current_user(self) -> dict:
        found = self._get("currentUser", {"fields": "username,firstname,lastname,role,organization,group"})
        found = found if isinstance(found, dict) else {}
        return {"username": str(found.get("username", "")), "name": " ".join(x for x in (str(found.get("firstname") or ""), str(found.get("lastname") or "")) if x),
                "role": _name(found.get("role")), "organization": _name(found.get("organization")), "group": _name(found.get("group"))}

    def scans(self) -> list[dict]:
        """The active scans the keys' user may use: [{id, name, description, repository, policy, owner, schedule, targets, status}]."""
        return [_scan(item) for item in _usable(self._get("scan", {"filter": "usable", "fields": SCAN_FIELDS}))]

    def scan_results(self, since: datetime | None = None) -> list[dict]:
        """The scan results the keys' user may use, started since `since` (Tenable.sc answers with the last 30 days when
        none is given): [{id, name, scan_id, scan_name, repository, owner, status, import_status, started, finished,
        total_ips, scanned_ips, downloadable, running}], newest first."""
        params = {"filter": "usable", "fields": RESULT_FIELDS, "optimizeCompletedScans": "true"}
        if since is not None:
            params["startTime"] = str(int(since.timestamp()))
        found = [_result(item) for item in _usable(self._get("scanResult", params))]
        found.sort(key=lambda row: row["finished"] or row["started"] or datetime.min.replace(tzinfo=dt_timezone.utc), reverse=True)
        return found

    def download(self, result_id: str, sink) -> int:
        """Write a result's file to `sink` as Tenable.sc sends it (a .nessus file, or a zip that holds one). Returns its size."""
        reply = self._send("POST", f"scanResult/{urllib.parse.quote(str(result_id), safe='')}/download", payload={"downloadType": "v2"}, sink=sink,
                           timeout=max(self.timeout, 600))
        if reply.status != 200:
            raise TenableError(f"Tenable.sc answered {reply.status} and not with the file of the result.", reply.status)
        return reply.written or len(reply.body)


def _error_text(body: bytes) -> str:
    try:
        data = json.loads((body or b"").decode("utf-8", "replace"))
        return str(data.get("error_msg") or "").strip()[:300] if isinstance(data, dict) else ""
    except ValueError:
        return ""


def _truthy(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes")


def _name(value) -> str:
    if isinstance(value, dict):
        return str(value.get("name") or value.get("username") or "").strip()
    return str(value or "").strip()


def _usable(found) -> list[dict]:
    """The objects of a list Tenable.sc answers in two parts ("usable" and "manageable"), each once."""
    if isinstance(found, list):
        return [item for item in found if isinstance(item, dict)]
    out, seen = [], set()
    for part in ("usable", "manageable"):
        for item in (found or {}).get(part) or []:
            if isinstance(item, dict) and str(item.get("id")) not in seen:
                seen.add(str(item.get("id")))
                out.append(item)
    return out


def _moment(value) -> datetime | None:
    try:
        stamp = int(float(value))
    except (TypeError, ValueError):
        return None
    if stamp <= 0:
        return None
    try:
        return datetime.fromtimestamp(stamp, dt_timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _count(value) -> int | None:
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def schedule_words(schedule) -> str:
    """A scan's schedule as a person reads it: "Weekly (MO)", "Daily", "On demand", "After another scan"."""
    if not isinstance(schedule, dict):
        return ""
    kind = str(schedule.get("type", "")).lower()
    if kind in ("", "never", "template"):
        return "On demand"
    if kind == "dependent":
        return "After another scan"
    if kind == "rollover":
        return "Rollover"
    if str(schedule.get("enabled", "true")).lower() == "false":
        return "Schedule switched off"
    rule = str(schedule.get("repeatRule") or "")
    freq = re.search(r"FREQ=([A-Z]+)", rule)
    words = {"DAILY": "Daily", "WEEKLY": "Weekly", "MONTHLY": "Monthly", "HOURLY": "Hourly", "YEARLY": "Yearly", "ONETIME": "Once"}.get(freq.group(1) if freq else "", "Scheduled")
    interval = re.search(r"INTERVAL=(\d+)", rule)
    if interval and interval.group(1) != "1":
        words = f"Every {interval.group(1)} " + {"Daily": "days", "Weekly": "weeks", "Monthly": "months", "Hourly": "hours"}.get(words, "periods")
    days = re.search(r"BYDAY=([A-Z0-9,+-]+)", rule)
    return words + (f" ({days.group(1)})" if days else "")


def _scan(item: dict) -> dict:
    assets = [_name(asset) for asset in item.get("assets") or [] if _name(asset)]
    targets = ", ".join(part for part in (str(item.get("ipList") or "").strip(), ("assets: " + ", ".join(assets)) if assets else "") if part)
    return {"id": str(item.get("id", "")), "name": str(item.get("name") or "").strip(), "description": str(item.get("description") or "").strip(),
            "repository": _name(item.get("repository")), "policy": _name(item.get("policy")), "owner": _name(item.get("owner")),
            "schedule": schedule_words(item.get("schedule")), "targets": targets, "status": str(item.get("status") or "")}


def _result(item: dict) -> dict:
    scan = item.get("scan") if isinstance(item.get("scan"), dict) else {}
    scan_id = str(scan.get("id", "") or "")
    return {"id": str(item.get("id", "")), "name": str(item.get("name") or "").strip(), "scan_id": "" if scan_id in ("", "-1", "0") else scan_id,
            "scan_name": str(scan.get("name") or "").strip(), "repository": _name(item.get("repository")), "owner": _name(item.get("owner")),
            "status": str(item.get("status") or "").strip(), "import_status": str(item.get("importStatus") or "").strip(),
            "started": _moment(item.get("startTime")), "finished": _moment(item.get("finishTime")), "total_ips": _count(item.get("totalIPs")),
            "scanned_ips": _count(item.get("scannedIPs")), "downloadable": str(item.get("downloadAvailable", "true")).strip().lower() != "false",
            "running": _truthy(item.get("running"))}


# --------------------------------------------------------------------------- #
# Which hosts of a result belong to an ATO
# --------------------------------------------------------------------------- #
def host_filter(text: str):
    """What "only these hosts" means, as a test of one host of a scan: `match(name, ip, fqdn) -> bool`.

    The hosts are written one to a line or separated by commas or spaces: an address (10.1.2.3), a range
    (10.1.2.10-10.1.2.40, or 10.1.2.10-40), a network (10.1.2.0/24), a name (web-01, web-01.example.mil), or a name
    with a star (web-*). Names are compared without regard to case, a short name against the host's short name.
    Returns None for text that names no host (every host then belongs)."""
    networks, ranges, names = [], [], []
    for part in _named(text):
        part = part.lower()
        try:
            if "/" in part:
                networks.append(ipaddress.ip_network(part, strict=False))
                continue
            if "-" in part and re.match(r"^[0-9a-f:.]+-[0-9a-f:.]+$", part):
                low, high = part.split("-", 1)
                first = ipaddress.ip_address(low)
                last = ipaddress.ip_address(high) if ("." in high or ":" in high) else ipaddress.ip_address(low.rsplit(".", 1)[0] + "." + high)
                if first.version == last.version and int(first) <= int(last):
                    ranges.append((first.version, int(first), int(last)))
                    continue
            address = ipaddress.ip_address(part)
            ranges.append((address.version, int(address), int(address)))
        except ValueError:
            names.append(part)
    if not (networks or ranges or names):
        return None

    def match(name: str = "", ip: str = "", fqdn: str = "") -> bool:
        for candidate in (ip, name):
            try:
                address = ipaddress.ip_address((candidate or "").strip())
            except ValueError:
                continue
            if any(address in network for network in networks if network.version == address.version):
                return True
            if any(version == address.version and low <= int(address) <= high for version, low, high in ranges):
                return True
        known = {value.strip().lower() for value in (name, fqdn) if value and value.strip()}
        known |= {value.split(".", 1)[0] for value in known if not re.match(r"^[0-9.]+$", value)}
        return any(fnmatch.fnmatchcase(value, pattern) for value in known for pattern in names)

    return match


def _named(text: str) -> list[str]:
    """The hosts a person wrote, one string each: separated by commas, semicolons, spaces or lines; what follows a #
    on a line is a remark."""
    found = []
    for line in (text or "").splitlines():
        found += [part.strip() for part in re.split(r"[\s,;]+", line.split("#", 1)[0]) if part.strip()]
    return found


_HOST_NAME = re.compile(r"^[A-Za-z0-9*?\[][A-Za-z0-9_.*?\[\]-]*$")
_ADDRESSES = re.compile(r"^[0-9A-Fa-f:.]+(/\d{1,3}|-[0-9A-Fa-f:.]+)?$")


def filter_problem(text: str) -> str:
    """Why a list of hosts cannot be used ('' when it can): it names something that is neither an address nor a name."""
    for part in _named(text):
        if not (_HOST_NAME.match(part) or _ADDRESSES.match(part)):
            return f"“{part[:40]}” is not an address, a range, a network or a host name."
    return ""


# --------------------------------------------------------------------------- #
# Connections, listing, pulling, applying
# --------------------------------------------------------------------------- #
def store_dir(connection=None) -> Path:
    folder = Path(settings.DATA_DIR) / "tenable"
    if connection is not None:
        folder = folder / str(connection.pk)
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def client_for(connection, transport=None) -> TenableSc:
    from core import secrets

    try:
        secret = secrets.reveal(connection.secret)
    except secrets.SecretError as exc:
        raise TenableError(str(exc)) from exc
    return TenableSc(connection.base_url, access_key=connection.access_key, secret_key=secret, ca_file=connection.ca_file,
                     timeout=connection.timeout or 60, transport=transport)


def check(connection, transport=None) -> dict:
    """Ask Tenable.sc who it is and who the keys are. Records the outcome on the connection and returns it."""
    from .models import ScConnection

    now = timezone.now()
    try:
        client = client_for(connection, transport)
        info = {**client.current_user(), **client.system()}
    except TenableError as exc:
        ScConnection.objects.filter(pk=connection.pk).update(checked_at=now, status="failed", message=str(exc)[:2000])
        connection.status, connection.message, connection.checked_at = "failed", str(exc), now
        return {"ok": False, "error": str(exc)}
    who = info.get("username") or "?"
    message = (f"Tenable.sc {info.get('version') or ''}".strip() + f", signed in as {who}"
               + (f" ({info['role']}" + (f", {info['organization']}" if info.get("organization") else "") + ")" if info.get("role") else ""))
    ScConnection.objects.filter(pk=connection.pk).update(checked_at=now, status="ok", message=message, info=info)
    connection.status, connection.message, connection.checked_at, connection.info = "ok", message, now, info
    return {"ok": True, **info}


def refresh(connection, transport=None, now=None) -> dict:
    """List the active scans and the scan results Tenable.sc has now, and keep the lists (ScScan, ScResult): what the
    page shows, filters and follows. Returns {"ok", "error", "scans", "results", "new_results"}."""
    from .models import ScConnection, ScResult, ScScan

    now = now or timezone.now()
    signed_in = check(connection, transport)
    if not signed_in["ok"]:
        return {"ok": False, "error": signed_in["error"], "scans": 0, "results": 0, "new_results": 0}
    try:
        client = client_for(connection, transport)
        scans = client.scans()
        results = client.scan_results(now - timedelta(days=max(1, connection.days_back or 30)))
    except TenableError as exc:
        ScConnection.objects.filter(pk=connection.pk).update(status="failed", message=str(exc)[:2000], checked_at=now)
        connection.status, connection.message = "failed", str(exc)
        return {"ok": False, "error": str(exc), "scans": 0, "results": 0, "new_results": 0}
    known = {scan.remote_id: scan for scan in ScScan.objects.filter(connection=connection)}
    for item in scans:
        if not item["id"]:
            continue
        values = {"name": item["name"][:255], "description": item["description"][:2000], "repository": item["repository"][:200], "policy": item["policy"][:200],
                  "owner": item["owner"][:150], "schedule": item["schedule"][:120], "targets": item["targets"][:4000], "seen_at": now, "gone": False}
        scan = known.get(item["id"])
        if scan is None:
            known[item["id"]] = ScScan.objects.create(connection=connection, remote_id=item["id"], **values)
        else:
            ScScan.objects.filter(pk=scan.pk).update(**values)
    listed = {item["id"] for item in scans}
    ScScan.objects.filter(connection=connection).exclude(remote_id__in=listed).update(gone=True)
    have = {result.remote_id: result for result in ScResult.objects.filter(connection=connection)}
    new = 0
    for item in results:
        if not item["id"]:
            continue
        scan = known.get(item["scan_id"]) if item["scan_id"] else None
        values = {"scan": scan, "name": item["name"][:255], "scan_name": (item["scan_name"] or (scan.name if scan else ""))[:255], "repository": item["repository"][:200],
                  "owner": item["owner"][:150], "status": item["status"][:40], "import_status": item["import_status"][:40], "started_at": item["started"],
                  "finished_at": item["finished"], "total_ips": item["total_ips"], "scanned_ips": item["scanned_ips"], "downloadable": item["downloadable"],
                  "seen_at": now}
        result = have.get(item["id"])
        if result is None:
            ScResult.objects.create(connection=connection, remote_id=item["id"], **values)
            new += 1
        else:
            ScResult.objects.filter(pk=result.pk).update(**values)
    ScConnection.objects.filter(pk=connection.pk).update(listed_at=now)
    connection.listed_at = now
    return {"ok": True, "error": "", "scans": len(scans), "results": len(results), "new_results": new}


def _extract(raw: Path, final: Path) -> None:
    """Make `final` the .nessus file of what Tenable.sc sent to `raw`: the file itself, or the one inside the zip."""
    with open(raw, "rb") as handle:
        head = handle.read(4)
    if head[:2] != b"PK":
        os.replace(raw, final)
        return
    try:
        with zipfile.ZipFile(raw) as archive:
            members = [info for info in archive.infolist() if not info.is_dir()]
            wanted = [info for info in members if info.filename.lower().endswith(".nessus")] or [info for info in members if info.filename.lower().endswith(".xml")]
            if not wanted:
                raise TenableError("The archive Tenable.sc sent holds no .nessus file: " + ", ".join(info.filename for info in members[:5]) + ".")
            member = max(wanted, key=lambda info: info.file_size)
            if member.file_size > MAX_FILE:
                raise TenableError("The .nessus file in the archive is larger than 4 GB: it was not kept.")
            with archive.open(member) as source, open(final, "wb") as target:
                shutil.copyfileobj(source, target, CHUNK)
    except zipfile.BadZipFile as exc:
        raise TenableError("What Tenable.sc sent is neither a .nessus file nor a readable zip archive.") from exc
    finally:
        try:
            raw.unlink()
        except OSError:
            pass


def _describe(path: Path) -> tuple[str, int, int]:
    """(sha256, size, hosts) of a .nessus file, read once through. Raises TenableError for a file that is not one."""
    digest, size, hosts, tail = hashlib.sha256(), 0, 0, b""
    marker = b"<ReportHost "
    with open(path, "rb") as handle:
        head = handle.read(2048)
        if b"NessusClientData_v2" not in head:
            raise TenableError("What Tenable.sc sent is not a .nessus file (it does not start as one).")
        handle.seek(0)
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            window = tail + chunk
            hosts += window.count(marker)
            tail = window[-(len(marker) - 1):]
    return digest.hexdigest(), size, hosts


def pull(result, transport=None, now=None) -> dict:
    """Download a result's file and keep it. Returns {"ok", "error", "hosts"}; never raises for what Tenable.sc does."""
    from .models import ScResult

    now = now or timezone.now()
    if result.file and (Path(settings.DATA_DIR) / result.file).is_file():
        return {"ok": True, "error": "", "hosts": result.hosts or 0, "already": True}
    folder = store_dir(result.connection)
    raw = folder / f"{result.pk}.download"
    final = folder / f"result-{result.remote_id}.nessus"
    try:
        client = client_for(result.connection, transport)
        with open(raw, "wb") as sink:
            client.download(result.remote_id, sink)
        if not raw.stat().st_size:
            raise TenableError("Tenable.sc sent an empty file: the result may have no file any more (it removes them after a time).")
        _extract(raw, final)
        digest, size, hosts = _describe(final)
    except (TenableError, OSError) as exc:
        for leftover in (raw, final):
            try:
                leftover.unlink()
            except OSError:
                pass
        message = str(exc) if isinstance(exc, TenableError) else f"The file could not be kept: {exc.strerror or exc}."
        ScResult.objects.filter(pk=result.pk).update(pull_error=message[:1000])
        result.pull_error = message
        return {"ok": False, "error": message, "hosts": 0}
    relative = str(final.relative_to(settings.DATA_DIR)).replace(os.sep, "/")
    ScResult.objects.filter(pk=result.pk).update(file=relative, sha256=digest, size=size, hosts=hosts, pulled_at=now, pull_error="")
    result.file, result.sha256, result.size, result.hosts, result.pulled_at, result.pull_error = relative, digest, size, hosts, now, ""
    return {"ok": True, "error": "", "hosts": hosts}


def apply(result, system, hosts: str = "", username: str = "") -> dict:
    """Import a pulled result into an ATO, all of its hosts or only those named. The import is a job like an upload's:
    it runs in the background, is listed with the imports and can be undone. Returns {"ok", "error", "job"}."""
    from ingest import pipeline
    from ingest.models import Job
    from ingest.views import start_job

    from .models import ScApplied

    path = Path(settings.DATA_DIR) / result.file if result.file else None
    if path is None or not path.is_file():
        return {"ok": False, "error": "This result has not been pulled yet (or its file was removed): pull it first.", "job": None}
    problem = filter_problem(hosts)
    if problem:
        return {"ok": False, "error": problem, "job": None}
    job = Job.objects.create(kind=Job.Kind.IMPORT, status=Job.Status.STAGING, system=system, username=username,
                             label=f"Tenable.sc: {result.name or result.scan_name or 'scan result ' + result.remote_id} into {system.acronym}"[:200],
                             options={"origin": "tenable", "tenable_result": result.pk, "hosts": hosts.strip()})
    name = re.sub(r"[^A-Za-z0-9._ -]+", "_", (result.name or result.scan_name or f"result-{result.remote_id}"))[:150].strip(" .") or f"result-{result.remote_id}"
    with open(path, "rb") as handle:
        pipeline.store(job, handle, f"{name} (Tenable.sc {result.remote_id}).nessus", origin=f"Tenable.sc scan result {result.remote_id}")
    start_job(job, wait_seconds=0)
    ScApplied.objects.update_or_create(result=result, system=system, defaults={"job": job, "hosts": hosts.strip(), "applied_at": timezone.now(), "by": username})
    return {"ok": True, "error": "", "job": job}


def newest_finished(scan, after=None):
    """The newest result of an active scan that has finished and still has a file (optionally: finished after a moment)."""
    found = scan.results.filter(downloadable=True).exclude(finished_at=None).order_by("-finished_at")
    if after is not None:
        found = found.filter(finished_at__gt=after)
    for result in found:
        if result.status.lower() in FINISHED:
            return result
    return None


def follow_up(connection, transport=None, username: str = "") -> dict:
    """Pull the newest finished result of every followed scan that has not been pulled, and apply each to the ATOs its
    scan is routed to. Returns {"pulled", "applied", "failed": [messages]}."""
    from .models import ScApplied, ScScan

    out = {"pulled": 0, "applied": 0, "failed": []}
    for scan in ScScan.objects.filter(connection=connection, gone=False).prefetch_related("routes__system"):
        routes = list(scan.routes.all())
        if not (scan.hold or routes):
            continue
        result = newest_finished(scan)
        if result is None:
            continue
        if not result.file:
            if result.pull_error:
                continue                # it failed before: tried again by hand, not on every round
            outcome = pull(result, transport)
            if not outcome["ok"]:
                out["failed"].append(f"{result.name or scan.name}: {outcome['error']}")
                continue
            out["pulled"] += 1
        for route in routes:
            if ScApplied.objects.filter(result=result, system=route.system).exists():
                continue
            done = apply(result, route.system, route.hosts, username or "schedule")
            if done["ok"]:
                out["applied"] += 1
            else:
                out["failed"].append(f"{result.name or scan.name} into {route.system.acronym}: {done['error']}")
    return out


def tick(now=None, transport=None) -> int:
    """Look for new results on every connection that is due. Returns how many connections were looked at."""
    from .models import ScConnection

    now = now or timezone.now()
    count = 0
    for connection in ScConnection.objects.filter(enabled=True).exclude(every_hours=0):
        if connection.next_run_at is not None and connection.next_run_at > now:
            continue
        ScConnection.objects.filter(pk=connection.pk).update(next_run_at=now + timedelta(hours=max(1, connection.every_hours)))
        listed = refresh(connection, transport, now)
        if listed["ok"]:
            follow_up(connection, transport)
        count += 1
    return count
