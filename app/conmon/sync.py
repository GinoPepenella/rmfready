"""Reading a feed: fetch the rows, keep them as they came, and read into this application's terms what it can hold
against its own evidence.

One run of a feed (`run`)

  1. fetches its rows from the platform (`fetch`), or is handed them by a file that was imported (conmon/files.py);
  2. stores them as a `Snapshot` (the newest `KEEP_SNAPSHOTS` of a feed are kept; an identical result is not stored twice);
  3. for a feed of control status: reads every row into a `ControlReading` of the ATO the row belongs to;
     for a feed of hosts that report: into `HostReading`;
  4. notes one figure a day per ATO for the trend lines (`Metric`).

Which ATO a row belongs to: the row names a system (the feed's mapping says in which column) and that name is linked to
an ATO (`SystemLink`; a name that is an ATO's own acronym or name links itself), or the feed is set to one ATO. Rows of
a system that is linked to nothing are counted and left out.

A feed never fails halfway: what it derives replaces what it derived last time in one transaction.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
from collections import Counter, defaultdict
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from controls.refdata import normalize_control_id
from core.models import System

from . import mapping as m, qmulos
from .models import Connection, ControlReading, Feed, HostReading, LogReading, Metric, Snapshot, SystemLink
from .splunk import Splunk, SplunkError, is_token, resolve

log = logging.getLogger("rmfready.conmon")

KEEP_SNAPSHOTS = 12
HOSTS_SEARCH = "| metadata type=hosts index=* | fields host, firstTime, lastTime, recentTime, totalCount"
# Which of its logs each host sends: the three an ISSO asks a Windows host for (Security, Application, System) and the
# three of a Linux host (messages, secure, the audit log), found by where Splunk says a record came from. Splunk does
# the sorting, so that a platform with ten thousand hosts answers with six rows a host at most.
LOGS_SEARCH = (
    '| tstats count latest(_time) as latest where index=* sourcetype!=stash by host source sourcetype '
    '| eval log=case(match(source, "(?i)WinEventLog:Security$"), "win_security", match(source, "(?i)WinEventLog:Application$"), "win_application", '
    'match(source, "(?i)WinEventLog:System$"), "win_system", match(source, "(?i)^journald") OR sourcetype=="journald", "journal", '
    'match(source, "(?i)/var/log/audit/") OR match(sourcetype, "(?i)^(linux[:_]audit|auditd|ausearch)"), "audit", '
    'match(source, "(?i)/var/log/(secure|auth\\.log)") OR match(sourcetype, "(?i)^linux_secure"), "secure", '
    'match(source, "(?i)/var/log/(messages|syslog)$") OR sourcetype=="syslog", "messages") '
    '| where isnotnull(log) | stats sum(count) as count max(latest) as latest values(sourcetype) as sourcetypes by host log')
DATA_SEARCH = "| tstats count latest(_time) as latest dc(host) as hosts where index=* by index sourcetype | sort index sourcetype"
STANDARD = 4                # what the feeds this program makes by itself are: a connection made by an older version gets the newer ones
S = ControlReading.Status
RELEVANT_ORDER = [S.NONCOMPLIANT, S.PARTIAL, S.COMPLIANT, S.NOT_ASSESSED, S.UNKNOWN]


class FeedProblem(Exception):
    """A feed that could not be read, with a reason for its page."""


# --------------------------------------------------------------------------- #
# Connections
# --------------------------------------------------------------------------- #
def client_for(connection: Connection, transport=None) -> Splunk:
    from core import secrets

    try:
        secret = secrets.reveal(connection.secret)
    except secrets.SecretError as exc:
        raise FeedProblem(str(exc)) from exc
    as_token = connection.auth == Connection.Auth.TOKEN or is_token(secret)
    if as_token and connection.auth != Connection.Auth.TOKEN:
        # a token that was pasted into the password box, beside a user name: Splunk takes it as a token only, so that
        # is how it is sent, and how the connection is kept from here on
        if connection.pk:
            Connection.objects.filter(pk=connection.pk).update(auth=Connection.Auth.TOKEN)
        connection.auth = Connection.Auth.TOKEN
    token = secret if as_token else ""
    password = "" if as_token else secret
    try:
        return Splunk(connection.base_url, token=token, username="" if as_token else connection.username, password=password,
                      ca_file=connection.ca_file, timeout=connection.timeout or 60, transport=transport)
    except SplunkError as exc:
        raise FeedProblem(str(exc)) from exc


def check(connection: Connection, transport=None) -> dict:
    """Ask the platform who it is and who we are to it. Records the outcome on the connection and returns it."""
    now = timezone.now()
    try:
        find_address(connection, transport)
        client = client_for(connection, transport)
        info = {**(connection.info or {}), **client.server_info(), **client.whoami()}
    except (SplunkError, FeedProblem) as exc:
        Connection.objects.filter(pk=connection.pk).update(checked_at=now, status="failed", message=str(exc)[:2000])
        connection.status, connection.message, connection.checked_at = "failed", str(exc), now
        return {"ok": False, "error": str(exc)}
    message = f"Splunk {info.get('version', '?')} on {info.get('server') or 'the server'}, signed in as {info.get('username') or '?'}"
    Connection.objects.filter(pk=connection.pk).update(checked_at=now, status="ok", message=message, info=info)
    connection.status, connection.message, connection.checked_at, connection.info = "ok", message, now, info
    return {"ok": True, **info}


def find_address(connection: Connection, transport=None) -> str:
    """Make sure the connection's address is Splunk's management port, whatever was typed (the address of its web page,
    the bare name of the server). The address that works is kept. Returns a note when it was changed; raises
    FeedProblem, in words a person can act on, when no management port answers."""
    try:
        address, note = resolve(connection.base_url, ca_file=connection.ca_file,
                                timeout=min(connection.timeout or 60, 20), transport=transport)
    except SplunkError as exc:
        raise FeedProblem(str(exc)) from exc
    if address != connection.base_url:
        Connection.objects.filter(pk=connection.pk).update(base_url=address)
        connection.base_url = address
    return note


STANDARD_FEEDS = "standard"


def _feed(connection: Connection, *, kind: str, source: str, app: str = "", purpose: str = "", **values) -> tuple[Feed, bool]:
    """The feed of this purpose (or, failing that, of this kind and source) on a connection: the one that is there, or
    a new one. A feed this program made before it gave them purposes is recognised and given its own."""
    feed = connection.feeds.filter(purpose=purpose).first() if purpose else None
    if feed is None:
        found = connection.feeds.filter(kind=kind, app=app, purpose="")
        if kind in (Feed.Kind.QMULOS, Feed.Kind.KVSTORE, Feed.Kind.SAVED, Feed.Kind.SEARCH):
            found = found.filter(source=source)
        feed = found.first()
        if feed is not None and purpose:
            Feed.objects.filter(pk=feed.pk).update(purpose=purpose)
            feed.purpose = purpose
    if feed is not None:
        if purpose and feed.source != source and kind in (Feed.Kind.SEARCH, Feed.Kind.HOSTS):
            Feed.objects.filter(pk=feed.pk).update(source=source)      # the search of a feed of this program's own is this program's to word
            feed.source = source
        return feed, False
    return Feed.objects.create(connection=connection, kind=kind, source=source, app=app, purpose=purpose, **values), True


def _sample(feed: Feed, transport=None) -> list[dict]:
    """The rows of a feed as they are now, for the names of the systems in them (nothing is kept)."""
    try:
        return fetch(feed, transport)[0]
    except FeedProblem:
        return []


def link_systems(remote: list[dict]) -> dict:
    """Say which ATO each system of the platform is, where that can be told without asking: a system the platform calls
    by an ATO's own acronym or name is that ATO; and where the platform has one system and this program one ATO, they
    are taken to be the same (the link is listed, and can be changed). Returns {name: the ATO, or None}."""
    systems = Systems()
    active = list(System.objects.filter(is_active=True))
    out: dict[str, System | None] = {}
    by_pk = {system.pk: system for system in active}
    unknown = []
    for entry in remote:
        name = entry["name"]
        found = systems.links.get(m.system_key(name)) or systems.own.get(m.system_key(name))
        out[name] = by_pk.get(found)
        if found is None:
            unknown.append(name)
    if len(unknown) == 1 and len(remote) == 1 and len(active) == 1 and m.system_key(unknown[0]):
        SystemLink.objects.update_or_create(remote_key=m.system_key(unknown[0]), defaults={"remote": unknown[0][:200], "system": active[0]})
        out[unknown[0]] = active[0]
    return out


def connect(connection: Connection, transport=None, now=None) -> dict:
    """Everything a connection needs to show data, in one go: find the management port, sign in, see which Qmulos
    apps are there, make the feeds every Splunk (and every Q-Compliance) can answer, say which ATO each of its systems
    is, and read every feed once. Records the outcome on the connection and returns it:

        {"ok", "error", "note", "server", "apps": [{name, label, version, product}], "systems": {name: ATO or None},
         "feeds": [{"feed", "new", "status", "message"}]}
    """
    from .discover import product_of

    now = now or timezone.now()
    out: dict = {"ok": False, "error": "", "note": "", "apps": [], "systems": {}, "feeds": []}

    def failed(text: str) -> dict:
        Connection.objects.filter(pk=connection.pk).update(checked_at=now, status="failed", message=text[:2000])
        connection.status, connection.message, connection.checked_at = "failed", text, now
        out["error"] = text
        return out

    try:
        out["note"] = find_address(connection, transport)
    except FeedProblem as exc:
        return failed(str(exc))
    signed_in = check(connection, transport)
    if not signed_in["ok"]:
        return failed(signed_in["error"])
    try:
        client = client_for(connection, transport)
        apps = client.apps()
    except (SplunkError, FeedProblem) as exc:
        return failed(str(exc))
    for app in apps:
        product = product_of(app)
        if product and not app.get("disabled"):
            out["apps"].append({"name": app["name"], "label": app["label"] or app["name"], "version": app["version"], "product": product})
    compliance = qmulos.app_name(apps)
    reads_compliance = bool(compliance) and qmulos.available(client, compliance)
    remote: list[dict] = []
    if reads_compliance:
        try:
            remote = qmulos.systems(client, compliance)
        except SplunkError as exc:
            out["note"] = (out["note"] + " " if out["note"] else "") + f"The systems of Q-Compliance could not be listed ({exc})."
    out["systems"] = link_systems(remote)

    audit_app = qmulos.app_name(apps, "q-audit")
    made = []
    if reads_compliance:
        made.append(_feed(connection, purpose="q.controls", kind=Feed.Kind.QMULOS, source=qmulos.CONTROLS, app=compliance, name="Q-Compliance: control status",
                          product="Q-Compliance", role=Feed.Role.CONTROLS, mapping=dict(qmulos.CONTROL_MAPPING), every_minutes=60))
        made.append(_feed(connection, purpose="q.assets", kind=Feed.Kind.QMULOS, source=qmulos.ASSETS, app=compliance, name="Q-Compliance: assets of each system",
                          product="Q-Compliance", role=Feed.Role.DATASET, every_minutes=240))
        made.append(_feed(connection, purpose="q.parameters", kind=Feed.Kind.QMULOS, source=qmulos.PARAMETERS, app=compliance,
                          name="Q-Compliance: parameters each system has set", product="Q-Compliance", role=Feed.Role.DATASET, every_minutes=240))
    if audit_app:
        made.append(_feed(connection, purpose="q.isso", kind=Feed.Kind.QMULOS, source=qmulos.ISSO, app=audit_app, name="Q-Audit: what the ISSO reviews",
                          product="Q-Audit", role=Feed.Role.EVENTS, earliest="-7d", every_minutes=60))
        made.append(_feed(connection, purpose="q.alerts", kind=Feed.Kind.QMULOS, source=qmulos.ALERTS, app=audit_app, name="Q-Audit: alerts it raised",
                          product="Q-Audit", role=Feed.Role.EVENTS, earliest="-7d", every_minutes=30))
    made.append(_feed(connection, purpose="s.hosts", kind=Feed.Kind.HOSTS, source=HOSTS_SEARCH, name="Hosts that send records to Splunk", product="Splunk",
                      role=Feed.Role.HOSTS, mapping={"host": "host", "last": "lastTime", "count": "totalCount"}, earliest="-30d", every_minutes=60))
    made.append(_feed(connection, purpose="s.logs", kind=Feed.Kind.SEARCH, source=LOGS_SEARCH, name="Logs each host sends", product="Splunk", role=Feed.Role.LOGS,
                      mapping={"host": "host", "log": "log", "last": "latest", "count": "count"}, earliest="-7d", every_minutes=60))
    made.append(_feed(connection, purpose="s.data", kind=Feed.Kind.SEARCH, source=DATA_SEARCH, name="What arrives in each index", product="Splunk",
                      role=Feed.Role.DATASET, earliest="-7d", every_minutes=240))
    made.append(_feed(connection, purpose="s.indexes", kind=Feed.Kind.INDEXES, source="", name="How long each index keeps its records", product="Splunk",
                      role=Feed.Role.DATASET, every_minutes=1440))
    made.append(_feed(connection, purpose="s.alerts", kind=Feed.Kind.ALERTS, source="", name="Alerts that fired", product="Splunk", role=Feed.Role.ALERTS,
                      mapping={"name": "name", "severity": "severity", "time": "fired_at", "count": "count"}, every_minutes=30))
    from vulns import scsplunk

    chosen = scsplunk.options()
    made.append(_feed(connection, purpose=scsplunk.PURPOSE, kind=Feed.Kind.SEARCH, source=scsplunk.list_search(chosen["index"]),
                      name="Tenable.sc repositories in Splunk", product="Tenable.sc", role=Feed.Role.DATASET, earliest=f"-{chosen['days']}d", every_minutes=240))
    if out["apps"] and not reads_compliance:
        # Qmulos is there, but not with the tables this program knows (another version): what it holds is looked at, and
        # what reads as control status is taken
        from . import discover

        found = discover.discover(connection, transport)
        wanted = [proposal["key"] for proposal in found.get("proposals", []) if proposal.get("recommended") and not proposal.get("feed")]
        made += [(feed, True) for feed in discover.adopt(connection, wanted)]
        for name in sorted({m.text(row.get(feed.mapping["system"])) for feed, _new in made if feed.role == Feed.Role.CONTROLS and (feed.mapping or {}).get("system")
                            for row in _sample(feed, transport)} - {""}):
            remote.append({"id": "", "name": name})
        out["systems"] = link_systems(remote)
    # ...and whatever else is read from this connection (what was selected or written by hand): everything is read now
    made += [(feed, False) for feed in connection.feeds.exclude(pk__in=[feed.pk for feed, _new in made]).exclude(kind=Feed.Kind.FILE)]
    for feed, new in made:
        if not feed.enabled:
            out["feeds"].append({"feed": feed, "new": new, "status": "paused", "message": "paused"})
            continue
        outcome = run(feed, transport, now)
        out["feeds"].append({"feed": feed, "new": new, "status": outcome["status"], "message": outcome["message"]})

    described: list[dict] = []
    if reads_compliance:
        try:
            described = qmulos.profiles(client, compliance)
        except SplunkError:
            described = []
    info = dict(connection.info or {})
    info.update({"apps": out["apps"], "qmulos": {"app": compliance, "audit_app": audit_app, "read": reads_compliance,
                                                 "systems": [entry["name"] for entry in remote], "profiles": described},
                 "connected_at": now.isoformat(timespec="seconds"), "standard": STANDARD})
    Connection.objects.filter(pk=connection.pk).update(info=info)
    connection.info = info
    out["ok"] = True
    return out


# --------------------------------------------------------------------------- #
# Which ATO
# --------------------------------------------------------------------------- #
class Systems:
    """Resolves the name a platform gives a system to an ATO, once per run."""

    def __init__(self):
        self.links = {link.remote_key: link.system_id for link in SystemLink.objects.all()}
        self.own: dict[str, int] = {}
        for system in System.objects.filter(is_active=True):
            for name in (system.acronym, system.name, system.package_id):
                if name and m.system_key(name) not in self.own:
                    self.own[m.system_key(name)] = system.pk
        self.unlinked: Counter = Counter()

    def find(self, raw) -> int | None:
        name = m.text(raw)
        key = m.system_key(name)
        if not key:
            return None
        found = self.links.get(key) or self.own.get(key)
        if found is None:
            self.unlinked[name] += 1
        return found


# --------------------------------------------------------------------------- #
# Fetching
# --------------------------------------------------------------------------- #
def fetch(feed: Feed, transport=None) -> tuple[list[dict], bool]:
    """The rows of a feed as the platform returns them now, and whether there were more than the feed takes."""
    if feed.connection is None:
        raise FeedProblem("This feed is fed by exported files, not by a connection.")
    client = client_for(feed.connection, transport)
    limit = feed.max_rows or 50000
    try:
        if feed.kind == Feed.Kind.QMULOS:
            return qmulos.rows(client, feed.app, feed.source, limit, feed.earliest)
        if feed.kind == Feed.Kind.INDEXES:
            return client.indexes()[:limit], False
        if feed.kind == Feed.Kind.KVSTORE:
            return client.collection_rows(feed.app, feed.source, limit)
        if feed.kind == Feed.Kind.SEARCH:
            return client.search(feed.source, earliest=feed.earliest or "-24h", max_rows=limit)
        if feed.kind == Feed.Kind.SAVED:
            return client.saved_search_rows(feed.app, feed.source, earliest=feed.earliest or "-24h", max_rows=limit)
        if feed.kind == Feed.Kind.HOSTS:
            return client.search(feed.source or HOSTS_SEARCH, earliest=feed.earliest or "-30d", max_rows=limit)
        if feed.kind == Feed.Kind.ALERTS:
            rows = client.fired_alerts(limit)
            return rows, len(rows) >= limit
    except SplunkError as exc:
        raise FeedProblem(str(exc)) from exc
    raise FeedProblem("This kind of feed is not read from a connection.")


# --------------------------------------------------------------------------- #
# Keeping the rows
# --------------------------------------------------------------------------- #
def pack(rows: list[dict]) -> tuple[bytes, str]:
    lines = "\n".join(json.dumps(row, sort_keys=True, default=str, ensure_ascii=False) for row in rows).encode("utf-8")
    return gzip.compress(lines, compresslevel=6, mtime=0), hashlib.sha256(lines).hexdigest()


def unpack(snapshot: Snapshot) -> list[dict]:
    if not snapshot.data:
        return []
    try:
        raw = gzip.decompress(bytes(snapshot.data)).decode("utf-8")
    except (OSError, EOFError, UnicodeError):
        return []
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def store(feed: Feed, rows: list[dict], *, truncated: bool = False, origin: str = "", now=None) -> tuple[Snapshot, bool]:
    """Keep what a feed returned. Returns (the snapshot, whether it is new): a result identical to the last one only
    has its time moved forward."""
    now = now or timezone.now()
    data, digest = pack(rows)
    last = feed.snapshots.first()
    if last is not None and last.sha256 == digest:
        Snapshot.objects.filter(pk=last.pk).update(fetched_at=now)
        last.fetched_at = now
        return last, False
    snapshot = Snapshot.objects.create(feed=feed, fetched_at=now, rows=len(rows), columns=m.usable_columns(m.columns_of(rows)), data=data,
                                       sha256=digest, origin=origin[:255], truncated=truncated)
    stale = list(feed.snapshots.values_list("pk", flat=True)[KEEP_SNAPSHOTS:])
    if stale:
        Snapshot.objects.filter(pk__in=stale).delete()
    return snapshot, True


# --------------------------------------------------------------------------- #
# Reading the rows
# --------------------------------------------------------------------------- #
def combine(statuses: list[str]) -> str:
    """One status for a control the platform reports in several rows (per requirement, per assessment objective)."""
    found = set(statuses)
    if not found:
        return S.NOT_ASSESSED
    if found <= {S.NOT_APPLICABLE}:
        return S.NOT_APPLICABLE
    if found <= {S.INHERITED, S.NOT_APPLICABLE}:
        return S.INHERITED
    relevant = found - {S.NOT_APPLICABLE, S.INHERITED}
    if relevant == {S.COMPLIANT}:
        return S.COMPLIANT
    if S.COMPLIANT in relevant or S.PARTIAL in relevant:
        return S.PARTIAL
    if S.NONCOMPLIANT in relevant:
        return S.NONCOMPLIANT
    return S.NOT_ASSESSED if S.NOT_ASSESSED in relevant else S.UNKNOWN


def read_controls(feed: Feed, rows: list[dict], now=None) -> dict:
    """Replace the feed's control readings with what `rows` say. Returns what was read, for the feed's page."""
    now = now or timezone.now()
    ours = feed.kind == Feed.Kind.QMULOS and feed.source == qmulos.CONTROLS       # its columns are this program's own: they are not asked of the feed
    cols = dict(qmulos.CONTROL_MAPPING) if ours else (feed.mapping or {})
    keep = qmulos.CONTROL_KEEP if ours else ()
    control_col, status_col, system_col = cols.get("control"), cols.get("status"), cols.get("system")
    if not control_col:
        raise FeedProblem("The feed does not say which column holds the control. Choose it on the feed's page.")
    systems = Systems()
    gathered: dict[tuple[int, str], dict] = {}
    stats: Counter = Counter()
    for row in rows:
        system_id = systems.find(row.get(system_col)) if system_col and m.text(row.get(system_col)) else feed.system_id
        if system_id is None:
            stats["no_system"] += 1
            continue
        score = m.score_of(row.get(cols["score"])) if cols.get("score") else None
        raw_status = m.text(row.get(status_col)) if status_col else ""
        status = m.status_of(raw_status) if status_col else m.status_from_score(score)
        if status == S.UNKNOWN and raw_status:
            stats["unknown_status"] += 1
        assessed = m.moment(row.get(cols["assessed"])) if cols.get("assessed") else None
        for raw_control in m.values(row.get(control_col)):
            control_id = normalize_control_id(raw_control)
            if control_id is None:
                stats["no_control"] += 1
                continue
            entry = gathered.setdefault((system_id, control_id), {"statuses": [], "raw": [], "scores": [], "assessed": None, "rows": 0, "detail": {}})
            entry["statuses"].append(status)
            entry["rows"] += 1
            if raw_status and raw_status not in entry["raw"]:
                entry["raw"].append(raw_status)
            if score is not None:
                entry["scores"].append(score)
            if assessed and (entry["assessed"] is None or assessed > entry["assessed"]):
                entry["assessed"] = assessed
            if not entry["detail"]:
                entry["detail"] = {k: m.text(v)[:300] for k, v in row.items() if k in (cols.get("title"), cols.get("note")) and m.text(v)}
                # what the platform holds as its answer to the control (the statement, both findings, its evidence): kept whole
                entry["detail"].update({k: m.text(row.get(k))[:6000] for k in keep if m.text(row.get(k))})
    readings = [
        ControlReading(system_id=system_id, feed=feed, control_id=control_id, status=combine(entry["statuses"]),
                       raw_status=", ".join(entry["raw"])[:200], score=(sum(entry["scores"]) / len(entry["scores"])) if entry["scores"] else None,
                       assessed_at=entry["assessed"], detail={**entry["detail"], "rows": entry["rows"]}, observed_at=now)
        for (system_id, control_id), entry in gathered.items()
    ]
    with transaction.atomic():
        ControlReading.objects.filter(feed=feed).delete()
        ControlReading.objects.bulk_create(readings, batch_size=500)
        by_system: dict[int, Counter] = defaultdict(Counter)
        for reading in readings:
            by_system[reading.system_id][reading.status] += 1
        for system_id, counts in by_system.items():
            for status in (S.COMPLIANT, S.PARTIAL, S.NONCOMPLIANT):
                note_metric(system_id, f"controls.{status}", counts[status], now)
            note_metric(system_id, "controls.read", sum(counts.values()), now)
    return {"read": len(readings), "systems": len({r.system_id for r in readings}), "no_system": stats["no_system"],
            "no_control": stats["no_control"], "unknown_status": stats["unknown_status"],
            "unlinked": [name for name, _count in systems.unlinked.most_common(8)]}


def read_hosts(feed: Feed, rows: list[dict], now=None) -> dict:
    """Replace the feed's list of hosts that report with what `rows` say."""
    now = now or timezone.now()
    cols = feed.mapping or {}
    host_col = cols.get("host") or "host"
    gathered: dict[str, dict] = {}
    for row in rows:
        for name in m.values(row.get(host_col)):
            host_key = m.host_key(name)
            if not host_key:
                continue
            last = m.moment(row.get(cols["last"])) if cols.get("last") else None
            try:
                count = int(float(m.text(row.get(cols["count"])))) if cols.get("count") and m.text(row.get(cols["count"])) else None
            except ValueError:
                count = None
            entry = gathered.setdefault(host_key, {"host": name[:255], "last": None, "events": None})
            if last and (entry["last"] is None or last > entry["last"]):
                entry["last"] = last
            if count is not None:
                entry["events"] = (entry["events"] or 0) + count
    readings = [HostReading(feed=feed, host=entry["host"], host_key=host_key[:255], last_event_at=entry["last"], events=entry["events"], observed_at=now)
                for host_key, entry in gathered.items()]
    with transaction.atomic():
        HostReading.objects.filter(feed=feed).delete()
        HostReading.objects.bulk_create(readings, batch_size=500)
    from .compare import audit_coverage

    for system in System.objects.filter(is_active=True):
        coverage = audit_coverage(system, now=now)
        if coverage["assets"]:
            note_metric(system.pk, "audit.reporting", coverage["reporting"], now)
            note_metric(system.pk, "audit.assets", coverage["assets"], now)
    return {"read": len(readings)}


def read_logs(feed: Feed, rows: list[dict], now=None) -> dict:
    """Replace the feed's list of which logs each host sends with what `rows` say ({host, log, latest, count})."""
    now = now or timezone.now()
    gathered: dict[tuple[str, str], dict] = {}
    for row in rows:
        host, log_name = m.text(row.get("host")), m.text(row.get("log"))
        host_key = m.host_key(host)
        if not host_key or not log_name:
            continue
        last = m.moment(row.get("latest"))
        try:
            count = int(float(m.text(row.get("count")) or 0))
        except ValueError:
            count = 0
        entry = gathered.setdefault((host_key, log_name[:20]), {"host": host[:255], "last": None, "events": 0, "types": []})
        entry["events"] += count
        if last and (entry["last"] is None or last > entry["last"]):
            entry["last"] = last
        for kind in m.values(row.get("sourcetypes")):
            if kind not in entry["types"]:
                entry["types"].append(kind)
    readings = [LogReading(feed=feed, host=entry["host"], host_key=host_key[:255], log=log_name, last_event_at=entry["last"], events=entry["events"],
                           sourcetypes=", ".join(entry["types"])[:255], observed_at=now) for (host_key, log_name), entry in gathered.items()]
    with transaction.atomic():
        LogReading.objects.filter(feed=feed).delete()
        LogReading.objects.bulk_create(readings, batch_size=500)
    from .compare import log_coverage

    for system in System.objects.filter(is_active=True):
        coverage = log_coverage(system, now=now)
        if coverage["assets"]:
            note_metric(system.pk, "logs.complete", coverage["complete"], now)
    return {"read": len({host_key for host_key, _log in gathered}), "logs": len(readings)}


def note_metric(system_id: int | None, key: str, value: float, now=None) -> None:
    day = timezone.localdate(now) if now else timezone.localdate()
    Metric.objects.update_or_create(system_id=system_id, key=key, day=day, defaults={"value": float(value)})


def apply(feed: Feed, rows: list[dict], *, truncated: bool = False, origin: str = "", now=None) -> dict:
    """Keep the rows of a feed and read them. Returns the outcome for the feed's page ({"rows", "new", ...})."""
    now = now or timezone.now()
    snapshot, new = store(feed, rows, truncated=truncated, origin=origin, now=now)
    outcome = {"rows": len(rows), "new": new, "snapshot": snapshot.pk, "truncated": truncated}
    if feed.role == Feed.Role.CONTROLS:
        outcome.update(read_controls(feed, rows, now))
    elif feed.role == Feed.Role.HOSTS:
        outcome.update(read_hosts(feed, rows, now))
    elif feed.role == Feed.Role.LOGS:
        outcome.update(read_logs(feed, rows, now))
    elif feed.role == Feed.Role.ALERTS:
        note_metric(feed.system_id, f"alerts.{feed.pk}", len(rows), now)
    if feed.purpose == "s.repos" and feed.connection_id:
        # Tenable.sc's repositories as Splunk holds them: each is an ATO's, and what is new of it is imported (vulns/scsplunk.py)
        from vulns import scsplunk

        outcome["repositories"] = scsplunk.after_listing(feed.connection, rows, now)
    return outcome


def describe(outcome: dict) -> str:
    parts = [f"{outcome['rows']:,} row{'s' if outcome['rows'] != 1 else ''}"]
    if "read" in outcome and "systems" in outcome:
        parts.append(f"{outcome['read']:,} control{'s' if outcome['read'] != 1 else ''} read for {outcome['systems']} ATO{'s' if outcome['systems'] != 1 else ''}")
    elif "read" in outcome and "logs" in outcome:
        parts.append(f"{outcome['logs']:,} log{'s' if outcome['logs'] != 1 else ''} of {outcome['read']:,} host{'s' if outcome['read'] != 1 else ''}")
    elif "read" in outcome:
        parts.append(f"{outcome['read']:,} host{'s' if outcome['read'] != 1 else ''}")
    if outcome.get("repositories"):
        told = outcome["repositories"]
        parts.append(f"{told['found']} repositor{'ies' if told['found'] != 1 else 'y'}: {told['assigned']} with an ATO, {len(told['waiting'])} waiting for one"
                     + (f", {told['held']} held" if told["held"] else "") + (f"; importing {', '.join(told['queued'][:4])}" if told["queued"] else ""))
    if outcome.get("no_system"):
        parts.append(f"{outcome['no_system']:,} of a system that is linked to no ATO" + (f" ({', '.join(outcome['unlinked'][:4])})" if outcome.get("unlinked") else ""))
    if outcome.get("no_control"):
        parts.append(f"{outcome['no_control']:,} without a control number")
    if outcome.get("unknown_status"):
        parts.append(f"{outcome['unknown_status']:,} with a status that was not recognised")
    if outcome.get("truncated"):
        parts.append("there were more rows than the feed takes")
    if not outcome.get("new", True):
        parts.append("unchanged since the last time")
    return "; ".join(parts)


def run(feed: Feed, transport=None, now=None) -> dict:
    """Read one feed now. Records the outcome on the feed and returns it; never raises for a feed that cannot be read."""
    now = now or timezone.now()
    try:
        rows, truncated = fetch(feed, transport)
        outcome = apply(feed, rows, truncated=truncated, now=now)
        status, message = "ok", describe(outcome)
    except FeedProblem as exc:
        outcome, status, message = {"error": str(exc)}, "failed", str(exc)
    except Exception as exc:  # noqa: BLE001 - a feed that breaks must not take the others, or the scheduler, with it
        log.exception("feed %s (%s) failed", feed.pk, feed.name)
        outcome, status, message = {"error": str(exc)}, "failed", f"Unexpected error ({exc.__class__.__name__}): {exc}"
    Feed.objects.filter(pk=feed.pk).update(last_run_at=now, last_status=status, last_message=message[:2000], last_rows=outcome.get("rows", 0),
                                           next_run_at=now + timedelta(minutes=max(5, feed.every_minutes or 60)))
    feed.last_run_at, feed.last_status, feed.last_message = now, status, message
    if status == "ok":
        from core.models import DataVersion

        DataVersion.bump()      # pages that show what the platform says are built again
    return {"status": status, "message": message, **outcome}


def due(now=None) -> list[Feed]:
    now = now or timezone.now()
    feeds = Feed.objects.filter(enabled=True, connection__enabled=True).exclude(kind=Feed.Kind.FILE).select_related("connection", "system")
    return [feed for feed in feeds if feed.next_run_at is None or feed.next_run_at <= now]


def tick(now=None, transport=None) -> int:
    """Read every feed that is due. Returns how many were read.

    A connection that an older version of this program made has only the feeds that version knew: it is connected
    again, once, which makes the ones this version adds and reads them all."""
    count = 0
    for connection in Connection.objects.filter(enabled=True, status="ok"):
        if (connection.info or {}).get("standard") != STANDARD:
            outcome = connect(connection, transport, now)
            count += len(outcome.get("feeds", []))
            if not outcome["ok"]:
                # not reachable now: marked, so that it is not tried on every tick; "Read now" does it when it is back
                info = dict(connection.info or {})
                info["standard"] = STANDARD
                Connection.objects.filter(pk=connection.pk).update(info=info)
    for feed in due(now):
        run(feed, transport, now)
        count += 1
    return count
