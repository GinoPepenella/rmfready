"""Continuous monitoring: the page a reviewer reads, and the pages an administrator sets it up on."""
from __future__ import annotations

from datetime import timedelta

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from core import charts
from core.audit import audit
from core.models import System
from core.permissions import has_role, require_role
from core.scope import require_system
from core.util import csv_response, paginate, safe_next, stamp

from . import compare, discover as discovery, mapping as m, qmulos, sync
from .forms import ConnectionForm, FeedForm
from .models import Connection, ControlReading, Feed, Metric, SystemLink

TREND_DAYS = 60


def _alerts(system) -> dict:
    """The alerts the platform's searches raised, from the newest result of every feed of alerts."""
    rows, feeds, newest = [], [], None
    for feed in Feed.objects.filter(role=Feed.Role.ALERTS, enabled=True):
        if feed.system_id not in (None, system.pk):
            continue
        snapshot = feed.snapshots.first()
        if snapshot is None:
            continue
        feeds.append(feed)
        newest = max(newest, snapshot.fetched_at) if newest else snapshot.fetched_at
        cols = feed.mapping or {}
        for row in sync.unpack(snapshot):
            when = m.moment(row.get(cols.get("time", "fired_at")))
            try:
                count = int(float(m.text(row.get(cols.get("count", "count"))) or 1))
            except ValueError:
                count = 1
            rows.append({"name": m.text(row.get(cols.get("name", "name"))) or "(unnamed)", "severity": m.text(row.get(cols.get("severity", "severity"))),
                         "when": when, "count": count, "app": m.text(row.get("app")), "feed": feed})
    week = timezone.now() - timedelta(days=7)
    grouped: dict[str, dict] = {}
    for row in rows:
        entry = grouped.setdefault(row["name"], {"name": row["name"], "severity": row["severity"], "count": 0, "last": None, "week": 0, "app": row["app"]})
        entry["count"] += row["count"]
        if row["when"] and (entry["last"] is None or row["when"] > entry["last"]):
            entry["last"] = row["when"]
        if row["when"] and row["when"] >= week:
            entry["week"] += row["count"]
    ordered = sorted(grouped.values(), key=lambda e: (e["last"] is None, -(e["last"].timestamp() if e["last"] else 0)))
    return {"rows": ordered, "feeds": feeds, "newest": newest, "total": sum(e["count"] for e in ordered), "week": sum(e["week"] for e in ordered)}


def _trend(system) -> dict | None:
    since = timezone.localdate() - timedelta(days=TREND_DAYS)
    points: dict[str, dict] = {}
    for metric in Metric.objects.filter(system=system, day__gte=since, key__in=("controls.compliant", "controls.noncompliant", "audit.reporting", "audit.assets")):
        points.setdefault(metric.key, {})[metric.day] = metric.value
    days = sorted({day for values in points.values() for day in values})
    if len(days) < 2:
        return None
    series = []
    for key, name, tone in (("controls.compliant", "Controls the platform calls compliant", "good"), ("controls.noncompliant", "Controls it calls not compliant", "critical"),
                            ("audit.reporting", "Assets that report", "s-1")):
        if key in points:
            series.append({"name": name, "tone": tone, "values": [points[key].get(day) for day in days]})
    return charts.line([day.isoformat() for day in days], series) if series else None


def _ago(when) -> tuple[str, str]:
    """How long ago something was read, as the figure of a tile and the words under it."""
    if when is None:
        return "–", ""
    from django.utils.timesince import timesince

    if (timezone.now() - when).total_seconds() < 90:
        return "Just now", ""
    return timesince(when), "ago · "


def _standard(purpose: str) -> tuple[Feed | None, list[dict], object]:
    """A feed this program made by itself, with the rows it last read and when: (feed, rows, when)."""
    feed = Feed.objects.filter(purpose=purpose, enabled=True, connection__isnull=False).select_related("connection").order_by("-last_run_at").first()
    snapshot = feed.snapshots.first() if feed else None
    return feed, (sync.unpack(snapshot) if snapshot else []), (snapshot.fetched_at if snapshot else None)


def _number(value) -> int:
    try:
        return int(float(m.text(value) or 0))
    except ValueError:
        return 0


def _tailored() -> dict:
    """Whether what the platform says of a control counts in the control's status (the method: controls.monitoring)."""
    from posture.config import get_config

    return (get_config().get("controls") or {}).get("monitoring") or {}


def _words(answer: dict) -> str:
    """Everything a person wrote of a control in Q-Compliance, to find a control by: its implementation, what the
    reviewers wrote, its last record."""
    return " ".join([answer["statement"], answer["record"]] + [review["note"] for _name, review in answer["reviews"]]
                    + [note.get("note", "") for note in answer["history"]]).lower()


def _profile(system) -> dict | None:
    """What Q-Compliance records of the system this ATO is linked to (its name there, its baseline, its owner)."""
    mine = {link.remote_key for link in SystemLink.objects.filter(system=system)} | {m.system_key(name) for name in (system.acronym, system.name, system.package_id) if name}
    for connection in Connection.objects.all():
        for profile in ((connection.info or {}).get("qmulos") or {}).get("profiles") or []:
            if m.system_key(profile.get("name", "")) in mine:
                return {**profile, "connection": connection}
    return None


@require_system
def qmulos_page(request):
    """Qmulos: what Q-Compliance holds as the answer to every control of the ATO, and what Q-Audit kept for review."""
    system = request.scope.system
    controls = compare.controls(system)
    answered = [{**row, "answer": compare.answer_of(row["reading"])} for row in controls["rows"] + controls["outside_rows"] if row["reading"] is not None]
    answered.sort(key=lambda row: row["control"].sort_key)
    if request.GET.get("format") == "csv":
        return csv_response(f"{system.acronym}-qmulos-control-answers-{stamp()}.csv",
                            ["Control", "Title", "Q-Compliance says", "Applies as", "Assessment", "Assessment finding", "Assessed by", "Audit", "Audit finding",
                             "Audited by", "Reviewed", "Implementation statement", "Implementation status", "Last record", "Recorded", "Technical evidence",
                             "Panels with data", "Panels", "Parameters set", "Evidence here", "Together"],
                            ([row["control"].control_id, row["control"].title, row["reading"].get_status_display(),
                              " from ".join(part for part in (row["answer"]["applicability"], row["answer"]["inherited_from"]) if part),
                              row["answer"]["assessment"], row["answer"]["reviews"][0][1]["note"], row["answer"]["reviews"][0][1]["by"],
                              row["answer"]["audit"], row["answer"]["reviews"][1][1]["note"], row["answer"]["reviews"][1][1]["by"],
                              row["reading"].assessed_at.date().isoformat() if row["reading"].assessed_at else "", row["answer"]["statement"],
                              row["answer"]["statement_status"], row["answer"]["record"], row["answer"]["recorded"].date().isoformat() if row["answer"]["recorded"] else "",
                              row["answer"]["coverage_label"], f"{row['answer']['panels_with_data']} of {row['answer']['panels_total']}" if row["answer"]["panels_total"] else "",
                              "; ".join(row["answer"]["panels"]), row["answer"]["parameters"] or "", row["control"].label, row["verdict_label"]] for row in answered))
    families = sorted({row["control"].family for row in answered})
    family, show, query = request.GET.get("family", ""), request.GET.get("show", ""), request.GET.get("q", "").strip().lower()
    listed = answered
    if family:
        listed = [row for row in listed if row["control"].family == family]
    if show == "differ":
        listed = [row for row in listed if row["verdict"] in (compare.PLATFORM_BETTER, compare.PLATFORM_WORSE)]
    elif show == "unreviewed":
        listed = [row for row in listed if row["reading"].status == ControlReading.Status.NOT_ASSESSED]
    elif show == "reviewed":
        listed = [row for row in listed if row["reading"].status != ControlReading.Status.NOT_ASSESSED]
    elif show == "data":
        listed = [row for row in listed if row["answer"]["coverage"] in ("complete", "incomplete")]
    elif show == "nodata":
        listed = [row for row in listed if row["answer"]["coverage"] == "missing"]
    elif show == "outside":
        listed = [row for row in listed if row["verdict"] == compare.OUTSIDE]
    if query:
        listed = [row for row in listed if query in row["control"].control_id.lower() or query in row["control"].title.lower() or query in _words(row["answer"])]
    coverage = {key: sum(1 for row in answered if row["answer"]["coverage"] == key) for key in ("complete", "incomplete", "missing", "no visuals")}
    reviewed = sum(1 for row in answered if row["reading"].status != ControlReading.Status.NOT_ASSESSED)
    isso_feed, isso, isso_at = _standard("q.isso")
    alert_feed, alerts, alerts_at = _standard("q.alerts")
    parameter_feed, parameters, _at = _standard("q.parameters")
    mine = {link.remote_key for link in SystemLink.objects.filter(system=system)} | {m.system_key(system.acronym), m.system_key(system.name)}
    parameters = [row for row in parameters if m.system_key(row.get("system", "")) in mine]
    isso = sorted(({"metric": row.get("metric", ""), "events": _number(row.get("events")), "hosts": _number(row.get("hosts")), "users": _number(row.get("users")),
                    "latest": m.moment(row.get("latest"))} for row in isso), key=lambda row: (-row["events"], row["metric"]))
    alerts = sorted(({"alert": row.get("alert", ""), "family": row.get("family", ""), "severity": m.text(row.get("severity")), "events": _number(row.get("events")),
                      "open": _number(row.get("open")), "hosts": _number(row.get("hosts")), "latest": m.moment(row.get("latest"))} for row in alerts),
                    key=lambda row: (-row["events"], row["alert"]))
    control_feed = Feed.objects.filter(purpose="q.controls", enabled=True).select_related("connection").first()
    return render(request, "conmon/qmulos.html", {
        "system": system, "controls": controls, "answered": len(answered), "listed": paginate(request, listed, 50), "shown": len(listed), "families": families,
        "family": family, "show": show, "q": request.GET.get("q", ""), "coverage": coverage, "reviewed": reviewed, "profile": _profile(system),
        "with_statement": sum(1 for row in answered if not row["answer"]["default"]), "control_feed": control_feed,
        "with_record": sum(1 for row in answered if row["answer"]["record"]),
        "isso": isso, "isso_feed": isso_feed, "isso_at": isso_at, "isso_total": sum(row["events"] for row in isso),
        "alerts": alerts, "alert_feed": alert_feed, "alerts_at": alerts_at, "alerts_open": sum(row["open"] for row in alerts),
        "parameters": len(parameters), "parameters_set": sum(1 for row in parameters if m.text(row.get("value"))), "parameter_feed": parameter_feed,
        "connections": Connection.objects.all(), "any_feed": Feed.objects.exists(),
        "counts": bool(_tailored().get("count")), "counts_against": bool(_tailored().get("against")),
        "counted": sum(1 for row in answered if getattr(row["control"], "by_monitoring", False)),
        "other": [feed for feed in Feed.objects.filter(enabled=True, product__in=("Q-Compliance", "Q-Audit", "Q-BA2")).exclude(purpose__in=("q.controls", "q.isso", "q.alerts"))
                  if feed.last_rows],
    })


def _when_text(value):
    return m.moment(value)


@require_system
def splunk_page(request):
    """Splunk: which of its logs every asset of the ATO sends, what arrives, and how long it is kept."""
    system = request.scope.system
    logs = compare.log_coverage(system)
    if request.GET.get("format") == "csv":
        return csv_response(f"{system.acronym}-logs-in-splunk-{stamp()}.csv", ["Asset", "IP address", "Platform", "Log", "State", "Last record", "Records"],
                            ([row["asset"].hostname, row["asset"].ip_address, row["platform"], log["label"],
                              {"ok": "Arrives", "quiet": "Gone quiet", "missing": "Does not arrive"}[log["state"]],
                              log["last"].isoformat(timespec="minutes") if log["last"] else "", log["events"] if log["events"] is not None else ""]
                             for row in logs["rows"] for log in row["logs"]))
    state = request.GET.get("logs", "")
    listed = [row for row in logs["rows"] if not state or row["state"] == state]
    _data_feed, data, data_at = _standard("s.data")
    data = sorted(({"index": row.get("index", ""), "sourcetype": row.get("sourcetype", ""), "events": _number(row.get("count")), "hosts": _number(row.get("hosts")),
                    "latest": m.moment(row.get("latest"))} for row in data), key=lambda row: (row["index"].startswith("_"), row["index"], -row["events"]))
    index_feed, indexes, _at = _standard("s.indexes")
    indexes = [{**row, "oldest": m.moment(row.get("oldest")), "newest": m.moment(row.get("newest")), "internal": str(row.get("index", "")).startswith("_")}
               for row in indexes if not row.get("disabled")]
    holding = [row for row in indexes if row.get("events") and not row["internal"]]
    shortest = min((row for row in holding if row.get("kept_days")), key=lambda row: row["kept_days"], default=None)
    log_feed = Feed.objects.filter(purpose="s.logs", enabled=True).select_related("connection").first()
    return render(request, "conmon/splunk.html", {
        "system": system, "logs": logs, "listed": listed[:400], "more": max(0, len(listed) - 400), "log_state": state, "log_feed": log_feed,
        "segments": [{"label": "Every log arrives", "value": logs["complete"], "tone": "good"}, {"label": "Some", "value": logs["partial"], "tone": "warning"},
                     {"label": "Nothing arrives", "value": logs["none"], "tone": "critical"}],
        "strangers": compare.reporting_strangers(60) if logs["has_readings"] else [],
        "data": [row for row in data if not row["index"].startswith("_")][:200], "data_at": data_at, "data_total": sum(row["events"] for row in data if not row["index"].startswith("_")),
        "indexes": sorted(holding, key=lambda row: (row.get("kept_days") or 10 ** 9, row["index"])), "index_feed": index_feed, "shortest": shortest,
        "empty_indexes": sum(1 for row in indexes if not row.get("events") and not row["internal"]),
        "alerts": _alerts(system), "connections": Connection.objects.all(), "any_feed": Feed.objects.exists(), "hosts": compare.audit_coverage(system),
    })


@require_system
def monitoring(request):
    """What the monitoring platform says of the ATO, held against the evidence on file."""
    system = request.scope.system
    controls = compare.controls(system)
    coverage = compare.audit_coverage(system)
    what = request.GET.get("format") and request.GET.get("what", "controls")
    if what == "controls":
        return csv_response(f"{system.acronym}-controls-monitoring-{stamp()}.csv",
                            ["Control", "Title", "Evidence here", "Platform says", "As the platform wrote it", "Assessed", "Feed", "Together"],
                            ([row["control"].control_id, row["control"].title, row["control"].label,
                              row["reading"].get_status_display() if row["reading"] else "", row["reading"].raw_status if row["reading"] else "",
                              row["reading"].assessed_at.date().isoformat() if row["reading"] and row["reading"].assessed_at else "",
                              row["reading"].feed.name if row["reading"] else "", row["verdict_label"]] for row in controls["rows"]))
    if what == "coverage":
        return csv_response(f"{system.acronym}-audit-coverage-{stamp()}.csv", ["Asset", "FQDN", "IP address", "Operating system", "State", "Last record", "Records"],
                            ([row["asset"].hostname, row["asset"].fqdn, row["asset"].ip_address, row["asset"].os_name,
                              {"reporting": "Reporting", "quiet": "Gone quiet", "silent": "Never seen"}[row["state"]],
                              row["reading"].last_event_at.isoformat(timespec="minutes") if row["reading"] and row["reading"].last_event_at else "",
                              row["reading"].events if row["reading"] and row["reading"].events is not None else ""] for row in coverage["rows"]))
    show = request.GET.get("show", "differ" if controls["differ"] else "")
    listed = controls["rows"]
    if show == "differ":
        listed = [row for row in listed if row["verdict"] in (compare.PLATFORM_BETTER, compare.PLATFORM_WORSE)]
    elif show in compare.VERDICT_LABEL:
        listed = [row for row in listed if row["verdict"] == show]
    state = request.GET.get("hosts", "")
    hosts = [row for row in coverage["rows"] if not state or row["state"] == state]
    feeds = [feed for feed in Feed.objects.filter(enabled=True).select_related("connection") if feed.system_id in (None, system.pk)]
    other = [feed for feed in feeds if feed.role not in (Feed.Role.CONTROLS, Feed.Role.HOSTS, Feed.Role.ALERTS) and feed.last_rows]
    return render(request, "conmon/monitoring.html", {
        "system": system, "controls": controls, "listed": paginate(request, listed, 50), "show": show, "coverage": coverage,
        "hosts": hosts[:300], "hosts_more": max(0, len(hosts) - 300), "host_state": state, "alerts": _alerts(system), "feeds": feeds, "other": other,
        "connections": Connection.objects.all(), "trend": _trend(system), "unknown": compare.unknown_hosts(60) if coverage["has_readings"] else [],
        "failing": [feed for feed in feeds if feed.last_status == "failed"], "verdicts": [(key, compare.VERDICT_LABEL[key], controls["counts"][key],
                                                                                           compare.VERDICT_TONE[key]) for key in compare.VERDICT_ORDER],
        "any_feed": Feed.objects.exists(), "read_ago": _ago(controls["newest"] or coverage["newest"]), "logs": compare.log_coverage(system),
        "counts": bool(_tailored().get("count")),
        "profile": _profile(system), "isso_total": sum(_number(row.get("events")) for row in _standard("q.isso")[1]),
        "alerts_open": sum(_number(row.get("open")) for row in _standard("q.alerts")[1]),
        "coverage_segments": [{"label": "Reporting", "value": coverage["reporting"], "tone": "good"},
                              {"label": "Gone quiet", "value": coverage["quiet"], "tone": "warning"},
                              {"label": "Never seen", "value": coverage["silent"], "tone": "critical"}],
    })


def dataset(request, pk: int):
    """The rows a feed returned, as they came: every figure of the monitoring page can be opened as these."""
    feed = get_object_or_404(Feed.objects.select_related("connection", "system"), pk=pk)
    snapshots = list(feed.snapshots.defer("data")[:12])
    chosen = request.GET.get("snapshot", "")
    snapshot = feed.snapshots.filter(pk=int(chosen)).first() if chosen.isdigit() else feed.snapshots.first()
    rows = sync.unpack(snapshot) if snapshot else []
    columns = (snapshot.columns if snapshot else []) or m.usable_columns(m.columns_of(rows))
    query = request.GET.get("q", "").strip().lower()
    if query:
        rows = [row for row in rows if any(query in m.text(value).lower() for value in row.values())]
    if request.GET.get("format") == "csv":
        return csv_response(f"{feed.name[:60].replace(' ', '-')}-{stamp()}.csv", columns, ([m.text(row.get(c)) for c in columns] for row in rows))
    page = paginate(request, rows, 100)
    return render(request, "conmon/dataset.html", {
        "feed": feed, "snapshot": snapshot, "snapshots": snapshots, "columns": columns[:40], "page": page, "q": request.GET.get("q", ""),
        "table": [[m.text(row.get(c))[:400] for c in columns[:40]] for row in page.object_list], "total": len(rows),
        "parts": {column: part for part, column in (feed.mapping or {}).items()},
    })


# --------------------------------------------------------------------------- #
# Setting it up (administrator console)
# --------------------------------------------------------------------------- #
def _say_outcome(request, connection, outcome: dict) -> None:
    """What connecting came to, as the messages of the next page."""
    if not outcome["ok"]:
        messages.error(request, f"{connection.name} is not connected: {outcome['error']}")
        return
    if outcome["note"]:
        messages.info(request, outcome["note"])
    read = [entry for entry in outcome["feeds"] if entry["status"] == "ok"]
    rows = sum(entry["feed"].last_rows or 0 for entry in read)
    apps = ", ".join(f"{app['label']} {app['version']}".strip() for app in outcome["apps"] if app["product"] in ("Q-Compliance", "Q-Audit", "Q-BA2") and "eventgen" not in app["label"].lower())
    messages.success(request, f"Connected: {connection.message}." + (f" Found {apps}." if apps else " No Qmulos app was found there: what every Splunk can answer is read.")
                     + f" {len(read)} of {len(outcome['feeds'])} feeds read, {rows:,} rows.")
    for entry in outcome["feeds"]:
        if entry["status"] == "failed":
            messages.warning(request, f"{entry['feed'].name}: {entry['message']}")
    unlinked = [name for name, system in outcome["systems"].items() if system is None]
    if unlinked:
        messages.warning(request, "Say which ATO " + ", ".join(unlinked[:4]) + (" is" if len(unlinked) == 1 else " are") + " (below): until then its control status is not read.")


@require_role("admin")
def setup(request):
    """The Splunk connection: the form while there is none, then what it found and what is read from it."""
    connections = list(Connection.objects.all())
    systems = list(System.objects.filter(is_active=True))
    links = {link.remote_key: link for link in SystemLink.objects.select_related("system")}
    own = {}
    for system in systems:
        for name in (system.acronym, system.name, system.package_id):
            if name:
                own.setdefault(m.system_key(name), system)
    for connection in connections:
        info = connection.info or {}
        connection.feed_rows = list(connection.feeds.select_related("system"))
        connection.apps = [app for app in info.get("apps", []) if "eventgen" not in app.get("label", "").lower()]
        connection.remote_systems = []
        for name in (info.get("qmulos") or {}).get("systems", []):
            link = links.get(m.system_key(name))
            connection.remote_systems.append({"name": name, "system": link.system if link else own.get(m.system_key(name)), "own": link is None and m.system_key(name) in own})
    form = ConnectionForm() if not connections else None
    return render(request, "conmon/setup.html", {
        "connections": connections, "form": form, "systems": systems, "secret_scheme": _secret_scheme(),
        "file_feeds": Feed.objects.filter(kind=Feed.Kind.FILE).select_related("system"),
        "other_links": [link for link in links.values() if not any(m.system_key(remote["name"]) == link.remote_key for c in connections for remote in c.remote_systems)],
    })


def _secret_scheme() -> str:
    from core import secrets

    return secrets.scheme()


@require_role("admin")
def connection_edit(request, pk: int | None = None):
    connection = get_object_or_404(Connection, pk=pk) if pk else None
    form = ConnectionForm(request.POST or None, instance=connection)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        if connection is None:
            saved.created_by = request.user.get_username()
        saved.save()
        audit(request, "monitoring.connection_saved", saved.name, address=saved.base_url, auth=saved.auth,
              new_credential=bool(form.cleaned_data.get("credential")))
        outcome = sync.connect(saved)
        audit(request, "monitoring.connected", saved.name, ok=outcome["ok"], address=saved.base_url, feeds=len(outcome["feeds"]),
              apps=[app["label"] for app in outcome["apps"]][:12])
        _say_outcome(request, saved, outcome)
        if outcome["ok"]:
            return redirect("conmon_setup")
        return redirect("conmon_connection", pk=saved.pk)        # back to the form, with why it did not connect
    found = (connection.discovered or {}) if connection else {}
    proposals = discovery.mark_feeds(connection, found.get("proposals", [])) if connection else []
    return render(request, "conmon/connection.html", {
        "form": form, "connection": connection, "found": found, "proposals": proposals, "secret_scheme": _secret_scheme(),
        "systems": System.objects.filter(is_active=True), "feeds": connection.feeds.all() if connection else [],
    })


@require_POST
@require_role("admin")
def connection_sync(request, pk: int):
    """Read everything again now: the address, the sign-in, the apps, the systems, every feed."""
    connection = get_object_or_404(Connection, pk=pk)
    if request.POST.get("resume") and not connection.enabled:
        # a connection that was paused is read from again, now and on its schedule
        Connection.objects.filter(pk=connection.pk).update(enabled=True)
        connection.enabled = True
    outcome = sync.connect(connection)
    audit(request, "monitoring.connected", connection.name, ok=outcome["ok"], address=connection.base_url, feeds=len(outcome["feeds"]), enabled=connection.enabled)
    _say_outcome(request, connection, outcome)
    return redirect("conmon_setup")


@require_POST
@require_role("admin")
def connection_check(request, pk: int):
    connection = get_object_or_404(Connection, pk=pk)
    outcome = sync.check(connection)
    audit(request, "monitoring.connection_checked", connection.name, ok=outcome["ok"])
    if outcome["ok"]:
        messages.success(request, f"{connection.name} answers: {connection.message}.")
    else:
        messages.error(request, f"{connection.name} does not answer: {outcome['error']}")
    return redirect("conmon_connection", pk=connection.pk)


@require_POST
@require_role("admin")
def connection_discover(request, pk: int):
    connection = get_object_or_404(Connection, pk=pk)
    found = discovery.discover(connection)
    audit(request, "monitoring.discovered", connection.name, apps=len(found.get("apps", [])), proposals=len(found.get("proposals", [])))
    if found.get("error"):
        messages.error(request, f"{connection.name} could not be looked at: {found['error']}")
    elif not found["apps"]:
        messages.info(request, "No Qmulos app was found there (or this account may not see it). The hosts that report and the alerts that fired "
                               "can be read from any Splunk, and a search of your own can be added as a feed.")
    else:
        messages.success(request, "Found " + ", ".join(f"{app['label']} {app['version']}".strip() for app in found["apps"]) + ".")
    return redirect("conmon_connection", pk=connection.pk)


@require_POST
@require_role("admin")
def connection_adopt(request, pk: int):
    """Make feeds of the proposals that were selected, and read each once."""
    connection = get_object_or_404(Connection, pk=pk)
    raw = request.POST.get("system", "")
    system = System.objects.filter(pk=int(raw), is_active=True).first() if raw.isdigit() else None
    made = discovery.adopt(connection, request.POST.getlist("proposal"), system=system)
    for feed in made:
        sync.run(feed)
    audit(request, "monitoring.feeds_added", connection.name, feeds=[feed.name for feed in made])
    if made:
        failed = [feed.name for feed in made if feed.last_status == "failed"]
        messages.success(request, f"{len(made)} feed{'s' if len(made) != 1 else ''} added and read once." + (f" Not readable yet: {', '.join(failed)}." if failed else ""))
    else:
        messages.info(request, "Nothing was selected that is not a feed already.")
    return redirect("conmon_setup")


@require_POST
@require_role("admin")
def connection_delete(request, pk: int):
    connection = get_object_or_404(Connection, pk=pk)
    name, feeds = connection.name, connection.feeds.count()
    connection.delete()
    _changed()
    audit(request, "monitoring.connection_deleted", name, feeds=feeds)
    messages.success(request, f"{name} and its {feeds} feed{'s' if feeds != 1 else ''} were removed, with what they had read.")
    return redirect("conmon_setup")


@require_role("admin")
def feed_edit(request, pk: int | None = None):
    feed = get_object_or_404(Feed.objects.select_related("connection"), pk=pk) if pk else None
    snapshot = feed.snapshots.first() if feed else None
    columns = (snapshot.columns if snapshot else []) or []
    form = FeedForm(request.POST or None, instance=feed, columns=columns)
    if request.method == "POST" and form.is_valid():
        saved = form.save()
        audit(request, "monitoring.feed_saved", saved.name, kind=saved.kind, role=saved.role, mapping=saved.mapping)
        if saved.kind == Feed.Kind.FILE or request.POST.get("then") != "run":
            outcome = reread(saved)
            messages.success(request, f"{saved.name} saved." + (f" Its last result was read again: {outcome}." if outcome else ""))
        else:
            outcome = sync.run(saved)
            (messages.success if outcome["status"] == "ok" else messages.error)(request, f"{saved.name} saved and read: {outcome['message']}")
        return redirect("conmon_feed", pk=saved.pk)
    sample = sync.unpack(snapshot)[:5] if snapshot else []
    return render(request, "conmon/feed.html", {
        "form": form, "feed": feed, "snapshot": snapshot, "columns": columns[:40],
        "sample": [[m.text(row.get(c))[:120] for c in columns[:40]] for row in sample], "parts": {c: p for p, c in ((feed.mapping if feed else {}) or {}).items()},
        "readings": ControlReading.objects.filter(feed=feed).count() if feed else 0,
    })


def _changed() -> None:
    """What the platform says of the controls is part of their status (the method), so pages kept ready are built again
    when a feed or what it read is taken away."""
    from core.models import DataVersion

    DataVersion.bump()


def reread(feed: Feed) -> str:
    """Read a feed's last result again, after the way its columns are read was changed. Returns what came of it."""
    snapshot = feed.snapshots.first()
    if snapshot is None:
        return ""
    rows = sync.unpack(snapshot)
    try:
        if feed.role == Feed.Role.CONTROLS:
            outcome = {"rows": len(rows), **sync.read_controls(feed, rows)}
        elif feed.role == Feed.Role.HOSTS:
            outcome = {"rows": len(rows), **sync.read_hosts(feed, rows)}
        else:
            ControlReading.objects.filter(feed=feed).delete()
            feed.host_readings.all().delete()
            _changed()
            return ""
    except sync.FeedProblem as exc:
        return str(exc)
    from core.models import DataVersion

    DataVersion.bump()
    return sync.describe(outcome)


@require_POST
@require_role("analyst")
def feed_run(request, pk: int):
    feed = get_object_or_404(Feed.objects.select_related("connection"), pk=pk)
    if feed.kind == Feed.Kind.FILE:
        messages.info(request, "This feed is fed by exported files: import one to give it something new.")
    else:
        outcome = sync.run(feed)
        audit(request, "monitoring.feed_read", feed.name, status=outcome["status"])
        (messages.success if outcome["status"] == "ok" else messages.error)(request, f"{feed.name}: {outcome['message']}")
    return redirect(safe_next(request, reverse("conmon")))


@require_POST
@require_role("admin")
def feed_delete(request, pk: int):
    feed = get_object_or_404(Feed, pk=pk)
    name = feed.name
    feed.delete()
    _changed()
    audit(request, "monitoring.feed_deleted", name)
    messages.success(request, f"{name} was removed, with what it had read.")
    return redirect("conmon_setup")


@require_POST
@require_role("admin")
def links(request):
    """Which ATO a system of the platform is."""
    if request.POST.get("remove", "").isdigit():
        link = SystemLink.objects.filter(pk=int(request.POST["remove"])).first()
        if link:
            audit(request, "monitoring.system_unlinked", link.remote)
            link.delete()
    else:
        remote = request.POST.get("remote", "").strip()[:200]
        raw = request.POST.get("system", "")
        system = System.objects.filter(pk=int(raw), is_active=True).first() if raw.isdigit() else None
        if not remote or system is None or not m.system_key(remote):
            messages.error(request, "Give the name the platform uses for the system, and choose the ATO it is.")
            return redirect("conmon_setup")
        SystemLink.objects.update_or_create(remote_key=m.system_key(remote), defaults={"remote": remote, "system": system})
        audit(request, "monitoring.system_linked", remote, system=system.acronym)
    # what was read is read again with the links as they are now
    for feed in Feed.objects.filter(role=Feed.Role.CONTROLS, enabled=True):
        reread(feed)
    messages.success(request, "Saved. The feeds of control status were read again with it.")
    return redirect("conmon_setup")


def can_set_up(user) -> bool:
    return has_role(user, "admin")
