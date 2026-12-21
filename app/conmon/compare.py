"""What the monitoring platform says, held against the evidence on file.

Two questions an ISSM asks of continuous monitoring are answered here from both sides at once:

  * `controls(system)`: for every control of the ATO, what the checklists, scans and capabilities on file make of it
    (controls/engine.py) beside what the platform's own assessment says. Where the two agree there is nothing to do.
    Where they do not, one of them is out of date or sees something the other cannot, and that is worth a look:
    "the platform calls it compliant, a checklist here has it open" as much as the reverse.

  * `audit_coverage(system)`: which assets of the ATO send their audit records to the platform, which have gone quiet,
    and which never did. An asset that is scanned and hardened and logs nowhere is an AU-family finding no scan reports.

Nothing here changes a status or a score. Whether the platform's word is counted in a control's status is decided
in controls/engine.py (the method: controls.monitoring); the comparison here is always of the evidence alone
(`evidence_status`) with the platform, so that what differs stays visible when it is.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import timedelta

from django.utils import timezone

from controls import engine
from core.models import Asset
from posture.config import get_config

from . import mapping as m
from .models import ControlReading, Feed, HostReading, LogReading

S = ControlReading.Status
QUIET_AFTER_HOURS = 24

# How one control stands when both sides are put together.
AGREE_GOOD, AGREE_BAD, PLATFORM_BETTER, PLATFORM_WORSE, ONLY_HERE, ONLY_THERE, NEITHER = (
    "agree_good", "agree_bad", "platform_better", "platform_worse", "only_here", "only_there", "neither")
OUTSIDE = "outside"         # (of a control the platform holds and this ATO's control set does not: not a verdict, there is nothing to hold it against)
VERDICT_LABEL = {
    AGREE_GOOD: "Both say it holds", AGREE_BAD: "Both say it does not hold",
    PLATFORM_BETTER: "The platform says compliant, the evidence here does not", PLATFORM_WORSE: "The evidence here says satisfied, the platform does not",
    ONLY_HERE: "Only the evidence here speaks to it", ONLY_THERE: "Only the platform speaks to it", NEITHER: "Neither speaks to it",
}
VERDICT_TONE = {AGREE_GOOD: "good", AGREE_BAD: "critical", PLATFORM_BETTER: "serious", PLATFORM_WORSE: "serious", ONLY_HERE: "muted",
                ONLY_THERE: "accent", NEITHER: "muted"}
VERDICT_ORDER = [PLATFORM_WORSE, PLATFORM_BETTER, AGREE_BAD, ONLY_THERE, ONLY_HERE, AGREE_GOOD, NEITHER]
READING_TONE = {S.COMPLIANT: "good", S.PARTIAL: "warning", S.NONCOMPLIANT: "critical", S.NOT_ASSESSED: "muted", S.NOT_APPLICABLE: "muted",
                S.INHERITED: "accent", S.UNKNOWN: "muted"}
_HERE_GOOD = (engine.SATISFIED, engine.PARTIAL)
_HERE_BAD = (engine.OPEN, engine.POAM, engine.ACCEPTED)
_THERE_GOOD = (S.COMPLIANT, S.INHERITED)
_THERE_BAD = (S.NONCOMPLIANT, S.PARTIAL)


def verdict(here: str, there: str | None) -> str:
    here_good, here_bad = here in _HERE_GOOD, here in _HERE_BAD
    there_good, there_bad = there in _THERE_GOOD, there in _THERE_BAD
    if here_good and there_good:
        return AGREE_GOOD
    if here_bad and there_bad:
        return AGREE_BAD
    if here_bad and there_good:
        return PLATFORM_BETTER
    if here_good and there_bad:
        return PLATFORM_WORSE
    if (here_good or here_bad) and not (there_good or there_bad):
        return ONLY_HERE
    if (there_good or there_bad) and not (here_good or here_bad):
        return ONLY_THERE
    return NEITHER


def latest_readings(system) -> dict[str, ControlReading]:
    """The newest reading of every control of an ATO, whichever feed it came through."""
    found: dict[str, ControlReading] = {}
    for reading in ControlReading.objects.filter(system=system, feed__enabled=True).select_related("feed").order_by("observed_at", "id"):
        found[reading.control_id] = reading
    return found


def reading_for(system, control_id: str) -> ControlReading | None:
    return (ControlReading.objects.filter(system=system, control_id=control_id, feed__enabled=True).select_related("feed")
            .order_by("-observed_at", "-id").first())


def controls(system) -> dict:
    """Every control of the ATO between the two sides: {"rows", "counts", "has_readings", "read", "newest"}."""
    readings = latest_readings(system)
    evaluation = engine.evaluation_for(system, get_config())
    rows = []
    counts: Counter = Counter()
    seen = set()
    for control in sorted(evaluation.in_scope, key=lambda c: c.sort_key):
        reading = readings.get(control.control_id)
        seen.add(control.control_id)
        # held against what the evidence on file makes of the control by itself: where the platform's word is counted in
        # the control's status (the method), comparing that status with the platform would compare the platform with itself
        kind = verdict(getattr(control, "evidence_status", control.status), reading.status if reading else None)
        counts[kind] += 1
        rows.append({"control": control, "reading": reading, "verdict": kind, "verdict_label": VERDICT_LABEL[kind], "tone": VERDICT_TONE[kind],
                     "reading_tone": READING_TONE.get(reading.status, "muted") if reading else "muted"})
    outside = [reading for control_id, reading in readings.items() if control_id not in seen]
    rows.sort(key=lambda row: (VERDICT_ORDER.index(row["verdict"]), row["control"].sort_key))
    # what the platform holds for controls that are not in this ATO's control set (another baseline, another revision):
    # listed with the platform's own answers, and held against nothing here
    from types import SimpleNamespace

    from controls.refdata import sort_key

    outside_rows = [{"control": SimpleNamespace(control_id=reading.control_id, title=(reading.detail or {}).get("title", ""), family=reading.control_id.split("-")[0],
                                                sort_key=sort_key(reading.control_id), status="", label="Not in this ATO's control set"),
                     "reading": reading, "verdict": OUTSIDE, "verdict_label": "Not in this ATO's control set", "tone": "muted",
                     "reading_tone": READING_TONE.get(reading.status, "muted")} for reading in outside]
    newest = max((reading.observed_at for reading in readings.values()), default=None)
    by_status = Counter(reading.status for reading in readings.values())
    return {
        "rows": rows, "counts": {kind: counts[kind] for kind in VERDICT_ORDER}, "labels": VERDICT_LABEL, "tones": VERDICT_TONE,
        "has_readings": bool(readings), "read": len(readings), "outside": len(outside), "outside_rows": outside_rows, "newest": newest,
        "differ": counts[PLATFORM_BETTER] + counts[PLATFORM_WORSE],
        "by_status": [{"status": status, "label": S(status).label, "count": by_status[status], "tone": READING_TONE[status]}
                      for status in (S.COMPLIANT, S.PARTIAL, S.NONCOMPLIANT, S.INHERITED, S.NOT_ASSESSED, S.NOT_APPLICABLE, S.UNKNOWN) if by_status[status]],
        "feeds": sorted({reading.feed.name for reading in readings.values()}),
    }


COVERAGE_TONE = {"complete": "good", "incomplete": "warning", "missing": "serious", "no visuals": "muted"}
COVERAGE_SHORT = {"complete": "Data for every panel", "incomplete": "Some data", "missing": "No data yet", "no visuals": "None defined"}


def _count(value) -> int:
    try:
        return int(float(m.text(value) or 0))
    except ValueError:
        return 0


def answer_of(reading: ControlReading | None) -> dict:
    """What Q-Compliance holds as its answer to one control, in the words the pages show: its two findings, the
    implementation statement, whether technical data stands behind it, how often it is due."""
    from . import qmulos

    detail = (reading.detail or {}) if reading else {}
    statement = detail.get("implementation", "")
    if statement.strip().lower() == qmulos.APPLIED:
        statement = ""      # (read by a version that took the control record for the statement)
    coverage = (detail.get("data_coverage") or "").lower()
    record = detail.get("last_record", "")

    def review(kind: str, when: str) -> dict:
        """One of the two reviews: its status, what the reviewer wrote where that says more than the status, who, when."""
        status, wrote = detail.get(f"{kind}_status") or "", detail.get(f"{kind}_finding") or ""
        made = bool(qmulos.reviewed(status, wrote))
        return {"status": status, "made": made, "note": wrote if made and wrote.strip().lower() != status.strip().lower() else "",
                "by": detail.get(f"{'assessed' if kind == 'assessment' else 'audited'}_by", "") if made else "", "when": m.moment(detail.get(when)) if made else None}

    assessment, audit = review("assessment", "assessed_on"), review("audit", "audited")
    try:
        history = [{**note, "when": m.moment(note.get("at"))} for note in json.loads(detail.get("review_notes") or "[]") if isinstance(note, dict)]
    except ValueError:
        history = []
    return {
        # every review that was made, the newest first: shown where it says more than the two lines above it do
        "history": history if len(history) > int(assessment["made"]) + int(audit["made"]) else [], "notes": len(history),
        "statement": statement, "default": not statement.strip(), "statement_status": detail.get("implementation_status", ""),
        "assessment": assessment["status"], "audit": audit["status"], "reviews": [("Assessment", assessment), ("Audit", audit)],
        "reviewed": assessment["made"] or audit["made"],
        "applicability": detail.get("applicability", ""), "inherited_from": detail.get("inherited_from", ""),
        "system_specific": detail.get("applicability", "") in ("Baseline", "Overlay", "Tailored"),
        # the control record: what was last done for the control. "Control Applied" is written by Q-Compliance itself.
        "record": "" if record.strip().lower() == qmulos.APPLIED else record, "recorded": m.moment(detail.get("recorded")),
        "recorded_by": detail.get("recorded_by", ""), "records": _count(detail.get("records")),
        "evidence": detail.get("evidence", ""), "evidence_at": m.moment(detail.get("evidence_at")),
        "audited": audit["when"], "coverage": coverage, "coverage_label": COVERAGE_SHORT.get(coverage, coverage.capitalize()),
        "coverage_tone": COVERAGE_TONE.get(coverage, "muted"), "coverage_means": qmulos.COVERAGE.get(coverage, ""),
        "panels": [name for name in (detail.get("panels") or "").split("; ") if name], "panels_total": _count(detail.get("panels_total")),
        "panels_with_data": _count(detail.get("panels_with_data")), "parameters": _count(detail.get("parameters")),
        "every": {key: _count(detail.get(f"{key}_every")) for key in ("assessment", "audit", "review")},
        "library": detail.get("library", ""), "remote": detail.get("system", ""),
        "has_more": any(detail.get(key) for key in ("assessment_status", "audit_status", "data_coverage", "implementation")),
    }


def parameters_of(system, control_id: str) -> list[dict]:
    """The values Q-Compliance holds for the parameters one control leaves open: [{part, parameter, value, changed}]."""
    from controls.refdata import normalize_control_id

    from . import sync
    from .models import SystemLink

    feed = Feed.objects.filter(purpose="q.parameters", enabled=True).order_by("-last_run_at").first()
    snapshot = feed.snapshots.first() if feed else None
    if snapshot is None:
        return []
    mine = {link.remote_key for link in SystemLink.objects.filter(system=system)} | {m.system_key(name) for name in (system.acronym, system.name) if name}
    out = []
    for row in sync.unpack(snapshot):
        if m.system_key(row.get("system", "")) in mine and normalize_control_id(row.get("control", "")) == control_id:
            out.append({"part": m.text(row.get("part")), "parameter": m.text(row.get("parameter")), "value": m.text(row.get("value")), "changed": m.moment(row.get("changed"))})
    return out


def _asset_keys(asset: Asset) -> set[str]:
    keys = {m.host_key(asset.hostname)}
    if asset.fqdn:
        keys.add(m.host_key(asset.fqdn))
        keys.add(asset.fqdn.strip().lower())
    if asset.ip_address:
        keys.add(asset.ip_address.strip().lower())
    return {k for k in keys if k}


def audit_coverage(system, now=None, quiet_hours: int = QUIET_AFTER_HOURS) -> dict:
    """Which assets of the ATO the platform receives records from: reporting, gone quiet, or never seen."""
    now = now or timezone.now()
    cutoff = now - timedelta(hours=quiet_hours)
    newest: dict[str, HostReading] = {}
    for reading in HostReading.objects.filter(feed__enabled=True).order_by("observed_at", "id"):
        current = newest.get(reading.host_key)
        if current is None or (reading.last_event_at or reading.observed_at) >= (current.last_event_at or current.observed_at):
            newest[reading.host_key] = reading
    assets = list(Asset.operational.filter(system=system))
    rows = []
    matched: set[str] = set()
    counts: Counter = Counter()
    for asset in assets:
        reading = None
        for key in _asset_keys(asset):
            if key in newest:
                reading = newest[key]
                matched.add(key)
                break
        if reading is None:
            state = "silent"
        elif reading.last_event_at is None or reading.last_event_at >= cutoff:
            state = "reporting"
        else:
            state = "quiet"
        counts[state] += 1
        rows.append({"asset": asset, "reading": reading, "state": state})
    order = {"silent": 0, "quiet": 1, "reporting": 2}
    rows.sort(key=lambda row: (order[row["state"]], row["asset"].hostname))
    total = len(assets)
    return {
        "has_readings": bool(newest), "assets": total, "reporting": counts["reporting"], "quiet": counts["quiet"], "silent": counts["silent"],
        "share": (counts["reporting"] / total) if total else None, "rows": rows, "quiet_hours": quiet_hours,
        "hosts_seen": len(newest), "newest": max((r.observed_at for r in newest.values()), default=None),
    }


# The logs an ISSO asks each kind of host for, as Splunk's search names them (sync.LOGS_SEARCH) and as a person does.
WINDOWS_LOGS = (("win_security", "Security"), ("win_application", "Application"), ("win_system", "System"))
LINUX_LOGS = (("messages", "messages"), ("secure", "secure"), ("audit", "audit"))
LOG_LABEL = dict(WINDOWS_LOGS + LINUX_LOGS + (("journal", "the journal"),))
_LINUX_WORDS = ("linux", "red hat", "rhel", "rocky", "centos", "alma", "oracle", "ubuntu", "debian", "suse", "amazon", "fedora", "photon")


def platform_of(asset: Asset, facts: dict | None = None) -> str:
    """'windows', 'linux' or '' for an asset: as a scan found it, else as its operating system reads."""
    told = (facts or {}).get(asset.pk, "")
    if told in ("windows", "linux"):
        return told
    name = f"{asset.os_name} {asset.os_label}".lower()
    if "windows" in name:
        return "windows"
    return "linux" if any(word in name for word in _LINUX_WORDS) else ""


def log_coverage(system, now=None, quiet_hours: int = QUIET_AFTER_HOURS, only: Asset | None = None) -> dict:
    """Which of its logs each asset of the ATO sends to Splunk.

    Returns {"has_readings", "assets", "complete", "partial", "none", "rows": [{asset, platform, logs: [{key, label, state,
    last, events}], state, arriving, missing}], "newest"}; a log's state is "ok" (a record within the last day),
    "quiet" (records, none that recent) or "missing". A Linux host that sends its journal sends what messages and
    secure hold."""
    from collect.models import HostFacts

    now = now or timezone.now()
    cutoff = now - timedelta(hours=quiet_hours)
    newest: dict[tuple[str, str], LogReading] = {}
    observed = None
    for reading in LogReading.objects.filter(feed__enabled=True).order_by("observed_at", "id"):
        newest[(reading.host_key, reading.log)] = reading
        observed = reading.observed_at if observed is None or reading.observed_at > observed else observed
    read = Feed.objects.filter(role=Feed.Role.LOGS, enabled=True, last_status="ok").exists()
    assets = [only] if only is not None else list(Asset.operational.filter(system=system))
    facts = dict(HostFacts.objects.filter(system=system).exclude(asset=None).values_list("asset_id", "platform"))
    rows, counts = [], Counter()
    for asset in assets:
        keys = _asset_keys(asset)
        seen = {log: reading for (host_key, log), reading in newest.items() if host_key in keys}
        platform = platform_of(asset, facts)
        if not platform:
            platform = "windows" if any(log.startswith("win_") for log in seen) else "linux" if seen else ""
        wanted = WINDOWS_LOGS if platform == "windows" else LINUX_LOGS if platform == "linux" else WINDOWS_LOGS + LINUX_LOGS
        logs = []
        for key, label in wanted:
            reading = seen.get(key) or (seen.get("journal") if key in ("messages", "secure") else None)
            state = "missing" if reading is None else "ok" if reading.last_event_at is None or reading.last_event_at >= cutoff else "quiet"
            logs.append({"key": key, "label": label, "state": state, "last": reading.last_event_at if reading else None, "events": reading.events if reading else None,
                         "through": "the journal" if reading is not None and reading.log == "journal" else ""})
        arriving = [log["label"] for log in logs if log["state"] == "ok"]
        quiet = [log["label"] for log in logs if log["state"] == "quiet"]
        missing = [log["label"] for log in logs if log["state"] == "missing"]
        if not platform and not seen:
            state = "none"
        else:
            state = "complete" if not missing and not quiet else "none" if not arriving and not quiet else "partial"
        counts[state] += 1
        rows.append({"asset": asset, "platform": platform, "logs": logs, "state": state, "arriving": arriving, "quiet": quiet, "missing": missing})
    order = {"none": 0, "partial": 1, "complete": 2}
    rows.sort(key=lambda row: (order[row["state"]], row["asset"].hostname))
    return {"has_readings": bool(newest) or read, "assets": len(assets), "complete": counts["complete"], "partial": counts["partial"], "none": counts["none"],
            "rows": rows, "newest": observed, "quiet_hours": quiet_hours}


def log_answers(system, only: Asset | None = None) -> dict:
    """The same, as the answer shown with each machine's security settings: {"has_readings", "by_asset": {asset id:
    Answer}, "rows": {asset id: its logs}} (collect/security.py's Answer, key "splunk")."""
    from collect.security import BAD, GOOD, WARN, Answer

    coverage = log_coverage(system, only=only)
    by_asset, rows = {}, {}
    if not coverage["has_readings"]:
        return {"has_readings": False, "by_asset": by_asset, "rows": rows}
    for row in coverage["rows"]:
        total = len(row["logs"])
        if row["state"] == "complete":
            answer = Answer("splunk", GOOD, f"All {total} arrive", "Splunk received " + ", ".join(row["arriving"]) + " from this host within the last day.")
        elif row["state"] == "none":
            answer = Answer("splunk", BAD, "Nothing arrives", "Splunk has no record of " + ", ".join(row["missing"]) + " from this host in the days looked at. "
                            "The host is matched by its name, its full name and its address.")
        else:
            parts = ([", ".join(row["arriving"]) + " arrive"] if row["arriving"] else []) + ([", ".join(row["quiet"]) + " gone quiet"] if row["quiet"] else []) \
                + (["not " + ", ".join(row["missing"])] if row["missing"] else [])
            answer = Answer("splunk", WARN, "; ".join(parts), "A log is quiet when its newest record in Splunk is more than a day old.",
                            f"{len(row['arriving'])} of {total} arrive")
        by_asset[row["asset"].pk] = answer
        rows[row["asset"].pk] = row["logs"]
    return {"has_readings": True, "by_asset": by_asset, "rows": rows}


def reporting_strangers(limit: int = 200) -> list[dict]:
    """Hosts whose logs Splunk receives and that are an asset of no ATO on file: [{host, logs, last}]."""
    known: set[str] = set()
    for asset in Asset.objects.filter(system__is_active=True).only("hostname", "fqdn", "ip_address"):
        known |= _asset_keys(asset)
    found: dict[str, dict] = {}
    for reading in LogReading.objects.filter(feed__enabled=True).order_by("host_key", "log"):
        if reading.host_key in known:
            continue
        entry = found.setdefault(reading.host_key, {"host": reading.host, "logs": [], "last": None})
        entry["logs"].append(LOG_LABEL.get(reading.log, reading.log))
        if reading.last_event_at and (entry["last"] is None or reading.last_event_at > entry["last"]):
            entry["last"] = reading.last_event_at
        if len(found) > limit:
            break
    return list(found.values())[:limit]


def unknown_hosts(limit: int = 200) -> list[HostReading]:
    """Hosts that report to the platform and are an asset of no ATO: outside every boundary on file, or not yet imported."""
    known: set[str] = set()
    for asset in Asset.objects.filter(system__is_active=True).only("hostname", "fqdn", "ip_address"):
        known |= _asset_keys(asset)
    out = []
    for reading in HostReading.objects.filter(feed__enabled=True).order_by("host_key"):
        if reading.host_key not in known:
            out.append(reading)
            if len(out) >= limit:
                break
    return out


def summary(system) -> dict:
    """The few figures the dashboard and the sidebar show."""
    feeds = Feed.objects.filter(enabled=True)
    return {"feeds": feeds.count(), "failing": feeds.filter(last_status="failed").count(),
            "controls_read": ControlReading.objects.filter(system=system, feed__enabled=True).values("control_id").distinct().count(),
            "hosts": HostReading.objects.filter(feed__enabled=True).count()}
