"""Reading Qmulos Q-Compliance and Q-Audit as they really keep their records.

Q-Compliance (4.x) keeps what it knows in the KV store of its Splunk app, spread over tables that point at each other:

    kv_systems                          the systems it tracks: SystemId, SystemName, their baselines
    kv_control                          its control libraries: _key, control_name ("AC-01"), control_title, control_library
    kv_control_library                  which library a number is ("NIST 800-53 (Rev. 4)")
    kv_system_info                      one row per control applied to a system: SystemId, control (the _key of kv_control),
                                        Assessment_Status and Audit_Status (each "Passed", "Failed" or "Not Reviewed"),
                                        Assessment_Finding and Audit_Finding (what the reviewer wrote, in their own words),
                                        when they changed, how often each is due, applicability_type (0 inherited, 1 hybrid,
                                        2 baseline, 3 overlay, 4 tailored), LastControlRecord, LastEvidence
    kv_assessment_notes, kv_audit_notes every review that was made: its status, its note, who made it and when
    kv_compliance_descriptions          the control records: what was done for a control ("Control Applied" when it was
                                        applied, "Monitored technical indicators for control AC-02", what a person
                                        writes), by whom and when. The newest is kv_system_info's LastControlRecord
    kv_implementation_notes,            the implementation of a control as somebody wrote it: a status, a summary, notes
      kv_control_element_implementation
    kv_system_control_inheritance       which system an inherited control is inherited from
    kv_conrol_coverage_stats            (spelt so) per control: whether technical data answers it, and which of its
                                        panels have data
    kv_organization_defined_parameters  the values a system has set for the parameters its controls leave open
    kv_system_asset_mapping, kv_assets  which hosts belong to which system
    kv_current_attribute_values         what else is recorded of a system (its owner, its type)

No row of kv_system_info says "AC-2" or names its system: it holds two keys. So nothing can be read from it column by
column, and the rows are put together here, once, into what the rest of this application reads: one row per system
and control, with the control's number, the system's name, the status as words and the answer Q-Compliance holds.

Q-Audit keeps what an ISSO reviews in two summary indexes: `q_audit_isso_events_summary` (one record per event of the
metrics it counts: privileged escalations, account changes, audit policy changes, failed logins) and
`q_audit_attributable_alerts_summary` (one record per alert it raised, with whether somebody acknowledged it).

Only reading is done. The names are those of Q-Compliance 4.7 and Q-Audit 3.9; a version that keeps them elsewhere is
told apart by `available` and falls back to what discovery finds (conmon/discover.py).

What was seen and what was not (Q-Compliance 4.7.6, November 2026): the status words, the findings, the notes and the
control records were read from a system on which a control had been reviewed; the numbers of applicability_type are
those of Q-Compliance's own control configuration page. The implementation and inheritance tables were empty there:
they are read by the fields they declare, and nothing is taken from them that they do not say.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone as dt_timezone

from . import mapping as m
from .splunk import Splunk, SplunkError

APP = "Q-Compliance"
AUDIT_APP = "Q-Audit"
CONTROLS = "controls"       # Feed.source of the feed of control status
ASSETS = "assets"           # ... of the feed of the assets each system holds
PARAMETERS = "parameters"   # ... of the values set for the controls' open parameters
ISSO = "isso"               # ... of what Q-Audit counted for the ISSO's review
ALERTS = "alerts"           # ... of the alerts Q-Audit raised
NEEDED = ("kv_systems", "kv_control", "kv_system_info")
NOT_REVIEWED = {"", "not reviewed", "not assessed", "none", "n/a"}
CONTROL_COLUMNS = ["system", "control", "title", "status", "applicability", "inherited_from", "assessment_status", "assessment_finding", "assessed_on",
                   "assessed_by", "audit_status", "audit_finding", "audited", "audited_by", "assessed", "review_notes", "implementation", "implementation_status", "last_record",
                   "recorded", "recorded_by", "records", "evidence", "evidence_at", "data_coverage", "panels", "panels_with_data", "panels_total", "parameters",
                   "assessment_every", "audit_every", "review_every", "library", "system_id"]
# How a control applies to a system: the numbers Q-Compliance keeps, named as its own control configuration page names
# them (2 to 4 are the system's own controls: of its baseline, added by an overlay, or tailored in).
APPLICABILITY = {"0": "Inherited", "1": "Hybrid", "2": "Baseline", "3": "Overlay", "4": "Tailored"}
INHERITED = "0"
APPLIED = "control applied"         # the record Q-Compliance writes by itself when a control is applied to a system
_WORST_FIRST = ("noncompliant", "partial", "unknown", "compliant", "inherited", "na", "unassessed")
ASSET_COLUMNS = ["system", "host", "ip", "dns", "mac", "sourcetype", "system_id"]
PARAMETER_COLUMNS = ["system", "control", "part", "parameter", "value", "baseline", "level", "changed", "changed_by", "system_id"]
ISSO_COLUMNS = ["metric", "events", "hosts", "users", "latest"]
ALERT_COLUMNS = ["alert", "family", "severity", "events", "open", "hosts", "latest"]
MAX_TABLE = 200_000
ISSO_SEARCH = ("search index=q_audit_isso_events_summary isso_metric=* | stats count as events latest(Time) as latest dc(orig_host) as hosts dc(user) as users "
               "by isso_metric | rename isso_metric as metric | sort - events")
ALERT_SEARCH = ("search index=q_audit_attributable_alerts_summary alert_name=* | stats count as events latest(_time) as latest max(severity) as severity "
                "dc(orig_host) as hosts sum(eval(if(acknowledged==0,1,0))) as open values(event_family_name) as family by alert_name "
                "| rename alert_name as alert | sort - events")
# How Q-Compliance words whether technical data answers a control, and what that means.
COVERAGE = {"no visuals": "No technical evidence is defined for it", "missing": "None of its panels has data yet", "incomplete": "Some of its panels have data",
            "complete": "Every panel has data"}
_PARAMETER = re.compile(r"^(?P<control>[A-Za-z]{2}-\d+(?:\(\d+\))?)_(?P<part>[^_]*)_(?P<name>.+)$")


def _table(client: Splunk, app: str, name: str, optional: bool = False) -> list[dict]:
    try:
        rows, _more = client.collection_rows(app, name, MAX_TABLE)
    except SplunkError as exc:
        if optional and exc.status in (403, 404):
            return []
        raise
    return rows


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(item) for item in value if _text(item))
    return str(value).strip()


def _when(value) -> str:
    """A moment Q-Compliance keeps as seconds since 1970, as text a person and `mapping.moment` both read."""
    try:
        stamp = float(value)
    except (TypeError, ValueError):
        return _text(value)
    if stamp <= 0:
        return ""
    return datetime.fromtimestamp(stamp, dt_timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def app_name(apps: list[dict], product: str = "q-compliance") -> str:
    """The name Splunk has a Qmulos app installed under ('' when it is not there or switched off)."""
    for app in apps:
        if app.get("disabled"):
            continue
        described = f"{app.get('name', '')} {app.get('label', '')}".lower().replace("_", "-")
        if product == "q-audit":
            if app.get("name", "").lower().replace("_", "-") == "q-audit" or "behavior analytics and audit" in described:
                return app.get("name", "")
        elif "q-compliance" in described and "eventgen" not in described and "content" not in described:
            return app.get("name", "")
    return ""


def available(client: Splunk, app: str = APP) -> bool:
    """Does this Q-Compliance keep its records where this module reads them?"""
    try:
        names = {collection["name"] for collection in client.collections(app)}
    except SplunkError:
        return False
    return all(name in names for name in NEEDED)


def systems(client: Splunk, app: str = APP) -> list[dict]:
    """The systems Q-Compliance tracks: [{id, name}]."""
    out = []
    for row in _table(client, app, "kv_systems"):
        name = _text(row.get("SystemName"))
        if name:
            out.append({"id": _text(row.get("SystemId")), "name": name})
    return out


def profiles(client: Splunk, app: str = APP) -> list[dict]:
    """What Q-Compliance records of each system besides its controls: [{id, name, baseline, attributes: {name: value}}]."""
    attributes: dict[str, dict] = {}
    for row in _table(client, app, "kv_current_attribute_values", optional=True):
        if _text(row.get("record_type")) == "system" and _text(row.get("attr_value")):
            attributes.setdefault(_text(row.get("record_id")), {})[_text(row.get("attr_name"))] = _text(row.get("attr_value"))[:200]
    out = []
    for row in _table(client, app, "kv_systems"):
        name, system_id = _text(row.get("SystemName")), _text(row.get("SystemId"))
        if not name:
            continue
        nist, nss = _text(row.get("nist_baseline")), _text(row.get("nss_baseline"))
        baseline = ""
        if nss and nss.lower() != "none":
            levels = [part.strip() for part in nss.split(",")]
            baseline = ("CNSSI 1253: confidentiality {0}, integrity {1}, availability {2}".format(*levels) if len(levels) == 3 else f"CNSSI 1253: {nss}")
        elif nist and nist.lower() != "none":
            baseline = f"NIST SP 800-53 {nist} baseline"
        out.append({"id": system_id, "name": name, "baseline": baseline, "attributes": attributes.get(system_id, {})})
    return out


def _says(word: str) -> bool:
    """A word that says how a control stands ("Passed", "Non-Compliant"), as against anything else a person may write."""
    return m.status_of(word) not in (m.S.UNKNOWN, m.S.NOT_ASSESSED)


def reviewed(status, finding="") -> str:
    """The word one review (the assessment, or the audit) gives a control, '' while it has not been made.

    The status is the word: "Passed" or "Failed" in Q-Compliance, which is what its own dashboards count. The finding is
    what the reviewer wrote in their own words ("audit passed", a paragraph) and is not read as a status, with one
    exception: where the status is a word that says nothing of how the control stands (another version's "Reviewed")
    and the finding is such a word."""
    status, finding = _text(status), _text(finding)
    if status.lower() in NOT_REVIEWED:
        return ""
    if not _says(status) and finding.lower() not in NOT_REVIEWED and _says(finding):
        return finding
    return status


def _status(row: dict) -> str:
    """One word for a control of a system. Q-Compliance keeps two reviews of it, the assessment and the audit, and its
    dashboards show the one or the other. Here: the review that was made; where both were and they differ, the worse of
    the two (a control one of them failed is not one to call compliant); where neither was, "Inherited" for a control
    the system inherits, else "Not Reviewed"."""
    said = [word for word in (reviewed(row.get("Assessment_Status"), row.get("Assessment_Finding")),
                              reviewed(row.get("Audit_Status"), row.get("Audit_Finding"))) if word]
    if said:
        return min(said, key=lambda word: _WORST_FIRST.index(m.status_of(word)))
    if _text(row.get("applicability_type")) == INHERITED:
        return "Inherited"
    return _text(row.get("Assessment_Status")) or "Not Reviewed"


def _stamp(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _newest(rows: list[dict]) -> dict[tuple[str, str], dict]:
    """The newest row of each control of each system, of a table that keeps a history: {(system id, control key): row}.
    Each row is given `count`, how many the control has."""
    out: dict[tuple[str, str], dict] = {}
    count: dict[tuple[str, str], int] = {}
    for row in rows:
        key = (_text(row.get("system")), _text(row.get("control")))
        count[key] = count.get(key, 0) + 1
        if key not in out or _stamp(row.get("last_modified")) >= _stamp(out[key].get("last_modified")):
            out[key] = row
    return {key: {**row, "count": count[key]} for key, row in out.items()}


NOTES_KEPT = 12     # of the reviews of one control, the newest


def _reviews(client: Splunk, app: str) -> tuple[dict, dict]:
    """Every review that was made, from the two tables of notes: ({kind: {(system id, control key): the newest row}},
    {(system id, control key): [{"kind", "status", "note", "by", "at"}, the newest first]})."""
    newest: dict[str, dict] = {}
    history: dict[tuple[str, str], list[dict]] = {}
    for kind in ("assessment", "audit"):
        rows = _table(client, app, f"kv_{kind}_notes", optional=True)
        newest[kind] = _newest(rows)
        for row in rows:
            history.setdefault((_text(row.get("system")), _text(row.get("control"))), []).append({
                "kind": kind.capitalize(), "status": _text(row.get("status")), "note": _text(row.get("notes"))[:1500],
                "by": _text(row.get("last_modified_by")), "at": _when(row.get("last_modified")), "_stamp": _stamp(row.get("last_modified"))})
    for key, rows in history.items():
        rows.sort(key=lambda row: -row["_stamp"])
        history[key] = [{k: v for k, v in row.items() if k != "_stamp"} for row in rows[:NOTES_KEPT]]
    return newest, history


def _implementation(client: Splunk, app: str) -> dict[tuple[str, str], dict]:
    """The implementation of each control as somebody wrote it in Q-Compliance: {(system id, control key): {"text",
    "status"}}. It is kept per requirement of a control (a CCI, a part, an element), so a control can have several
    rows: their texts are put one under the other, the newest first, and their statuses are named once each."""
    found: dict[tuple[str, str], list[dict]] = {}
    for table in ("kv_implementation_notes", "kv_control_element_implementation"):
        for row in _table(client, app, table, optional=True):
            found.setdefault((_text(row.get("system")), _text(row.get("control"))), []).append(row)
    out = {}
    for key, rows in found.items():
        rows.sort(key=lambda row: -_stamp(row.get("last_modified")))
        texts, statuses = [], []
        for row in rows:
            for part in (_text(row.get("summary")), _text(row.get("notes"))):
                if part and part not in texts:
                    texts.append(part)
            if _text(row.get("status")) and _text(row.get("status")) not in statuses:
                statuses.append(_text(row.get("status")))
        if texts or statuses:
            out[key] = {"text": "\n".join(texts), "status": ", ".join(statuses)}
    return out


def _panel_name(name: str) -> str:
    """A panel's name as a person reads it: Q_Account_Management_Indicators -> Account Management Indicators."""
    return " ".join(part for part in re.sub(r"^Q_", "", name or "").split("_") if part)


def _panels(row: dict) -> tuple[list[str], int]:
    """(the panels that answer a control, how many of them have data) from a row of the coverage table."""
    names, with_data = [], 0
    raw = row.get("panels") or []
    for item in raw if isinstance(raw, list) else [raw]:
        try:
            panel = json.loads(item) if isinstance(item, str) else item
        except ValueError:
            continue
        if not isinstance(panel, dict):
            continue
        name = _panel_name(_text(panel.get("panel_title") or panel.get("panel")))
        if name and name not in names:
            names.append(name)
            with_data += 1 if _text(panel.get("has_data")) in ("1", "true", "True") else 0
    return names, with_data


def parameter_parts(name: str) -> tuple[str, str, str] | None:
    """What a parameter's name says: 'IA-01_b-1_p1' -> ('IA-01', 'b-1', 'p1'). None for a name that says no control."""
    found = _PARAMETER.match(name or "")
    return (found.group("control"), found.group("part"), found.group("name")) if found else None


def _parameters(client: Splunk, app: str) -> list[dict]:
    """The parameters every system has set, one row each: the count and the unit Q-Compliance keeps beside a duration
    ("CM-05(02)__p1_count", "..._units") are read into the value they belong to and are not rows of their own."""
    table = _table(client, app, "kv_organization_defined_parameters", optional=True)
    helpers = {(_text(row.get("system")), _text(row.get("parameter"))): _text(row.get("parameter_value")) for row in table
               if _text(row.get("parameter")).endswith(("_count", "_units"))}
    out = []
    for row in table:
        name, system_id = _text(row.get("parameter")), _text(row.get("system"))
        if name.endswith(("_count", "_units")):
            continue
        parts = parameter_parts(name)
        if parts is None:
            continue
        count, units = helpers.get((system_id, name + "_count"), ""), helpers.get((system_id, name + "_units"), "")
        value = f"{count} {units}".strip() if count and units else _text(row.get("parameter_value"))
        out.append({"system_id": system_id, "control": parts[0], "part": parts[1], "parameter": parts[2], "value": value, "baseline": _text(row.get("baseline")),
                    "level": _text(row.get("level")), "changed": _when(row.get("last_modified")), "changed_by": _text(row.get("last_modified_by"))})
    return out


def control_rows(client: Splunk, app: str = APP) -> list[dict]:
    """One row per system and control, in words: {system, control, title, status, ...} (CONTROL_COLUMNS)."""
    names = {system["id"]: system["name"] for system in systems(client, app)}
    controls = {_text(row.get("_key")): row for row in _table(client, app, "kv_control")}
    libraries = {_text(row.get("control_library")): _text(row.get("control_library_name")) for row in _table(client, app, "kv_control_library", optional=True)}
    coverage = {_text(row.get("control_id")): row for row in _table(client, app, "kv_conrol_coverage_stats", optional=True)}
    records = _newest(_table(client, app, "kv_compliance_descriptions", optional=True))
    notes, history = _reviews(client, app)
    written = _implementation(client, app)
    providers = {(_text(row.get("system")), _text(row.get("control"))): _text(row.get("provider_system"))
                 for row in _table(client, app, "kv_system_control_inheritance", optional=True) if _text(row.get("provider_system"))}
    set_parameters: dict[tuple[str, str], int] = {}
    for row in _parameters(client, app):
        if row["value"]:
            set_parameters[(row["system_id"], row["control"])] = set_parameters.get((row["system_id"], row["control"]), 0) + 1
    out = []
    for row in _table(client, app, "kv_system_info"):
        key = _text(row.get("control"))
        control = controls.get(key)
        system_id = _text(row.get("SystemId"))
        if control is None or not _text(control.get("control_name")):
            continue
        number = _text(control.get("control_name"))
        covered = coverage.get(key, {})
        panels, with_data = _panels(covered)
        record = records.get((system_id, key), {})
        last_record = _text(row.get("LastControlRecord")) or _text(record.get("compliance_description"))
        assessed = bool(reviewed(row.get("Assessment_Status"), row.get("Assessment_Finding")))
        audited = bool(reviewed(row.get("Audit_Status"), row.get("Audit_Finding")))
        # a review that was not made has no date: the one Q-Compliance keeps for it is the day the control was applied
        assessed_on = _when(row.get("Assessment_LastModDate")) if assessed else ""
        audited_on = _when(row.get("Audit_LastModDate")) if audited else ""
        applies = _text(row.get("applicability_type"))
        provider = providers.get((system_id, key), "")
        out.append({
            "system": names.get(system_id, f"System {system_id}" if system_id else ""), "control": number,
            "title": _text(control.get("control_title")), "status": _status(row),
            "applicability": APPLICABILITY.get(applies, applies), "inherited_from": names.get(provider, provider),
            "assessment_status": _text(row.get("Assessment_Status")), "assessment_finding": _text(row.get("Assessment_Finding")) if assessed else "",
            "assessed_on": assessed_on, "assessed_by": _text(notes["assessment"].get((system_id, key), {}).get("last_modified_by")) if assessed else "",
            "audit_status": _text(row.get("Audit_Status")), "audit_finding": _text(row.get("Audit_Finding")) if audited else "",
            "audited": audited_on, "audited_by": _text(notes["audit"].get((system_id, key), {}).get("last_modified_by")) if audited else "",
            "assessed": max(assessed_on, audited_on),      # when the status it is read as was last given (both are written alike, so the later is the greater)
            "review_notes": json.dumps(history[(system_id, key)]) if history.get((system_id, key)) else "",
            "implementation": written.get((system_id, key), {}).get("text", ""), "implementation_status": written.get((system_id, key), {}).get("status", ""),
            "last_record": last_record, "recorded": _when(row.get("ControlRecord_LastModDate") or record.get("last_modified")),
            "recorded_by": _text(record.get("last_modified_by")) if _text(record.get("compliance_description")) == last_record else "",
            "records": str(record.get("count", "") or ""),
            "evidence": _text(row.get("LastEvidence")), "evidence_at": _when(row.get("Evidence_LastModDate")) if _text(row.get("LastEvidence")) else "",
            "data_coverage": _text(covered.get("control_status")), "panels": "; ".join(panels), "panels_with_data": str(with_data) if panels else "",
            "panels_total": str(len(panels)) if panels else "", "parameters": str(set_parameters.get((system_id, number), "") or ""),
            "assessment_every": _text(row.get("Assessment_Frequency")), "audit_every": _text(row.get("Audit_Frequency")),
            "review_every": _text(row.get("Review_Frequency")),
            "library": libraries.get(_text(control.get("control_library")), _text(control.get("control_library"))), "system_id": system_id,
        })
    out.sort(key=lambda r: (r["system"], r["control"]))
    return out


def asset_rows(client: Splunk, app: str = APP) -> list[dict]:
    """One row per host a system holds: {system, host, ip, dns, mac, sourcetype} (ASSET_COLUMNS)."""
    names = {system["id"]: system["name"] for system in systems(client, app)}
    known = {_text(row.get("host")).lower(): row for row in _table(client, app, "kv_assets", optional=True)}
    out = []
    for row in _table(client, app, "kv_system_asset_mapping", optional=True):
        host = _text(row.get("host"))
        if not host:
            continue
        more = known.get(host.lower(), {})
        system_id = _text(row.get("system"))
        out.append({"system": names.get(system_id, system_id), "host": host, "ip": _text(more.get("ip")), "dns": _text(more.get("dns")),
                    "mac": _text(more.get("mac")), "sourcetype": _text(row.get("sourcetype")), "system_id": system_id})
    out.sort(key=lambda r: (r["system"], r["host"].lower()))
    return out


def parameter_rows(client: Splunk, app: str = APP) -> list[dict]:
    """One row per parameter a system has given a value: {system, control, part, parameter, value, ...} (PARAMETER_COLUMNS)."""
    names = {system["id"]: system["name"] for system in systems(client, app)}
    out = [{"system": names.get(row["system_id"], row["system_id"]), **row} for row in _parameters(client, app)]
    out.sort(key=lambda r: (r["system"], r["control"], r["part"], r["parameter"]))
    return out


def isso_rows(client: Splunk, app: str = AUDIT_APP, earliest: str = "-7d") -> list[dict]:
    """What Q-Audit counted for the ISSO's review in the days looked at, one row per metric, the metrics it found nothing
    of included (a zero is an answer too): {metric, events, hosts, users, latest} (ISSO_COLUMNS)."""
    found, _more = client.search(ISSO_SEARCH, earliest=earliest or "-7d", max_rows=500)
    out = [{"metric": _text(row.get("metric")), "events": _text(row.get("events")) or "0", "hosts": _text(row.get("hosts")) or "0",
            "users": _text(row.get("users")) or "0", "latest": _when(row.get("latest"))} for row in found if _text(row.get("metric"))]
    seen = {row["metric"] for row in out}
    for row in _table(client, app, "kv_qaudit_isso_metrics", optional=True):
        name = _text(row.get("isso_metric_name"))
        if name and name not in seen:
            seen.add(name)
            out.append({"metric": name, "events": "0", "hosts": "0", "users": "0", "latest": ""})
    return out


def alert_rows(client: Splunk, earliest: str = "-7d") -> list[dict]:
    """The alerts Q-Audit raised in the days looked at, one row per alert: {alert, family, severity, events, open, hosts,
    latest} (ALERT_COLUMNS). `open` is how many nobody has acknowledged."""
    found, _more = client.search(ALERT_SEARCH, earliest=earliest or "-7d", max_rows=500)
    return [{"alert": _text(row.get("alert")), "family": _text(row.get("family")), "severity": _text(row.get("severity")), "events": _text(row.get("events")) or "0",
             "open": _text(row.get("open")) or "0", "hosts": _text(row.get("hosts")) or "0", "latest": _when(row.get("latest"))}
            for row in found if _text(row.get("alert"))]


def rows(client: Splunk, app: str, source: str, limit: int = 50000, earliest: str = "") -> tuple[list[dict], bool]:
    """What a Qmulos feed reads, and whether there was more than it takes."""
    if source == CONTROLS:
        found = control_rows(client, app or APP)
    elif source == PARAMETERS:
        found = parameter_rows(client, app or APP)
    elif source == ISSO:
        found = isso_rows(client, app or AUDIT_APP, earliest or "-7d")
    elif source == ALERTS:
        found = alert_rows(client, earliest or "-7d")
    else:
        found = asset_rows(client, app or APP)
    return found[:limit], len(found) > limit


# Which column of a control row is what, and which are kept with each reading for the pages that show the answer.
CONTROL_MAPPING = {"control": "control", "status": "status", "system": "system", "title": "title", "assessed": "assessed", "note": "implementation"}
CONTROL_KEEP = ("applicability", "inherited_from", "assessment_status", "assessment_finding", "assessed_on", "assessed_by", "audit_status", "audit_finding",
                "audited", "audited_by", "review_notes", "implementation", "implementation_status", "last_record", "recorded", "recorded_by", "records", "evidence",
                "evidence_at", "data_coverage", "panels", "panels_with_data", "panels_total", "parameters", "assessment_every", "audit_every", "review_every",
                "library", "system")
