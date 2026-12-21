"""Reading rows somebody else laid out: which column is the control, which the status, which the host.

The monitoring platform's tables are not this application's, differ between its versions, and may be a search a person
wrote. So nothing is assumed about column names. A table is read the way a person would read it: by what its columns
are called, and by what is in them (a column whose values are control numbers is the control column, whatever its
name). The guess is shown to the administrator on the feed's page and can be changed there; nothing is hidden in code.

What a guess produces:

  * the *role* of the table: control status, hosts that report, alerts, or something this application only shows;
  * the *mapping*: which column plays which part ({"control": "control_id", "status": "state", ...}).

The values are then read with `status_of`, `moment`, `host_key` and `system_key`, which accept the many ways the same
thing is written.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone as dt_timezone

from controls.refdata import normalize_control_id
from core.models import looks_like_ip, normalize_hostname
from core.tabular import key, to_date

from .models import ControlReading, Feed

S = ControlReading.Status
INTERNAL = {"_key", "_user", "_raw", "_bkt", "_cd", "_indextime", "_kv", "_serial", "_si", "_sourcetype", "_subsecond", "punct",
            "date_hour", "date_mday", "date_minute", "date_month", "date_second", "date_wday", "date_year", "date_zone", "linecount",
            "timeendpos", "timestartpos", "splunk_server", "splunk_server_group"}

# The parts a column can play, per role, and the names such a column goes by (compared with core.tabular.key: lower
# case, letters and digits only). The first name that matches wins; a trailing * matches a column that starts so.
PARTS: dict[str, dict[str, list[str]]] = {
    Feed.Role.CONTROLS: {
        "control": ["control", "controlid", "controlnumber", "controlname", "controlacronym", "nistcontrol", "securitycontrol", "controlidentifier",
                    "ctrl", "nist80053", "requirement", "control*"],
        "status": ["status", "compliancestatus", "controlstatus", "assessmentstatus", "state", "compliance", "result", "implementationstatus",
                   "assessmentresult", "complianceresult", "finding", "status*", "compliance*"],
        "system": ["system", "systemname", "systemacronym", "systemid", "informationsystem", "boundary", "ato", "systemtitle", "system*"],
        "score": ["score", "compliancescore", "percentcompliant", "percent", "pct", "compliancepercent", "score*"],
        "assessed": ["assessed", "assessmentdate", "lastassessed", "lastassessment", "dateassessed", "assessedon", "lastupdated", "updated",
                     "modified", "time", "timestamp", "date"],
        "title": ["title", "controltitle", "description", "name"],
        "note": ["comment", "comments", "notes", "note", "rationale", "justification", "implementationstatement"],
    },
    Feed.Role.HOSTS: {
        "host": ["host", "hostname", "dest", "nthost", "computer", "computername", "device", "devicename", "asset", "dvc", "dns", "fqdn",
                 "srchost", "desthost", "host*"],
        "last": ["lasttime", "lastseen", "lastevent", "recenttime", "latest", "lastreported", "lasteventtime", "time", "last*"],
        "count": ["totalcount", "count", "events", "eventcount", "total"],
        "system": ["system", "systemname", "systemacronym", "boundary"],
        "source": ["sourcetype", "index", "source"],
    },
    Feed.Role.ALERTS: {
        "name": ["savedsearchname", "alertname", "alert", "name", "searchname", "ssname", "rule", "rulename", "signature", "title"],
        "severity": ["severity", "urgency", "priority", "level", "risk", "alertseverity"],
        "time": ["triggertime", "firedat", "time", "timestamp", "date", "latest"],
        "count": ["triggeredalerts", "count", "total", "events"],
        "system": ["system", "systemname", "systemacronym", "boundary"],
    },
}
# What a role cannot do without.
NEEDS = {Feed.Role.CONTROLS: ("control",), Feed.Role.HOSTS: ("host",), Feed.Role.ALERTS: ("name",)}
# Names that mark the other tables this application shows as they are.
HINTS = {
    Feed.Role.POAM: ("poam", "milestone", "weakness", "scheduledcompletion", "remediationplan"),
    Feed.Role.FINDINGS: ("finding", "vulnerability", "deficiency", "auditfinding", "systemfinding"),
    Feed.Role.SYSTEMS: ("organization", "systemowner", "authorizingofficial", "impactlevel", "categorization", "authorizationdate"),
    Feed.Role.EVENTS: ("action", "user", "src", "eventtype", "signature", "eventid", "eventcode"),
}

_STATUS_WORDS = {
    S.COMPLIANT: ("compliant", "pass", "passed", "passing", "satisfied", "implemented", "met", "yes", "true", "green", "ok", "effective",
                  "inplace", "complete", "completed", "satisfactory", "success", "s"),
    S.NONCOMPLIANT: ("noncompliant", "notcompliant", "fail", "failed", "failing", "otherthansatisfied", "notsatisfied", "notimplemented",
                     "notmet", "no", "false", "red", "deficient", "open", "ineffective", "unsatisfactory", "planned", "notinplace", "ots",
                     "failure", "violation", "o"),
    S.PARTIAL: ("partial", "partiallycompliant", "partiallyimplemented", "partiallysatisfied", "partiallymet", "yellow", "warning", "atrisk",
                "inprogress", "amber", "mixed", "degraded"),
    S.NOT_ASSESSED: ("notassessed", "unassessed", "notreviewed", "nottested", "pending", "notstarted", "nodata", "insufficientdata",
                     "notevaluated", "unknown", "none", "notyetassessed", "nr", "tbd", "missingdata", "manual"),
    S.NOT_APPLICABLE: ("notapplicable", "na", "outofscope", "notselected", "tailoredout", "notrequired"),
    S.INHERITED: ("inherited", "common", "commoncontrol", "hybrid", "provided", "inheritedcompliant"),
}
_STATUS = {word: status for status, words in _STATUS_WORDS.items() for word in words}
_EPOCH = re.compile(r"^\d{9,13}(\.\d+)?$")


def usable_columns(columns) -> list[str]:
    """The columns of a table without the ones Splunk adds to every row."""
    return [c for c in columns if c and c not in INTERNAL and not (c.startswith("_") and c != "_time")]


def columns_of(rows: list[dict]) -> list[str]:
    seen: dict[str, None] = {}
    for row in rows[:500]:
        for name in row:
            seen.setdefault(str(name), None)
    return list(seen)


def text(value) -> str:
    """A cell as text. Splunk returns a field with several values as a list."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(text(v) for v in value if v not in (None, ""))
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, dict):
        return ", ".join(f"{k}: {text(v)}" for k, v in value.items())[:500]
    return str(value).strip()


def values(value) -> list[str]:
    """A cell as the values it holds: a list stays a list, text stays one value."""
    if isinstance(value, (list, tuple)):
        return [text(v) for v in value if v not in (None, "")]
    found = text(value)
    return [found] if found else []


def status_of(raw) -> str:
    """What a platform's word for a control's state means here ('Other Than Satisfied' -> not compliant)."""
    word = key(text(raw))
    if not word:
        return S.NOT_ASSESSED
    if word in _STATUS:
        return _STATUS[word]
    for prefix, status in (("non", S.NONCOMPLIANT), ("not", S.NONCOMPLIANT), ("partial", S.PARTIAL), ("inherit", S.INHERITED),
                           ("compliant", S.COMPLIANT), ("fail", S.NONCOMPLIANT), ("pass", S.COMPLIANT), ("implement", S.COMPLIANT),
                           ("satisf", S.COMPLIANT)):
        if word.startswith(prefix):
            return status
    return S.UNKNOWN


def score_of(raw) -> float | None:
    """A compliance figure as a share between 0 and 1 ('87%', 87, 0.87)."""
    try:
        number = float(text(raw).rstrip("%").strip())
    except ValueError:
        return None
    if number < 0:
        return None
    if number > 1.0 or text(raw).endswith("%"):
        number /= 100.0
    return min(number, 1.0)


def status_from_score(score: float | None) -> str:
    if score is None:
        return S.NOT_ASSESSED
    if score >= 0.995:
        return S.COMPLIANT
    return S.PARTIAL if score > 0.0 else S.NONCOMPLIANT


def moment(raw) -> datetime | None:
    """A point in time from an ISO stamp, a Unix time (Splunk's own form) or a date in the usual spellings."""
    value = text(raw)
    if not value:
        return None
    if _EPOCH.match(value):
        number = float(value)
        if number > 10_000_000_000:
            number /= 1000.0
        try:
            return datetime.fromtimestamp(number, tz=dt_timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        found = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return found if found.tzinfo else found.replace(tzinfo=dt_timezone.utc)
    except ValueError:
        pass
    day = to_date(value)
    return datetime(day.year, day.month, day.day, 12, 0, tzinfo=dt_timezone.utc) if day else None


def host_key(raw) -> str:
    """A host as it is compared with the assets on file: its short name in lower case, or its address."""
    value = text(raw).strip().lower()
    if not value:
        return ""
    if looks_like_ip(value):
        return value
    return normalize_hostname(value.rsplit("\\", 1)[-1]) or value


def system_key(raw) -> str:
    return key(text(raw))


def _match(names: list[str], aliases: list[str], taken: set[str]) -> str:
    keys = {name: key(name) for name in names}
    for alias in aliases:
        for name, k in keys.items():
            if name in taken:
                continue
            if (alias.endswith("*") and k.startswith(alias[:-1])) or k == alias:
                return name
    return ""


def _share(rows: list[dict], column: str, test) -> float:
    cells = [v for row in rows[:200] for v in values(row.get(column))]
    return sum(1 for v in cells if test(v)) / len(cells) if cells else 0.0


def _map(role: str, names: list[str], rows: list[dict]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    taken: set[str] = set()
    if role == Feed.Role.CONTROLS:
        # by content first: a column of control numbers is the control column whatever it is called
        best = max(names, key=lambda n: _share(rows, n, lambda v: normalize_control_id(v) is not None), default="")
        if best and _share(rows, best, lambda v: normalize_control_id(v) is not None) >= 0.6:
            mapping["control"] = best
            taken.add(best)
    for part, aliases in PARTS[role].items():
        if part in mapping:
            continue
        found = _match(names, aliases, taken)
        if found:
            mapping[part] = found
            taken.add(found)
    if role == Feed.Role.CONTROLS and "status" not in mapping:
        # no column is called a status: one whose values are status words is
        for name in names:
            if name not in taken and _share(rows, name, lambda v: status_of(v) != S.UNKNOWN) >= 0.8:
                mapping["status"] = name
                break
    return mapping


def guess(rows: list[dict], columns: list[str] | None = None, hint: str = "") -> dict:
    """What a table is and which column plays which part: {"role", "mapping", "confidence" (0 to 1), "why"}.

    `hint` is whatever names the table (a collection's or a file's name): it settles a tie, never more.
    """
    names = usable_columns(columns or columns_of(rows))
    hint_key = key(hint)
    candidates = []
    for role in (Feed.Role.CONTROLS, Feed.Role.HOSTS, Feed.Role.ALERTS):
        mapping = _map(role, names, rows)
        if any(part not in mapping for part in NEEDS[role]):
            continue
        confidence = 0.35 + 0.1 * min(len(mapping), 4)
        why = []
        if role == Feed.Role.CONTROLS:
            share = _share(rows, mapping["control"], lambda v: normalize_control_id(v) is not None) if rows else 0.0
            if rows and share < 0.3:
                continue            # called a control, and holds none
            confidence += 0.3 * share
            if "status" in mapping or "score" in mapping:
                confidence += 0.15
            else:
                confidence -= 0.25
            why.append(f"{mapping['control']} holds control numbers")
            if "control" in hint_key or "assess" in hint_key or "complian" in hint_key:
                confidence += 0.05
        elif role == Feed.Role.HOSTS:
            if "last" in mapping or "count" in mapping:
                confidence += 0.15
            if any(part in _map(Feed.Role.ALERTS, names, rows) for part in ("severity",)) or any(key(n) in ("user", "action", "signature", "eventcode") for n in names):
                confidence -= 0.3   # rows of events that merely have a host column are not a list of hosts
            if len(names) > 8:
                confidence -= 0.15
            if "host" in hint_key or "asset" in hint_key or "metadata" in hint_key:
                confidence += 0.1
            why.append(f"{mapping['host']} names hosts")
        else:
            if "severity" in mapping and ("time" in mapping or "count" in mapping):
                confidence += 0.2
            else:
                confidence -= 0.2
            if "alert" in hint_key or "notable" in hint_key or "fired" in hint_key:
                confidence += 0.15
            why.append(f"{mapping['name']} names what fired")
        candidates.append({"role": role, "mapping": mapping, "confidence": round(max(0.0, min(confidence, 0.99)), 2), "why": "; ".join(why)})
    if candidates:
        best = max(candidates, key=lambda c: c["confidence"])
        if best["confidence"] >= 0.5:
            return best
    keys = {key(n) for n in names} | {hint_key}
    for role, words in HINTS.items():
        if any(any(word in k for k in keys) for word in words):
            return {"role": role, "mapping": {}, "confidence": 0.4, "why": "by the names of its columns"}
    return {"role": Feed.Role.DATASET, "mapping": {}, "confidence": 0.2, "why": "shown as it is"}
