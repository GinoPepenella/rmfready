"""The ISSM review: the program as a whole.

An ISSO works one boundary at a time (the full interface); an assessor is shown one boundary, read-only (the SCA
review). An information system security manager answers for all of them: which authorizations run out and when,
whether each boundary's monitoring is being kept up, what is overdue, what got better or worse since last month, last
quarter and last year, and what needs a decision. This module works those answers out of what is already on file; it
keeps no data of its own.

Where the history comes from:

  * the posture of an ATO (its score, its open findings, its controls, its POA&M counts) from the daily snapshots the
    program keeps of it (posture.Snapshot), so it reaches back to the day the program first saw the ATO;
  * what was open at the end of a period that has ended from the dates of the scans and checklists on file
    (posture/timeline.py, 5.8), so older ones reach back further than the program does;
  * the scan results from the scans themselves, by the date each scan ran, and the POA&M from the dates its items
    carry: so a folder of older scans and exports gives a history on the day it is imported.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date, timedelta

from django.urls import reverse
from django.utils import timezone

from core.models import System
from poam.models import PoamItem
from posture.config import get_config
from posture import timeline
from posture.models import Snapshot
from posture.services import headline, scorecard_for

# The figures a trend is drawn of: key in a snapshot's headline, label, whether more is better, how the ATOs add up.
METRICS = [
    ("score", "Posture score", True, "mean"),
    ("cat1_stig", "Open CAT I STIG findings", False, "sum"),
    ("cat2_stig", "Open CAT II STIG findings", False, "sum"),
    ("critical", "Critical vulnerabilities", False, "sum"),
    ("high", "High vulnerabilities", False, "sum"),
    ("overdue", "Vulnerabilities past their deadline", False, "sum"),
    ("kev", "Known exploited vulnerabilities", False, "sum"),
    ("controls_satisfied", "Controls satisfied", True, "sum"),
    ("controls_open", "Controls not satisfied", False, "sum"),
    ("poam_open", "POA&M items open", False, "sum"),
    ("poam_overdue", "POA&M items overdue", False, "sum"),
    ("assets", "Assets", None, "sum"),
]
PERIODS = {"month": ("Month", 13), "quarter": ("Quarter", 9), "year": ("Year", 6)}
ATD_SOON, ATD_PLAN = 90, 180            # days before a termination date: act now; start the package
SCAN_AGE, CHECKLIST_AGE = 30, 90        # the monitoring rhythm most programs are held to: monthly scans, quarterly checklists


def is_issm(url_name: str) -> bool:
    return url_name == "issm" or (url_name or "").startswith("issm_")


# --------------------------------------------------------------------------- #
# Periods
# --------------------------------------------------------------------------- #
def bucket_of(day: date, period: str) -> tuple[int, int]:
    if period == "year":
        return day.year, 0
    if period == "quarter":
        return day.year, (day.month - 1) // 3 + 1
    return day.year, day.month


def bucket_label(bucket: tuple[int, int], period: str) -> str:
    year, part = bucket
    if period == "year":
        return str(year)
    if period == "quarter":
        return f"Q{part} {year}"
    return f"{date(year, part, 1):%b} {year}"


def bucket_end(bucket: tuple[int, int], period: str) -> date:
    """The last day of a period."""
    year, part = bucket
    month = 12 if period == "year" else (3 * part if period == "quarter" else part)
    return (date(year, month, 28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)


def buckets(period: str, today: date | None = None) -> list[tuple[int, int]]:
    """The last periods, oldest first, ending with the one today is in."""
    today = today or timezone.localdate()
    count = PERIODS[period][1]
    year, part = bucket_of(today, period)
    out = []
    for _ in range(count):
        out.append((year, part))
        if period == "year":
            year -= 1
        elif period == "quarter":
            year, part = (year - 1, 4) if part == 1 else (year, part - 1)
        else:
            year, part = (year - 1, 12) if part == 1 else (year, part - 1)
    return list(reversed(out))


def _combine(values: list, how: str):
    known = [v for v in values if v is not None]
    if not known:
        return None
    return round(sum(known) / len(known), 1) if how == "mean" else sum(known)


def trends(systems: list[System], period: str = "month", today: date | None = None) -> dict:
    """Where each figure stood at the end of each period, for the program and for each ATO, and how the latest period
    compares with the one before and with the first one shown.

    "At the end of a period" is the last line the program wrote for the ATO on or before that day. A period in which
    the program was not opened (the Windows program writes a line only on a day it runs) therefore shows what the
    period before it ended with, and not a hole: nothing is known to have changed."""
    today = today or timezone.localdate()
    wanted = buckets(period, today)
    index = {bucket: i for i, bucket in enumerate(wanted)}
    first_day = date(wanted[0][0], 1 if period == "year" else (wanted[0][1] if period == "month" else 3 * wanted[0][1] - 2), 1)
    # the last snapshot of each ATO in each period
    last: dict[int, dict[int, Snapshot]] = defaultdict(dict)
    rows = Snapshot.objects.filter(system__in=systems, day__gte=first_day).order_by("day").only("system_id", "day", "score", "data")
    for snap in rows.iterator(chunk_size=500):
        where = index.get(bucket_of(snap.day, period))
        if where is not None:
            last[snap.system_id][where] = snap
    for system in systems:
        held_here = last[system.pk]
        # what the ATO stood at when the first period shown began, then each period without a line of its own takes the one before
        carried = None if 0 in held_here else (
            Snapshot.objects.filter(system=system, day__lt=first_day).order_by("-day").only("system_id", "day", "score", "data").first())
        for i in range(len(wanted)):
            if i in held_here:
                carried = held_here[i]
            elif carried is not None:
                held_here[i] = carried
    earliest = Snapshot.objects.filter(system__in=systems).order_by("day").values_list("day", flat=True).first()

    # (5.8) The evidence reaches further back than the program: what old scans and checklists say was open (posture/timeline.py)
    # stands in every period that has ended. The period that is running is as the program counts it today.
    evidence = {system.pk: timeline.of(system) for system in systems}
    first_evidence = min((line.days[0] for line in evidence.values() if line.days), default=None)
    ended = [bucket_end(bucket, period) for bucket in wanted]

    def value(snap: Snapshot | None, key: str):
        if snap is None:
            return None
        if key == "score":
            return snap.score
        return (snap.data.get("headline") or {}).get(key)

    # the periods before the first one there is anything for are not drawn: a history starts where it starts
    def stood(system: System, i: int, key: str):
        if key in timeline.VULN_KEYS or key in timeline.STIG_KEYS:
            known = evidence[system.pk].at(ended[i], key) if i < len(wanted) - 1 else None
            if known is not None:
                return known
        return value(last[system.pk].get(i), key)

    held = [i for i in range(len(wanted)) if any(i in last[s.pk] for s in systems) or (first_evidence is not None and first_evidence <= ended[i])]
    span = list(range(held[0], len(wanted))) if held else list(range(len(wanted)))
    labels = [bucket_label(wanted[i], period) for i in span]
    program: dict[str, list] = {}
    for key, _label, _better, how in METRICS:
        program[key] = [_combine([stood(s, i, key) for s in systems], how) for i in span]
    reporting = [sum(1 for s in systems if i in last[s.pk]) for i in span]

    def compare(series: list, better):
        now = series[-1]
        before = next((v for v in reversed(series[:-1]) if v is not None), None)
        change = None if now is None or before is None else round(now - before, 1)
        direction = "same"
        if change:
            direction = "none" if better is None else ("better" if (change > 0) == better else "worse")
        return {"now": now, "before": before, "change": change, "direction": direction}

    table = []
    for key, label, better, _how in METRICS:
        row = {"key": key, "label": label, "values": program[key], **compare(program[key], better)}
        row["first"] = next((v for v in program[key] if v is not None), None)
        row["since_first"] = None if row["now"] is None or row["first"] is None else round(row["now"] - row["first"], 1)
        row["since_direction"] = "same" if not row["since_first"] else ("none" if better is None else ("better" if (row["since_first"] > 0) == better else "worse"))
        table.append(row)
    per_ato = []
    for system in systems:
        scores = [value(last[system.pk].get(i), "score") for i in span]
        cat1 = [stood(system, i, "cat1_stig") for i in span]
        late = [value(last[system.pk].get(i), "poam_overdue") for i in span]
        crit = [stood(system, i, "critical") for i in span]
        per_ato.append({"system": system, "scores": scores, "score": compare(scores, True), "cat1": compare(cat1, False), "critical": compare(crit, False),
                        "poam_overdue": compare(late, False), "periods": sum(1 for v in scores if v is not None),
                        "cells": [compare(scores, True), compare(cat1, False), compare(crit, False), compare(late, False)]})
    return {"period": period, "period_label": PERIODS[period][0], "labels": labels, "program": program, "table": table, "per_ato": per_ato,
            "reporting": reporting, "earliest": min((day for day in (earliest, first_evidence) if day), default=None), "points": sum(1 for v in program["score"] if v is not None)}


def scan_history(systems: list[System], period: str = "month", today: date | None = None) -> dict:
    """What the scans themselves found, by the date each ran: for every period, the newest run in it of each scan of
    each ATO. A scan is told from another by its name: the monthly scan of the servers and that of the workstations
    are two scans and are added up; the same scan run four times in a month is counted once, as it ended."""
    from vulns.models import Scan

    today = today or timezone.localdate()
    wanted = buckets(period, today)
    index = {bucket: i for i, bucket in enumerate(wanted)}
    newest: dict[tuple[int, str, int], Scan] = {}
    for scan in Scan.objects.filter(system__in=systems).exclude(ended_at=None).order_by("ended_at", "id").only(
            "system_id", "name", "ended_at", "critical", "high", "medium", "low", "host_count", "credentialed_count"):
        where = index.get(bucket_of(timezone.localtime(scan.ended_at).date(), period))
        if where is not None:
            newest[(scan.system_id, (scan.name or "").strip().lower(), where)] = scan
    out = {"labels": [bucket_label(bucket, period) for bucket in wanted], "critical": [], "high": [], "medium": [], "hosts": [], "atos": []}
    for i in range(len(wanted)):
        found = [scan for (_system_id, _name, where), scan in newest.items() if where == i]
        out["critical"].append(sum(s.critical for s in found) if found else None)
        out["high"].append(sum(s.high for s in found) if found else None)
        out["medium"].append(sum(s.medium for s in found) if found else None)
        out["hosts"].append(sum(s.host_count for s in found) if found else None)
        out["atos"].append(len({scan.system_id for scan in found}))
    held = [i for i, count in enumerate(out["atos"]) if count]
    if held:                                # as with the posture: a history starts where it starts
        for key in ("labels", "critical", "high", "medium", "hosts", "atos"):
            out[key] = out[key][held[0]:]
    out["points"] = sum(1 for v in out["critical"] if v is not None)
    return out


# --------------------------------------------------------------------------- #
# The program today
# --------------------------------------------------------------------------- #
def _days(count: int) -> str:
    return f"{count} day{'' if count == 1 else 's'}"


def _delta(system: System, days: int, key: str = "score"):
    """How a figure of an ATO differs from what it was `days` ago (None when there is no snapshot that old)."""
    then = Snapshot.objects.filter(system=system, day__lte=timezone.localdate() - timedelta(days=days)).order_by("-day").first()
    if then is None:
        return None
    return then.score if key == "score" else (then.data.get("headline") or {}).get(key)


def program(systems: list[System], how: str = "cumulative") -> dict:
    """One row per ATO with the figures an ISSM is asked for, and the totals."""
    from stigs.models import Checklist
    from vulns.models import Scan

    cfg = get_config()
    today = timezone.localdate()
    from vulns import counting

    rows = []
    for system in systems:
        card = scorecard_for(system, cfg)
        head = counting.shown_head(headline(card), how)        # (5.4.1) vulnerabilities as the page counts them
        newest_scan = Scan.objects.filter(system=system).exclude(ended_at=None).order_by("-ended_at").values_list("ended_at", flat=True).first()
        newest_checklist = Checklist.objects.filter(system=system).exclude(evaluated_at=None).order_by("-evaluated_at").values_list("evaluated_at", flat=True).first()
        before = _delta(system, 30)
        controls_known = head["controls_satisfied"] + head.get("controls_partial", 0) + head["controls_open"] + head.get("controls_poam", 0)
        rows.append({
            "system": system, "head": head, "score": card.score, "grade": card.grade, "verdict": card.verdict, "passing": card.passing,
            "unmet": card.failed_gates if card.score is not None else [], "provisional": card.score is not None and card.provisional,
            "score_before": before, "score_change": None if before is None or card.score is None else round(card.score - before, 1),
            "atd_days": system.days_to_atd, "assessment_days": system.days_to_assessment,
            "scan_age": (today - timezone.localtime(newest_scan).date()).days if newest_scan else None,
            "checklist_age": (today - timezone.localtime(newest_checklist).date()).days if newest_checklist else None,
            "controls_share": round(100 * head["controls_satisfied"] / controls_known) if controls_known else None,
            "sparkline": [s.score for s in Snapshot.objects.filter(system=system, day__gte=today - timedelta(days=90)).order_by("day").only("score")],
        })
    scored = [r["score"] for r in rows if r["score"] is not None]
    before = [r["score_before"] for r in rows if r["score_before"] is not None and r["score"] is not None]
    now_for_before = [r["score"] for r in rows if r["score_before"] is not None and r["score"] is not None]
    totals = {
        "atos": len(rows),
        "authorized": sum(1 for r in rows if r["system"].auth_status in ("ato", "ato_c", "iatt") and (r["atd_days"] is None or r["atd_days"] >= 0)),
        "expiring": sum(1 for r in rows if r["atd_days"] is not None and 0 <= r["atd_days"] <= ATD_PLAN),
        "lapsed": sum(1 for r in rows if (r["atd_days"] is not None and r["atd_days"] < 0) or r["system"].auth_status in ("expired", "dato")),
        "unauthorized": sum(1 for r in rows if r["system"].auth_status == "none"),
        "score": round(sum(scored) / len(scored), 1) if scored else None,
        "score_change": round(sum(now_for_before) / len(now_for_before) - sum(before) / len(before), 1) if before else None,
        "passing": sum(1 for r in rows if r["passing"]),
        "cat1": sum(r["head"]["cat1_stig"] for r in rows), "critical": sum(r["head"]["critical"] for r in rows), "high": sum(r["head"]["high"] for r in rows),
        "kev": sum(r["head"]["kev"] for r in rows), "overdue_vulns": sum(r["head"]["overdue"] for r in rows),
        "poam_open": sum(r["head"]["poam_open"] for r in rows), "poam_overdue": sum(r["head"]["poam_overdue"] for r in rows),
        "assets": sum(r["head"]["assets"] for r in rows),
        "stale_scans": sum(1 for r in rows if r["scan_age"] is None or r["scan_age"] > SCAN_AGE),
        "stale_checklists": sum(1 for r in rows if r["checklist_age"] is None or r["checklist_age"] > CHECKLIST_AGE),
    }
    return {"rows": rows, "totals": totals}


def attention(systems: list[System], rows: list[dict] | None = None) -> list[dict]:
    """What needs the ISSM, most pressing first: a decision, a signature, a push. Each with where to go for it."""
    from risk.models import RiskAcceptance

    today = timezone.localdate()
    rows = rows if rows is not None else program(systems)["rows"]
    items: list[dict] = []

    def add(rank: int, tone: str, system: System | None, title: str, detail: str, url_name: str = "") -> None:
        # where to go for it: a page of the full interface, opened on that ATO (the template posts the choice of ATO with it)
        url = ""
        if url_name == "system_edit" and system is not None:
            url = reverse("system_edit", args=[system.pk])
        elif url_name:
            url = reverse(url_name)
        items.append({"rank": rank, "tone": tone, "system": system, "title": title, "detail": detail, "url": url})

    for row in rows:
        system, head = row["system"], row["head"]
        days = row["atd_days"]
        if days is not None and days < 0:
            add(0, "critical", system, "The authorization has run out", f"Its termination date was {system.atd_date:%d %b %Y}, {_days(-days)} ago. The system is operating without an authorization unless eMASS says otherwise.", "system_edit")
        elif days is not None and days <= ATD_SOON:
            add(1, "critical", system, "The authorization ends today" if days == 0 else f"The authorization ends in {_days(days)}", f"ATD {system.atd_date:%d %b %Y}. The reauthorization package should be with the assessor by now.", "system_edit")
        elif days is not None and days <= ATD_PLAN:
            add(4, "serious", system, "The authorization ends today" if days == 0 else f"The authorization ends in {_days(days)}", f"ATD {system.atd_date:%d %b %Y}. Time to start the reauthorization package: the assessment, the POA&M and the artifacts.", "system_edit")
        if system.auth_status == System.AuthStatus.NONE and not system.atd_date:
            add(7, "warning", system, "No authorization on record", "Record its authorization status and termination date, so that it is watched.", "system_edit")
        if head["cat1_stig"]:
            add(2, "critical", system, f"{head['cat1_stig']} open CAT I STIG finding{'s' if head['cat1_stig'] != 1 else ''}", "A CAT I finding is fixed, or on the POA&M with the AO's acceptance, within 30 days.", "cat1")
        if head["kev"]:
            add(2, "critical", system, f"{head['kev']} finding{'s' if head['kev'] != 1 else ''} on CISA's Known Exploited Vulnerabilities list", "These are being exploited now: they go to the front of the patching queue.", "cat1")
        if head["overdue"]:
            add(3, "serious", system, f"{head['overdue']} critical or high vulnerabilit{'ies' if head['overdue'] != 1 else 'y'} past the remediation deadline", "Patched, or on the POA&M with a date the owner will keep.", "vuln_findings")
        if head["poam_overdue"]:
            add(3, "serious", system, f"{head['poam_overdue']} POA&M item{'s' if head['poam_overdue'] != 1 else ''} past the scheduled completion date", "Each needs a new date the AO has agreed to, or its closure with evidence.", "poam")
        if row["scan_age"] is None:
            add(5, "warning", system, "No vulnerability scan on file", "Continuous monitoring wants a credentialed scan every month.", "imports")
        elif row["scan_age"] > SCAN_AGE:
            add(5, "warning", system, f"The newest scan is {row['scan_age']} days old", f"Monthly scanning is the rhythm; this one is {_days(row['scan_age'] - SCAN_AGE)} past it.", "vuln_scans")
        if row["checklist_age"] is not None and row["checklist_age"] > CHECKLIST_AGE:
            add(6, "warning", system, f"The newest STIG checklist is {row['checklist_age']} days old", "Checklists are run again each quarter and after every change.", "stig_checklists")
        if row["assessment_days"] is not None and row["assessment_days"] <= 60:
            late = row["assessment_days"] < 0
            add(4 if late else 6, "serious" if late else "warning", system, "The assessment is overdue" if late else ("The next assessment is today" if row["assessment_days"] == 0
                                                                                               else f"The next assessment is in {_days(row['assessment_days'])}"),
                f"Planned for {system.assessment_date:%d %b %Y}.", "system_edit")
        if row["score_change"] is not None and row["score_change"] <= -5:
            add(5, "serious", system, f"The posture score fell {abs(row['score_change']):g} points in 30 days", "Something new opened, or evidence aged out: the dashboard says which.", "overview")
        if not (system.isso or "").strip():
            add(8, "muted", system, "No ISSO is named", "Somebody has to own the boundary day to day.", "system_edit")
    soon = today + timedelta(days=30)
    for acceptance in RiskAcceptance.objects.filter(system__in=systems).select_related("system"):
        ends, active = acceptance.expires_on, acceptance.is_active
        if ends and active and ends <= soon:
            late = ends < today
            add(3 if late else 5, "serious" if late else "warning", acceptance.system,
                ("A risk acceptance has run out" if late else f"A risk acceptance ends {ends:%d %b}") + f": {str(acceptance)[:80]}",
                "What it covered counts as open again unless the AO renews it.", "risk")
    items.sort(key=lambda item: (item["rank"], item["system"].acronym if item["system"] else ""))
    return items


# --------------------------------------------------------------------------- #
# POA&M and risk
# --------------------------------------------------------------------------- #
def poam(systems: list[System], today: date | None = None) -> dict:
    today = today or timezone.localdate()
    items = list(PoamItem.objects.filter(system__in=systems).select_related("system"))
    open_items = [i for i in items if i.is_open]
    late = [i for i in open_items if i.scheduled_completion and i.scheduled_completion < today]
    ages = [("1 to 30 days late", 1, 30), ("31 to 90 days late", 31, 90), ("91 to 180 days late", 91, 180), ("More than 180 days late", 181, 10 ** 6)]
    by_age = [{"label": label, "count": sum(1 for i in late if low <= (today - i.scheduled_completion).days <= high)} for label, low, high in ages]
    coming = [("Next 30 days", 0, 30), ("31 to 60 days", 31, 60), ("61 to 90 days", 61, 90)]
    due = [{"label": label, "count": sum(1 for i in open_items if i.scheduled_completion and low <= (i.scheduled_completion - today).days <= high)} for label, low, high in coming]
    per_ato = []
    for system in systems:
        mine = [i for i in open_items if i.system_id == system.pk]
        mine_late = [i for i in late if i.system_id == system.pk]
        closed_90 = sum(1 for i in items if i.system_id == system.pk and i.completed_on and (today - i.completed_on).days <= 90)
        per_ato.append({"system": system, "open": len(mine), "overdue": len(mine_late), "cat1": sum(1 for i in mine if i.severity == 1),
                        "oldest_late": max(((today - i.scheduled_completion).days for i in mine_late), default=None), "closed_90": closed_90,
                        "undated": sum(1 for i in mine if not i.scheduled_completion)})
    # by month: what was scheduled to finish, and what did
    months = buckets("month", today)
    index = {bucket: i for i, bucket in enumerate(months)}
    scheduled, completed = [0] * len(months), [0] * len(months)
    for item in items:
        if item.scheduled_completion and bucket_of(item.scheduled_completion, "month") in index:
            scheduled[index[bucket_of(item.scheduled_completion, "month")]] += 1
        if item.completed_on and bucket_of(item.completed_on, "month") in index:
            completed[index[bucket_of(item.completed_on, "month")]] += 1
    worst = sorted(late, key=lambda i: i.scheduled_completion)[:25]
    return {
        "open": len(open_items), "overdue": len(late), "undated": sum(1 for i in open_items if not i.scheduled_completion),
        "cat1": sum(1 for i in open_items if i.severity == 1), "closed_30": sum(1 for i in items if i.completed_on and (today - i.completed_on).days <= 30),
        "closed_90": sum(1 for i in items if i.completed_on and (today - i.completed_on).days <= 90), "by_age": by_age, "due": due, "per_ato": per_ato,
        "months": [bucket_label(b, "month") for b in months], "scheduled": scheduled, "completed": completed,
        "worst": [{"item": i, "days": (today - i.scheduled_completion).days} for i in worst], "total": len(items),
    }


def acceptances(systems: list[System], today: date | None = None) -> list[dict]:
    """The risk acceptances of the program, by when each ends."""
    from risk.models import RiskAcceptance

    today = today or timezone.localdate()
    out = []
    for acceptance in RiskAcceptance.objects.filter(system__in=systems).select_related("system"):
        ends = acceptance.expires_on
        out.append({"acceptance": acceptance, "ends": ends, "days": (ends - today).days if ends else None, "active": acceptance.is_active})
    out.sort(key=lambda row: (row["days"] is None, row["days"] if row["days"] is not None else 0))
    return out


# --------------------------------------------------------------------------- #
# Evidence and inventory
# --------------------------------------------------------------------------- #
def evidence(systems: list[System], today: date | None = None) -> dict:
    from collect.models import HostFacts, Pull, SourceCheck
    from ingest.models import Job, Source
    from software.models import SoftwareFlag, SoftwareTitle
    from stigs.models import Checklist
    from vulns.models import Scan

    today = today or timezone.localdate()
    rows = []
    sources = {check.system_id: check for check in SourceCheck.objects.filter(system__in=systems)}      # where the packages came from (collect/repos.py)
    for system in systems:
        scan = Scan.objects.filter(system=system).exclude(ended_at=None).order_by("-ended_at").first()
        checklist = Checklist.objects.filter(system=system).exclude(evaluated_at=None).order_by("-evaluated_at").values_list("evaluated_at", flat=True).first()
        job = Job.objects.filter(system=system).order_by("-id").first()
        pull = Pull.objects.filter(system=system, status=Pull.Status.DONE).order_by("-id").first()
        facts = HostFacts.objects.filter(system=system)
        assets = system.assets.count()
        scanned_recently = system.assets.filter(last_scan_at__gte=timezone.now() - timedelta(days=SCAN_AGE)).count()
        rows.append({
            "system": system, "assets": assets,
            "scan": scan, "scan_age": (today - timezone.localtime(scan.ended_at).date()).days if scan else None,
            "credentialed": round(100 * scan.credentialed_count / scan.host_count) if scan and scan.host_count else None,
            "scanned_share": round(100 * scanned_recently / assets) if assets else None,
            "checklist_age": (today - timezone.localtime(checklist).date()).days if checklist else None,
            "checklists": Checklist.objects.filter(system=system).count(),
            "last_import": job.created_at if job else None, "import_age": (today - timezone.localtime(job.created_at).date()).days if job else None,
            "watched": Source.objects.filter(system=system, enabled=True).exclude(schedule="manual").count(),
            "pull": pull, "pulled": facts.count(), "secure_off": facts.filter(secure_boot__in=["off", "unsupported"]).count(),
            "secure_on": facts.filter(secure_boot="on").count(),
            "titles": SoftwareTitle.objects.filter(system=system).count(),
            "unapproved": SoftwareFlag.objects.filter(system=system, kind="unapproved").values("name").distinct().count(),
            "unsigned": SoftwareFlag.objects.filter(system=system, kind="unsigned").values("name").distinct().count(),
            # packages no repository of the organization offers and nothing vouches for; None while that was never worked out
            "outside": sources[system.pk].outside if system.pk in sources else None,
        })
    facts = HostFacts.objects.filter(system__in=systems)
    models_: dict[tuple[str, str], int] = defaultdict(int)
    for maker, model in facts.exclude(model="").values_list("manufacturer", "model"):
        models_[(maker, model)] += 1
    systems_os: dict[str, int] = defaultdict(int)
    from core.models import Asset

    for label in Asset.operational.filter(system__in=systems).exclude(os_label="").values_list("os_label", flat=True):
        systems_os[label] += 1
    return {
        "rows": rows,
        "totals": {"assets": sum(r["assets"] for r in rows), "pulled": sum(r["pulled"] for r in rows), "secure_off": sum(r["secure_off"] for r in rows),
                   "secure_on": sum(r["secure_on"] for r in rows), "titles": sum(r["titles"] for r in rows), "unapproved": sum(r["unapproved"] for r in rows),
                   "unsigned": sum(r["unsigned"] for r in rows), "outside": sum(r["outside"] or 0 for r in rows), "sourced": len(sources),
                   "stale_scans": sum(1 for r in rows if r["scan_age"] is None or r["scan_age"] > SCAN_AGE),
                   "stale_checklists": sum(1 for r in rows if r["checklist_age"] is None or r["checklist_age"] > CHECKLIST_AGE),
                   "watched": sum(r["watched"] for r in rows)},
        "models": sorted(({"maker": maker, "model": model, "count": count} for (maker, model), count in models_.items()), key=lambda m: (-m["count"], m["model"]))[:14],
        "os": sorted(({"label": label, "count": count} for label, count in systems_os.items()), key=lambda o: (-o["count"], o["label"]))[:14],
    }
