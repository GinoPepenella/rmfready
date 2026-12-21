"""How the pages count vulnerabilities: each vulnerability once (unique, the default) or every finding (cumulative).

A vulnerability is what a scanner plugin reports; a finding is that plugin on one host. Twenty-seven hosts missing the
same Windows update are one critical vulnerability and twenty-seven critical findings. Which of the two the pages show
is each person's choice, kept with their account (the switch on the Vulnerabilities pages). It changes what the pages
count, never the score: the vulnerability pillar measures findings per scanned host either way.
"""
from __future__ import annotations

UNIQUE, CUMULATIVE = "unique", "cumulative"
KEY = "vuln_count"


def mode(user) -> str:
    """UNIQUE unless the person chose CUMULATIVE."""
    preferences = getattr(user, "preferences", None) or {}
    return CUMULATIVE if preferences.get(KEY) == CUMULATIVE else UNIQUE


def set_mode(user, value: str) -> None:
    if not getattr(user, "is_authenticated", False) or value not in (UNIQUE, CUMULATIVE):
        return
    preferences = dict(getattr(user, "preferences", None) or {})
    if mode(user) == value:
        return
    if value == CUMULATIVE:
        preferences[KEY] = CUMULATIVE
    else:
        preferences.pop(KEY, None)
    user.preferences = preferences
    user.save(update_fields=["preferences"])


def shown(v: dict, how: str) -> dict:
    """The figures of an ATO's vulnerability facts as `how` counts them, under one set of names for the pages.

    Unique figures are what `posture.facts` keeps under v["unique"]; facts worked out before they were kept (a cached
    scorecard) give the cumulative ones, said as such.
    """
    u = v.get("unique") or {}
    if how == UNIQUE and u:
        hosts = u.get("hosts") or {}
        return {
            "unique": True, "noun": "vulnerabilities", "one": "vulnerability",
            "critical": u["critical"], "high": u["high"], "medium": u["medium"], "low": u["low"],
            "cat1_open": u["critical"] + u["high"], "overdue": u["overdue1"], "overdue_all": u["overdue1"] + u["overdue2"] + u["overdue3"],
            "kev": u["kev"], "exploitable": u["exploitable"],
            "accepted": u.get("accepted", 0), "risk_accepted": u.get("risk_accepted", 0), "documented": u.get("documented", 0),
            "hosts": {"critical": hosts.get("critical", 0), "high": hosts.get("high", 0), "medium": hosts.get("medium", 0), "low": hosts.get("low", 0)},
        }
    accepted = v.get("accepted") or {}
    return {
        "unique": False, "noun": "findings", "one": "finding",
        "critical": v["critical"], "high": v["high"], "medium": v["medium"], "low": v["low"],
        "cat1_open": v["cat1"]["open"], "overdue": v["cat1"]["overdue"],
        "overdue_all": v["cat1"]["overdue"] + v["cat2"]["overdue"] + v["cat3"]["overdue"],
        "kev": v["kev"], "exploitable": v["exploitable"],
        "accepted": accepted.get("total", 0), "risk_accepted": (v.get("risk_accepted") or accepted).get("total", 0),
        "documented": (v.get("documented") or {}).get("total", 0),
        "hosts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
    }


def shown_head(head: dict, how: str) -> dict:
    """A headline (posture.services.headline) for a page, its vulnerability figures as `how` counts them. The headline
    itself, which the daily snapshots keep, always holds findings."""
    if how != UNIQUE or "critical_unique" not in head:
        return head
    return {**head, "critical": head["critical_unique"], "high": head["high_unique"], "kev": head["kev_unique"], "overdue": head["overdue_unique"]}
