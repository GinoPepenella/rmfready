"""The facts of the worked example on the page *How the score is worked out*.

These are the facts of one of the reference systems the method is tested on, copied whole from
tests/data/grading_reference.json (the system kept there as PRGM6: a demonstration program as it stood on
7 December 2026). No number here was made up for the page, and tests/test_grading.py holds this copy equal to the
reference data. The page scores them with posture.engine each time it is opened, so every figure of the example is
the engine's own and follows the parameters like the rest of the page.
"""
from __future__ import annotations

FACTS: dict = {
    "assets": {"total": 33, "scan_base": 33, "scanned": 33, "scan_current": 33, "with_checklist": 33,
        "checklist_current": 32, "scan_late": 0, "checklist_late": 1, "whitelisted": 0},
    "stig": {"checklists": 100, "benchmarks": 29, "outdated": 1, "unmapped": 0, "assets": 33, "excluded":
        {"checklists": 0, "benchmarks": 0}, "cat1": {"open": 11, "nr": 10, "nf": 800, "na": 52, "accepted": 10,
        "accepted_open": 10, "compensated": 8, "compensated_open": 2, "documented": 10, "risk_accepted": 0},
        "cat2": {"open": 746, "nr": 107, "nf": 7372, "na": 714, "accepted": 283, "accepted_open": 255,
        "compensated": 538, "compensated_open": 480, "documented": 283, "risk_accepted": 0}, "cat3": {"open":
        146, "nr": 5, "nf": 547, "na": 147, "accepted": 0, "accepted_open": 0, "compensated": 56,
        "compensated_open": 56, "documented": 0, "risk_accepted": 0}, "accepted": 293, "documented": 293,
        "risk_accepted": 0, "compensated": 602, "cat1_rules": 8, "cat1_rules_tracked": 0, "cat1_accepted": 0,
        "cat1_assets": 11},
    "vuln": {"critical": 13, "high": 23, "medium": 3, "low": 2, "cat1": {"open": 36, "overdue": 0, "accepted":
        57, "kev": 0, "exploitable": 0, "overdue_depth": 0}, "cat2": {"open": 3, "overdue": 0, "accepted": 10,
        "kev": 0, "exploitable": 0, "overdue_depth": 0}, "cat3": {"open": 2, "overdue": 0, "accepted": 0, "kev":
        0, "exploitable": 0, "overdue_depth": 0}, "late_depth": 3, "exploitable": 0, "kev": 0, "cat1_plugins":
        0, "cat1_plugins_tracked": 0, "cat1_assets": 17, "accepted": {"critical": 15, "high": 42, "medium": 10,
        "low": 0, "kev": 25, "hosts": 18, "total": 67}, "whitelisted": {"critical": 0, "high": 0, "medium": 0,
        "low": 0, "hosts": 0, "total": 0}, "documented": {"critical": 5, "high": 13, "medium": 0, "low": 0,
        "hosts": 11, "total": 18}, "risk_accepted": {"critical": 10, "high": 29, "medium": 10, "low": 0,
        "total": 49}, "unique": {"critical": 3, "high": 4, "medium": 2, "low": 2, "overdue1": 0, "overdue2": 0,
        "overdue3": 0, "kev": 0, "exploitable": 0, "hosts": {"critical": 13, "high": 13, "medium": 3, "low": 2},
        "accepted": 34, "documented": 10, "risk_accepted": 24}},
    "controls": {"total": 403, "applicable": 403, "evidenced": 144, "coverage_pct": 35.7, "satisfied_pct": 52.8,
        "open": 12, "poam": 8, "partial": 47, "accepted": 1, "satisfied": 76, "none": 259, "na": 0, "sources":
        {"stig": 5, "capability": 40, "both": 31, "monitoring": 0}, "monitoring_product": "", "by_monitoring":
        0, "offset_findings": 697, "accepted_findings": 312, "documented_controls": 1, "risk_accepted_controls":
        0, "open_untracked": 12, "outside": 34, "unmapped_checks": 0, "depth": {"d0": 1, "d1": 64, "d2": 20,
        "d3": 59}, "layers": {"host": 75, "application": 65, "network": 69, "enterprise": 84, "facility": 23},
        "layered": 79, "layered_pct": 54.9, "layered_satisfied": 23, "capability_only": {"network": 5,
        "enterprise": 13, "facility": 22}, "single_point": 37},
    "poam": {"total": 126, "open": 41, "overdue": 18, "open_w": 248.0, "overdue_w": 120.0, "due_30": 1,
        "quality_ok": 35, "accepted": 24, "completed": 61, "done": 61, "done_w": 265.0, "lookback_days": 365,
        "needed": 28, "tracked": 8, "untracked": 20, "planned": 126},
    "acceptance": {"total": 0, "live": 0, "expired": 0, "suspended": 0, "expiring": 0, "undated": 0,
        "poam_items": 24, "documented": {"vuln": 18, "stig": 293, "items": 39}, "stig": 0, "vuln": 49,
        "whitelist_entries": 0, "whitelisted": 0, "quick": 0},
    "software": {"reports": 2, "hosts": 21, "newest": "2026-12-05T10:15:00+00:00", "age_days": 2, "titles": 78,
        "os": 5, "drift": 42, "unknown_vendor": 0, "eol": 0, "on_all": 29, "vendors": 26, "unapproved": 11,
        "unsigned": 9, "changes": 24, "whitelisted": 0, "whitelisted_on_file": 0, "flags_excused": 0},
}
