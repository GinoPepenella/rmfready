"""Reports (5.4): a base framework, chapters to choose from, and the figures of the pages.

A report is a cover, a table of contents and chapters. A base template names the chapters a kind of report usually
has; whoever writes one ticks the chapters wanted, and may keep the choice (reports.models.Report). Every figure in a
chapter is asked of the same place the pages ask (the scorecard, posture.insights, the control evaluation), so a report
cannot say something the application does not.

Vulnerabilities and STIG findings are never put in one table or one figure: a vulnerability has a severity (Critical,
High, Medium, Low), a STIG finding a category (CAT I, II, III), and each has its own chapters. Only the executive
summary shows both, side by side and named.
"""
from __future__ import annotations

from django.utils import timezone

#   key, the chapter's title, the group it is listed under
SECTIONS = [
    ("summary", "Executive summary", "Overview"),
    ("areas", "Score by area", "Overview"),
    ("conditions", "Conditions", "Overview"),
    ("stig_summary", "STIG compliance", "STIG findings (CAT I, II, III)"),
    ("stig_benchmarks", "Compliance by STIG", "STIG findings (CAT I, II, III)"),
    ("stig_cat1", "Open CAT I rules", "STIG findings (CAT I, II, III)"),
    ("stig_rules", "Rules that close the most", "STIG findings (CAT I, II, III)"),
    ("vuln_summary", "Vulnerability summary", "Vulnerabilities (Critical, High, Medium, Low)"),
    ("vuln_plugins", "Top plugins", "Vulnerabilities (Critical, High, Medium, Low)"),
    ("vuln_critical", "Open critical and high plugins", "Vulnerabilities (Critical, High, Medium, Low)"),
    ("vuln_aging", "Age of critical and high findings", "Vulnerabilities (Critical, High, Medium, Low)"),
    ("poam", "POA&M", "POA&M and risk"),
    ("risk", "Risk acceptances", "POA&M and risk"),
    ("controls", "Control status", "Controls"),
    ("systems", "System inventory", "Inventory"),
    ("users_summary", "User accounts", "Users"),
    ("users_privileged", "Privileged accounts", "Users"),
    ("users_inactive", "Inactive and never used accounts", "Users"),
    ("users_passwords", "Password settings", "Users"),
    ("users_groups", "Privileged groups", "Users"),
    ("users_all", "All accounts", "Users"),
]
USERS = [key for key, _label, group in SECTIONS if group == "Users"]
ROWS = 400                  # of a list of accounts: the rest is in the list of the Users page, which exports all of them
LABEL = {key: label for key, label, _group in SECTIONS}
TEMPLATES = [
    {"key": "executive", "name": "Executive summary", "icon": "gauge", "about": "One or two pages for an authorizing official: the score, what is to fix, and the headline figures.",
     "sections": ["summary", "areas", "conditions"]},
    {"key": "readiness", "name": "ATO readiness", "icon": "clipboard-check", "about": "The whole picture, chapter by chapter: for a review, an assessment or a package.",
     "sections": [key for key, _label, _group in SECTIONS if key != "users_all"]},
    {"key": "stig", "name": "STIG compliance", "icon": "list-checks", "about": "CAT I, II and III: compliance by STIG, the open CAT I rules, and the rules that close the most.",
     "sections": ["summary", "stig_summary", "stig_benchmarks", "stig_cat1", "stig_rules"]},
    {"key": "vuln", "name": "Vulnerability report", "icon": "bug", "about": "Critical, High, Medium and Low: the open findings, the worst plugins, and how long they have been open.",
     "sections": ["summary", "vuln_summary", "vuln_critical", "vuln_plugins", "vuln_aging"]},
    {"key": "users", "name": "Users", "icon": "users", "about": "The accounts of the domain and of the hosts: who is privileged, who has not logged on, whose password never expires.",
     "sections": ["users_summary", "users_privileged", "users_inactive", "users_passwords", "users_groups", "users_all"]},
    {"key": "poam", "name": "POA&M and risk", "icon": "flag", "about": "What is planned, what is late, and the risk the authorizing official has accepted.",
     "sections": ["summary", "poam", "risk"]},
    {"key": "controls", "name": "Controls", "icon": "shield-check", "about": "The control set: what is satisfied, and by what.",
     "sections": ["summary", "controls"]},
]
TEMPLATE = {template["key"]: template for template in TEMPLATES}


def grouped() -> list[tuple[str, list[tuple[str, str]]]]:
    out: list[tuple[str, list]] = []
    for key, label, group in SECTIONS:
        if not out or out[-1][0] != group:
            out.append((group, []))
        out[-1][1].append((key, label))
    return out


def clean(keys) -> list[str]:
    """The chapters asked for, in the order a report has them, without what is no chapter."""
    wanted = set(keys or [])
    return [key for key, _label, _group in SECTIONS if key in wanted]


def _users(system, want: set, days: int, now) -> dict:
    """(5.8) The accounts of the ATO, as ISSO → Users lists them (directory/services.py): the directory's and the hosts' own."""
    from directory import services

    found = services.people(system, now=now)
    rows = found["rows"]
    for row in rows:
        row.age = row.days(now)
        row.password_age = (now - row.password_set).days if row.password_set else None

    def of(show: str) -> list:
        return services.filtered(rows, show, days, now)

    inactive = {row.key: row for show in ("inactive", "never") for row in of(show)}
    passwords = {row.key: row for show in ("nopassword", "noexpire") for row in of(show)}
    longest = sorted(inactive.values(), key=lambda row: (row.last_logon is not None, row.last_logon or now))
    out = {
        "days": days, "total": len(rows), "enabled": sum(1 for row in rows if row.enabled is not False), "disabled": sum(1 for row in rows if row.enabled is False),
        "domain": sum(1 for row in rows if row.kind != "local"), "local": sum(1 for row in rows if row.kind == "local"),
        "inactive": len(of("inactive")), "never": len(of("never")), "privileged": len(of("privileged")), "noexpire": len(of("noexpire")), "nopassword": len(of("nopassword")),
        "hosts": found["hosts"], "connection": found["connection"], "facts": services.worth_a_look(rows, days, now),
        "lists": {"privileged": of("privileged")[:ROWS], "inactive": longest[:ROWS], "passwords": sorted(passwords.values(), key=lambda row: (not row.no_password, row.name.lower()))[:ROWS],
                  "all": rows[:ROWS]},
    }
    out["more"] = {"privileged": max(0, out["privileged"] - ROWS), "inactive": max(0, len(inactive) - ROWS), "passwords": max(0, len(passwords) - ROWS), "all": max(0, len(rows) - ROWS)}
    if "users_groups" in want:
        told = services.groups(system)
        out["groups"] = [{"name": g["name"], "where": "the domain", "members": g["members"]} for g in told["directory"] if g["privileged"]]
        out["groups"] += [{"name": g["name"], "where": f"{len(g['hosts'])} host{'s' if len(g['hosts']) != 1 else ''}", "members": sorted(g["members"], key=str.lower)}
                          for g in told["hosts"] if g["privileged"]]
    return out


def build(system, keys: list[str], *, days: int = 30) -> dict:
    """What the chapters chosen need, each asked where its page asks. `days` without a logon make an account inactive."""
    from posture import insights
    from posture.config import get_config
    from posture.services import scorecard_for

    cfg = get_config()
    card = scorecard_for(system, cfg)
    facts = card.facts
    out: dict = {"card": card, "facts": facts, "cfg": cfg, "today": timezone.localdate(), "generated": timezone.localtime()}
    want = set(keys)
    if want & {"stig_benchmarks"}:
        rows = insights.benchmark_rows(system, cfg)
        out["benchmarks"] = sorted(rows, key=lambda row: (-(row.get("o1") or 0), -(row.get("open") or 0)))[:40]
        out["benchmarks_more"] = max(0, len(rows) - 40)
    if want & {"stig_cat1"}:
        out["cat1_rules"] = insights.cat1_stig_rules(system)[:60]
    if want & {"stig_rules"}:
        out["top_rules"] = insights.top_rules(system, cfg, limit=20)
    if want & {"vuln_plugins"}:
        out["top_plugins"] = insights.top_plugins(system, limit=20)
    if want & {"vuln_critical"}:
        out["cat1_plugins"] = insights.cat1_plugins(system, cfg)[:60]
    if want & {"vuln_aging"}:
        out["vuln_ages"] = insights.vuln_age_bands(system)
        out["vuln_ages_max"] = max([band["count"] for band in out["vuln_ages"]] + [1])
    if "poam" in want:
        from poam.models import PoamItem

        items = PoamItem.objects.filter(system=system)
        today = out["today"]
        ongoing = items.filter(status=PoamItem.Status.ONGOING)
        out["poam_overdue"] = list(ongoing.filter(scheduled_completion__lt=today).order_by("scheduled_completion")[:40])
        out["poam_due"] = list(ongoing.filter(scheduled_completion__gte=today).order_by("scheduled_completion")[:25])
    if "risk" in want:
        from risk import services as risk_services
        from risk.models import RiskAcceptance

        counts = risk_services.accepted_counts(system)
        rows = []
        for ra in RiskAcceptance.objects.filter(system=system).order_by("-is_active", "expires_on", "title"):
            covered = counts["ra"].get(ra.pk, {"vuln": 0, "stig": 0})
            rows.append({"ra": ra, "vuln": covered["vuln"], "stig": covered["stig"], "hosts": len(ra.host_terms or [])})
        out["acceptances"] = rows
        out["documented"] = counts["documented"]
    if want & set(USERS):
        out["users"] = _users(system, want, days, timezone.now())
    if "systems" in want:
        from django.db.models import Count

        from core.models import Asset

        assets = Asset.operational.filter(system=system)
        out["by_os"] = list(assets.values("os_label").annotate(n=Count("id")).order_by("-n")[:18])
        out["by_kind"] = [{"label": dict(Asset._meta.get_field("kind").choices).get(row["kind"], row["kind"] or "Not set"), "n": row["n"]}
                          for row in assets.values("kind").annotate(n=Count("id")).order_by("-n")]
        out["asset_total"] = assets.count()
    return out
