"""The top of an ATO's two landing pages: ISSO Operations > Posture score, and ISSM / SCA Review > ATO Review Status >
This ATO. Both lead with the same figures, laid out for the eye before the prose:

    the one number the page leads with (the posture score, the band it falls in, and what stands beside it)
    six headline figures, each with how it moved in thirty days and the line of its last ninety (the first is the
        open CAT I rules, each SV counted once, with the findings in total as its smaller line)
    the areas behind the score as one list of meters on a common scale
    the score over ninety days

Every figure is read from the scorecard and from the daily snapshots (posture/services.py): nothing is worked out here
that the pages below do not show in full, so a number can never differ between the top of a page and its detail. What
differs between the two pages is where a figure leads: to the page the work is done on, or to the page it is reviewed on.
"""
from __future__ import annotations

from django.urls import reverse

from .services import delta

# Where each headline figure leads, on the two pages: (URL name, what follows it).
LINKS = {"cat1_stig": ("cat1", "?kind=stig"), "critical": ("cat1", "?kind=critical"), "high": ("cat1", "?kind=high"), "overdue": ("cat1", "?overdue=1"),
         "kev": ("cat1", "?kev=1"), "untracked": ("cat1", "?tracked=no")}
AREA_LINK = {"stig": ("stigs", ""), "vuln": ("vulns", ""), "controls": ("controls", ""), "poam": ("poam", ""), "currency": ("assets", "")}


def _plural(count: int, one: str, many: str = "") -> str:
    return f"{count:,} {one if count == 1 else (many or one + 's')}"


def _line(snaps, key: str, part: str = "headline") -> list:
    """A figure over the days on file, for the little line beside it ([] where there are not two days to join)."""
    values = [(snap.data.get(part) or {}).get(key) for snap in snaps]
    return values if sum(1 for value in values if value is not None) > 1 else []


def _cat1_rules(snap):
    """The open CAT I rules (each SV once) a day's snapshot counted: read from the facts it kept."""
    return (((snap.data or {}).get("facts") or {}).get("stig") or {}).get("cat1_rules")


def _rules_delta(snaps, days: int = 30):
    """How the count of open CAT I rules moved against the snapshot from about `days` ago (None without history)."""
    if len(snaps) < 2:
        return None
    from datetime import timedelta

    earlier = [snap for snap in snaps[:-1] if snap.day <= snaps[-1].day - timedelta(days=days)]
    now, then = _cat1_rules(snaps[-1]), _cat1_rules(earlier[-1]) if earlier else None
    return None if now is None or then is None else now - then


def kpis(card, snaps, cfg: dict) -> list[dict]:
    """The six headline figures: what is open at the top severity, what is late, what nobody is tracking.

    Each is a count where fewer is better, so a fall is the good direction. A figure that stands at nought wears no
    colour: colour is for what needs somebody."""
    facts = card.facts
    stig, vuln = facts["stig"], facts["vuln"]
    days = cfg["vuln"]["sla_days"]["cat1"]
    untracked = (stig["cat1_rules"] - stig["cat1_rules_tracked"]) + (vuln["cat1_plugins"] - vuln["cat1_plugins_tracked"])
    rows = [
        # (5.6) the rules lead, each SV counted once; (5.7) the findings they add up to on the hosts are a line of
        # their own under the figure, larger than a tile's small print (`total` below). (5.7) Each name is a word or
        # two; what it counts is beside it, on hover (`about`, {% info %}).
        ("cat1_stig", "Open CAT I", stig["cat1_rules"],
         f"on {_plural(stig['cat1_assets'], 'host')}", "critical",
         "Open CAT I STIG rules, each rule (SV) counted once. The line below counts every finding, host by host."),
        ("critical", "Critical", vuln["critical"], "findings on scanned hosts", "critical", "Critical vulnerabilities open on the scanned hosts."),
        ("high", "High", vuln["high"], "findings on scanned hosts", "serious", "High vulnerabilities open on the scanned hosts."),
        ("overdue", "Overdue", vuln["cat1"]["overdue"], "critical and high findings", "critical",
         f"Critical and high findings open past the {days}-day deadline."),
        ("kev", "Known exploited", vuln["kev"], "on CISA's KEV list", "critical", "On CISA's list of Known Exploited Vulnerabilities (KEV)."),
        ("untracked", "No plan", untracked, "CAT I rules and late vulnerabilities", "serious",
         "Open CAT I rules, and critical and high vulnerabilities past the deadline, that no POA&M item tracks."),
    ]
    out = []
    for key, label, value, sub, tone, about in rows:
        name, tail = LINKS[key]
        moved, line = delta(snaps, key, 30), _line(snaps, key)
        if key == "cat1_stig":      # the tile counts rules: so do its change and its line
            moved = _rules_delta(snaps)
            line = [_cat1_rules(snap) for snap in snaps]
            line = line if sum(1 for value in line if value is not None) > 1 else []
        out.append({"key": key, "label": label, "about": about, "value": value, "sub": sub, "tone": tone if value else "", "url": reverse(name) + tail,
                    "delta": moved, "spark": line,
                    # the cumulative count under the unique one: every open CAT I finding, host by host
                    "total": {"value": stig["cat1"]["open"], "words": "finding in total" if stig["cat1"]["open"] == 1 else "findings in total"}
                    if key == "cat1_stig" else None})
    return out


def areas(card, snaps) -> list[dict]:
    """The parts of the score, for one list of meters: each with its weight, its score and grade, and its ninety days."""
    out = []
    for pillar in card.pillars:
        name, tail = AREA_LINK[pillar.key]
        out.append({"p": pillar, "share": round(100 * pillar.share) if pillar.share else None, "url": reverse(name) + tail, "spark": _line(snaps, pillar.key, "pillars")})
    return out


def countdowns(system) -> list[dict]:
    """The two dates an ATO is held to, as days from today: the next assessment, and the day its authorization ends."""
    from django.utils import timezone

    today = timezone.localdate()
    out = []
    for label, when in (("Next assessment", system.assessment_date), ("Authorization ends", system.atd_date)):
        if when is None:
            continue
        days = (when - today).days
        out.append({"label": label, "date": when, "days": days, "ago": -days, "past": days < 0, "tone": "critical" if days < 0 else "serious" if days < 90 else ""})
    return out


def failing(card) -> list:
    """The conditions that are not met, in the order they are listed everywhere: the one whose fixing is worth the
    most points first."""
    return sorted(card.failed_gates, key=lambda gate: -(gate.gain or 0.0))


def ledger(card, address) -> dict:
    """Where the points go: every measure with the points it carries and the points it loses, the largest loss first.
    The losses add up to 100 less the score, so the list is the whole of the answer to "why this number".
    `address(area key)` says where an area is shown on the page that asks."""
    rows = list(card.ledger or [])
    top = max((row.lost for row in rows), default=0.0)
    out = [{"row": row, "url": address(row.pillar), "pct": round(100 * row.lost / top) if top else 0} for row in rows]
    return {"rows": out, "losing": [item for item in out if item["row"].lost >= 0.05], "full": [item for item in out if item["row"].lost < 0.05],
            "lost": card.lost, "score": card.score}
