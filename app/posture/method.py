"""The page "How the score is worked out": the method, read from the parameters the engine uses.

Nothing here can be changed (posture/config.py says why). The page exists so that anybody who is shown a score can see
what it is made of and why, with the same numbers the arithmetic takes: it is drawn from `METHOD`, not written beside
it, so the two cannot drift apart.

The page is documentation that is read from top to bottom, by somebody who has to explain a grade to somebody else:

    account()   the method in short: what is graded, the five areas, the scale, what is set aside, what is left out
    worked()    one example, scored by posture.engine as the page is opened (no figure of it is written down here)
    follows()   each part of the method with the source it follows and what that source says, or that the number is
                the application's own choice because no standard gives one
    sections()  the detail: every parameter with its reason

`follows()` cites a document only by a task, a section or a table that was read when the page was written (the
editions are listed in `SOURCES`). A number changes in posture/config.py and nowhere else.
"""
from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

from . import scale
from .config import GATE_LABEL, PILLARS, RATIONALE


def _g(value) -> str:
    return f"{value:g}" if isinstance(value, (int, float)) and not isinstance(value, bool) else str(value)


def _row(label: str, value: str, why: str = "") -> dict:
    return {"label": label, "value": value, "why": why}


def _curve(curve: list, unit: str) -> dict:
    return {"unit": unit, "points": [{"at": _g(x), "score": _g(y)} for x, y in curve]}


def _mix(mix: dict, names: dict) -> str:
    total = sum(mix.values()) or 1
    return ", ".join(f"{names[key]} {100 * value / total:g}%" for key, value in mix.items())


def sections(cfg: dict) -> list[dict]:
    """The method in reading order: [{key, title, intro, rows: [{label, value, why}], curves: [...], conditions: [...]}]."""
    weights = cfg["weights"]
    total = sum(weights.values()) or 1
    sev, stig, vuln, controls, ra, poam, cur = (cfg["severity_weights"], cfg["stig"], cfg["vuln"], cfg["controls"],
                                                cfg["risk_acceptance"], cfg["poam"], cfg["currency"])
    conditions = []
    for key, gate in cfg["gates"].items():
        limit = next(name for name in ("max", "min_pct", "max_pct") if name in gate)
        conditions.append({"label": GATE_LABEL[key], "why": RATIONALE.get(f"gates.{key}", ""),
                           "passes": {"max": "at most ", "min_pct": "at least ", "max_pct": "at most "}[limit] + _g(gate[limit]) + ("%" if "pct" in limit else "")})
    return [
        {"key": "score", "title": "The score", "intro": RATIONALE["weights"],
         "rows": [_row(label, f"{100 * weights[key] / total:g} of the 100 points", RATIONALE.get(f"weights.{key}", "")) for key, label in PILLARS]
                 + [_row("An area with no evidence yet", "left out; the score is provisional", RATIONALE["missing"])]},
        {"key": "scale", "title": "The rating", "intro": RATIONALE["ratings"], "scale": scale.steps(cfg)},
        {"key": "severity", "title": "Severity weights", "intro": RATIONALE["severity_weights"],
         "rows": [_row("CAT I, critical and high", _g(sev["cat1"])), _row("CAT II, medium", _g(sev["cat2"])), _row("CAT III, low", _g(sev["cat3"]))]},
        {"key": "stig", "title": "STIG compliance",
         "rows": [_row("Made of", _mix(stig["mix"], {"cat1": "the CAT I findings (open per assessed host)",
                                                     "compliance": "severity-weighted compliance (the share of the checks that pass)"}), RATIONALE["stig.mix"]),
                  _row("A check left Not Reviewed", "counts as open", RATIONALE["stig.not_reviewed_counts_open"]),
                  _row("An open finding a capability compensates", "stays a full finding here", RATIONALE["stig.compensated_credit"])],
         "curves": [{"title": "Open CAT I findings per assessed host", "why": RATIONALE["stig.cat1_curve"], **_curve(stig["cat1_curve"], "per host")}]},
        {"key": "vuln", "title": "Vulnerability management",
         "rows": [_row("Made of", _mix(vuln["mix"], {"density": "what is open (density)", "timeliness": "what is late (timeliness)"}), RATIONALE["vuln.mix"]),
                  _row("Days before an open finding is late",
                       f"{vuln['sla_days']['cat1']} critical and high, {vuln['sla_days']['cat2']} medium, {vuln['sla_days']['cat3']} low", RATIONALE["vuln.sla_days"]),
                  _row("A finding's age", "from the first scan that reported it", ""),
                  _row("A known-exploited finding (CISA KEV)", f"counts {_g(vuln['exploit_weight']['kev'])} times; one with a public exploit "
                       f"{_g(vuln['exploit_weight']['exploitable'])} times", RATIONALE["vuln.exploit_weight"]),
                  _row("A late finding", f"counts once for every full deadline it has outlived, up to {_g(vuln['late_depth'])}", RATIONALE["vuln.late_depth"])],
         "curves": [{"title": "Weighted findings per scanned host (density)", "why": RATIONALE["vuln.density_curve"], **_curve(vuln["density_curve"], "points per host")},
                    {"title": "Weighted late findings per scanned host (timeliness)", "why": RATIONALE["vuln.late_curve"], **_curve(vuln["late_curve"], "points per host")}]},
        {"key": "controls", "title": "Control satisfaction",
         "rows": [_row("A satisfied control", "1", ""),
                  _row("A partially satisfied control", _g(controls["partial_credit"]), RATIONALE["controls.partial_credit"]),
                  _row("A control on the POA&M, or risk accepted", "set aside: counts neither for nor against", RATIONALE["controls.set_aside"]),
                  _row("A control a capability alone satisfies", _g(controls["capability_credit"]["network"]), RATIONALE["controls.capability_credit"]),
                  _row("A control nothing speaks to", "left out, and reported as coverage", RATIONALE["controls.no_evidence"]),
                  _row("A capability and an open host finding on the same requirement", "the control is partially satisfied", RATIONALE["controls.offset_cats"]),
                  _row("Where a capability takes precedence", "wherever it maps to the CCI the finding is on", RATIONALE["controls.precedence"]),
                  _row("What Q-Compliance says of a control", "counts where nothing on file speaks to it", RATIONALE["controls.monitoring"]),
                  _row("A control Q-Compliance finds not compliant", "is not satisfied here either", RATIONALE["controls.monitoring.against"])]},
        {"key": "poam", "title": "POA&M health",
         "rows": [_row("Scored", "from the first POA&M item on file; not in use until then", RATIONALE["poam.in_use"]),
                  _row("Made of", _mix(poam["mix"], {"timeliness": "schedule", "coverage": "coverage", "quality": "plan quality"}), RATIONALE["poam.mix"]),
                  _row("A completed item stays in the plan that is graded", f"{_g(poam['lookback_days'])} days", RATIONALE["poam.lookback_days"])]},
        {"key": "currency", "title": "Evidence currency",
         "rows": [_row("Made of", _mix(cur["mix"], {"scan_currency": "scan currency", "checklist_currency": "checklist currency",
                                                     "review_completeness": "review completeness"}), RATIONALE["currency.mix"]),
                  _row("A scan is current for", f"{_g(cur['scan_max_age_days'])} days", RATIONALE["currency.scan_max_age_days"]),
                  _row("A checklist is current for", f"{_g(cur['checklist_max_age_days'])} days", RATIONALE["currency.checklist_max_age_days"]),
                  _row("Up to one more period old", f"counts {_g(cur['grace_credit'])}", RATIONALE["currency.grace_credit"])]},
        {"key": "acceptance", "title": "Risk acceptance and the POA&M",
         "rows": [_row("A risk-accepted finding", "set aside: counts neither for nor against", RATIONALE["risk_acceptance.residual_weight"]),
                  _row("An acceptance may cover", "CAT I, critical and high, and known-exploited findings",
                       RATIONALE["risk_acceptance.covers_cat1"] + " " + RATIONALE["risk_acceptance.covers_kev"]),
                  _row("A POA&M item in status Risk Accepted", "accepts what it lists", RATIONALE["risk_acceptance.from_poam"]),
                  _row("A finding an ongoing POA&M item lists", "set aside: counts neither for nor against", RATIONALE["risk_acceptance.poam_closes_stig"]),
                  _row("An acceptance is flagged as expiring", f"{_g(ra['expiring_days'])} days before it does", RATIONALE["risk_acceptance.expiring_days"])]},
        {"key": "conditions", "title": "Conditions", "intro": RATIONALE["gates"], "conditions": conditions},
    ]


# --------------------------------------------------------------------------- #
# The method in short
# --------------------------------------------------------------------------- #
OWN = "The application's own choice."


def _shares(mix: dict) -> dict:
    """Each part of a mix as a percentage of the whole, in words: {"cat1": "50%", ...}."""
    total = sum(mix.values()) or 1
    return {key: f"{100 * value / total:g}%" for key, value in mix.items()}


def _limits(cfg: dict) -> str:
    """The thresholds of the conditions, each once, in the order they are first met: "at most 0, at least 95%, at most 2%"."""
    seen = []
    for gate in cfg["gates"].values():
        limit = next(name for name in ("max", "min_pct", "max_pct") if name in gate)
        text = ("at least " if limit == "min_pct" else "at most ") + _g(gate[limit]) + ("%" if "pct" in limit else "")
        if text not in seen:
            seen.append(text)
    return ", ".join(seen)


def account(cfg: dict) -> dict:
    """The top of the page: the whole method in a few lines, with the numbers the engine uses."""
    weights = cfg["weights"]
    total = sum(weights.values()) or 1
    stig, vuln, poam, cur = (_shares(cfg["stig"]["mix"]), _shares(cfg["vuln"]["mix"]), _shares(cfg["poam"]["mix"]),
                             _shares(cfg["currency"]["mix"]))
    measured = {
        "stig": f"{stig['cat1']}: the open CAT I findings per assessed host, read on a curve. "
                f"{stig['compliance']}: the share of the applicable checks that pass, weighted by severity.",
        "vuln": f"{vuln['density']}: the open scan findings per scanned host, weighted by severity, read on a curve. "
                f"{vuln['timeliness']}: the findings past their deadline per scanned host, read on a curve.",
        "controls": "The share of the controls with evidence that are satisfied. A partially satisfied control counts "
                    f"{_g(cfg['controls']['partial_credit'])}.",
        "poam": f"Items on schedule ({poam['timeliness']}), weaknesses that have a plan ({poam['coverage']}), items with a "
                f"date, an office and a milestone ({poam['quality']}).",
        "currency": f"Assets scanned in the last {_g(cfg['currency']['scan_max_age_days'])} days ({cur['scan_currency']}), "
                    f"assets with a checklist from the last {_g(cfg['currency']['checklist_max_age_days'])} days "
                    f"({cur['checklist_currency']}), checks that have been reviewed ({cur['review_completeness']}).",
    }
    return {
        "areas": [{"key": key, "label": label, "points": f"{100 * weights[key] / total:g}", "measured": measured[key]} for key, label in PILLARS],
        "scale": list(reversed(scale.steps(cfg))),
        "passing_from": _g(scale.passing_at(cfg)),
        "conditions": len(cfg["gates"]),
        # Each of the four is explained here and nowhere else on the page.
        "words": [
            {"term": "CAT I, CAT II, CAT III",
             "means": "DISA's three severity categories for a STIG check. CAT I is the most severe: a weakness whose exploitation "
                      "leads directly and immediately to a loss of confidentiality, availability or integrity. CAT II can lead "
                      "to such a loss. CAT III weakens the protection against it."},
            {"term": "POA&M",
             "means": "Plan of action and milestones: the list of the weaknesses that are not corrected yet, each with its tasks, "
                      "its milestones and its scheduled completion date."},
            {"term": "KEV",
             "means": "CISA's catalog of Known Exploited Vulnerabilities: vulnerabilities that are known to have been exploited. "
                      "The scanner marks a finding that is in it."},
            {"term": "CCI",
             "means": "Control Correlation Identifier: DISA's number for one single requirement of a control. A STIG check names "
                      "the CCIs it answers, which is how a finding is tied to a control."},
        ],
    }


# --------------------------------------------------------------------------- #
# One worked example, scored as the page is opened
# --------------------------------------------------------------------------- #
_TENTH = Decimal("0.1")


def _dec(value) -> Decimal:
    return Decimal(repr(float(value)))


def _one(value) -> str:
    """A figure as the pages show it: one decimal."""
    return f"{_dec(value).quantize(_TENTH, rounding=ROUND_HALF_UP)}"


def _plain(value: Decimal) -> str:
    """An exact figure without trailing zeros (86.25, 80), or to three decimals where it does not end."""
    if value == value.quantize(Decimal("0.001")):
        text = f"{value.quantize(Decimal('0.001')):f}"
        return text.rstrip("0").rstrip(".") if "." in text else text
    return f"{value.quantize(Decimal('0.001'), rounding=ROUND_HALF_UP):f}…"


def by_hand(parts: list[tuple[float, float]]) -> tuple[Decimal, str]:
    """The weighted average of (weight, figure) pairs the way a reader works it out: exactly, then rounded to a tenth
    with a half going upwards. -> (the exact value, the figure as shown)."""
    weights = [_dec(w) for w, _ in parts]
    exact = sum(w * _dec(v) for w, (_, v) in zip(weights, parts)) / sum(weights)
    return exact, f"{exact.quantize(_TENTH, rounding=ROUND_HALF_UP)}"


def _equals(exact: Decimal, shown: str) -> str:
    """"= 80" where the sum is the figure, "= 79.95, shown as 80.0" where it is rounded."""
    return f"= {shown}" if exact == Decimal(shown) else f"= {_plain(exact)}, shown as {shown}"


def worked(cfg: dict) -> dict:
    """The worked example: the facts of one reference system (posture/example.py), scored by the engine with `cfg`.
    Every figure is the engine's; the sums are written out from its figures so that a reader can repeat them."""
    from . import engine, example                      # the engine is not needed to describe the method

    card = engine.score(example.FACTS, cfg, gains=False)
    areas = []
    for pillar in card.counted:
        scored = [c for c in pillar.components if c.value is not None and c.weight > 0]
        share = _shares({c.label: c.weight for c in scored})
        exact, shown = by_hand([(c.weight, c.value) for c in scored])
        band = scale.band_for(pillar.score, cfg)
        areas.append({
            "key": pillar.key, "label": pillar.label, "score": _one(pillar.score), "letter": band.letter, "tone": band.tone,
            "weight": _g(pillar.weight), "worth": _one(pillar.worth), "lost": _one(pillar.lost),
            "kept": _one(_dec(pillar.worth) - _dec(pillar.lost)),
            "measures": [{"label": c.label, "value": _one(c.value), "share": share[c.label], "detail": c.detail} for c in scored],
            "sum": (" + ".join(f"{share[c.label]} × {_one(c.value)}" for c in scored) + " " + _equals(exact, shown)) if len(scored) > 1 else "",
        })
    exact, shown = by_hand([(p.weight, p.score) for p in card.counted])
    weight_sum = sum(_dec(p.weight) for p in card.counted)
    band = card.band
    here = next((step for step in scale.steps(cfg) if step["label"] == band.label), None)
    return {
        "hosts": example.FACTS["assets"]["total"],
        "areas": areas,
        "sum": "(" + " + ".join(f"{_g(p.weight)} × {_one(p.score)}" for p in card.counted) + f") ÷ {_plain(weight_sum)} " + _equals(exact, shown),
        "by_hand": shown,
        "score": _one(card.score), "letter": band.letter, "rating": band.label, "tone": band.tone, "range": here["range"] if here else "",
        "standing": card.standing, "provisional": card.provisional,
        "next": {"label": card.next_rating["label"], "at": _g(card.next_rating["at"]), "points": _one(card.next_rating["points"])} if card.next_rating else None,
        "kept": " + ".join(area["kept"] for area in areas) + f" = {_one(sum(Decimal(area['kept']) for area in areas))}",
        # every measure, the one that loses most first: both columns add up (to 100, and to 100 less the score)
        "ledger": [{"label": row.label, "area": row.area, "figure": _one(row.figure), "worth": _one(row.worth), "lost": _one(row.lost)} for row in card.ledger],
        "carried": _one(sum(_dec(row.worth) for row in card.ledger)),
        "lost": _one(card.lost),
        "conditions": {"evaluated": len(card.gates) - len(card.unknown_gates), "not_met": [
            {"label": gate.label, "value": gate.value, "threshold": gate.threshold} for gate in card.failed_gates]},
    }


# --------------------------------------------------------------------------- #
# What it follows
# --------------------------------------------------------------------------- #
# The documents the method was checked against, in the editions that were read. `follows()` names them by these keys.
SOURCES = [
    {"key": "sp800-37", "name": "NIST SP 800-37 Rev. 2", "title": "Risk Management Framework for Information Systems and Organizations", "date": "December 2018"},
    {"key": "sp800-53a", "name": "NIST SP 800-53A Rev. 5", "title": "Assessing Security and Privacy Controls in Information Systems and Organizations", "date": "January 2022"},
    {"key": "sp800-30", "name": "NIST SP 800-30 Rev. 1", "title": "Guide for Conducting Risk Assessments", "date": "September 2012"},
    {"key": "dodi8510", "name": "DoDI 8510.01", "title": "Risk Management Framework for DoD Systems", "date": "19 July 2022"},
    {"key": "dodi8531", "name": "DoDI 8531.01", "title": "DoD Vulnerability Management", "date": "15 September 2020"},
    {"key": "daapm", "name": "DAAPM", "title": "DCSA Assessment and Authorization Process Manual, Version 2.2, with its Appendix A", "date": "31 August 2020"},
    {"key": "disa", "name": "DISA", "title": "Vendor STIG Process, Version 4 Release 1 (Table 4-2, the severity category codes)", "date": "15 August 2022"},
    {"key": "fedramp", "name": "FedRAMP", "title": "Plans of Action and Milestones (legacy documentation), “Remediation Requirements”", "date": ""},
    {"key": "cisa", "name": "CISA", "title": "Binding Operational Directive 22-01 (revoked June 2026) and Binding Operational Directive 26-04, which replaced it",
     "date": "3 November 2021 and 10 June 2026"},
    {"key": "dcsa-rating", "name": "DCSA", "title": "Security Rating Score Process, for security reviews", "date": "effective 1 October 2024"},
]
# What the check did not reach, said on the page in these words.
NOT_CHECKED = ("DCSA now has cleared contractors follow its Assessment and Authorization Guide (DAAG), which it distributes "
               "through NISP eMASS. The method was checked against the DAAPM, Version 2.2. It was not checked against the DAAG.")


def follows(cfg: dict) -> list[dict]:
    """Each part of the method with what it follows: [{part, uses, source, says, own, covers}].

    `own` is True where the whole row is the application's own choice, and the source then reads exactly `OWN`; a row
    that follows a source in part says which part is the application's in the same words. `covers` names the parts of
    METHOD the row speaks for (tests/test_grading.py holds that no part of the method is left without a row)."""
    weights = cfg["weights"]
    total = sum(weights.values()) or 1
    sev, stig, vuln, controls, poam, cur = (cfg["severity_weights"], cfg["stig"], cfg["vuln"], cfg["controls"], cfg["poam"], cfg["currency"])
    stig_mix, vuln_mix, poam_mix, cur_mix = _shares(stig["mix"]), _shares(vuln["mix"]), _shares(poam["mix"]), _shares(cur["mix"])
    days = vuln["sla_days"]
    bands = list(reversed(scale.steps(cfg)))
    return [
        {"part": "The five areas and their weights", "covers": ["weights"], "own": True,
         "uses": ", ".join(f"{label} {100 * weights[key] / total:g}" for key, label in PILLARS) + " of the 100 points",
         "source": OWN,
         "says": "No standard weighs one kind of evidence against another. The areas are kinds of evidence DCSA's manual names: "
                 "STIG results from the SCAP Compliance Checker (DAAPM Task A-1), vulnerability scans (Appendix A, RA-5), the "
                 "status of each control (Task A-6), the POA&M (Task A-12) and continuous monitoring (Task M-1)."},
        {"part": "What a finding weighs", "covers": ["severity_weights"], "own": False,
         "uses": f"CAT I {_g(sev['cat1'])}, CAT II {_g(sev['cat2'])}, CAT III {_g(sev['cat3'])}",
         "source": "The categories: DISA, Vendor STIG Process, Version 4 Release 1, Table 4-2. The weights: the application's own choice.",
         "says": "The table defines the three categories. It gives them no weights. That a critical or high scan finding weighs "
                 "what a CAT I does, a medium one what a CAT II does and a low one what a CAT III does is the application's "
                 "own choice as well."},
        {"part": "STIG compliance", "covers": ["stig"], "own": True,
         "uses": f"The CAT I curve. CAT I findings {stig_mix['cat1']}, severity-weighted compliance {stig_mix['compliance']}. "
                 "A check left Not Reviewed counts as open.",
         "source": OWN,
         "says": "No standard turns a count of findings into a number. The DAAPM has the on-site assessment include the manual "
                 "and the Not Reviewed checks (Task A-10)."},
        {"part": "Vulnerability management", "covers": ["vuln.density_curve", "vuln.late_curve", "vuln.mix", "vuln.late_depth"], "own": True,
         "uses": f"The density curve and the lateness curve: density {vuln_mix['density']}, timeliness {vuln_mix['timeliness']}. "
                 f"A late finding counts up to {_g(vuln['late_depth'])} times.",
         "source": OWN,
         "says": "No standard turns a count of vulnerabilities into a number."},
        {"part": "Days before an open finding is late", "covers": ["vuln.sla_days", "vuln.age_basis"], "own": False,
         "uses": f"{_g(days['cat1'])} critical and high, {_g(days['cat2'])} medium, {_g(days['cat3'])} low, counted from the first "
                 "scan that reported the finding",
         "source": "FedRAMP, Plans of Action and Milestones (legacy documentation), “Remediation Requirements”. "
                   "To use them here: the application's own choice.",
         "says": "“FedRAMP requires Critical and High risks to be remediated within 30 days of discovery, Moderate risks within "
                 "90 days of discovery, and Low risks within 180 days of discovery.” FedRAMP is the federal program for cloud "
                 "services: these are not days DoD or DCSA set. DoDI 8531.01 (section 3.5) sets no number of days. The DAAPM "
                 "(Appendix A, SI-2 c) has security updates installed “within thirty (30) days of the release”, whatever the "
                 "severity. CISA's directives set other days for federal civilian agencies and do not apply to national "
                 "security systems."},
        {"part": "A known-exploited finding", "covers": ["vuln.exploit_weight"], "own": False,
         "uses": f"Counts {_g(vuln['exploit_weight']['kev'])} times in the density; one with a public exploit "
                 f"{_g(vuln['exploit_weight']['exploitable'])} times",
         "source": "The catalog: CISA, Binding Operational Directives 22-01 and 26-04. The two factors: the application's own choice.",
         "says": "Binding Operational Directive 22-01 (2021) gave federal civilian agencies two weeks for a vulnerability in the "
                 "catalog. BOD 26-04 (June 2026) replaced it: four questions set a deadline, and whether the vulnerability is "
                 "in the catalog is one of them. Neither directive applies to national security systems, and neither gives "
                 "a weight."},
        {"part": "Control satisfaction", "covers": ["controls"], "own": False,
         "uses": f"Satisfied 1, partially satisfied {_g(controls['partial_credit'])}, not satisfied 0. A control nothing speaks "
                 "to is left out.",
         "source": "NIST SP 800-53A Rev. 5, section 3.3; DAAPM Task A-6. The partially satisfied status and its credit: "
                   "the application's own choice.",
         "says": "A finding of an assessment is “satisfied” or “other than satisfied” (SP 800-53A). A control is compliant, "
                 "non-compliant or not applicable (DAAPM). Neither has a status in between."},
        {"part": "Risk accepted, or on the POA&M", "covers": ["risk_acceptance"], "own": False,
         "uses": "Set aside: counts neither for nor against",
         "source": "NIST SP 800-37 Rev. 2, Tasks R-3 and R-4. That it counts neither way: the application's own choice.",
         "says": "A risk is answered by accepting it or by mitigating it. Planned mitigations “are included in and tracked using "
                 "the plan of action and milestones” (Task R-3). “The explicit acceptance of risk is the responsibility of the "
                 "authorizing official and cannot be delegated” (Task R-4). The weakness is still there, so the method does "
                 "not count it as corrected. It is documented, so the method does not count it as open."},
        {"part": "POA&M health", "covers": ["poam"], "own": False,
         "uses": f"Schedule {poam_mix['timeliness']}, coverage {poam_mix['coverage']}, plan quality {poam_mix['quality']}. A "
                 f"completed item stays in the plan for {_g(poam['lookback_days'])} days.",
         "source": "What is looked at: DAAPM Tasks A-7 and A-12. The shares and the days: the application's own choice.",
         "says": "A POA&M identifies the tasks, the resources, the milestones and the scheduled completion dates (Task A-12). "
                 "It “addresses all non-compliant controls” (Task A-7)."},
        {"part": "A scan is current for", "covers": ["currency.scan_max_age_days"], "own": False,
         "uses": f"{_g(cur['scan_max_age_days'])} days",
         "source": "DAAPM Appendix A, RA-5 a; DoDI 8531.01, section 3.6.d.",
         "says": "Vulnerability scans “at least monthly” (DAAPM). “Conduct monthly non-authenticated and authenticated "
                 "vulnerability scans to obtain accurate system information for continuous monitoring of previously "
                 "affected systems” (DoDI 8531.01, for DoD Components, in the step that verifies a remediation)."},
        {"part": "A checklist is current for", "covers": ["currency.checklist_max_age_days"], "own": False,
         "uses": f"{_g(cur['checklist_max_age_days'])} days",
         "source": "DAAPM Appendix A, CA-7; DAAPM Task M-1. One period for every program: the application's own choice.",
         "says": "The DAAPM's example of continuous monitoring is “SCAP with associated benchmarks conducted quarterly”. The "
                 "frequency a system is held to is the one in its continuous monitoring strategy, which the Authorizing "
                 "Official approves (Task M-1)."},
        {"part": "Evidence currency, the rest", "covers": ["currency.mix", "currency.grace_credit"], "own": True,
         "uses": f"Scan currency {cur_mix['scan_currency']}, checklist currency {cur_mix['checklist_currency']}, review "
                 f"completeness {cur_mix['review_completeness']}. Evidence up to one more period old counts {_g(cur['grace_credit'])}.",
         "source": OWN,
         "says": "No standard gives these numbers."},
        {"part": "Evidence that is not on file yet", "covers": [], "own": True,
         "uses": "An area with no evidence is left out and the score is marked provisional. POA&M health is not in use until a "
                 "POA&M has been uploaded.",
         "source": OWN,
         "says": "No standard has a score, so none says what a score does while evidence is missing."},
        {"part": "The conditions", "covers": ["gates"], "own": True,
         "uses": f"{len(cfg['gates'])} thresholds: {_limits(cfg)}",
         "source": OWN,
         "says": "The thresholds are the application's. What they ask about is in the rows above: CAT I findings, the "
                 "remediation days, a POA&M that addresses every non-compliant control, the monthly scan, the quarterly "
                 "checklist. They are not the terms and conditions of an authorization: those are the Authorizing Official's "
                 "(NIST SP 800-37 Rev. 2, Task R-4)."},
        {"part": "The scale", "covers": ["ratings"], "own": False,
         "uses": ", ".join(f"{step['letter']} {step['label']} {step['range']}" for step in bands) + f". Passing from {_g(scale.passing_at(cfg))}.",
         "source": "The five words: DCSA, Security Rating Score Process (effective 1 October 2024). The bands, the letters and "
                   "the pass mark: the application's own choice.",
         "says": "DCSA rates the security review of a cleared contractor's facility with these five words. Its scale is another "
                 "one: a review in general conformity starts at 100 points, and Satisfactory is 100 to 130, Commendable 131 to "
                 "150, Superior 151 to 160. It rates a facility's security review, not a system."},
    ]
