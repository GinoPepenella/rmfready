"""The posture model.

    facts (counts)  ->  measures: each a figure from 0 to 100, read from a count or a share
                    ->  five areas, each the weighted mean of its measures
                    ->  the score: the weighted mean of the areas, and nothing else
                    ->  the band it falls in on the one grading scale (posture/scale.py): a letter and a word

    beside the score, never inside it:
                        conditions   the checks an assessor makes first, each met or not met (what they look at is
                                     already in the score: none of them changes it)
                        provisional  a kind of evidence that is expected has not been uploaded yet

The method is fixed. Nothing in it can be set by an installation (the Tailoring page, which could, was removed with
5.6): a program cannot change how it is graded. The parameters are in posture/config.py, each with its reason.

Four rules hold for every figure, and app/tests/test_grading.py holds the arithmetic to them:

    it adds up        the score is 100 less the points its measures lose, and the ledger lists every one of them.
                      Every figure is rounded to a tenth before it is used, halves upwards, so that the weighted
                      average of the figures on the page is the figure on the page: it can be checked by hand
    it stays inside   an area lies between its weakest and its strongest measure, the score between its weakest and
                      its strongest area: areas that all read 90 or more cannot make a score under 90
    no cliffs         one finding more or less moves the score by what that finding weighs, never by a step
    nothing fixed     closing, patching, planning or reviewing something never lowers any figure
    lowers it

What is counted per host and not as a share of the checks (the CAT I findings, the vulnerabilities, what is late)
cannot be diluted by what passes.

Arithmetic over the dictionary produced by facts.collect_facts(); no database access here.
docs/SCORING.md explains the reason behind every formula, and the page "How the score is worked out" shows the
same in the application.
"""
from __future__ import annotations

import copy
import math
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from fractions import Fraction

from . import scale
from .config import GATE_LABEL, PILLAR_LABEL, PILLARS

# The grading scale (posture/scale.py). A posture rated Satisfactory or better is passing.
SUPERIOR, COMMENDABLE, SATISFACTORY, MARGINAL, UNSATISFACTORY = scale.SUPERIOR, scale.COMMENDABLE, scale.SATISFACTORY, scale.MARGINAL, scale.UNSATISFACTORY
NO_DATA = scale.NO_DATA
RATING_ORDER = scale.ORDER  # worst first
PASSING = scale.PASSING


# A failing condition in a few words, with its figure: (said of one, said of several).
GATE_FIX = {
    "cat1_stig": ("{n} open CAT I STIG finding", "{n} open CAT I STIG findings"),
    "cat1_vuln_overdue": ("{n} critical or high vulnerability past its deadline", "{n} critical or high vulnerabilities past their deadline"),
    "cat1_untracked": ("{n} CAT I or late critical item not on the POA&M", "{n} CAT I or late critical items not on the POA&M"),
    "kev_open": ("{n} known-exploited finding open", "{n} known-exploited findings open"),
    "scan_currency": ("{n} of the assets scanned in time",) * 2,
    "checklist_coverage": ("{n} of the assets with a current checklist",) * 2,
    "not_reviewed": ("{n} of the checks Not Reviewed",) * 2,
    "poam_overdue": ("{n} overdue POA&M item", "{n} overdue POA&M items"),
    "controls_untracked": ("{n} unsatisfied control not on the POA&M", "{n} unsatisfied controls not on the POA&M"),
    "acceptance_expired": ("{n} expired risk acceptance", "{n} expired risk acceptances"),
}


def rating_for(score: float | None, cfg: dict) -> str:
    """The rating a score earns on the grading scale."""
    return scale.rating_for(score, cfg)


@dataclass
class Component:
    """One ingredient of a pillar score. weight == 0 means informational only."""

    label: str
    value: float | None
    weight: float = 0.0
    detail: str = ""


@dataclass
class Pillar:
    key: str
    label: str
    weight: float
    score: float | None = None
    grade: str = ""
    has_data: bool = False
    # Nothing to grade, and that is fine: no POA&M has been uploaded, so POA&M health is not in use for this ATO and
    # takes no part in its score. `idle_word` is how the pages say it in two words.
    idle: bool = False
    idle_word: str = "not in use"
    headline: str = ""
    components: list[Component] = field(default_factory=list)
    share: float = 0.0  # effective share of the overall score, after re-weighting
    # Of the 100 points of the score: how many this area can give, and how many it loses (the sum of its ledger rows).
    worth: float = 0.0
    lost: float = 0.0
    rating: str = ""


@dataclass
class Loss:
    """One row of the ledger: a measure, the points of the score it can give, and the points it loses."""

    pillar: str          # key of the area it belongs to
    area: str            # the area's name
    label: str
    figure: float | None  # the measure itself, 0 to 100
    worth: float         # points of the score it carries
    lost: float          # points it loses: worth x (100 - figure) / 100
    detail: str = ""
    rating: str = ""

    @property
    def kept(self) -> float:
        return round(self.worth - self.lost, 1)

    @property
    def lost_pct(self) -> float:
        """How much of what it carries is lost, for a bar."""
        return 0.0 if self.worth <= 0 else round(100.0 * self.lost / self.worth, 1)


@dataclass
class Gate:
    key: str
    label: str
    passed: bool | None  # None = not evaluated (no evidence yet)
    value: str = ""
    threshold: str = ""
    detail: str = ""
    link: str = ""
    # For a failing condition: in what it is measured ("0.07 per assessed host"), what the score would be with its
    # weakness fixed, and the points that is worth (filled in by `score`).
    measure: str = ""
    cleared_score: float | None = None
    gain: float | None = None
    # (5.7) How far the condition is satisfied, from 0 to 100: the share of what it asks about that is as it asks
    # (of the CAT I checks, those that are not open; of the assets, those scanned in time). None where it is not
    # evaluated. It is there to be read (a report shows it in place of "Not met") and enters nothing.
    satisfied: float | None = None

    @property
    def state(self) -> str:
        return {True: "pass", False: "fail", None: "unknown"}[self.passed]

    @property
    def satisfied_text(self) -> str:
        """The share as a report prints it for a condition that is not met: rounded down, so that it never reads
        100% ("" for a condition that is met or not evaluated: those are said in words)."""
        if self.satisfied is None or self.passed is not False:
            return ""
        shown = min(math.floor(self.satisfied * 10) / 10, 99.9)
        return f"{shown:.1f}%" if shown >= 99 or 0 < shown < 10 else f"{math.floor(shown):.0f}%"

    @property
    def fix(self) -> str:
        """What is left to fix, in a few words with the count ('12 open CAT I STIG findings'): what a failing
        condition is listed as where there is room for a line and a link."""
        one = self.value == "1"
        text = GATE_FIX.get(self.key)
        if text is None:
            return f"{self.label} ({self.value})"
        return text[0 if one else 1].format(n=self.value)


@dataclass
class Scorecard:
    raw_score: float | None   # the same as `score` since 5.6 (kept so that stored snapshots and callers read one name)
    score: float | None
    grade: str
    verdict: str
    pillars: list[Pillar]
    gates: list[Gate]
    facts: dict
    reasons: list[str] = field(default_factory=list)
    # The next rating up and the points to it ({"label", "at", "points"}); None at the top or without a score.
    next_rating: dict | None = None
    # Every measure with the points it carries and the points it loses, the largest loss first. The losses add up to
    # 100 less the score, to the tenth of a point.
    ledger: list[Loss] = field(default_factory=list)
    # The share of the weight in use that has evidence behind it (1.0 when every kind in use is on file).
    coverage: float = 1.0

    def pillar(self, key: str) -> Pillar:
        return next(p for p in self.pillars if p.key == key)

    @property
    def band(self) -> scale.Band:
        return scale.band_of(self.verdict)

    @property
    def passing(self) -> bool:
        """Whether the score is a passing score: Satisfactory or better."""
        return self.verdict in PASSING

    @property
    def failed_gates(self) -> list[Gate]:
        return [g for g in self.gates if g.passed is False]

    @property
    def met_gates(self) -> list[Gate]:
        return [g for g in self.gates if g.passed]

    @property
    def unknown_gates(self) -> list[Gate]:
        """The conditions that cannot be evaluated yet: the evidence they are read from is not on file."""
        return [g for g in self.gates if g.passed is None]

    @property
    def counted(self) -> list[Pillar]:
        """The areas the score is the weighted average of: each carries some of the 100 points."""
        return [p for p in self.pillars if p.share > 0]

    @property
    def missing(self) -> list[Pillar]:
        """The kinds of evidence that are in use, are expected, and are not on file."""
        return [p for p in self.pillars if not p.has_data and not p.idle]

    @property
    def provisional(self) -> bool:
        """A score that rests on part of the evidence only: it is what was uploaded that scores, not the system."""
        return self.score is not None and bool(self.missing)

    @property
    def ready(self) -> bool:
        """A passing score on all the evidence that is expected."""
        return self.score is not None and self.passing and not self.provisional

    @property
    def standing(self) -> str:
        """Where the ATO stands, in a word or two ('' without a score): not passing, provisional (evidence that is
        expected is missing), or passing."""
        if self.score is None:
            return ""
        if not self.passing:
            return "Not passing"
        if self.provisional:
            return "Provisional"
        return "Passing"

    @property
    def standing_tone(self) -> str:
        if self.score is None:
            return "muted"
        if not self.passing:
            return "critical"
        return "warning" if self.provisional else "good"

    @property
    def best_fixes(self) -> list[Gate]:
        """Failing conditions by what clearing each one alone would add to the score, the most first."""
        return sorted((g for g in self.failed_gates if (g.gain or 0) >= 0.05), key=lambda g: -(g.gain or 0))

    @property
    def losses(self) -> list[Loss]:
        """The ledger rows that lose something, the largest first."""
        return [row for row in self.ledger if row.lost >= 0.05]

    @property
    def lost(self) -> float:
        return 0.0 if self.score is None else round(100.0 - self.score, 1)

    @property
    def verdict_tone(self) -> str:
        return self.band.tone


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def interpolate(curve: list, x: float) -> float:
    """Piecewise-linear lookup on [[x, y], ...]; clamps outside the range."""
    points = sorted((float(px), float(py)) for px, py in curve)
    if x <= points[0][0]:
        return points[0][1]
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if x <= x1:
            return y0 + (y1 - y0) * (x - x0) / (x1 - x0)
    return points[-1][1]


def grade_for(score: float | None, cfg: dict) -> str:
    """The letter of the band a score falls in (A to F; a dash for no score)."""
    return scale.letter_for(score, cfg)


def tone_for(score: float | None, cfg: dict | None = None) -> str:
    """The colour of the band a figure from 0 to 100 falls in, on the grading scale."""
    return scale.tone_for(score, cfg)


def _pct(numerator: float, denominator: float) -> float | None:
    return 100.0 * numerator / denominator if denominator else None


_TENTH = Decimal("0.1")


def _tenth(value: float | None) -> float | None:
    """A figure as it is shown: to a tenth, a half rounded upwards (the way a reader rounds; the built-in `round`
    rounds a half to the even digit, and on the binary value)."""
    if value is None:
        return None
    return float(Decimal(repr(float(value))).quantize(_TENTH, rounding=ROUND_HALF_UP))


def _mean(parts: list[tuple[float, float]]) -> float | None:
    """The weighted average of figures already rounded to a tenth, to a tenth itself. Worked in decimal, so that it is
    exactly the number a reader gets from the figures on the page."""
    weights = [Decimal(repr(float(w))) for w, _ in parts]
    total = sum(weights)
    if not total:
        return None
    return float((sum(w * Decimal(repr(float(v))) for w, (_, v) in zip(weights, parts)) / total).quantize(_TENTH, rounding=ROUND_HALF_UP))


def _blend(components: list[Component]) -> float | None:
    """An area's score: the weighted average of its measures, each as it is shown. (The measures are rounded here,
    before they are used, and not afterwards for the page.)"""
    for c in components:
        c.value = _tenth(c.value)
    return _mean([(c.weight, c.value) for c in components if c.value is not None and c.weight > 0])


def _n(value: int) -> str:
    return f"{value:,}"


def weighted_points(cfg: dict, cat1: int, cat2: int, cat3: int) -> float:
    w = cfg["severity_weights"]
    return w["cat1"] * cat1 + w["cat2"] * cat2 + w["cat3"] * cat3


# --------------------------------------------------------------------------- #
# Pillars
# --------------------------------------------------------------------------- #
def stig_totals(facts: dict, cfg: dict) -> dict:
    """Weighted and raw compliance figures shared by the pillar and the pages.

    Findings under a risk acceptance are not in the open counts. They re-enter the weighted figure
    only by the residual weight the tailoring gives them (none by default). A finding a system-wide
    capability compensates stays open, and counts as partly passing only by the credit the tailoring
    gives it (none by default).
    """
    s = facts["stig"]
    w = cfg["severity_weights"]
    nr_is_open = cfg["stig"]["not_reviewed_counts_open"]
    residual = float(cfg["risk_acceptance"]["residual_weight"])
    credit = float(cfg["stig"]["compensated_credit"])
    num = den = 0.0
    passed = applicable = unresolved = not_reviewed = accepted = compensated = 0
    for cat in (1, 2, 3):
        c = s[f"cat{cat}"]
        failing = c["open"] + (c["nr"] if nr_is_open else 0)
        cat_applicable = c["nf"] + failing
        cat_accepted = c.get("accepted", 0)
        cat_compensated = min(c.get("compensated", 0), failing)
        num += w[f"cat{cat}"] * (c["nf"] + credit * cat_compensated)
        den += w[f"cat{cat}"] * (cat_applicable + residual * cat_accepted)
        passed += c["nf"]
        applicable += cat_applicable
        unresolved += failing
        not_reviewed += c["nr"]
        accepted += cat_accepted
        compensated += cat_compensated
    reviewed_base = sum(s[f"cat{c}"]["nf"] + s[f"cat{c}"]["open"] + s[f"cat{c}"]["nr"] for c in (1, 2, 3))
    return {
        "weighted_pct": _pct(num, den),
        "raw_pct": _pct(passed, applicable),
        "applicable": applicable,
        "passed": passed,
        "unresolved": unresolved,
        "not_reviewed": not_reviewed,
        "not_reviewed_pct": _pct(not_reviewed, reviewed_base),
        "reviewed_base": reviewed_base,
        "accepted": accepted,
        "compensated": compensated,
    }


def stig_hosts(facts: dict) -> int:
    """The hosts the STIG figures are measured over: those with a checklist that counts."""
    found = facts["stig"].get("assets")
    return int(found if found is not None else facts["assets"].get("with_checklist", 0) or 0)


def cat1_standing(facts: dict, cfg: dict) -> dict:
    """Where the CAT I findings stand: the open ones counted per assessed host, mapped to a score by the CAT I curve.

    Open findings only: a check nobody has reviewed is counted by compliance and by review completeness, not here.
    A finding under a risk acceptance adds its residual weight, and one a capability takes precedence over is
    forgiven by the credit the tailoring gives it (none by default). `score` is None when no CAT I check applies.
    """
    c = facts["stig"]["cat1"]
    hosts = stig_hosts(facts)
    residual = float(cfg["risk_acceptance"]["residual_weight"])
    credit = float(cfg["stig"]["compensated_credit"])
    held = min(c.get("compensated_open", min(c.get("compensated", 0), c["open"])), c["open"])
    counted = c["open"] - credit * held + residual * c.get("accepted_open", 0)
    applicable = c["nf"] + c["open"] + c["nr"] + c.get("accepted", 0)
    density = counted / hosts if hosts else None
    return {
        "open": c["open"], "counted": counted, "hosts": hosts, "density": density, "applicable": applicable,
        "score": interpolate(cfg["stig"]["cat1_curve"], density) if (density is not None and applicable) else None,
    }


def pillar_stig(facts: dict, cfg: dict) -> Pillar:
    p = Pillar("stig", PILLAR_LABEL["stig"], cfg["weights"]["stig"])
    s = facts["stig"]
    t = stig_totals(facts, cfg)
    if s["checklists"] and t["weighted_pct"] is None and t["accepted"]:
        # every applicable check is under a risk acceptance that the tailoring leaves out of the score
        p.has_data = True
        p.score = 100.0
        p.components = [Component("Severity-weighted compliance", 100.0, 1.0,
                                  f"All {_n(t['accepted'])} unresolved checks are risk accepted or on the POA&M; nothing else is applicable.")]
        p.headline = f"{_n(t['accepted'])} accepted or on POA&M across {_n(s['checklists'])} checklists"
        return p
    if not s["checklists"] or t["weighted_pct"] is None:
        p.headline = "No STIG checklists imported yet"
        return p
    p.has_data = True
    w = cfg["severity_weights"]
    mix = cfg["stig"]["mix"]
    standing = cat1_standing(facts, cfg)
    if standing["score"] is None:
        cat1_detail = "No CAT I check applies to the checklists on file, so this figure is left out."
    else:
        cat1_detail = (
            f"{_n(standing['open'])} open CAT I finding{'s' if standing['open'] != 1 else ''} on {_n(standing['hosts'])} assessed "
            f"host{'s' if standing['hosts'] != 1 else ''}: {standing['density']:.2f} per host, mapped to a score by the CAT I curve. "
            "Counted per host, so passing checks cannot dilute it."
            + (f" {_n(s['cat1']['nr'])} CAT I check{'s are' if s['cat1']['nr'] != 1 else ' is'} not reviewed yet and "
               f"{'are' if s['cat1']['nr'] != 1 else 'is'} counted by compliance below, not here." if s["cat1"]["nr"] else ""))
    p.components = [
        Component("CAT I findings", standing["score"], mix["cat1"], cat1_detail),
        Component(
            "Severity-weighted compliance", t["weighted_pct"], mix["compliance"],
            f"Passing checks ÷ applicable checks, weighting CAT I ×{w['cat1']:g}, CAT II ×{w['cat2']:g}, CAT III ×{w['cat3']:g}. "
            f"{_n(t['unresolved'])} of {_n(t['applicable'])} applicable checks are unresolved"
            + (" (Not Reviewed counts as open)." if cfg["stig"]["not_reviewed_counts_open"] else ".")
            + _accepted_note(t["accepted"], cfg, s.get("documented", 0))
            + (f" {_n(t['compensated'])} open finding{'s are' if t['compensated'] != 1 else ' is'} compensated by a system-wide capability"
               + (f" and count{'s' if t['compensated'] == 1 else ''} as {cfg['stig']['compensated_credit']:.0%} fixed."
                  if cfg["stig"]["compensated_credit"] else "; they count in full.") if t["compensated"] else ""),
        ),
        Component("Unweighted compliance", t["raw_pct"], 0.0, "Shown for reference; not used in the score."),
    ]
    p.score = _blend(p.components)
    p.headline = (
        f"{_n(s['cat1']['open'])} CAT I · {_n(s['cat2']['open'])} CAT II · {_n(s['cat3']['open'])} CAT III open "
        f"across {_n(s['checklists'])} checklists" + (f" · {_n(t['accepted'])} accepted or on POA&M" if t["accepted"] else "")
    )
    return p


def _accepted_note(count: int, cfg: dict, documented: int = 0) -> str:
    """One sentence saying what the risk-accepted findings do to a figure ('' when there are none). `documented`: how many
    of them an ongoing POA&M item lists instead (5.4): those are on the POA&M, not risk accepted, and are said so."""
    if not count:
        return ""
    documented = min(max(0, documented), count)
    what = "risk accepted" if not documented else ("on the POA&M" if documented == count else f"risk accepted or on the POA&M ({_n(documented)} on the POA&M)")
    residual = float(cfg["risk_acceptance"]["residual_weight"])
    if residual:
        return f" {_n(count)} more {'are' if count != 1 else 'is'} {what} and count{'s' if count == 1 else ''} at {residual:.0%} of an open finding."
    return f" {_n(count)} more {'are' if count != 1 else 'is'} {what} and left out."


def exploit_counts(facts: dict, cat: int) -> tuple[int, int]:
    """(known exploited, with a public exploit but not known exploited) among the open findings of a category.

    Facts stored before the two were counted per category give one total for the known exploited, which were all
    critical or high in practice.
    """
    v = facts["vuln"]
    c = v[f"cat{cat}"]
    kev = c.get("kev")
    if kev is None:
        kev = v.get("kev", 0) if cat == 1 else 0
    kev = max(0, min(int(kev), c["open"]))
    exploitable = max(0, min(int(c.get("exploitable", 0)), c["open"] - kev))
    return kev, exploitable


def vuln_density(facts: dict, cfg: dict) -> tuple[float, float | None]:
    """(weighted points, weighted points per scanned host).

    A finding weighs what its severity weighs, times the exploit weight when the scanner marks it as known exploited
    or as having a public exploit. Risk-accepted findings add only their residual weight.
    """
    v = facts["vuln"]
    w = cfg["severity_weights"]
    extra = cfg["vuln"].get("exploit_weight") or {}
    kev_weight, exploit_weight = float(extra.get("kev", 1)), float(extra.get("exploitable", 1))
    points = 0.0
    for cat in (1, 2, 3):
        kev, exploitable = exploit_counts(facts, cat)
        plain = v[f"cat{cat}"]["open"] - kev - exploitable
        points += w[f"cat{cat}"] * (plain + kev_weight * kev + exploit_weight * exploitable)
    residual = float(cfg["risk_acceptance"]["residual_weight"])
    if residual:
        points += residual * weighted_points(cfg, v["cat1"].get("accepted", 0), v["cat2"].get("accepted", 0), v["cat3"].get("accepted", 0))
    hosts = facts["assets"]["scanned"]
    return points, (points / hosts if hosts else None)


def late_points(facts: dict, cfg: dict) -> float:
    """Severity-weighted open findings that have outlived their remediation deadline, each counted once for every full
    deadline it has outlived (up to the depth in the tailoring)."""
    v = facts["vuln"]
    return weighted_points(cfg, *(v[f"cat{cat}"].get("overdue_depth", v[f"cat{cat}"]["overdue"]) for cat in (1, 2, 3)))


def pillar_vuln(facts: dict, cfg: dict) -> Pillar:
    p = Pillar("vuln", PILLAR_LABEL["vuln"], cfg["weights"]["vuln"])
    v = facts["vuln"]
    hosts = facts["assets"]["scanned"]
    if not hosts:
        if (v.get("whitelisted") or {}).get("hosts"):
            p.headline = "Every scanned host is whitelisted"
            p.idle = True
            return p
        p.headline = "No vulnerability scans imported yet"
        return p
    p.has_data = True
    points, density = vuln_density(facts, cfg)
    density_score = interpolate(cfg["vuln"]["density_curve"], density)
    # Lateness is measured per scanned host, like density, and not as a share of what is still open: that share falls
    # when findings that were inside their deadline are patched, and fixing something must never lower a score.
    late_density = late_points(facts, cfg) / hosts
    timeliness = interpolate(cfg["vuln"]["late_curve"], late_density)
    mix = cfg["vuln"]["mix"]
    sla = cfg["vuln"]["sla_days"]
    overdue_total = v["cat1"]["overdue"] + v["cat2"]["overdue"] + v["cat3"]["overdue"]
    accepted = (v.get("accepted") or {}).get("total", 0)
    listed = v.get("whitelisted") or {}
    whitelist_note = (f" {_n(listed.get('total', 0))} finding{'s' if listed.get('total', 0) != 1 else ''} on {_n(listed.get('hosts', 0))} "
                      f"whitelisted host{'s' if listed.get('hosts', 0) != 1 else ''} are left out, and so are those hosts."
                      if listed.get("hosts") else "")
    extra = cfg["vuln"].get("exploit_weight") or {}
    kev = sum(exploit_counts(facts, cat)[0] for cat in (1, 2, 3))
    exploitable = sum(exploit_counts(facts, cat)[1] for cat in (1, 2, 3))
    exploit_note = ""
    if kev and float(extra.get("kev", 1)) != 1:
        exploit_note += f" {_n(kev)} known-exploited finding{'s count' if kev != 1 else ' counts'} ×{float(extra['kev']):g}."
    if exploitable and float(extra.get("exploitable", 1)) != 1:
        exploit_note += (f" {_n(exploitable)} more with a public exploit count{'s' if exploitable == 1 else ''} "
                         f"×{float(extra['exploitable']):g}.")
    depth = int(cfg["vuln"].get("late_depth", 1) or 1)
    deeper = sum(v[f"cat{cat}"].get("overdue_depth", v[f"cat{cat}"]["overdue"]) - v[f"cat{cat}"]["overdue"] for cat in (1, 2, 3))
    p.components = [
        Component(
            "Vulnerability density", density_score, mix["density"],
            f"{density:.1f} severity-weighted findings per scanned host ({_n(v['cat1']['open'])} critical or high, "
            f"{_n(v['cat2']['open'])} medium, {_n(v['cat3']['open'])} low on {_n(hosts)} hosts), mapped to a score by the density curve."
            + exploit_note + _accepted_note(accepted, cfg, (v.get("documented") or {}).get("total", 0)) + whitelist_note,
        ),
        Component(
            "Remediation timeliness", timeliness, mix["timeliness"],
            f"{late_density:.1f} severity-weighted findings past their deadline per scanned host ({_n(overdue_total)} late: "
            f"critical and high after {sla['cat1']} d, medium {sla['cat2']} d, low {sla['cat3']} d), mapped to a score by the "
            "lateness curve."
            + (f" A finding counts again for every further deadline it has outlived, up to {depth}: that adds {_n(deeper)}."
               if deeper > 0 else "")
            + (" Risk-accepted findings have no deadline." if accepted else ""),
        ),
    ]
    p.score = _blend(p.components)
    p.headline = (f"{_n(v['critical'])} critical · {_n(v['high'])} high · {_n(v['medium'])} medium · {_n(v['low'])} low"
                  + (f" · {_n(accepted)} accepted or on POA&M" if accepted else "")
                  + (f" · {_n(listed.get('total', 0))} whitelisted" if listed.get("total") else ""))
    return p


def control_credit(facts: dict, cfg: dict) -> dict:
    """What the controls of an ATO add up to: the parts of the control satisfaction score.

    satisfied by STIG results (alone or with a capability)   1 each
    satisfied by a capability alone                          the credit of the capability's layer
    partially satisfied (open on the hosts, a capability     the credit for a partially satisfied control
      answers the same requirement)
    not satisfied                                            0
    on the POA&M, or risk accepted                           set aside: left out of the share altogether

    (5.6) What is on the POA&M is not satisfied and is not held against the program either: it counts neither for nor
    against. The same holds for what is risk accepted. Such a control is in neither the numerator nor the denominator.
    """
    c = facts["controls"]
    settings = cfg["controls"]
    accepted = c.get("accepted", 0)
    partial = c.get("partial", 0)
    evidenced = c["satisfied"] + partial + accepted + c["poam"] + c["open"]
    set_aside = accepted + c["poam"]
    base = (evidenced - set_aside) + (c["none"] if settings["no_evidence"] == "zero" else 0)
    by_layer = c.get("capability_only") or {}
    capability_only = sum(by_layer.values())
    capability_value = sum(n * float(settings["capability_credit"].get(layer, 1)) for layer, n in by_layer.items())
    partial_value = float(settings.get("partial_credit", 1)) * partial
    earned = (c["satisfied"] - capability_only) + capability_value + partial_value
    # a control that is satisfied because the monitoring platform has it so has no layer to count: the share is of the others
    technical = c["satisfied"] - (c.get("sources") or {}).get("monitoring", 0)
    layered_share = c.get("layered_satisfied", 0) / technical if technical > 0 else 0.0
    bonus = float(settings["depth_bonus"]) * layered_share
    plain = 100.0 * earned / base if base else None
    return {
        "evidenced": evidenced, "base": base, "earned": earned, "plain": plain, "bonus": bonus, "set_aside": set_aside,
        # both as they are printed, so that the line and its bonus add up to the area on the page
        "score": None if plain is None else min(100.0, _tenth(plain) + _tenth(bonus)),
        "capability_only": capability_only, "capability_value": capability_value, "accepted": accepted,
        "partial": partial, "partial_value": partial_value,
        "layered_share": layered_share, "discounted": capability_only - capability_value, "technical": technical,
    }


def pillar_controls(facts: dict, cfg: dict) -> Pillar:
    p = Pillar("controls", PILLAR_LABEL["controls"], cfg["weights"]["controls"])
    c = facts["controls"]
    parts = control_credit(facts, cfg)
    evidenced, base = parts["evidenced"], parts["base"]
    if not evidenced:
        p.headline = "Nothing speaks to the control set yet"
        return p
    if parts["plain"] is None:
        # every control with evidence is on the POA&M or risk accepted: nothing is left to take a share of
        p.idle, p.idle_word = True, "not counted"
        p.headline = "Every control with evidence is on the POA&M or risk accepted"
        return p
    p.has_data = True
    p.score = parts["score"]
    sources = c.get("sources", {})
    accepted = parts["accepted"]
    detail = (
        f"{_n(c['satisfied'])} of {_n(base)} controls are satisfied ({_n(sources.get('stig', 0))} by STIG results, "
        f"{_n(sources.get('capability', 0))} by a capability, {_n(sources.get('both', 0))} by both"
        + (f", {_n(sources['monitoring'])} as {c.get('monitoring_product') or 'the monitoring platform'} has them" if sources.get("monitoring") else "") + "). "
        f"{_n(c['open'])} are not satisfied. {_n(c['poam'])} more are on the POA&M: set aside, counted neither for nor against."
    )
    if parts["partial"]:
        detail += (f" {_n(parts['partial'])} {'are' if parts['partial'] != 1 else 'is'} partially satisfied: open on the hosts, "
                   f"answered by a capability (credit {float(cfg['controls'].get('partial_credit', 1)):g} each).")
    if accepted:
        listed = min(accepted, c.get("documented_controls", 0))       # (5.4) every finding of theirs is listed by the POA&M
        detail += (f" {_n(accepted)} more {'are' if accepted != 1 else 'is'} "
                   + ("risk accepted" if not listed else f"risk accepted or have every finding on the POA&M ({_n(listed)} on the POA&M)")
                   + ": set aside as well.")
    if parts["discounted"] > 0.004:
        detail += (f" The {_n(parts['capability_only'])} satisfied by a capability alone count as {parts['capability_value']:.1f} "
                   "under the capability credit.")
    detail += (f" {_n(c['none'])} have no evidence and count as not satisfied." if cfg["controls"]["no_evidence"] == "zero"
               else f" {_n(c['none'])} have no evidence and are left out.")
    p.components = [Component("Controls satisfied", parts["plain"], 1.0, detail)]
    if cfg["controls"]["depth_bonus"]:
        p.components.append(Component(
            "Defense in depth", 100.0 * parts["layered_share"], 0.0,
            f"{_n(c.get('layered_satisfied', 0))} of {_n(parts['technical'])} satisfied controls"
            + (" the evidence on file speaks to" if parts["technical"] != c["satisfied"] else "") + " are protected at two or more layers: "
            f"+{_tenth(parts['bonus']):.1f} of the {cfg['controls']['depth_bonus']:g} bonus points, added to the line above.",
        ))
    p.components.append(Component(
        "Evidence coverage", c.get("coverage_pct"), 0.0,
        f"{_n(evidenced)} of {_n(c['applicable'])} controls in the control set have evidence of any kind. Shown for reference; not used in the score.",
    ))
    p.headline = (f"{_n(c['satisfied'])} satisfied"
                  + (f" · {_n(parts['partial'])} partially" if parts["partial"] else "")
                  + f" · {_n(c['open'])} not satisfied · {_n(c['poam'] + accepted)} on POA&M or accepted (not counted) · {_n(c['none'])} no evidence")
    return p


def poam_parts(facts: dict) -> dict:
    """The three figures of POA&M health, each measured over the plan on file: the ongoing items together with the ones
    completed within the look-back. Nothing here is a share of what is still open, so completing an item, or fixing a
    weakness that had a plan, cannot lower any of them.

    schedule   1 - overdue ÷ (ongoing + completed), weighted by severity
    coverage   plans on file ÷ (plans on file + weaknesses that need a plan and have none)
    quality    (ongoing items with a full plan + completed) ÷ (ongoing + completed)
    """
    f = facts["poam"]
    done, done_w = f.get("done", 0), float(f.get("done_w", 0.0))
    untracked = f["untracked"] if "untracked" in f else max(0, f["needed"] - f["tracked"])
    planned = f["planned"] if "planned" in f else f["open"] + f.get("accepted", 0) + done
    base_w = f["open_w"] + done_w
    base_n = f["open"] + done
    # The three are defined the same way whatever is on file: with no item on the plan none is late and none is
    # short of a plan, and coverage alone says that weaknesses are waiting for one. (5.6 briefly left the first and
    # the last out of an empty plan that was owed. That made one area read nought at the first weakness without a
    # plan, and let the area fall when its only ongoing item was risk accepted: both against the rules the score keeps.)
    return {
        "timeliness": 100.0 * (1 - f["overdue_w"] / base_w) if base_w else 100.0,
        "coverage": 100.0 * planned / (planned + untracked) if (planned + untracked) else 100.0,
        "quality": 100.0 * (f["quality_ok"] + done) / base_n if base_n else 100.0,
        "done": done, "planned": planned, "untracked": untracked, "lookback_days": f.get("lookback_days", 0),
    }


def pillar_poam(facts: dict, cfg: dict) -> Pillar:
    p = Pillar("poam", PILLAR_LABEL["poam"], cfg["weights"]["poam"])
    f = facts["poam"]
    if not f["total"]:
        # No POA&M has been uploaded: the POA&M is not in use for this ATO, and nothing of it is scored until one is.
        # (Not "missing evidence" either: the score is not provisional for it.)
        p.idle = True
        p.headline = "No POA&M has been uploaded"
        return p
    p.has_data = True
    parts = poam_parts(facts)
    done, lookback = parts["done"], parts["lookback_days"]
    recent = f" or completed in the last {_n(lookback)} days" if lookback else ""
    mix = cfg["poam"]["mix"]
    graded = f["open"] + done
    p.components = [
        Component("Schedule adherence", parts["timeliness"], mix["timeliness"],
                  f"No item is on the plan (ongoing{recent}), so none is late." if not graded else
                  f"{_n(f['overdue'])} of the {_n(f['open'] + done)} items on the plan (ongoing{recent}) are past their scheduled "
                  "completion date (weighted by severity)."),
        Component("Coverage", parts["coverage"], mix["coverage"],
                  f"{_n(parts['planned'])} plans on file (ongoing, risk accepted{recent}) against {_n(parts['untracked'])} "
                  f"weakness{'es' if parts['untracked'] != 1 else ''} that need a plan and have none (open CAT I STIG rules, critical "
                  "and high plugins past their deadline, controls that are not satisfied)."),
        Component("Plan quality", parts["quality"], mix["quality"],
                  f"No item is on the plan (ongoing{recent}), so none is short of a date, an office or a milestone." if not graded else
                  f"{_n(f['quality_ok'])} of {_n(f['open'])} ongoing items have a completion date, a responsible office and at least one "
                  "milestone" + (f"; the {_n(done)} completed count as delivered." if done else ".")),
    ]
    p.score = _blend(p.components)
    p.headline = f"{_n(f['open'])} ongoing · {_n(f['overdue'])} overdue · {_n(f['due_30'])} due within 30 days"
    return p


def currency_parts(facts: dict, cfg: dict) -> dict:
    """Scan and checklist currency as shares of the assets, where an asset whose evidence is no more than one further
    period old counts for the grace credit of the tailoring."""
    a = facts["assets"]
    grace = float(cfg["currency"].get("grace_credit", 0) or 0)
    scan_base = a.get("scan_base", a["total"])  # whitelisted hosts are not expected to be scanned
    scan_late, checklist_late = a.get("scan_late", 0), a.get("checklist_late", 0)
    return {
        "scan_base": scan_base, "scan_late": scan_late, "checklist_late": checklist_late, "grace": grace,
        "scan": _pct(a["scan_current"] + grace * scan_late, scan_base),
        "checklist": _pct(a["checklist_current"] + grace * checklist_late, a["total"]),
    }


def pillar_currency(facts: dict, cfg: dict) -> Pillar:
    p = Pillar("currency", PILLAR_LABEL["currency"], cfg["weights"]["currency"])
    a = facts["assets"]
    if not a["total"]:
        p.headline = "No assets yet"
        return p
    p.has_data = True
    h = cfg["currency"]
    t = stig_totals(facts, cfg)
    review = 100.0 - t["not_reviewed_pct"] if t["not_reviewed_pct"] is not None else None
    mix = h["mix"]
    parts = currency_parts(facts, cfg)
    scan_base = parts["scan_base"]
    left_out = (f" {_n(a['whitelisted'])} whitelisted host{'s are' if a['whitelisted'] != 1 else ' is'} left out."
                if a.get("whitelisted") else "")

    def late_note(count: int, days: int) -> str:
        if not count or not parts["grace"]:
            return ""
        return (f" {_n(count)} more {'were' if count != 1 else 'was'} last covered between {days} and {2 * days} days ago and "
                f"count{'s' if count == 1 else ''} for {parts['grace']:g} each.")

    p.components = [
        Component("Scan currency", parts["scan"], mix["scan_currency"],
                  f"{_n(a['scan_current'])} of {_n(scan_base)} assets were scanned in the last {h['scan_max_age_days']} days."
                  + late_note(parts["scan_late"], h["scan_max_age_days"]) + left_out),
        Component("Checklist currency", parts["checklist"], mix["checklist_currency"],
                  f"{_n(a['checklist_current'])} of {_n(a['total'])} assets have a STIG checklist from the last {h['checklist_max_age_days']} days."
                  + late_note(parts["checklist_late"], h["checklist_max_age_days"])),
        Component("Review completeness", review, mix["review_completeness"],
                  f"{_n(t['not_reviewed'])} of {_n(t['reviewed_base'])} applicable STIG checks are still Not Reviewed."
                  if t["reviewed_base"] else "No STIG checklists to review yet."),
    ]
    p.score = _blend(p.components)
    p.headline = f"{_n(a['scan_current'])}/{_n(scan_base)} assets scanned recently · {_n(a['checklist_current'])}/{_n(a['total'])} with current checklists"
    return p


PILLAR_FUNCS = {"stig": pillar_stig, "vuln": pillar_vuln, "controls": pillar_controls, "poam": pillar_poam, "currency": pillar_currency}


# --------------------------------------------------------------------------- #
# Conditions: the checks an assessor makes first
# --------------------------------------------------------------------------- #
# A condition is a threshold on something the score already measures, and it does nothing to the score. It is there
# to be read: the checks an assessor makes first, each met or not met.
def _count_gate(key, gate, value: int | None, detail: str, link: str, *, measure: str = "") -> Gate:
    """A condition on a count. `measure` says the count in what it is fair to compare by (per host, or as a share)."""
    limit = gate.get("max", 0)
    passed = None if value is None else value <= limit
    return Gate(key=key, label=GATE_LABEL[key], passed=passed, value="–" if value is None else _n(value),
                threshold=f"≤ {limit:g}", detail=detail, link=link, measure=measure if passed is False else "")


def _min_pct_gate(key, gate, pct: float | None, detail: str, link: str) -> Gate:
    limit = gate.get("min_pct", 100)
    passed = None if pct is None else round(pct, 1) >= limit
    return Gate(key=key, label=GATE_LABEL[key], passed=passed, value="–" if pct is None else f"{pct:.1f}%",
                threshold=f"≥ {limit:g}%", detail=detail, link=link, measure=f"{pct:.1f}% against {limit:g}%" if passed is False else "")


def _max_pct_gate(key, gate, pct: float | None, detail: str, link: str) -> Gate:
    limit = gate.get("max_pct", 0)
    passed = None if pct is None else round(pct, 1) <= limit
    return Gate(key=key, label=GATE_LABEL[key], passed=passed, value="–" if pct is None else f"{pct:.1f}%",
                threshold=f"≤ {limit:g}%", detail=detail, link=link, measure=f"{pct:.1f}% against {limit:g}%" if passed is False else "")


def _per(count: float, base: float) -> float:
    return count / base if base else float(count)


def evaluate_gates(facts: dict, cfg: dict) -> list[Gate]:
    a, s, v, c, pm = facts["assets"], facts["stig"], facts["vuln"], facts["controls"], facts["poam"]
    t = stig_totals(facts, cfg)
    sla = cfg["vuln"]["sla_days"]
    h = cfg["currency"]
    has_stig = bool(s["checklists"])
    has_scans = bool(a["scanned"])
    has_poam = bool(pm["total"])           # no POA&M uploaded: not in use, so nothing about it is evaluated
    evidenced = c["satisfied"] + c.get("partial", 0) + c.get("accepted", 0) + c["poam"] + c["open"]
    ra = facts.get("acceptance") or {}
    cat1_accepted = s["cat1"].get("accepted", 0)
    cat1_documented = min(cat1_accepted, s["cat1"].get("documented", 0))        # (5.4) on the POA&M, not risk accepted
    cat1_live = s["cat1"]["open"] - s["cat1_accepted"]
    assessed, scanned = stig_hosts(facts), a["scanned"]
    cat1_per_host, late_per_host, kev_per_host = _per(cat1_live, assessed), _per(v["cat1"]["overdue"], scanned), _per(v["kev"], scanned)
    untracked = (s["cat1_rules"] - s["cat1_rules_tracked"]) + (v["cat1_plugins"] - v["cat1_plugins_tracked"])
    # Of the items on the plan, ongoing and completed within the look-back: an item that is completed stays in the base,
    # so that finishing work on time never makes the overdue share of what is left look worse.
    on_plan = pm["open"] + pm.get("done", 0)
    overdue_pct = 100.0 * _per(pm["overdue"], on_plan) if on_plan else 100.0
    untracked_pct = 100.0 * _per(c["open"], evidenced) if evidenced else 100.0
    expired_pct = 100.0 * _per(ra.get("expired", 0), ra.get("total", 0)) if ra.get("total") else 100.0
    builders = {
        "cat1_stig": lambda g: _count_gate(
            "cat1_stig", g, cat1_live if has_stig else None,
            f"{_n(s['cat1']['open'])} open on {_n(s['cat1_assets'])} asset(s); {_n(s['cat1_accepted'])} covered by a risk-accepted POA&M item."
            + (f" {_n(cat1_accepted - cat1_documented)} more are risk accepted and not counted." if cat1_accepted - cat1_documented else "")
            + (f" {_n(cat1_documented)} more are on the POA&M and not counted." if cat1_documented else ""),
            "cat1", measure=f"{cat1_per_host:.2f} per assessed host"),
        "cat1_vuln_overdue": lambda g: _count_gate(
            "cat1_vuln_overdue", g, v["cat1"]["overdue"] if has_scans else None,
            f"{_n(v['cat1']['overdue'])} of {_n(v['cat1']['open'])} critical and high findings are older than {sla['cat1']} days.",
            "cat1", measure=f"{late_per_host:.2f} per scanned host"),
        "cat1_untracked": lambda g: _count_gate(
            "cat1_untracked", g, untracked if (has_stig or has_scans) and has_poam else None,
            f"{_n(s['cat1_rules'] - s['cat1_rules_tracked'])} open CAT I STIG rule(s) and "
            f"{_n(v['cat1_plugins'] - v['cat1_plugins_tracked'])} critical or high plugin(s) past the {sla['cat1']}-day deadline "
            "have no active POA&M item.",
            "cat1", measure=f"{_n(untracked)} with no POA&M item"),
        "kev_open": lambda g: _count_gate(
            "kev_open", g, v["kev"] if has_scans else None,
            f"{_n(v['kev'])} open finding(s) are for vulnerabilities on CISA's Known Exploited Vulnerabilities catalog.", "vulns",
            measure=f"{kev_per_host:.2f} per scanned host"),
        "scan_currency": lambda g: _min_pct_gate(
            "scan_currency", g, _pct(a["scan_current"], a.get("scan_base", a["total"])),
            f"{_n(a['scan_current'])} of {_n(a.get('scan_base', a['total']))} assets scanned in the last {h['scan_max_age_days']} days."
            + (f" {_n(a['whitelisted'])} whitelisted host(s) are left out." if a.get("whitelisted") else ""), "assets"),
        "checklist_coverage": lambda g: _min_pct_gate(
            "checklist_coverage", g, _pct(a["checklist_current"], a["total"]),
            f"{_n(a['checklist_current'])} of {_n(a['total'])} assets have a checklist from the last {h['checklist_max_age_days']} days.", "assets"),
        "not_reviewed": lambda g: _max_pct_gate(
            "not_reviewed", g, t["not_reviewed_pct"] if has_stig else None,
            f"{_n(t['not_reviewed'])} of {_n(t['reviewed_base'])} applicable checks have not been reviewed.", "stig_findings"),
        "poam_overdue": lambda g: _count_gate(
            "poam_overdue", g, pm["overdue"] if pm["total"] else None,
            f"{_n(pm['overdue'])} of {_n(pm['open'])} ongoing POA&M items are past due.", "poam",
            measure=f"{overdue_pct:.0f}% of the items on the plan"),
        "controls_untracked": lambda g: _count_gate(
            "controls_untracked", g, c["open"] if evidenced and has_poam else None,
            f"{_n(c['open'])} control(s) have open findings and no active POA&M item; {_n(c['poam'])} are tracked.", "controls",
            measure=f"{untracked_pct:.1f}% of the controls with evidence"),
        # checked only where there is an acceptance to expire
        "acceptance_expired": lambda g: None if not ra.get("total") else _count_gate(
            "acceptance_expired", g, ra.get("expired", 0),
            f"{_n(ra.get('expired', 0))} of {_n(ra.get('total', 0))} risk acceptance(s) are past their expiry date and no longer cover anything"
            + (f"; {_n(ra.get('expiring', 0))} more expire within {cfg['risk_acceptance']['expiring_days']} days." if ra.get("expiring") else "."),
            "risk", measure=f"{expired_pct:.0f}% of the acceptances"),
    }
    # (5.7) how far each is satisfied: of what the condition asks about, the share that is as it asks
    open_scan = sum(v[f"cat{n}"]["open"] for n in (1, 2, 3))
    cat1_checks = s["cat1"].get("nf", 0) + max(cat1_live, 0)
    needed = s["cat1_rules"] + v["cat1_plugins"]
    share = {
        "cat1_stig": _pct(s["cat1"].get("nf", 0), cat1_checks) if cat1_checks else 100.0,
        "cat1_vuln_overdue": _pct(v["cat1"]["open"] - v["cat1"]["overdue"], v["cat1"]["open"]) if v["cat1"]["open"] else 100.0,
        "cat1_untracked": _pct(needed - untracked, needed) if needed else 100.0,
        "kev_open": _pct(open_scan - v["kev"], open_scan) if open_scan else 100.0,
        "scan_currency": _pct(a["scan_current"], a.get("scan_base", a["total"])),
        "checklist_coverage": _pct(a["checklist_current"], a["total"]),
        "not_reviewed": None if t["not_reviewed_pct"] is None else 100.0 - t["not_reviewed_pct"],
        "poam_overdue": 100.0 - overdue_pct if on_plan else 100.0,
        "controls_untracked": 100.0 - untracked_pct if evidenced else 100.0,
        "acceptance_expired": 100.0 - expired_pct,
    }
    gates = []
    for key, build in builders.items():
        gate = build(cfg["gates"].get(key, {}))
        if gate is not None:
            if gate.passed is not None and share.get(key) is not None:
                gate.satisfied = max(0.0, min(100.0, float(share[key])))
            gates.append(gate)
    return gates


# --------------------------------------------------------------------------- #
# Overall
# --------------------------------------------------------------------------- #
def cleared_facts(facts: dict, key: str, cfg: dict) -> dict:
    """The facts as they would read once a failing condition is cleared the way it normally is: the findings closed or
    patched, the missing POA&M items written, the evidence brought up to date.

    An estimate, and a careful one: closed findings are not assumed to satisfy any control (which ones would is not in
    the facts), and where two counts overlap in an unknown way (how many of the late findings are the known-exploited
    ones) they are taken to overlap in proportion.
    """
    f = copy.deepcopy(facts)
    s, v, c, pm, a = f["stig"], f["vuln"], f["controls"], f["poam"], f["assets"]
    w = cfg["severity_weights"]

    def shrink(value: int, part: int, whole: int) -> int:
        return max(0, value - round(value * part / whole)) if whole else value

    def patch(cat: int, n: int) -> None:
        entry = v[f"cat{cat}"]
        was = entry["open"]
        n = max(0, min(n, was))
        for name in ("kev", "exploitable"):
            if name in entry:
                entry[name] = shrink(entry[name], n, was)
        entry["open"] = was - n
        if cat == 1:
            for name in ("critical", "high"):
                v[name] = shrink(v.get(name, 0), n, was)
            v["kev"] = shrink(v.get("kev", 0), n, was)

    def add_items(n: int, cat: int) -> None:
        pm["open"] += n
        pm["open_w"] = pm.get("open_w", 0.0) + n * w[f"cat{cat}"]
        pm["quality_ok"] = pm.get("quality_ok", 0) + n
        pm["total"] = pm.get("total", 0) + n
        if "planned" in pm:
            pm["planned"] += n

    if key == "cat1_stig":
        entry = s["cat1"]
        entry["compensated"] = max(0, entry.get("compensated", 0) - entry.get("compensated_open", 0))
        entry["compensated_open"] = 0
        entry["nf"] += entry["open"]
        entry["open"] = 0
        s.update(cat1_rules=0, cat1_rules_tracked=0, cat1_assets=0, cat1_accepted=0)
    elif key == "cat1_vuln_overdue":
        late = v["cat1"]["overdue"]
        patch(1, late)
        v["cat1"].update(overdue=0, overdue_depth=0)
        v.update(cat1_plugins=0, cat1_plugins_tracked=0)
    elif key == "kev_open":
        for cat in (1, 2, 3):
            entry = v[f"cat{cat}"]
            kev = exploit_counts(f, cat)[0]
            was = entry["open"]
            for name in ("overdue", "overdue_depth"):
                if name in entry:
                    entry[name] = shrink(entry[name], kev, was)
            entry["open"] = was - kev
            entry["kev"] = 0
            if cat == 1:
                for name in ("critical", "high"):
                    v[name] = shrink(v.get(name, 0), kev, was)
        v["kev"] = 0
    elif key == "cat1_untracked":
        add_items((s["cat1_rules"] - s["cat1_rules_tracked"]) + (v["cat1_plugins"] - v["cat1_plugins_tracked"]), 1)
        s["cat1_rules_tracked"], v["cat1_plugins_tracked"] = s["cat1_rules"], v["cat1_plugins"]
    elif key == "scan_currency":
        a.update(scan_current=a.get("scan_base", a["total"]), scan_late=0)
    elif key == "checklist_coverage":
        a.update(checklist_current=a["total"], checklist_late=0)
    elif key == "not_reviewed":
        for cat in (1, 2, 3):
            entry = s[f"cat{cat}"]
            entry["nf"] += entry["nr"]
            entry["nr"] = 0
    elif key == "poam_overdue":
        pm.update(overdue=0, overdue_w=0.0)
    elif key == "controls_untracked":
        add_items(c["open"], 2)
        c["poam"] += c["open"]
        c["open"] = 0
    elif key == "acceptance_expired":
        f.setdefault("acceptance", {})["expired"] = 0
    pm["needed"] = s["cat1_rules"] + v["cat1_plugins"] + c["open"] + c["poam"]
    pm["tracked"] = s["cat1_rules_tracked"] + v["cat1_plugins_tracked"] + c["poam"]
    pm["untracked"] = (s["cat1_rules"] - s["cat1_rules_tracked"]) + (v["cat1_plugins"] - v["cat1_plugins_tracked"]) + c["open"]
    return f


def _exact(value) -> Fraction:
    """A figure as an exact number: the decimal it is written as, not the binary value nearest to it."""
    return Fraction(repr(float(value)))


def _share_out(values: list[Fraction], total: int, caps: list[int] | None = None) -> list[int]:
    """`values` (points) as whole tenths that add up to `total` tenths. Each is rounded down, and what that leaves over
    goes a tenth at a time to the values that lost the most by it, so that a column adds up to the figure under it
    (a column of separately rounded numbers need not). No value is taken above its cap, and one that is exact to the
    tenth is the last to be moved."""
    exact = [max(Fraction(0), value) * 10 for value in values]
    out = [int(x) for x in exact]
    if caps is not None:
        out = [min(have, cap) for have, cap in zip(out, caps)]
    short = total - sum(out)
    while short > 0:
        free = [i for i in range(len(out)) if caps is None or out[i] < caps[i]]
        if not free:
            break
        i = max(free, key=lambda i: (exact[i] - out[i], exact[i]))
        out[i] += 1
        short -= 1
    while short < 0:
        free = [i for i in range(len(out)) if out[i] > 0]
        if not free:
            break
        i = max(free, key=lambda i: (out[i] - exact[i], exact[i]))
        out[i] -= 1
        short += 1
    return out


def ledger_of(counted: list[Pillar], final: float, cfg: dict) -> list[Loss]:
    """Every measure of the areas that count, with the points of the score it carries and the points it loses.

    An area carries its share of the 100 points and a measure its share of the area; each loses its points in
    proportion to what its figure lacks to 100. Worked exactly and then rounded to tenths from the top down: the
    points the areas carry add up to 100 and the points they lose to 100 less the score; inside an area the measures
    add up to the area. So every column adds up to the figure under it, no line loses more than it carries, and a
    line differs from its own rounding by a tenth at the most, where the sum requires it.
    """
    rows: list[Loss] = []
    if not counted:
        return rows
    total_weight = sum(_exact(p.weight) for p in counted)
    carried = [100 * _exact(p.weight) / total_weight for p in counted]
    lacking = [(100 - _exact(p.score or 0.0)) / 100 for p in counted]
    worths = _share_out(carried, 1000)
    losses = _share_out([w * lack for w, lack in zip(carried, lacking)], 1000 - round(final * 10), worths)
    for p, exact, worth, lost in zip(counted, carried, worths, losses):
        p.worth, p.lost = worth / 10, lost / 10
        parts = [c for c in p.components if c.weight > 0 and c.value is not None]
        if not parts:       # (cannot happen: an area that counts has a measure with a figure)
            rows.append(Loss(p.key, p.label, p.label, p.score or 0.0, p.worth, p.lost, p.headline, rating_for(p.score or 0.0, cfg)))
            continue
        if _mean([(c.weight, c.value) for c in parts]) != (p.score or 0.0):
            # the area stands above the blend of its measures (the defense-in-depth bonus, a setting): one line, which
            # reads what the area reads, so that the line can be checked like every other
            label = parts[0].label + " (with the defense-in-depth bonus)" if len(parts) == 1 else p.label
            rows.append(Loss(p.key, p.label, label, p.score, p.worth, p.lost, parts[0].detail, rating_for(p.score, cfg)))
            continue
        weight = sum(_exact(c.weight) for c in parts)
        within = [exact * _exact(c.weight) / weight for c in parts]
        part_worths = _share_out(within, worth)
        part_losses = _share_out([w * (100 - _exact(c.value)) / 100 for w, c in zip(within, parts)], lost, part_worths)
        for c, part_worth, part_lost in zip(parts, part_worths, part_losses):
            rows.append(Loss(p.key, p.label, c.label, c.value, part_worth / 10, part_lost / 10, c.detail, rating_for(c.value, cfg)))
    return sorted(rows, key=lambda row: (-row.lost, -row.worth))


def score(facts: dict, cfg: dict, *, gains: bool = True) -> Scorecard:
    """The scorecard of one ATO. `gains` also works out, for every failing condition, what clearing it is worth."""
    pillars = []
    for key, _label in PILLARS:
        pillars.append(PILLAR_FUNCS[key](facts, cfg))
    for p in pillars:
        p.score = _tenth(p.score)
        for c in p.components:
            c.value = _tenth(c.value)
    # an area counts once it has evidence: one without is left out, and the score is provisional until it is on file
    counted = [p for p in pillars if p.weight > 0 and p.has_data]
    total_weight = sum(p.weight for p in counted)
    expected = sum(p.weight for p in pillars if not p.idle and p.weight > 0)
    on_file = sum(p.weight for p in pillars if p.has_data and p.weight > 0)
    final = None
    if any(p.has_data for p in pillars) and total_weight:
        # the whole of the arithmetic: the weighted average of the areas, each as it is shown
        final = _mean([(p.weight, p.score or 0.0) for p in counted])
        for p in counted:
            p.share = p.weight / total_weight
    ledger = ledger_of(counted, final, cfg) if final is not None else []
    for p in pillars:
        p.grade = grade_for(p.score, cfg)
        p.rating = rating_for(p.score, cfg) if p.score is not None else ""

    gates = evaluate_gates(facts, cfg)
    failed = [g for g in gates if g.passed is False]
    if final is not None and gains:
        for gate in failed:
            # what meeting the condition is worth: the score with its weakness fixed
            after = score(cleared_facts(facts, gate.key, cfg), cfg, gains=False).score
            if after is not None:
                gate.cleared_score, gate.gain = after, round(max(0.0, after - final), 1)

    verdict = rating_for(final, cfg)
    reasons: list[str] = []
    next_rating = None
    missing = [p for p in pillars if not p.has_data and not p.idle]
    if final is None:
        reasons.append("No evidence has been imported yet.")
    else:
        marks = scale.thresholds(cfg)
        if verdict not in PASSING:
            reasons.append(f"Score {final:.1f} is below the {marks[scale.LOWEST_PASSING]:g} that Satisfactory, and with it passing, starts at.")
        if failed:
            reasons.append(f"{len(failed)} condition{'s' if len(failed) != 1 else ''} not met (none changes the score: what each looks at "
                           "is already measured by it): " + "; ".join(g.label for g in failed))
        if missing:
            reasons.append("Provisional: no evidence yet for " + ", ".join(p.label for p in missing) + ". The score is what the rest earns.")
        for p in pillars:
            if p.idle:
                reasons.append(f"{p.label} is not in use: {p.headline[0].lower() + p.headline[1:]}. It takes no part in the score.")
        if not failed and verdict in PASSING and not missing:
            waiting = sum(1 for g in gates if g.passed is None)
            reasons.append("Every condition is met and every kind of evidence is on file." if not waiting else
                           f"No condition fails ({waiting} cannot be evaluated yet) and every kind of evidence is on file.")
        # what the next rating up takes
        above = [(marks[band.key], band.label) for band in reversed(scale.BANDS) if band.key and marks[band.key] > final]
        if above:
            at, label = above[0]
            next_rating = {"label": label, "at": at, "points": round(at - final, 1)}

    return Scorecard(
        raw_score=final, score=final, grade=scale.band_of(verdict).letter, verdict=verdict,
        pillars=pillars, gates=gates, facts=facts, reasons=reasons, next_rating=next_rating,
        ledger=ledger, coverage=round(on_file / expected, 3) if expected else 1.0,
    )
