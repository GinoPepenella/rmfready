"""The posture model's parameters, and the reason behind each.

The method is fixed. Every program, on every installation, is graded by the numbers in this file and by nothing else:
no page changes them and nothing stored in the database is read over them. Up to 5.5 an administrator could (the
Tailoring page); it was removed with 5.6, because a grade that the graded program can adjust is a grade nobody else
has a reason to believe. A parameter changes with a release, where it is argued for in docs/SCORING.md and held by
app/tests/test_grading.py, and it then changes for everybody at once.

`RATIONALE` is shown beside each parameter on the page "How the score is worked out": a number nobody can explain is
a number nobody should trust.

Sources the parameters lean on (posture/method.py `follows` is the table the page shows, with every source it was
checked against and what no standard gives):
  * DAAPM (DCSA Assessment and Authorization Process Manual), Version 2.2 of 31 August 2020. The self-assessment
    is run with DISA's SCAP Compliance Checker and the applicable STIGs (Task A-1); deficiencies are remediated
    (Task A-2) and a POA&M is developed for unacceptable risks (Task A-3) that "addresses all non-compliant
    controls" (Task A-7); the on-site assessment identifies "remediation/mitigation actions for the POA&M"
    (Task A-10); a POA&M names tasks, resources, milestones, scheduled completion dates and mitigating actions
    (Task A-12); the AO applies an ATO, an ATO with conditions, an IATT or a DATO (Task R-6); the frequency of
    monitoring follows the continuous monitoring strategy the AO approved (Task M-1).
  * DISA's severity categories (Vendor STIG Process, Version 4 Release 1, Table 4-2): the exploitation of a CAT I
    weakness "will directly and immediately result in loss of confidentiality, availability, or integrity"; that of
    a CAT II weakness "has a potential to result in" such a loss; a CAT III weakness "degrades measures to protect
    against" it.
"""
from __future__ import annotations

import copy

# What installations up to 5.5 stored their tailoring under (core.Setting). Nothing reads it any more: a row an
# installation still holds is left where it is and changes nothing.
EARLIER_SETTING_KEY = "tailoring"

PILLARS = [
    ("stig", "STIG compliance"),
    ("vuln", "Vulnerability management"),
    ("controls", "Control satisfaction"),
    ("poam", "POA&M health"),
    ("currency", "Evidence currency"),
]
PILLAR_LABEL = dict(PILLARS)

PROFILE = "DCSA"
PROFILE_NOTE = (
    "The method follows how DCSA's manual (the DAAPM) has a system assessed: the technical controls are assessed with "
    "DISA's SCAP Compliance Checker and the STIGs, a weakness is remediated or goes on the POA&M, and the "
    "Authorizing Official decides on the risk that is left. STIG compliance and vulnerability management therefore carry "
    "most of the weight. The score is the weighted average of its areas and nothing else, and the rating is the band "
    "the score falls in and nothing else."
)

METHOD: dict = {
    "weights": {"stig": 35, "vuln": 30, "controls": 15, "poam": 10, "currency": 10},
    "severity_weights": {"cat1": 10, "cat2": 4, "cat3": 1},
    "stig": {
        "not_reviewed_counts_open": True,
        # Share of an open finding that STIG compliance forgives when a system-wide capability compensates it (0 to 1).
        "compensated_credit": 0,
        # What the pillar is made of: where the CAT I findings stand, and severity-weighted compliance.
        "mix": {"cat1": 50, "compliance": 50},
        # Open CAT I findings per assessed host -> score (straight lines between the points).
        "cat1_curve": [[0, 100], [0.05, 90], [0.15, 80], [0.3, 70], [0.6, 60], [1, 51], [2, 40], [3, 33], [6, 21], [10, 12], [20, 0]],
    },
    "vuln": {
        # Weighted findings per scanned host -> score (straight lines between the points).
        "density_curve": [[0, 100], [5, 90], [15, 80], [30, 70], [60, 58], [120, 44], [250, 29], [500, 15], [1000, 0]],
        # Weighted findings past their deadline per scanned host -> score (straight lines between the points).
        "late_curve": [[0, 100], [1, 92], [5, 75], [10, 64], [20, 52], [40, 39], [80, 27], [150, 14], [300, 0]],
        "sla_days": {"cat1": 30, "cat2": 90, "cat3": 180},
        "age_basis": "first_seen",
        "mix": {"density": 50, "timeliness": 50},
        # How many times an open finding counts in the density when the scanner marks it as known exploited (CISA KEV),
        # or as having a public exploit.
        "exploit_weight": {"kev": 2.0, "exploitable": 1.5},
        # A late finding counts once for every full deadline it has outlived, up to this many.
        "late_depth": 3,
    },
    "controls": {
        # Which open STIG findings an applied capability may take precedence over.
        "offset_cats": {"cat1": True, "cat2": True, "cat3": True},
        # Where it does: "cci" wherever the capability maps to the CCI the finding is on; "system" only where the
        # capability enforces the requirement for the whole boundary.
        "precedence": "cci",
        # What the monitoring platform (Q-Compliance) says of a control: `count` has its assessment be the status of a
        # control nothing on file speaks to; `against` has a control it finds not compliant be not satisfied here even
        # where the evidence on file has it satisfied. Off: it is shown beside the evidence and changes nothing.
        "monitoring": {"count": True, "against": True},
        # Credit for a control that is partially satisfied: open on the hosts, answered by a capability.
        "partial_credit": 0.75,
        # "exclude": controls nothing speaks to are left out of the score; "zero": they count as not satisfied.
        "no_evidence": "exclude",
        # What a control is worth when a capability alone satisfies it (no STIG result speaks to it), by the layer of the capability.
        "capability_credit": {"network": 1.0, "enterprise": 1.0, "facility": 1.0},
        # Points added to control satisfaction for defense in depth: this many when every satisfied control is protected at
        # two or more layers, in proportion otherwise.
        "depth_bonus": 0,
    },
    "risk_acceptance": {
        # Share of an open finding that a risk-accepted one still counts for in the score (0: not at all, 1: as if not accepted).
        "residual_weight": 0,
        "covers_cat1": True,
        "covers_kev": True,
        # A POA&M item in status Risk Accepted accepts the STIG checks and plugins it lists.
        "from_poam": True,
        # 5.4: a finding that an ongoing POA&M item lists (by Vuln ID, by plugin number) is documented. It is set
        # aside: it leaves the open counts, is not counted as passing either, and is shown as "on the POA&M". One
        # switch for STIG findings and one for vulnerabilities.
        "poam_closes_stig": True,
        "poam_closes_vuln": True,
        "expiring_days": 30,
    },
    "poam": {
        "mix": {"timeliness": 40, "coverage": 40, "quality": 20},
        # How long a completed item stays part of the plan that is graded (0: only the ongoing items are).
        "lookback_days": 365,
    },
    "currency": {
        "scan_max_age_days": 30,
        "checklist_max_age_days": 90,
        "mix": {"scan_currency": 40, "checklist_currency": 35, "review_completeness": 25},
        # What an asset counts for while its newest scan or checklist is up to one more period old (0 to 1).
        "grace_credit": 0.5,
    },
    # Conditions: thresholds on what the score already measures. They do nothing to the score or to the rating: a list
    # of the first things to check, each met or not met.
    "gates": {
        "cat1_stig": {"max": 0},
        "cat1_vuln_overdue": {"max": 0},
        "cat1_untracked": {"max": 0},
        "kev_open": {"max": 0},
        "scan_currency": {"min_pct": 95},
        "checklist_coverage": {"min_pct": 95},
        "not_reviewed": {"max_pct": 2},
        "poam_overdue": {"max": 0},
        "controls_untracked": {"max": 0},
        "acceptance_expired": {"max": 0},
    },
    # The grading scale (posture/scale.py): the lowest score of each band. Under "marginal" a figure is Unsatisfactory.
    # Satisfactory or better is passing.
    "ratings": {"superior": 90, "commendable": 80, "satisfactory": 70, "marginal": 60},
}

GATE_LABEL = {
    "cat1_stig": "No open CAT I STIG findings",
    "cat1_vuln_overdue": "No critical or high vulnerabilities past their remediation deadline",
    "cat1_untracked": "Every open CAT I finding and every late critical or high vulnerability is on the POA&M",
    "kev_open": "No open findings on CISA's Known Exploited Vulnerabilities list",
    "scan_currency": "Assets scanned within the scan-age limit",
    "checklist_coverage": "Assets with a current STIG checklist",
    "not_reviewed": "STIG checks left Not Reviewed",
    "poam_overdue": "No overdue POA&M items",
    "controls_untracked": "Every control that is not satisfied is on the POA&M",
    "acceptance_expired": "No risk acceptance past its expiry date",
}

# Why each parameter is what it is. Keys are dotted paths into METHOD.
RATIONALE: dict[str, str] = {
    "weights.stig": "The DAAPM has the ISSP assess the technical controls with DISA's SCAP Compliance Checker and the "
                    "applicable STIGs, on site. It is the most direct technical evidence, so it carries the most weight.",
    "weights.vuln": "Unpatched critical and high vulnerabilities are the other half of the technical picture, and the one that "
                    "changes every month. Weighted just under STIG compliance.",
    "weights.controls": "Whether the control set is answered (by STIG results, by network and enterprise capabilities) "
                        "is what a security assessment report records control by control, but it is derived from the same "
                        "evidence as the first two areas, so it is weighted lower to avoid counting that evidence twice.",
    "weights": "The score is the weighted average of the areas below, and nothing else: an area's weight is the share of the "
               "100 points it carries. Technical evidence carries 65 (STIG compliance 35, vulnerability management 30), the "
               "handling of what is left 25 (control satisfaction 15, POA&M health 10), and the state of the evidence itself "
               "10. Weights are a judgement, and are stated so that they can be argued with. They are the same for every "
               "program: nobody who is graded can change them.",
    "weights.poam": "The POA&M is how every remaining weakness is documented for the Authorizing Official. Its health (nothing "
                    "overdue, the serious items covered, real milestones) is a direct signal of whether the plan is being worked.",
    "weights.currency": "A score built on old scans or half-reviewed checklists is worth little. This area grades the evidence "
                        "itself against a monthly scan and a quarterly checklist review.",
    "severity_weights": "The three categories are DISA's. The weights are the application's: 10 / 4 / 1 makes one CAT I "
                        "outweigh ten CAT IIIs, so a few serious findings cannot hide behind many passing low-severity "
                        "checks. A scan finding the scanner rates critical or high weighs what a CAT I does, a medium "
                        "one what a CAT II does, a low one what a CAT III does.",
    "stig.not_reviewed_counts_open": "A check nobody has reviewed is an unknown, and an unknown is counted as a finding "
                                     "until it is answered.",
    "stig.mix": "Two figures make up this area. The first is where the CAT I findings stand; "
                "severity-weighted compliance is the share of all applicable checks that pass. They are kept apart because a "
                "share hides what is few: a hundred open CAT I findings among twenty thousand passing checks barely move a "
                "percentage, and closing them barely moves it back. Counted per host and given half of the area, every CAT I "
                "finding that is closed shows.",
    "stig.cat1_curve": "Open CAT I findings are counted per assessed host, so that systems of different size compare fairly and "
                       "passing checks cannot dilute them. The curve is set on the grading scale, so that its figure means what "
                       "the same number means everywhere else: Superior ends at one open CAT I finding for every twenty hosts "
                       "(90), Commendable at about one for every seven (80), Satisfactory at about one for every three (70), "
                       "Marginal at about three for every five (60). One on every host is 51; three on every host 33; six (an "
                       "operating system that was never hardened) 21. It follows a doubling scale, so each halving of the count "
                       "raises the figure by about the same amount wherever a system starts from, and reaches 0 at twenty per "
                       "host. It is strict because CAT I is the most severe of DISA's categories, and because nothing else "
                       "holds the score down for a CAT I finding: the figure does that work alone.",
    "stig.compensated_credit": "An open finding stays a full finding in STIG compliance even when a network or enterprise "
                               "capability compensates it: the checklist says Open, and the figure matches what anyone "
                               "computes from the same checklists. The capability is credited where it belongs, in control "
                               "satisfaction.",
    "vuln.density_curve": "Findings are counted per scanned host so that systems of different size compare fairly and adding "
                          "well-patched hosts cannot hide a few neglected ones. One critical or high plus one medium per host "
                          "(14 points) is about 81. The curve follows a doubling scale and runs out to a hundred critical or high "
                          "findings per host (1,000 points), so that patching shows on a badly neglected system too: halving what "
                          "is open is worth about 14 points wherever it starts.",
    "vuln.sla_days": "Days allowed before an open finding counts as late: 30 for critical and high (CAT I), 90 for medium, "
                     "180 for low, counted from the scan that first reported it. These are the days FedRAMP gives its "
                     "providers (30, 90 and 180 from discovery). DoDI 8531.01 sets no number of days. The DAAPM's value "
                     "for SI-2 is 30 days from the release of a security update, whatever its severity.",
    "vuln.age_basis": "A finding's age runs from the first scan that reported it.",
    "vuln.late_curve": "Lateness is counted the way density is: severity-weighted findings past their deadline per scanned host. "
                       "It is measured per host and not as a share of what is still open, because a share of what is open goes "
                       "down when findings that were still inside their deadline are patched: fixing something must never lower "
                       "a score. One late critical or high finding on every tenth host (1 point) is 92; one on every host "
                       "(10 points) is 64; two on every host is 52; eight on every host is 27. The curve follows a doubling scale "
                       "and reaches 0 at thirty on every host (300 points), so that catching up shows on a system that is far "
                       "behind as well.",
    "vuln.exploit_weight": "Two findings of the same severity are not the same risk when one of them is being exploited. A finding "
                           "the scanner marks as known exploited (it is in CISA's KEV catalog) counts twice in the density; one "
                           "with a public exploit counts one and a half times. CISA's directives treat such a finding "
                           "apart as well: BOD 22-01 gave federal civilian agencies two weeks for one, and BOD 26-04, "
                           "which replaced it in June 2026, has whether a vulnerability is in the catalog among the four "
                           "questions that set its deadline. The two factors are the application's.",
    "vuln.late_depth": "A finding that is a day past its deadline is not the same as one that was left for a year. A late finding "
                       "counts once for every full deadline it has outlived, up to three: a critical finding (30 days) counts "
                       "once from day 30, twice from day 60, three times from day 90.",
    "vuln.mix": "What is open (density) and what has outlived its deadline (timeliness), in equal halves. What is open is the "
                "exposure; what is late is the measure the published programs judge a patch process by (CISA's directives set "
                "deadlines, FedRAMP escalates on the count of late findings, not on how many are open). Neither has a claim to "
                "weigh more, so neither does.",
    "controls.offset_cats": "A network or enterprise capability that answers the same requirement (a firewall's deny-by-default, "
                            "the domain's lockout policy) takes precedence over a host finding on it: the control is then "
                            "partially satisfied, not unsatisfied. That holds for every category. The finding itself always "
                            "stays open in STIG compliance and in the CAT I conditions.",
    "controls.precedence": "A capability answers a control through the CCIs it maps to. It takes precedence over an open host "
                           "finding wherever it maps to the CCI the finding is on. The three CCIs nearly every STIG rule cites "
                           "(the configuration settings of CM-6 b, AC-3 and CM-7 a) never take precedence: one capability would "
                           "otherwise answer almost every finding.",
    "controls.monitoring": "Many controls are answered by nothing a scan can see: policy, procedure, what the organisation does. Where "
                           "Q-Compliance is kept up, its assessment of a control is that answer. A control nothing on file speaks "
                           "to takes the status Q-Compliance gives it: compliant or inherited is satisfied, partially "
                           "compliant partially satisfied, not compliant not satisfied, not applicable not applicable. A control it "
                           "has not reviewed is left as it was. Open findings on the hosts are never talked away by an assessment: "
                           "such a control stays not satisfied, and ConMon, Qmulos shows that the two differ.",
    "controls.monitoring.against": "A control the evidence on file has satisfied is not satisfied where Q-Compliance's "
                                   "assessor found it not compliant (and only partially where it found it partially compliant): an "
                                   "assessor's finding is not outvoted by the checks that happen to pass.",
    "controls.partial_credit": "A partially satisfied control has an open finding on the hosts and a capability that answers the "
                               "same requirement. It counts as three quarters of a satisfied control: the requirement is met at "
                               "one layer and still owed at another.",
    "controls.set_aside": "A control that is on the POA&M is not satisfied, and it is not held against the program either: the "
                          "weakness is documented with a plan and a date, and the plan is graded by POA&M health. So it is "
                          "set aside: left out of the share altogether, counting neither for nor against. A control whose "
                          "findings are risk accepted is set aside the same way: the acceptance is the Authorizing "
                          "Official's decision, not a fix.",
    "controls.no_evidence": "STIG results and network capabilities speak to the technical controls. Policy and procedural "
                            "controls are assessed from the security plan and interviews, which this tool does not hold, so a "
                            "control nothing speaks to is left out of the score and reported as coverage instead.",
    "controls.capability_credit": "A control answered by a network or enterprise capability alone is satisfied on the strength of "
                                  "the implementation statement, not of a check result. It counts like any satisfied control, "
                                  "whatever the layer of the capability.",
    "risk_acceptance.residual_weight": "A risk the Authorizing Official has accepted is a decision, not an open item and not "
                                       "a fix: an accepted finding is set aside. It is counted neither as open nor as passing, "
                                       "so it moves no figure either way, and it is listed on its own.",
    "risk_acceptance.covers_cat1": "An acceptance may cover CAT I STIG findings and critical or high vulnerabilities: an operating "
                                   "system past end of life is the usual case, and its findings are mostly critical and high.",
    "risk_acceptance.covers_kev": "An acceptance covers what it names, a vulnerability the scanner marks as known exploited "
                                  "(CISA KEV) included: the decision is the Authorizing Official's, and it is listed.",
    "risk_acceptance.poam_closes_stig": "A STIG finding that an ongoing POA&M item lists is documented with a plan and a date. "
                                        "That does not make it satisfied: it is set aside, counted neither as open nor as "
                                        "passing, and shown as on the POA&M.",
    "risk_acceptance.poam_closes_vuln": "The same for a vulnerability whose plugin an ongoing POA&M item lists.",
    "risk_acceptance.from_poam": "A POA&M item whose status in eMASS is Risk Accepted is the record of an accepted risk. The STIG "
                                 "checks (Vuln IDs) and plugins it lists are treated as accepted without entering them again.",
    "risk_acceptance.expiring_days": "An acceptance with fewer days than this left is flagged as expiring, so it can be renewed "
                                     "before its findings count as open again.",
    "poam.in_use": "POA&M health is scored from the first POA&M item on file. Until a POA&M has been uploaded for an ATO, the "
                   "POA&M is not in use for it: the area is not scored and takes no part in the score, the other four areas "
                   "share its ten points in proportion, and the conditions that ask about the POA&M are not evaluated. That is "
                   "not the same as missing evidence, and the score is not marked provisional for it.",
    "poam.mix": "Schedule adherence and coverage of what must be tracked weigh the same; plan quality (a completion date, "
                "a responsible office and at least one milestone: the DAAPM has a POA&M identify its tasks, resources, "
                "milestones and scheduled completion dates) is the remainder.",
    "poam.lookback_days": "The plan that is graded is the ongoing items together with the ones completed in the last year. An "
                          "item that was completed is a commitment kept, so it stays in the count for a year instead "
                          "of disappearing from it: if only what is still ongoing were counted, closing an item "
                          "that was on schedule would make the rest look worse.",
    "currency.scan_max_age_days": "A scan every month: the DAAPM's value for RA-5 is a scan at least monthly, and "
                                  "DoDI 8531.01 has DoD Components scan monthly to monitor what they have remediated.",
    "currency.checklist_max_age_days": "A checklist every quarter: SCAP with its benchmarks run quarterly is the DAAPM's "
                                       "example of continuous monitoring (CA-7). The frequency a program is held to is the "
                                       "one in its own continuous monitoring strategy; the method uses a quarter for every "
                                       "program.",
    "currency.grace_credit": "An asset whose monthly scan ran a week late is not in the position of one that was never scanned. "
                             "While its newest scan (or checklist) is no more than one further period old, the asset counts for "
                             "half; older than that, or never, it counts for nothing. The conditions still ask for "
                             "evidence inside the period itself.",
    "currency.mix": "Scan currency, checklist currency and how much of the checklists has actually been reviewed.",
    "gates.cat1_stig": "The most severe findings, counted one by one. A finding that is risk accepted or on the POA&M "
                       "is set aside and does not count here.",
    "gates.cat1_vuln_overdue": "New critical vulnerabilities appear every month; what matters is that none is left to age past "
                               "its deadline.",
    "gates.cat1_untracked": "The DAAPM has the POA&M address every non-compliant control. The condition asks it of the "
                            "most severe weaknesses one by one: each open CAT I rule, and each critical or high vulnerability "
                            "once it has outlived its remediation deadline (inside the deadline it is ordinary patching). "
                            "Evaluated once a POA&M has been uploaded.",
    "gates.kev_open": "A known-exploited finding already counts twice in the score. The condition asks that none is "
                      "open at all.",
    "gates.scan_currency": "Coverage: an asset that was not scanned recently is not known to be clean.",
    "gates.checklist_coverage": "Coverage of configuration evidence: every asset needs a current checklist.",
    "gates.not_reviewed": "A few checks awaiting review are ordinary work in progress. Beyond the threshold the "
                          "self-assessment is not complete.",
    "gates.poam_overdue": "An overdue item shows the plan is not being worked, or not being updated. Evaluated once a POA&M has "
                          "been uploaded.",
    "gates.controls_untracked": "The DAAPM has the POA&M be accurate and address all non-compliant controls. Evaluated "
                                "once a POA&M has been uploaded.",
    "gates.acceptance_expired": "An acceptance that has run out no longer covers anything: its findings count as open again. "
                                "Renew it, or remove it.",
    "gates": "A condition is a threshold on something the score already measures. None of them changes the score or the "
             "rating: the list is the first things to check, each met or not met, so that what stands behind a "
             "figure can be read without working through the arithmetic. One that cannot be evaluated yet (its evidence is "
             "not on file) is shown as such and is not counted as met.",
    "ratings": "Every figure from 0 to 100 is read on one scale of five bands, wherever it is shown: Superior (A), Commendable "
               "(B), Satisfactory (C), Marginal (D) and, under that, Unsatisfactory (F). Satisfactory or better is passing. "
               "The words are the five ratings DCSA gives a contractor's security review, which stand there on DCSA's "
               "own scale; the ten-point bands and the letters are the application's, so the letter and the word are two "
               "names for one band. There is no plus or minus: the number is "
               "shown beside the band for anybody who wants to see it move. The rating is the band the score falls in, and "
               "nothing else moves it.",
    "missing": "An area with no evidence yet is left out and the other weights re-normalised, so a new ATO is not marked down "
               "for what has not been uploaded. The score is then marked provisional wherever it is shown, with what is "
               "missing: it is what was uploaded that scores, not the system.",
}


def get_config() -> dict:
    """The method's parameters: a copy, so that nothing a caller does to it reaches anybody else. There is nothing an
    installation stores over them."""
    return copy.deepcopy(METHOD)
