# How the posture score is worked out

The method is fixed: the same for every program on every installation. No page and no setting changes it; a
parameter changes only with a release, for every program at once. **Administration → Grading** (`/scoring/`, open
to every signed-in user) shows the method with every parameter and its reason, one worked example scored as the
page opens, and the source each part follows.

For a reviewer: the parameters are `METHOD` in `app/posture/config.py`, the arithmetic is `app/posture/engine.py`
(no database access), the counts it reads are gathered by `app/posture/facts.py`, and `app/tests/test_grading.py`
and `app/tests/test_scoring.py` test the rules below.

The score summarises the evidence on file. It is not an assessment, an authorization decision or a DCSA rating.

- [The score](#the-score) · [The rules the score keeps](#the-rules-the-score-keeps) · [The five areas](#the-five-areas) · [Worked example](#worked-example)
- [Set aside, and left out](#set-aside-and-left-out) · [Control status](#control-status) · [Capabilities](#capabilities) · [Control sets and revisions](#control-sets-and-revisions)
- [Risk acceptance](#risk-acceptance) · [Conditions](#conditions) · [The grading scale](#the-grading-scale) · [Sources](#where-the-parameters-come-from)

## The score

Five areas, each read from 0 to 100. The score is their weighted average and nothing else.

| Area | Weight | Measures (share of the area) |
|---|---|---|
| STIG compliance | 35 | CAT I findings 50 %, severity-weighted compliance 50 % |
| Vulnerability management | 30 | density 50 %, timeliness 50 % |
| Control satisfaction | 15 | controls satisfied 100 % |
| POA&M health | 10 | schedule adherence 40 %, coverage 40 %, plan quality 20 % |
| Evidence currency | 10 | scan currency 40 %, checklist currency 35 %, review completeness 25 % |

- **Rounding.** Each measure is rounded to a tenth (a half rounds up) before it is used. An area is the weighted
  average of its measures, the score the weighted average of the areas, each worked in decimal and rounded the same
  way. So the figures on a page give the figure on the page.
- **Points lost** (*Overview → Score*) is the same sum written out:

      points a measure carries = 100 × (area weight ÷ Σ weights of the areas that count) × (measure weight ÷ Σ measure weights)
      points it loses          = points it carries × (100 − what it reads) ÷ 100
      score                    = 100 − Σ points lost

  The columns are rounded from the top down so that they add up (to 100, and to 100 less the score). No line loses
  more than it carries, and a line differs from its own rounding by a tenth at most.
- **Severity weights:** CAT I 10, CAT II 4, CAT III 1. A scan finding rated critical or high weighs what a CAT I
  does, medium a CAT II, low a CAT III.
- **Missing evidence.** An area with no evidence is left out and the other weights are re-normalised. The score is
  then marked **provisional**, naming what is missing.
- **Not in use.** An area can be left out the same way without making the score provisional:
  - POA&M health, until a POA&M item is on file for the ATO. The other areas then carry STIG compliance 38.9,
    vulnerability management 33.3, control satisfaction 16.7, evidence currency 11.1 of the 100 points, and the
    three conditions about the POA&M are not evaluated.
  - Vulnerability management, when every scanned host is whitelisted.
  - Control satisfaction (*not counted*), when every control with evidence is on the POA&M or risk accepted.
- **Nothing is added or taken away afterwards.** The conditions, the standing and every setting leave the score and
  the rating alone.
- **History.** One snapshot per ATO per day keeps the counts it was scored from. When a release changes the method,
  the stored snapshots are scored again from those counts at start-up, so a trend line is one line.

## The rules the score keeps

- **It adds up:** the score is 100 less the points the measures lose, and the ledger lists every one.
- **It stays inside its parts:** never under its lowest area nor over its highest; areas that all read 90 or more
  cannot make a score under 90.
- **No cliffs:** no rule drops the score at a threshold. Counts per host are read on curves with straight lines
  between their points. A share taken over very few things (POA&M coverage with two items) still moves in large
  steps, bounded by the points that measure carries. One step is deliberate: POA&M health joins the score with the
  first POA&M item on file.
- **A fix never lowers a figure:** every measure is taken over something that keeps what was fixed (the hosts, the
  applicable checks, the controls with evidence, the plan on file), never as a share of what is still open. Three
  things that are not fixes can lower a figure: time (a completed POA&M item leaves the graded plan after 365 days),
  a decision (an item that becomes risk accepted leaves the schedule), and the first POA&M uploaded.
- **Size does not matter:** counts are per host, so a system and its double score the same, and open CAT I findings
  are not diluted by the checks that pass.
- **One scale:** every figure from 0 to 100 is read on the same five bands ([below](#the-grading-scale)).

A weighted arithmetic average was chosen because it can be taken back apart into points per measure (the property
the OECD/JRC *Handbook on Constructing Composite Indicators* asks for). The weights are a judgement, stated with a
reason on the Grading page; `test_grading.py` checks that moving any one weight by a quarter moves no reference
system's score by more than 1.8 points.

## The five areas

### STIG compliance (35)

Over the checklists that count. *Hosts* are the assets with such a checklist.

- **CAT I findings** = open CAT I findings ÷ hosts, read on the curve below. Not Reviewed checks are not counted
  here (they are in compliance and review completeness). Left out where no CAT I check applies; compliance is then
  the whole area.

  | Open CAT I per host | 0 | 0.05 | 0.15 | 0.3 | 0.6 | 1 | 2 | 3 | 6 | 10 | 20 |
  |---|---|---|---|---|---|---|---|---|---|---|---|
  | Figure | 100 | 90 | 80 | 70 | 60 | 51 | 40 | 33 | 21 | 12 | 0 |

- **Severity-weighted compliance** = Σ weight × Not a Finding ÷ Σ weight × (Not a Finding + Open + Not Reviewed).
  Not Reviewed counts as open. Not Applicable checks are left out. A finding a capability takes precedence over
  still counts as open here: the figure matches what anyone computes from the same checklists.
- *Unweighted compliance* is shown for reference and carries no weight.

### Vulnerability management (30)

*Hosts* are the scanned hosts that are not whitelisted. Findings are counted, not distinct vulnerabilities: the
switch on the Vulnerabilities pages (each vulnerability once, or every finding) changes what the pages show, never
the score.

- **Density** = severity-weighted open findings ÷ hosts. A finding the scan file marks as known exploited (its CISA
  KEV attribute) counts ×2, one with a public exploit ×1.5.

  | Weighted findings per host | 0 | 5 | 15 | 30 | 60 | 120 | 250 | 500 | 1,000 |
  |---|---|---|---|---|---|---|---|---|---|
  | Figure | 100 | 90 | 80 | 70 | 58 | 44 | 29 | 15 | 0 |

- **Timeliness** = severity-weighted findings past their deadline ÷ hosts. Deadlines: 30 days for critical and
  high, 90 for medium, 180 for low, counted from the first scan that reported the finding. A late finding counts
  once for every full deadline it has outlived, up to three (a critical finding: once from day 30, twice from day
  60, three times from day 90).

  | Weighted late findings per host | 0 | 1 | 5 | 10 | 20 | 40 | 80 | 150 | 300 |
  |---|---|---|---|---|---|---|---|---|---|
  | Figure | 100 | 92 | 75 | 64 | 52 | 39 | 27 | 14 | 0 |

### Control satisfaction (15)

(satisfied + 0.75 × partially satisfied) ÷ (satisfied + partially satisfied + not satisfied).

Controls on the POA&M or risk accepted are left out of both sides. Controls with no evidence are left out and shown
as *Evidence coverage* (no weight): policy and procedural controls are assessed from documents this tool does not
hold. A control satisfied by a capability alone counts 1; a control answered by several sources still counts once.
Example: 40 satisfied, 4 partially, 6 not satisfied, 8 on the POA&M, 2 risk accepted: (40 + 3) ÷ 50 = 86.0.

### POA&M health (10)

The graded plan is the Ongoing items plus the items completed in the last 365 days (the completion date from the
export, or the day the item was first seen completed).

- **Schedule adherence** = 1 − overdue ÷ (ongoing + completed), both weighted by the items' severity (10 / 4 / 1).
  Overdue: ongoing and past its scheduled completion date.
- **Coverage** = plans ÷ (plans + weaknesses that need a plan and have none). Plans: ongoing, Risk Accepted and
  recently completed items. Needing a plan: each open CAT I STIG rule, each critical or high plugin past its
  30-day deadline, each control that is not satisfied. A CAT I rule has a plan when an active item names its Vuln
  ID, or names one of its controls without listing specific checks.
- **Plan quality** = (ongoing items with a scheduled completion date, a responsible office and at least one
  milestone + completed items) ÷ (ongoing + completed).

With nothing on the plan, schedule and quality read 100 and coverage alone shows the weaknesses waiting for a plan.

### Evidence currency (10)

- **Scan currency** = assets scanned in the last 30 days ÷ assets that are not whitelisted.
- **Checklist currency** = assets with a checklist from the last 90 days ÷ all assets.
- **Review completeness** = 1 − Not Reviewed ÷ (Not a Finding + Open + Not Reviewed).

An asset whose newest scan or checklist is up to one further period late (31–60 days, 91–180 days) counts 0.5;
older, or never, counts 0. Whether a scan was credentialed is not graded.

## Worked example

The example on the Grading page: one of the reference systems the method is tested on (33 hosts; facts in
`app/posture/example.py`).

| Area | Weight | Measures | Area figure |
|---|---|---|---|
| STIG compliance | 35 | CAT I findings 68.9 (11 open on 33 hosts, 0.33 per host); compliance 91.0 | 50 % × 68.9 + 50 % × 91.0 = 79.95 → **80.0** |
| Vulnerability management | 30 | density 83.7 (374 weighted points on 33 hosts, 11.3 per host); timeliness 100.0 | 91.85 → **91.9** |
| Control satisfaction | 15 | (76 + 0.75 × 47) ÷ (76 + 47 + 12) | **82.4** |
| POA&M health | 10 | schedule 76.6, coverage 86.3, quality 94.1 | 83.98 → **84.0** |
| Evidence currency | 10 | scans 100.0, checklists 98.5, review 98.7 | 99.15 → **99.2** |

Score = (35 × 80.0 + 30 × 91.9 + 15 × 82.4 + 10 × 84.0 + 10 × 99.2) ÷ 100 = 86.25 → **86.3, B Commendable**.

The same as points lost (of the points each measure carries): CAT I findings 5.4 of 17.5, controls satisfied 2.6
of 15, density 2.4 of 15, compliance 1.6 of 17.5, schedule 0.9 of 4, coverage 0.6 of 4, checklist currency 0.1 of
3.5, plan quality 0.1 of 2, the other three 0. Lost in all 13.7; 100 − 13.7 = 86.3.

## Set aside, and left out

**Set aside** means counted neither as open nor as passing, in every figure, condition and chart; the finding is
listed on its own with a link to what covers it.

| What | Effect | Where |
|---|---|---|
| A finding under a risk acceptance in effect, or listed (Vuln ID or plugin) by an eMASS POA&M item in status Risk Accepted | set aside, marked *Risk accepted*; no remediation deadline; needs no POA&M item of its own | *POA&M and risk → Accepted risks* |
| A finding listed by an Ongoing POA&M item | set aside, marked *On POA&M* (never called risk accepted); the plan is graded by POA&M health | *POA&M and risk → POA&M* |
| A whitelisted host, or every host of a whitelisted operating system | its open scan findings leave every count, and the host leaves scan currency; its STIG checklists still count. Hosts whose operating system was not identified can be whitelisted only by name | *Vulnerabilities → Hosts* |
| A STIG taken out of the metrics | its checklists stay on file, marked *not counted*, and count nowhere | *STIGs → Library*, the *In metrics* box |
| A whitelisted software title | not counted as unapproved or unsigned | *Systems → Software* |
| The systems of a New systems certification not yet approved | left out of the ATO's figures until approved | *New systems* |

A Completed or Not applicable POA&M item sets nothing aside. Where several apply to one scan finding, a risk
acceptance comes first, then a Risk Accepted item, then an Ongoing item, then the whitelist. A whitelist is not a
risk acceptance: it records no decision. Each tick is per ATO, recorded with who and when, holds for later uploads,
and can be undone (*Administration → Changes*).

## Control status

Three kinds of evidence meet at the **CCI** (DISA's identifier for one requirement of a control): STIG results
(every finding whose rule cites the CCI, from any benchmark), capabilities applied to the ATO whose mapping names
the CCI, and eMASS POA&M items that name the control.

| CCI state | When |
|---|---|
| Passing | its STIG checks pass |
| Open | a check on it is Open or Not Reviewed, and no capability takes precedence |
| Open, answered by a capability | open on a host, and an applied capability takes precedence on this CCI ([Capabilities](#capabilities)) |
| Risk accepted | the only findings left on it are set aside |
| Attested | no STIG check speaks to it; an applied capability answers it |
| No evidence | nothing speaks to it |

| Control status | When | Wall | Score |
|---|---|---|---|
| Satisfied | something speaks to it and nothing is open | dark green, **S** (STIG), **C** (capability), **B** (both), **Q**/**M** (monitoring platform) | 1 |
| Partially satisfied | open on a host, and every open CCI is answered by a capability | light green, **½** | 0.75 |
| Risk accepted | nothing open; a finding on it is set aside | blue, **A** (**P** where an Ongoing item names the control) | set aside |
| On POA&M | something open, and an active (Ongoing or Risk Accepted) item names the control | amber, **P** | set aside |
| Not satisfied | something open and no item names the control | red, **!** | 0 |
| No evidence | nothing speaks to it | grey | left out |
| Not applicable | marked so for this ATO, with a reason | dashed | left out |

*Satisfied* means nothing in the technical evidence on file contradicts the control. It is not the assessor's
determination: many controls have policy and procedural parts no checklist shows. The control's page lists every
CCI with its state, and the *CCIs with evidence* column says how much of a control the evidence covers. An
assessor's determination recorded on the control's page stands beside the computed status and changes neither it
nor the score.

**What Q-Compliance says of a control counts.** Where an ATO is linked to a Q-Compliance system
([MONITORING.md](MONITORING.md)), its assessment of each control is read over the Splunk connection:

| Q-Compliance has it as | nothing on file speaks to it | the evidence has it satisfied | anything else |
|---|---|---|---|
| Compliant, Inherited | **Satisfied** (**Q**) | unchanged | unchanged |
| Partially compliant | **Partially satisfied** | **Partially satisfied** | unchanged |
| Not compliant | **Not satisfied** (On POA&M where an item names it) | **Not satisfied** | unchanged |
| Not applicable | **Not applicable** | unchanged | unchanged |
| Not reviewed, not assessed | unchanged | unchanged | unchanged |

Open findings on the hosts are never overruled by an assessment; a control marked not applicable here stays so.
*Monitoring → Qmulos* lists where the evidence alone and Q-Compliance differ. Control status read from another
platform's feed (a Splunk feed of control status) works the same way and is marked **M**.

## Capabilities

A capability is something outside the hosts that answers controls: the boundary firewall, the directory, network
access control, the SIEM, the patch service, physical security. The catalog (*Controls → Capabilities*) has 109
entries in 16 groups. Each is mapped to CCIs from the product's DISA STIG or SRG (or, where DISA has none for a
VMware product, from VMware's STIG Readiness Guides), plus a short curated list of what that kind of technology
provides. The first group, *DISA SRGs and generic STIGs*, has one vendor-neutral entry per kind of network
technology. You can add your own (type the controls or CCIs), copy an entry, or derive one from a STIG `.zip` or
XCCDF file (*Add from a STIG*).

`sudo ./deploy.sh manage capability_check` compares every loaded mapping with its source (the CCIs the benchmark's
rules cite, or the curated control item) and exits 1 on any difference; `--sync` first brings the mappings in line
with the STIG library on file.

Applied to an ATO, a capability has the parts in effect, a status (*In place* counts; *Planned* does not), *Counts
as* (*As mapped* or *Evidence only*), *Provided by*, and an implementation statement shown as the justification on
every control it answers. Before anything is saved, the page shows which controls would change and which open
findings it would take precedence over. A mapping's scope is **system-wide** (enforced for the whole boundary) or
**the device itself** (met on the capability's own platform).

| Rule | |
|---|---|
| An applied capability takes precedence over an open host finding (CAT I, II or III) on a CCI it maps to | the control is partially satisfied instead of not satisfied; the finding stays open in STIG compliance and in the conditions |
| Through the three CCIs nearly every STIG rule cites (CM-6 b, AC-3, CM-7 a) | only a system-wide mapping takes precedence |
| *Evidence only*, or *Planned* | never takes precedence |
| A control a capability alone satisfies | counts 1, like any satisfied control; several sources add nothing |

What a capability answers can be narrowed or widened for one ATO on its page: untick a control under *Effect*;
add *Controls it also answers* (counted system-wide, except through the three CCIs above); under *STIG rules*, add
or subtract single rules. Each save is an entry under *Administration → Changes*. The Controls card on
*Overview → Score* shows the score with and without the applied capabilities. *Copy to another ATO* applies them,
as they are, to another ATO.

## Control sets and revisions

A new ATO is assessed under NIST SP 800-53 Revision 5 unless Revision 4 is chosen. Which CCI belongs to which
control is taken per revision from DISA's CCI list as published; a CCI DISA places only in the other revision, or
only in Revision 3, is read by control number (following NIST's withdrawn-control successors) and marked *by
control number* on the control's page. `sudo ./deploy.sh manage cci_check` checks the loaded references against
the bundled list, or against a `U_CCI_List.xml` you supply with `--xml`.

Control sets (*Controls → Control set*): the NIST SP 800-53B Low, Moderate, High and Privacy baselines; CNSSI No.
1253 by categorisation (Revision 5); **DCSA Moderate-Low-Low** (Revision 5: CNSSI No. 1253 Appendix D for C-M,
I-L, A-L, 403 controls; Revision 4: the DAAPM table, 386 controls), alone or with the Isolated LAN, Multi-User
Standalone or Single-User Standalone overlay (under Revision 5 applied by control number); the FedRAMP and CMS
baselines; a set from the library; the controls Q-Compliance holds for the system; a custom list uploaded from
eMASS; or only the controls with evidence. The set eMASS shows for the system is the authority: where it differs,
upload it.

## Risk acceptance

*POA&M and risk → Accepted risks* records a decision of the Authorizing Official for one ATO: what was accepted,
the justification, who accepted it, where it is recorded, when, and until when. Analysts and above record, change,
suspend and remove acceptances; each is an entry under *Administration → Changes* and can be undone.

| | |
|---|---|
| Where | operating systems as detected (product and major release), words matched against what the host reports, hosts (name, FQDN, address, `prefix*` patterns). Empty: every asset |
| What, scan findings | plugin IDs, plugin families, CVEs. Empty: every scan finding there |
| What, STIG findings | STIG titles, rules (Vuln ID, STIG ID or rule ID). Empty: every STIG finding there |
| By words | words in the plugin name or the rule title |
| Limit | the highest severity covered |

An acceptance must name a place or a thing: one that would cover the whole ATO is refused. *Preview* lists the
findings it would cover before it is saved. New evidence is matched as it arrives. The day after its last day it
covers nothing, its findings count as open again, and the condition on expired acceptances is not met until it is
renewed or removed. Suspended, it stays on file and covers nothing. One with fewer than 30 days left is flagged as
expiring. An acceptance may cover CAT I, critical, high and known-exploited findings. The register (CSV) on the same
page lists each decision, what it covers, how many findings, who accepted it and until when.

The same page lists the operating systems detected in the ATO, each with a box: ticking it accepts every finding on
the hosts that run it (recorded as an acceptance marked *details needed* until the justification and approver are
entered); clearing it suspends or removes that acceptance.

*Risk accept* (on *POA&M and risk → Fix list*, *STIGs → Findings*, *STIGs → CAT I* and a rule's page) records an
acceptance of the chosen rules at once. *Request approval* instead puts them on *POA&M and risk → Requests*, where
nothing is accepted yet. The requests are exported (CSV, CSV by host, or Excel with a cover sheet to sign);
*Commit* then records one acceptance of every requested rule on every checklist, now and later. One acceptance names
at most 200 rules; a longer list is recorded as several ("part 1 of 2"), each with the same decision.

## Conditions

Ten checks an assessor makes first, each *met*, *not met* or *not evaluated yet*. **None changes the score or the
rating.** A condition whose evidence is not on file is not evaluated and is not counted as met: the STIG conditions
wait for a checklist, the scan conditions for a scan, the three POA&M conditions for a POA&M item.

| Condition | Not met when | A report shows "satisfied" as the share of |
|---|---|---|
| No open CAT I STIG findings | any CAT I finding is open (set-aside ones excepted) | CAT I checks Not a Finding, of those Not a Finding or open |
| No critical or high vulnerabilities past their remediation deadline | any is older than 30 days | open critical and high findings inside their deadline |
| Every open CAT I finding and every late critical or high vulnerability is on the POA&M | an open CAT I rule or a late critical/high plugin has no active item | those rules and plugins that are on it |
| No open findings on CISA's Known Exploited Vulnerabilities list | any is open | open scan findings not on the list |
| Assets scanned within the scan-age limit | under 95 % of non-whitelisted assets scanned in 30 days | the condition's own figure |
| Assets with a current STIG checklist | under 95 % of assets have a checklist from the last 90 days | the condition's own figure |
| STIG checks left Not Reviewed | over 2 % | applicable checks that were reviewed |
| No overdue POA&M items | any ongoing item is past its date | items on the plan not past their date |
| Every control that is not satisfied is on the POA&M | any is not (partially satisfied needs none) | controls with evidence not left without an item |
| No risk acceptance past its expiry date | one has run out (only where an acceptance exists) | acceptances not run out |

The "satisfied" share is rounded down, so a condition not met never reads 100 %.

The *Conditions* card on *Overview → Score* gives, for each condition not met, what fixing it is worth: the
ATO scored again with that weakness fixed (findings closed, items written, evidence brought up to date; closed
findings are not assumed to satisfy any control). Under the score, the **standing** is *Not passing* (under 70),
*Provisional* (expected evidence missing) or *Passing*, and **To fix** lists the unmet conditions, the one worth
most first. The known-exploited mark comes from the scan file; RMF Ready carries no KEV list of its own, so a
scanner with an old plugin feed under-reports it.

## The grading scale

Every figure from 0 to 100 (the score, an area, a measure, a share on the inspection checklist) is read on one
scale. The letter and the word are two names for one band.

| Grade | Rating | Reads | | Colour |
|---|---|---|---|---|
| A | Superior | 90 and above | passing | dark green |
| B | Commendable | 80 to 89.9 | passing | green |
| C | Satisfactory | 70 to 79.9 | passing | yellow |
| D | Marginal | 60 to 69.9 | not passing | orange |
| F | Unsatisfactory | under 60 | not passing | red |
| – | No data | nothing uploaded | | grey |

There is no plus or minus; the number is shown beside the band.

## Where the parameters come from

The Risk Management Framework has no numeric grade: the Authorizing Official decides on the risk (NIST SP 800-37
Rev. 2, Tasks R-2 and R-4; DoDI 8510.01 of 19 July 2022, section 3.2.f). Where no standard gives a number, the number
is the application's own choice, and the Grading page says so in those words. The method was checked against the
DAAPM (DCSA Assessment and Authorization Process Manual) Version 2.2 of 31 August 2020; it was not checked against
DCSA's newer Assessment and Authorization Guide (DAAG).

| Part | Follows | The application's own choice |
|---|---|---|
| Five areas and their weights | the kinds of evidence the DAAPM names (Task A-1, Appendix A RA-5, Tasks A-6, A-12, M-1) | the weights |
| CAT I / II / III | DISA, Vendor STIG Process V4R1 (15 August 2022), Table 4-2 | 10 / 4 / 1; critical and high weigh as CAT I |
| Deadlines 30 / 90 / 180 days | FedRAMP POA&M "Remediation Requirements" (DoDI 8531.01 section 3.5 sets no days; DAAPM Appendix A SI-2 c: 30 days from release) | using them here |
| Known-exploited weight | CISA BOD 22-01 (3 November 2021) and BOD 26-04 (10 June 2026), which treat KEV entries apart; neither applies to national security systems | the factors 2 and 1.5 |
| Control status | NIST SP 800-53A Rev. 5 section 3.3; DAAPM Task A-6 | *partially satisfied* and its 0.75 |
| Risk accepted, or on the POA&M | NIST SP 800-37 Rev. 2, Tasks R-3 and R-4 | counting neither for nor against |
| POA&M health | DAAPM Tasks A-7 and A-12 | the mix, the 365 days |
| A scan every 30 days | DAAPM Appendix A RA-5 a; DoDI 8531.01 section 3.6.d | |
| A checklist every 90 days | DAAPM Appendix A CA-7; Task M-1 | one period for every program |
| Curves, mixes, grace credit, condition thresholds, provisional and not-in-use rules | none | all of them |
| Rating words | DCSA Security Rating Score Process (effective 1 October 2024), which rates facility reviews on its own point scale | the bands, letters and pass mark |
| Revision 5 M-L-L baseline | CNSSI No. 1253 (29 July 2022), Appendix D | |
| Revision 4 DCSA table and overlays | DAAPM Version 2.2, Appendix A | |
| CCI to control; controls and baselines | DISA's CCI list; NIST's OSCAL catalogs | |
| Rules, severities, CCIs | DISA SRG-STIG Library (October 2026); VMware's STIG Readiness Guides | |
