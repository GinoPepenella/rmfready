# How posture is measured

The method is fixed: the same for every program on every installation, and nothing in it can be changed
on any page. The page *How the score is worked out* (*Administration → Grading*, at
`/scoring/`, open to everybody who is signed in) explains the method in short, works one example
and shows every parameter with its reason and with the source it follows.

- [Control status](#control-status) · [Risk acceptance](#risk-acceptance) · [What does not count](#what-does-not-count) · [Capabilities](#capabilities) · [What is on the POA&M](#what-is-on-the-poam) · [Defense in depth](#defense-in-depth) · [Revision 5 and Revision 4](#revision-5-and-revision-4)
- [The score](#the-score) · [Conditions](#conditions) · [Grading scale](#the-grading-scale) · [A fixed method](#a-fixed-method) · [Sources](#where-the-parameters-come-from)

## Control status

Three kinds of evidence meet at the **CCI**, the unit DISA uses to tie one requirement to one
control:

| Evidence | How it reaches a CCI |
|---|---|
| STIG results | every checklist finding whose rule cites the CCI. Any benchmark counts, DISA's or a vendor's. A rule whose benchmark cites no CCI for it is read through the DISA SRG requirement or the control it names, and marked as such. |
| Capabilities | a network or enterprise mechanism applied to the ATO whose mapping names the CCI |
| POA&M | eMASS POA&M items that name the control |

A CCI is then:

| CCI state | Meaning |
|---|---|
| Passing | its STIG checks pass |
| Open | at least one check on it is open (or Not Reviewed, while that counts as open) and no capability answers it |
| Held by a capability | open on a host, and an applied capability answers the same CCI: the capability takes precedence (see [Capabilities](#capabilities)) |
| Risk accepted | the only findings left on it are under a risk acceptance |
| Attested | no STIG check speaks to it; an applied capability answers it |
| No evidence | nothing speaks to it |

and a control rolls its CCIs up:

| Control status | Meaning | On the control wall |
|---|---|---|
| **Satisfied** | something speaks to it and nothing is left open | dark green, with **S** (STIG results), **C** (a capability) or **B** (both) |
| **Partially satisfied** | a host has a finding open on it, and every such finding is on a requirement an applied capability answers | light green, **½** |
| **Risk accepted** | nothing is left open, but a weakness on it is carried under a risk acceptance. Set aside: not counted, for or against ([Control satisfaction](#control-satisfaction)) | blue, **A** |
| **On POA&M** | something is open, and an active POA&M item names the control; or every unresolved finding on it is listed by an ongoing item. Set aside the same way | amber, **P** |
| **Not satisfied** | something is open and no POA&M item names the control | red, **!** |
| **No evidence** | nothing speaks to it | grey |
| **Not applicable** | marked so for this ATO, with a reason | dashed |

**What Satisfied does and does not claim.** It says that every requirement the evidence on file
speaks to is met. STIG results and network capabilities speak to the technical requirements of a
control; many controls also have policy and procedural requirements that no checklist can show.
The *CCIs with evidence* column (for example "4 of 11") says how much of a control the evidence
covers, and the control's page lists every CCI with its state. Read *Satisfied* as "nothing in the
technical evidence contradicts this control", not as the assessor's determination.

**What Q-Compliance says of a control counts.** Where the ATO is one of Q-Compliance's systems
([Monitoring](MONITORING.md)), its assessment of each control is read with the Splunk connection.
Most controls are answered by nothing a scan can see (policy, procedure, what the organisation
does), and where Q-Compliance is kept up, its assessment is that answer:

| Q-Compliance has the control as | nothing on file speaks to it | the evidence on file has it satisfied | findings are open on it, or it is on the POA&M, partially satisfied or risk accepted |
|---|---|---|---|
| Compliant, Inherited | **Satisfied**, with **Q** on the wall | as it was | as it was |
| Partially compliant | **Partially satisfied** | **Partially satisfied** ¹ | as it was |
| Not compliant | **Not satisfied** (On POA&M where an item names the control) | **Not satisfied** ¹ | as it was |
| Not applicable | **Not applicable** | as it was | as it was |
| Not reviewed, not assessed | as it was | as it was | as it was |

Open findings on the hosts are never talked away by an assessment: such a control stays as the
evidence has it, and *Monitoring → Qmulos* lists it under what differs. A control marked not
applicable here stays so. The control's page says whose status it shows, and *Monitoring → Qmulos*
still holds the evidence alone against Q-Compliance, so what differs stays visible. A control
that only Q-Compliance answers has no layer to count and is left out of the
[defense-in-depth](#defense-in-depth) figures.

¹ An assessor's finding is not outvoted by the checks that happen to pass: a control the
evidence on file has satisfied is not satisfied where Q-Compliance found it not compliant, and
only partially where it found it partially compliant.

The same holds for control status read from another platform's export (*Monitoring → Splunk
connection → a feed of control status*): it is marked **M** on the wall.

**Partially satisfied** is the answer to "the STIG on the host says Open, but the network already
does this". The host finding is real and stays open: it is still in STIG compliance, in the CAT I
conditions and on the Remediate page. But the control is met at another layer, so it is not
reported as unsatisfied; it counts for three quarters of a satisfied control and needs
no POA&M item of its own. When the host is fixed, the control is Satisfied. If any open finding of
the control is on a requirement no capability answers, the control stays Not satisfied.

A POA&M item counts while it is Ongoing or Risk Accepted. A Completed or cancelled item justifies
nothing: if the finding is still open, the control is Not satisfied again.

## Risk acceptance

Some risk is accepted rather than fixed: an operating system past end of life that a mission
system needs (RHEL 7 or CentOS 7 are the usual case), a product that cannot be patched, a STIG
setting the mission cannot run with. Once the Authorizing Official has accepted it, it is a
decision on record, not an open item, and it should not sit in the open counts beside the things
that are still to be fixed.

*Risk acceptance* (per ATO) records such a decision: what was accepted, the justification, who
accepted it, where that is recorded, when, and until when. It names **where** it applies and
**what** it covers:

| | |
|---|---|
| Where | operating system as detected (product and major release, chosen from a list) · operating system contains … (words matched against what the scans and checklists report for each asset) · hosts (names, FQDNs, addresses, `prefix*` patterns). All empty: every asset. |
| What, scan findings | plugin IDs · plugin family contains … · CVEs. Any one is enough; all empty: every scan finding on those assets. |
| What, STIG findings | STIG title contains … · rules (Vuln ID, STIG ID or rule ID). All empty: every STIG finding on those assets. |
| By words | plugin name or rule title contains … |
| Limit | the highest severity it covers (for example: not critical; not CAT I) |

An acceptance must name a place or a thing; one that would cover the whole ATO is refused.
*Preview* lists exactly which findings it would cover before anything is saved.

A finding under an acceptance **in effect** is marked *Risk accepted*:

* it is out of the open counts everywhere (dashboard, CAT I and critical, STIG posture,
  vulnerabilities, assets, the portfolio) and listed and counted on its own, with a link to the
  decision that covers it;
* it is not counted as passing either: it is set aside, and moves no figure up or down;
* it has no remediation deadline and needs no POA&M item of its own;
* a control whose only remaining findings are accepted is **Risk accepted**, not Not satisfied,
  and is left out of [control satisfaction](#control-satisfaction).

An acceptance **expires**: the day after its last day its findings count as open again, without
anyone touching anything, and the condition *No risk acceptance past its expiry date* is not met
until it is renewed or removed. An acceptance can also be **suspended** and put back in effect, with
the button beside it in the list and on its own page: suspended, it stays on file as it was
written and covers nothing, which is how to see an ATO's figures without it. New evidence is
matched as it arrives: a finding that appears next month on a host the acceptance covers is
accepted from the start. Recording, changing, suspending and removing an acceptance are entries
in the history and can be undone.

A **POA&M item whose status in eMASS is Risk Accepted** is the same kind of record: the STIG
checks (Vuln IDs) and plugins it lists are treated as accepted without entering them again. An
item that lists no specific check accepts no finding; *Risk acceptance* offers to record what it
covers.

What accepted risk does to the numbers is part of the method, and the same for every program:

| Rule | Why |
|---|---|
| An accepted finding is set aside: counted neither as open nor as passing | a risk the Authorizing Official has accepted is a decision, not an open item and not a fix |
| An acceptance may cover CAT I findings and critical or high vulnerabilities | an operating system past end of life is the usual case, and its findings are mostly critical and high |
| An acceptance may cover known-exploited vulnerabilities | it covers what it names; the decision is the Authorizing Official's, and it is listed |
| A POA&M item in status Risk Accepted accepts the checks it lists | it is the record of an accepted risk |
| An acceptance with fewer than 30 days left is flagged as expiring | so that it can be renewed before its findings count as open again |

The register (*Risk acceptance → Register (CSV)*) is what to hand an assessor: each decision, what
it covers, how many findings, who accepted it and until when.

**Operating systems, detected, with a switch each.** Every scan and checklist says what
the host runs, in the scanner's own words ("Linux Kernel 3.10.0-1160.el7.x86_64 on CentOS Linux
release 7.9.2009 (Core)"). That is reduced to the product and its major release (*CentOS Linux
7*, *Microsoft Windows Server 2019*, *Cisco IOS XE 17*), which does not change when the host is
patched. *Risk acceptance* lists the operating systems detected for the ATO with what is open on
each and a box that is a switch, for that ATO alone (the same operating system can be accepted in
one ATO and counted in the next). Ticking it accepts every scan and STIG finding on the hosts that
run it, now and in later uploads; clearing it counts them as open again. Where no acceptance of the
operating system is on file, the tick records one, marked *details needed* until the justification
and the approver are entered, and clearing the tick removes that one. Where an acceptance was
written out, clearing the tick **suspends** it and the next tick puts the same decision back in
effect; the row names it either way. An acceptance past its last day is named on the row with the
day it expired, and is renewed on its own page, not by a tick. An acceptance that names the
operating system with words is matched to the row the way its findings are: against what the
hosts report.

**The pool.** Rules that cannot be fixed are collected before they are decided: on *Remediate*, or
on a rule's own page, *Put in the risk acceptance pool*. Nothing in the pool is accepted; its
findings still count as open. Beside each rule goes the justification and mitigation proposed. The
request is exported as CSV with one line per rule (system, eMASS ID, CAT, STIG and release, Vuln
ID, rule ID, STIG ID, requirement, hosts affected and their names, open and not reviewed,
unresolved since, controls, CCIs, justification, the finding details, the fix the STIG asks for),
as CSV with one line per host and rule, or as an Excel file with both behind a cover sheet to sign.
*Commit* then records one risk acceptance that names every rule in the pool for the whole ATO: its
findings on every checklist on file stop counting as open, and so do the findings of the same
rules on every checklist uploaded afterwards, until the acceptance expires or is removed. The
commit is one entry in the history; undoing it puts the rules back in the pool. One acceptance
names at most 200 rules, so a larger pool is recorded as several ("part 1 of 2" and so on), each
with the same decision; no rule is left out.

## What does not count

Three ticks take something out of the figures without deleting it. Each is per ATO, is recorded
with who made it and when, holds for later uploads, and can be undone from the history.

| | Where | What it does |
|---|---|---|
| **Whitelist a host** | *Vulnerabilities → Hosts and whitelist* | The host's open scan findings leave every count, score, condition and chart, and the host is not expected to be scanned (it leaves the scan-currency figure). The entry names the host, so it holds for every later scan. Its STIG checklists still count. |
| **Whitelist an operating system** | the same page | The same for every host that runs it, including hosts first seen in a later scan. Hosts whose operating system the scan could not identify (appliances scanned without credentials, often) are whitelisted by name, never as a group: a host nobody has looked at yet must not drop out by itself. |
| **Take a STIG out of the metrics** | *STIG posture → STIG library*, the box beside the STIG | Its checklists and results stay on file, marked *not counted*, and leave STIG compliance, the conditions, the controls, the remediation lists and the charts. |
| **Whitelist a software title** | *Software baseline*, the box beside the title | The title is no longer counted as unapproved or unsigned, in this report and in every later one. |

A whitelist is a statement that the findings are not this ATO's to count (an appliance that
cannot be credentialed, a vendor-managed device). It is not a risk acceptance: nothing records
who accepted what. Where an operating system is both whitelisted and risk accepted, its findings
are reported as **risk accepted**: the decision on record takes precedence. Whitelisted findings
are listed on their own (*Vulnerabilities → findings → whitelisted*) with a count on the
dashboard, so what was left out is always visible.

## Capabilities

A capability is something outside the hosts that answers controls: the boundary firewall, the
directory, network access control, the SIEM, the patch service, the facility's physical security.
The catalog has 109 entries in 16 groups. Each maps to CCIs, built from the product's DISA
STIG or SRG (rule → CCI) plus a short curated list of what that kind of technology provides by its
nature. You can add your own (*Capabilities → Add your own*: type the controls or CCIs), copy a
catalog entry to adjust it, or derive one from any STIG `.zip` or XCCDF file (*Add from a STIG*).

**The first group fits any vendor.** *DISA SRGs and generic STIGs* has one entry per kind of
network technology, mapped from the guide DISA writes for it whatever the product: the Firewall
SRG, the Router SRG, the Layer 2 Switch SRG, the Network Device Management SRG, the VPN, IDPS,
Application Layer Gateway, AAA Services, DNS and Central Log Server SRGs, the Network WLAN STIGs,
the Network Infrastructure Policy STIG, the voice and video SRGs and the Unified Endpoint
Management SRG. Use one where a product has no entry of its own: the Firewall SRG entry answers
what any boundary firewall answers once it is configured to the SRG, with the SRG requirement
shown behind every CCI. A vendor's entry, where there is one, is mapped from that product's own
STIG and is the better choice.

**VMware's entries** are mapped from the STIGs VMware publishes itself (the STIG Readiness Guides
of `vmware/dod-compliance-and-automation`) wherever DISA has no STIG for the version: vSphere 8
and 7, Cloud Foundation 9 and 5, the Aria products, Cloud Director, Avi Load Balancer. The same
82 guides are in the STIG library, so the checklists and the CINC Auditor results made from
VMware's profiles read against the controls like any DISA STIG
([importing them](OPERATIONS.md#cinc-auditor-and-inspec-results)).

**Every mapping is proven, not asserted.** A component mapped from a benchmark answers exactly the
CCIs the rules of that benchmark cite: nothing added, nothing left out. A curated item answers the
CCIs of that control item, and for a technology only the ones that state a requirement: a CCI
that merely defines a parameter ("defines the frequency…") belongs in the security plan, not to a
firewall. `docker exec rmfready-app rmfready-entrypoint manage capability_check` compares every one of the 9,607 mappings with its
source and names any difference ([Operations](OPERATIONS.md#checking-the-capability-catalog)).
When a newer release of a STIG or SRG is loaded into the library, the entries mapped from it
follow that release.

Every mapping has a **scope**, and the difference matters:

| Scope | Meaning |
|---|---|
| **System-wide** | the capability enforces the requirement for the whole boundary (a firewall's deny-by-default, the domain's lockout policy) |
| **The device itself** | the requirement is met on the capability's own platform (the firewall's own audit records and accounts) |

Either way the capability answers a CCI nothing else speaks to. **Where a host has a finding open
on a CCI an applied capability maps to, the capability takes precedence** and the control is
[partially satisfied](#control-status) rather than not satisfied. Three rules bound that:

| Rule | |
|---|---|
| A capability takes precedence over a host finding wherever it maps to the finding's CCI | whatever the scope of the mapping, except through the three CCIs below |
| It does so for CAT III, CAT II and CAT I findings alike | the finding itself always stays open in STIG compliance and in the CAT I conditions |
| A partially satisfied control counts as 0.75 of a satisfied control | the requirement is met at one layer and still owed at another |

The three CCIs nearly every STIG rule cites (the configuration settings of CM-6 b, AC-3 and
CM-7 a) take precedence only through a system-wide mapping: otherwise one capability's own
hardening would answer almost every finding of every host. A capability applied as *Evidence
only*, or recorded as *Planned*, never takes precedence.

Applied to an ATO, a capability has: the parts in effect (for example firewall, VPN, IDPS), a
status (*In place* counts; *Planned* is recorded but does not count), how it counts (*As mapped*,
or *Evidence only*), who provides it (system-specific or inherited from another authorization) and
an implementation statement that is shown as the justification on every control it answers. The
page shows, before anything is applied, exactly which controls would become satisfied or partially
satisfied, and which open findings it would take precedence over.

**What it changes can be edited, for that ATO alone.** The catalog says what a product answers in
general; what it answers in your enclave is yours to say:

| On the capability's page | Effect |
|---|---|
| Untick a control under *What it changes* | the capability no longer claims that control here: the control goes back to what the checklists alone show |
| *Controls it also answers* (`SC-7(21)`, `CM-7 b`, `CCI-001097`) | the capability answers those controls here as well, for the whole boundary, with your implementation statement as the justification. A claim never takes precedence over host findings through the three CCIs nearly every rule cites. |
| Untick a rule under *STIG rules it answers* (subtract an SV) | the capability does not answer that rule here: its open findings count as open again, whatever the mapping says. Another applied capability that answers the rule still holds it. |
| *Add rules it answers* (`SV-257777`, `V-257777` or the STIG ID) | the capability answers that rule here although no CCI it maps to reaches it: the rule's open findings are held, and nothing else of the control is claimed |

*STIG rules it answers* lists every rule with an open finding that the capability takes precedence
over, with the number of findings and hosts. A rule is kept by its SV number without the revision
(`SV-257777` for `SV-257777r1155676_rule`), so a choice still holds when DISA revises the rule's
wording; a number that names no rule on file is refused. Each choice shows on the page so that it
can be taken back, every save is one entry in the history, and the edits travel with the
capability when it is applied to another ATO. A rule added by hand is not held by a capability
applied as *Evidence only*.

**The same capabilities for another ATO.** Enclaves usually share a boundary firewall, a directory
and a SIEM. When applying a capability, tick the other ATOs to apply it to in the same step; or on
*Capabilities* use *Apply these to another ATO* to copy what is applied, exactly as it is applied
(parts, status, statement, provider, the controls and rules added or left out). A capability the other ATO already has
is left as that ATO has it unless *replace* is ticked. Each ATO gets its own entry in the history.

## What is on the POA&M

A finding that an **ongoing** POA&M item lists (a STIG rule by its Vuln ID, a vulnerability by its plugin number)
is documented: a plan and a date stand behind it. That does not make it satisfied, and it is not held against the
program either. It is **set aside**: counted neither as open nor as passing, neither for the program nor against
it. It leaves the open counts, the score and the conditions on every page, is marked *On POA&M* with a link to its
item, and the pages say *not counted* of it. A control whose unresolved findings are all listed that way reads
*On POA&M* and is left out of [control satisfaction](#control-satisfaction), like a control an item names. An item
in status *Risk Accepted* makes its findings *Risk accepted*; a completed or cancelled item sets nothing aside: if
the finding is still open, it counts as open.

What is graded is the plan itself. [POA&M health](#poam-health) reads its schedule, its coverage and its quality,
and an overdue item still leaves the condition *No overdue POA&M items* not met. So a weakness that is put on the
POA&M stops counting against STIG compliance, vulnerability management and control satisfaction, and the plan that
now carries it is held to its dates.

Such a finding is never called risk accepted. The Risk Acceptance pages count what an acceptance or an item in
status Risk Accepted covers, and give what the POA&M lists as a figure of its own. A tile that holds both says
*Accepted or on POA&M* and gives the two parts; the finding lists have a status for each.

## Defense in depth

*Since 5.3 the page is **ISSM / SCA → Defense in Depth**, and every share on it is of the applicable controls of
the baseline: a control nothing speaks to counts, as "no evidence". Earlier versions gave the shares of the
controls that had evidence, which flattered a boundary with little on file. The working page (ties, CCIs, the two
CSV sheets) is its* Control detail.

A control is rarely met in one place. Account management (AC-2) is enforced by the directory and
again by each operating system's own settings; boundary protection (SC-7) by the boundary firewall
and again by the host firewall. Every piece of evidence belongs to a **layer**:

| Layer | Evidence |
|---|---|
| Host | STIG results of operating systems and hypervisors |
| Application | STIG results of applications, databases, web servers, browsers |
| Network | STIG results of network devices, and network capabilities (firewall, switch ACLs, NAC, remote access, intrusion detection, proxies) |
| Enterprise services | directory, SIEM, endpoint protection, patch and scan services, DNS, backup, time: as STIG results or as capabilities |
| Facility and program | physical security and programs inherited from the facility or another authorization |

A STIG result's layer is read from its benchmark's title (and can be set by hand on the benchmark's
page in the STIG library); a capability's from the technology of its component, then its category.
A layer **protects** a control when STIG checks at that layer pass for it or an applied capability
answers it.

Where it shows:

* **Each control's page** has a *Defense in depth* section: every layer that says anything about
  the control, what provides it (which STIGs, which capabilities and whether each is system-wide),
  and how many checks pass or are open there.
* **The control list** has a *Layers* column of chips (`Host ✓`, `Net ±` protects with open
  checks, `App !` open checks only, `A` risk accepted only) and can be filtered to controls
  protected at two or more layers, at one, or at a given layer. A control satisfied by STIG results
  that a capability also answers shows **B** (both) on the wall.
* ***Defense in depth*** (5.7) is two questions. **What is at each layer**: the layers from the outside in, with
  the capabilities and STIGs on file at each, and under each layer how it is carried out, in figures with what they
  are a share of (Trellix ePO agents reporting, hosts reporting to Splunk, Active Directory accounts not used in 30
  days, hosts scanned within the window, disk encryption, the host firewall where the program says it is, the
  firmware password, network devices checked against a STIG, the NAC and boundary capabilities), the open STIG
  findings of the layer, and a state (in place; in place, findings open; gap; not evaluated). Every figure leads to
  the list behind it. **What is protected, and by how many layers**: data, accounts, the network path, the endpoint,
  audit; a layer that is *in place, findings open* (or has findings open only) leads to where it is open. The
  family-by-layer grid, the depth bar and the stack of layers with their controls left the page; they are on
  *Control detail* and in its CSV.
* **The dashboard** and the ISSM / SCA overview carry the same split, and every part of it is a link: *No layer*,
  *One layer*, *Two layers*, *Three or more* to the controls of that depth; the controls answered around the hosts,
  on both sides and on the hosts to those controls on *Control detail*.

**What the capabilities are worth** is computed, not asserted: the ATO is scored as it is and again
as if no capability were applied. The difference, per part of the score, is shown on the dashboard
and on the defense-in-depth page.

How much capabilities count is part of the method. It adds nothing beyond a satisfied control
counting as satisfied:

| Rule | Why |
|---|---|
| A control satisfied by a capability alone counts as one satisfied control, whatever the layer of the capability (network, enterprise service, facility or inherited program) | it is satisfied on the strength of the implementation statement, and the control still shows which kind of evidence stands behind it |
| No points are added for defense in depth | the layers are shown; a control protected twice is still one control |
| STIG compliance forgives nothing of a finding a capability answers | the checklist says Open, and the figure should match what an assessor computes from the same checklists. The capability is credited where it belongs, in control satisfaction |
| A capability takes precedence over open CAT III, CAT II and CAT I findings | such a finding leaves its control partially satisfied, not Not satisfied (see [Capabilities](#capabilities)) |
| A partially satisfied control counts as 0.75 of a satisfied control | |
| What Q-Compliance says of a control counts | see [Control status](#control-status) |

## Revision 5 and Revision 4

**Revision 5 is the default**: a new ATO is assessed under NIST SP 800-53 Revision 5 unless you
choose Revision 4 for it. DISA's CCI list names the control for each revision separately, and that
is what is used: 3,849 references for Revision 5 and 2,794 for Revision 4, loaded exactly as DISA
gives them ([`cci_check`](OPERATIONS.md#checking-the-cci-mapping) verifies it). DISA places many
CCIs in only one of the two revisions, and 541 in neither (they still name Revision 3): those are
read by control number, through NIST's "incorporated into / moved to" links where a number was
withdrawn or changed. The *Controls* page says how many checks were read that way, and each
control's page marks those CCIs "by control number".

Control sets, per ATO:

| Set | Revision 5 | Revision 4 |
|---|---|---|
| NIST Low / Moderate / High | the SP 800-53B baseline | the SP 800-53 Revision 4 baseline |
| **DCSA Moderate-Low-Low** | every control CNSSI No. 1253 (29 July 2022, Appendix D) selects for confidentiality Moderate, integrity Low, availability Low: **403 controls** | the DAAPM's table of security controls (386) |
| … with the Isolated LAN, Multi-User Standalone or Single-User Standalone overlay | that baseline, less the controls the DCSA overlay does not select for the type of system, by control number | the same DAAPM table, overlay column |
| Evidence only | whatever has evidence | |
| Custom | the list you upload from eMASS | |
| **The controls Q-Compliance holds for it** | the controls applied to the system in Q-Compliance, as last read. The set follows it: a control applied or taken off there is in or out of the set the next time it is read. Matched by number: where Q-Compliance holds a Revision 4 library and the ATO is Revision 5, a control Revision 5 withdrew counts as the controls it became, and the *Controls* page says how many | the same |

The top bar's "Rev 5 · DCSA M-L-L" and the *Controls* page now say the same thing: under Revision 5
the set is a Revision 5 baseline. The DCSA overlays exist only in the DAAPM (written against
Revision 4), so under Revision 5 they are applied by control number, which is labelled as such.
The set eMASS shows for the system is the authority: where it differs, upload it.
## The score

The score is **the weighted average of five areas, and nothing else**. Each area reads 0 to 100,
and its weight is the share of the 100 points it carries.

| Area | Weight | What it measures |
|---|---|---|
| STIG compliance | 35 | where the CAT I findings stand, and the share of applicable checks that pass |
| Vulnerability management | 30 | how much is open per host, how exploitable it is, and how far past its deadline |
| Control satisfaction | 15 | the share of the controls that count that are satisfied (one on the POA&M or risk accepted is set aside) |
| POA&M health | 10 | schedule, coverage and quality of the plan, once a POA&M has been uploaded |
| Evidence currency | 10 | how recent and how complete the evidence itself is |

An area is in turn the weighted average of its **measures**, two or three each (below). So every
measure carries a fixed number of the 100 points, and loses them in proportion to what it lacks to
100:

    points a measure carries = 100 × (area weight ÷ Σ area weights) × (measure weight ÷ Σ measure weights)
    points it loses          = points it carries × (100 − what it reads) ÷ 100
    score                    = 100 − Σ points lost

*Where the points go* on the dashboard is that sum written out: every measure, what it reads, the
points it carries and the points it loses, the largest loss first, under a total that is 100 less
the score. For an example system:

| Measure | Area | Reads | Loses | of |
|---|---|---|---|---|
| CAT I findings | STIG compliance | 36.6 | −11.1 | 17.5 |
| Severity-weighted compliance | STIG compliance | 81.8 | −3.2 | 17.5 |
| Controls satisfied | Control satisfaction | 83.2 | −2.5 | 15.0 |
| Vulnerability density | Vulnerability management | 86.1 | −2.1 | 15.0 |
| Coverage | POA&M health | 75.3 | −1.0 | 4.0 |
| Schedule adherence | POA&M health | 86.4 | −0.5 | 4.0 |
| Checklist currency | Evidence currency | 89.3 | −0.4 | 3.5 |
| Plan quality | POA&M health | 81.9 | −0.4 | 2.0 |
| Scan currency | Evidence currency | 96.4 | −0.1 | 4.0 |
| Review completeness | Evidence currency | 94.7 | −0.1 | 2.5 |
| Remediation timeliness | Vulnerability management | 100.0 | 0 | 15.0 |
| **Lost in all** | | | **−21.4** | 100 |

100 − 21.4 = 78.6, which is the score. The same arithmetic by area: 35 × 59.2 + 30 × 93.1 +
15 × 83.2 + 10 × 81.1 + 10 × 93.5, divided by 100, is 78.6.

**Nothing is added or taken away afterwards.** Up to 5.5 a failing condition capped the score (79
at most under the conditions it ranked most serious, 89 under the others, lower the worse it
failed). That made the score say something its parts did not: a system with every area above 90
could score 77, and the first open CAT I finding cost twenty points where the second cost a tenth
of one. What a condition watches is already measured by the score, so the cap counted it twice.
The conditions are still checked and still shown: they are [a list beside the score](#conditions),
and they change neither the score nor the rating.

An area with no evidence is left out and the other weights are re-normalised. The score is then
marked **provisional** wherever it is shown, with what is missing: it is what was uploaded that
scores, not the system. One area can be **not in use** instead: [POA&M health](#poam-health),
until a POA&M has been uploaded for the ATO. It is left out the same way, and the score is not
provisional for it.

**Severity weights** (10 / 4 / 1 for CAT I / II / III) apply throughout: one CAT I
outweighs ten CAT IIIs, so a few serious findings cannot hide behind many passing low ones.
Scanner severities map to categories as critical and high → CAT I, medium → CAT II, low → CAT III.

### The rules the score keeps

* **It adds up.** The score is the weighted average of the areas as they are printed, and an area
  the weighted average of its measures as they are printed: every figure is rounded to a tenth
  before it is used, a half upwards, and the average is worked in decimal. Anybody can check a
  score with the figures on the page and get the figure on the page. The ledger is worked exactly
  and rounded from the top down: the points the areas carry add up to 100.0 and the points they
  lose to 100 less the score; inside an area the measures add up to the area. No line loses more
  than it carries, a line that is exact is never moved, and a line differs from its own rounding
  by a tenth at the most, where the column would otherwise not add up.
* **It stays inside its parts.** An average is never under its lowest part nor over its highest.
  Areas that all read 90 or more cannot make a score under 90; a score of 78 means some area reads
  78 or less, and the ledger says which.
* **No cliffs.** No rule drops the score at a threshold, and no count has a step in it: on a
  hundred hosts with nothing else wrong the first open CAT I finding costs under half a point
  (100 to 99.6) and the forty-first a tenth (93.5 to 93.4). One kind of figure still moves in
  large steps, by its nature: **a share taken over very few things**. With one item on the POA&M
  and one weakness that needs a plan and has none, coverage is 1 of 2: it loses 2 of the 4 points
  it carries (the hundred-host system with its one open CAT I finding reads 97.7, still Superior),
  and an item that answers the weakness gives them back (99.7). With twenty items on the plan the
  same weakness costs a fifth of a point (99.5). The step is bounded by what the measure carries,
  which the ledger prints. **One step is there by decision**: POA&M health joins the score with
  the first POA&M item on file, at whatever it then reads ([POA&M health](#poam-health)).
* **Nothing that is fixed lowers a figure.** Closing a finding, patching, bringing a scan or a
  checklist up to date, satisfying a control, writing a plan for a weakness and completing an item
  of the plan each leave every measure where it was or better. Every measure is taken over
  something that keeps what was fixed: the hosts, the applicable checks, the controls with
  evidence, the plan on file. None is a share of what is still open. A share of what is still
  open goes *down* when the items in good standing are closed first (patch the vulnerabilities
  that were inside their deadline and the late ones become a larger share of the rest), so a
  figure built that way would punish the work it is meant to show. Three things are not fixes and
  can lower a figure: time (a completed item leaves the plan that is graded when the look-back
  ends, after a year), a decision (an item that is risk accepted leaves the schedule the rest is
  graded on), and the first POA&M uploaded for an ATO, which brings POA&M health into the score.
* **Work shows wherever a system starts from.** A count per host (open CAT I findings, weighted
  vulnerabilities, late findings) is read on a **doubling scale**: each time the count halves, the
  figure rises by about the same amount, from a system that was never hardened down to its last
  finding.
* **A system and its double score the same.** Counts are per host, so that systems of different
  size compare fairly and adding clean hosts cannot hide a few neglected ones.
* **One scale.** Every figure from 0 to 100 (the score, an area, a measure, a share on the
  inspection checklist) is read on the same five bands, in the same colours
  ([The grading scale](#the-grading-scale)).
* **What the number cannot say is said beside it.** Evidence that is missing (the score is then
  provisional), an area that is not in use and the conditions that are not met are stated next to
  the score. None of them changes the number or the rating.

### Why a weighted average

The alternatives were weighed against two things a grade has to do: follow from its parts, and be
explainable to the person who is graded.

* **Deducting from a starting value** is how DoD scores NIST SP 800-171 (start at 110, take off 5,
  3 or 1 for each requirement that is not met; no partial credit; the result can be negative). It
  suits a list of requirements that are each met or not. The five areas here are rates and counts
  per host, and a deduction per finding would make a large system score worse than a small one in
  the same state.
* **A cap or a gate inside the number** (5.5) lets a prerequisite decide the score. It produces
  cliffs: a published study of New York City's restaurant letter grades found inspection scores
  bunched just inside the grade boundary, which is what a step in a scale does to the people
  graded on it. And it breaks the rule that a total lies between its parts, the property
  aggregation theory calls internality.
* **A geometric average** (the Human Development Index since 2010) lets a strong area make up for
  a weak one less than an arithmetic average does. It cannot be taken apart into points per
  measure, and one area at nought makes the whole nought.
* **A weighted arithmetic average** is the one form that can be taken back apart: the OECD and
  JRC's *Handbook on Constructing Composite Indicators* asks of a composite that it can be
  decomposed "back to the details", and this is what the ledger does. What it allows, a strong
  area making up for a weak one, is answered by keeping the checks an assessor makes first apart
  from the number, as a list beside it ([Conditions](#conditions)). The published schemes that
  have both a score and prerequisites keep them apart as well: CMMC asks for a minimum score *and*
  for certain requirements never to be left on a POA&M; LEED has prerequisites and points.

The same handbook says of weights that they are value judgements, to be stated and tested. They
are stated on the page *How the score is worked out* with the reason for each, they are the same
for every program.

### STIG compliance

Two figures, half each:

* **CAT I findings.** Open CAT I findings ÷ hosts with a checklist, mapped to a score on the
  doubling scale (the curve: 0 per host → 100, 0.05 → 90, 0.15 → 80, 0.3 → 70, 0.6 → 60,
  1 → 51, 2 → 40, 3 → 33, 6 → 21, 10 → 12, 20 → 0, straight lines between). The curve is set on
  the [grading scale](#the-grading-scale), so that its figure means what the same number means
  everywhere else: Superior ends at one open CAT I finding for every twenty hosts, Commendable at
  about one for every seven, Satisfactory at about one for every three. It is strict because CAT I
  is the most severe of DISA's categories, and because nothing else holds the
  score down for one any more: this figure does that work alone. It is counted per host and kept
  apart from compliance because a share
  hides what is few: a hundred open CAT I findings among twenty thousand passing checks barely
  move a percentage, and closing them barely moves it back. Here every CAT I finding that is
  closed shows, and passing checks cannot dilute the ones that are open. A check nobody has
  reviewed is not counted here (it is counted by compliance and by review completeness); a finding
  under a risk acceptance or [on the POA&M](#what-is-on-the-poam) is set aside. Where no CAT I check applies at all, this figure is left
  out and compliance is the whole part.
* **Severity-weighted compliance** = Σ weight × Not-a-Finding ÷ Σ weight × applicable. Applicable
  means Not a Finding + Open + Not Reviewed; Not Applicable checks are left out, and so are checks
  under a [risk acceptance](#risk-acceptance) or [on the POA&M](#what-is-on-the-poam), which are
  set aside, and the checks of a STIG [taken out of the metrics](#what-does-not-count). A Not
  Reviewed check counts as open: a check nobody has reviewed is an unknown. A finding that a
  capability takes precedence over still counts in full here ([Defense in depth](#defense-in-depth)).

What closing CAT I findings is worth, on a system of forty hosts with nothing else wrong (a POA&M
is on file, and its one item names the control the rule belongs to):

| Open CAT I findings | per host | CAT I figure | STIG compliance | Score | |
|---|---|---|---|---|---|
| 600 | 15 | 6.0 | 45.7 | 81.0 | B |
| 240 (never hardened) | 6 | 21.0 | 57.6 | 85.2 | B |
| 140 | 3.5 | 31.0 | 63.8 | 87.3 | B |
| 40 | 1 | 51.0 | 75.0 | 91.3 | A |
| 12 | 0.3 | 70.0 | 84.9 | 94.7 | A |
| 4 | 0.1 | 85.0 | 92.5 | 97.4 | A |
| 2 | 0.05 | 90.0 | 95.0 | 98.3 | A |
| 0 | 0 | 100 | 100 | 100 | A |

Each step down the table is real work, and each one shows: in the CAT I figure most, in the area,
and in the score by what the area carries. The table is also the plainest picture of what an
average allows. A system that was never hardened and is perfect in everything else reads B: four
areas at 100 make up for one at 58. No real system looks like that (the same findings leave
controls not satisfied and weaknesses without a plan), but it is the reason the open CAT I findings are listed under the score, with their count
and a link to them, wherever the score leads a page ([Conditions](#conditions)).

### Vulnerability management

Two figures, half each (70 / 30 up to 5.5). What is open is the exposure; what is late is what the
published programs judge a patch process by (FedRAMP escalates on the count of late findings, not
on how many are open). Neither has a claim to weigh more, so neither does.

* *Density* (findings, whichever way a person has the pages count vulnerabilities, 5.4.1): severity-weighted open findings per scanned host (findings that are risk accepted or on the POA&M, and
  [whitelisted](#what-does-not-count) hosts with their findings, left out), mapped to a score on
  the doubling scale (the curve: 0 → 100, 5 → 90, 15 → 80, 30 → 70, 60 → 58, 120 → 44,
  250 → 29, 500 → 15, 1,000 → 0, straight lines between). **Not every finding of a severity is the
  same risk**: one the scanner marks as known exploited (CISA's KEV catalog) counts twice, one
  with a public exploit one and a half times.
* *Timeliness*: severity-weighted findings **past their deadline** per scanned host (30 days
  for critical and high, 90 for medium, 180 for low), mapped to a score by a second curve
  (0 → 100, 1 → 92, 5 → 75, 10 → 64, 20 → 52, 40 → 39, 80 → 27, 150 → 14, 300 → 0): one
  late critical or high finding on every tenth host is 92, one on every host 64. **A finding that
  is a day late is not one that was left for a year**: a late finding counts once for every full
  deadline it has outlived, up to three (a critical finding counts once from day 30, twice from
  day 60, three times from day 90). A finding's age runs from the first scan that reported it.
  Lateness is counted per host and not
  as a share of the open findings: patching the findings that are still inside their deadline
  leaves this figure where it is, and patching a late one raises it.

### Control satisfaction

(satisfied + 0.75 × partially satisfied) ÷ the controls that count. The controls that count are
the ones with evidence that are satisfied, partially satisfied or not satisfied.

**What is on the POA&M is set aside.** A control that is on the POA&M is not satisfied, and it is
not held against the program either: the weakness is documented with a plan and a date, and the
plan is graded by POA&M health. Such a control is left out of the share altogether, out of what is
counted and out of what it is counted against. A control whose findings are risk accepted is set
aside the same way: the acceptance is the Authorizing Official's decision, not a fix. (Up to 5.5 a
control on the POA&M counted as half a satisfied control and a risk-accepted one as a whole one.)
With 40 controls satisfied, 4 partially satisfied, 6 not satisfied, 8 on the POA&M and 2 risk
accepted, the area reads (40 + 0.75 × 4) ÷ (40 + 4 + 6) = 86.0. Where every control with evidence
is on the POA&M or risk accepted, nothing is left to take a share of: the area reads *not counted*
and takes no part in the score.

A control whose status is the one Q-Compliance gives it ([Control status](#control-status)) counts
like any other of that status. A control satisfied by a capability alone counts as one satisfied
control, and no points are added for defense in depth ([Defense in depth](#defense-in-depth)).
Controls with no evidence are left out and reported as coverage: policy and procedural controls
are assessed from the security plan and interviews, which this tool does not hold.

### POA&M health

**Not in use until a POA&M has been uploaded.** While no POA&M item is on file for an ATO, the
POA&M is not in use for it. The area is not scored and takes no part in the score; the other four
areas share its ten points in proportion (STIG compliance then carries 38.9 of the 100 points,
vulnerability management 33.3, control satisfaction 16.7 and evidence currency 11.1); the three
conditions that ask about the POA&M are not evaluated; and the score is not provisional for it.
The dashboard says so in one line: *POA&M health is not in use: no POA&M has been uploaded.*

From the first item on file the area counts in full, with its ten points, at whatever it reads.
**This first upload can move the score by a step, up or down.** It is the one place where the
rule against cliffs gives way, and it does so by decision: an empty POA&M means the POA&M is not
being used, and nothing of it is counted until one is uploaded. A system of forty hosts with
twelve open CAT I findings and nothing else wrong reads 94.1 without a POA&M. With a first POA&M
of one item that answers the weakness it reads 94.7; with one item that does not, 92.7; and where
that one item is also past its date and has no full plan, 86.7. After the first item nothing
steps: the three figures below move with each item.

The area grades **the plan on file**: the ongoing items together with the ones completed in the
last 365 days. An item that was completed is a commitment kept, so it stays in the count for a
year instead of dropping out of it. Three figures, weighted 40 / 40 / 20:

* *Schedule adherence* = 1 − overdue ÷ (ongoing + completed), weighted by severity.
* *Coverage* = plans on file ÷ (plans on file + weaknesses that need a plan and have none). Plans
  on file are the ongoing, the risk-accepted and the recently completed items; what needs a plan
  is every open CAT I STIG rule, every critical or high plugin past its deadline and every control
  that is not satisfied.
* *Plan quality* = (ongoing items with a completion date, a responsible office and at least one
  milestone + completed) ÷ (ongoing + completed).

Completing an item, or fixing a weakness that had a plan, leaves all three where they were or
raises them; a weakness with no plan lowers coverage until it has one or is fixed. Marking an item
completed while its weakness is still open does lower coverage, and the weakness counts as open
again in its own area: it is then without a plan. An export that gives no completion date says
only that an item is completed; the day it was first seen completed is kept across uploads.

A POA&M that is on file and holds nothing that is graded (its items were all completed longer ago
than the look-back) is still in use. No item is late and none is short of a plan, so those two
figures read 100, and coverage alone says that weaknesses are waiting for a plan: with one
weakness and no plan for it the area reads 60.

### Evidence currency

Blends assets scanned in the last 30 days, assets with a checklist from the last 90 days, and the
share of checks reviewed, weighted 40 / 35 / 25. **Evidence that is a little late is not evidence
that is missing**: an asset whose scan or checklist is up to one further period late counts half,
and nothing after that. Whitelisted hosts are not expected to be scanned and are
left out of the first figure. Whether a scan ran with credentials is not graded: network
appliances are scanned without them as a matter of course. (A scan that lost its credentials still
closes nothing: a finding is only closed by a scan that could have seen it.)

## Conditions

Ten conditions are checked beside the score. Each is a threshold on something the score already
measures, and **none of them changes the score or the rating**: the rating is the band the score
falls in and nothing else. The list is there to be read. It is the checks an assessor makes
first, each *met*, *not met* or *not evaluated yet*, so that what stands behind a figure can be
seen without working through the arithmetic.

| Condition | Not met when |
|---|---|
| No open CAT I STIG findings | any CAT I finding is open (one that is risk accepted or on the POA&M is set aside and is not counted) |
| No critical or high vulnerabilities past their remediation deadline | any is older than 30 days |
| Every open CAT I finding and every late critical or high vulnerability is on the POA&M | one has no active POA&M item |
| No open findings on CISA's Known Exploited Vulnerabilities list | any is open |
| Assets scanned within the scan-age limit | under 95 % of the assets that are not whitelisted were scanned in the last 30 days |
| Assets with a current STIG checklist | under 95 % have a checklist from the last 90 days |
| STIG checks left Not Reviewed | over 2 % |
| No overdue POA&M items | any ongoing item is past its date |
| Every control that is not satisfied is on the POA&M | one is not (a partially satisfied control is answered and needs none) |
| No risk acceptance past its expiry date | one has run out (listed only where an acceptance is recorded) |

**Not evaluated yet.** A condition whose evidence is not on file is shown as such and is not
counted as met. The three that ask about the POA&M (*Every open CAT I finding … is on the POA&M*,
*No overdue POA&M items* and *Every control that is not satisfied is on the POA&M*) are not
evaluated until a POA&M has been uploaded for the ATO. The ones about STIG findings wait for a
checklist, the ones about vulnerabilities for a scan.

**How far a condition is satisfied (5.7).** The printed report shows a condition that is not met
with how far it is satisfied, in place of *Not met*: the share of what the condition asks about
that is as it asks. It is rounded down, so that a condition that is not met never reads 100 %, and
it is given to a tenth under 10 % and from 99 %. It is a figure to read: like the condition
itself, it changes neither the score nor the rating.

| Condition | Satisfied: the share of |
|---|---|
| No open CAT I STIG findings | the CAT I checks that are not a finding, of those that are not a finding or open |
| No critical or high vulnerabilities past their remediation deadline | the open critical and high findings that are inside their deadline |
| Every open CAT I finding and every late critical or high vulnerability is on the POA&M | the open CAT I rules and late critical or high plugins that are on it |
| No open findings on CISA's Known Exploited Vulnerabilities list | the open scan findings that are not on the list |
| Assets scanned within the scan-age limit | the assets scanned in time (the condition's own figure) |
| Assets with a current STIG checklist | the assets with a current checklist (the condition's own figure) |
| STIG checks left Not Reviewed | the applicable checks that were reviewed |
| No overdue POA&M items | the ongoing items that are not past their date |
| Every control that is not satisfied is on the POA&M | the controls with evidence that are not left without an item |
| No risk acceptance past its expiry date | the acceptances that have not run out |

**Under the score.** A scorecard says where the ATO stands in a word or two: *Not passing* (the
score is under 70, where Satisfactory starts), *Provisional* (a kind of evidence that is expected
has not been uploaded, and the score is what the rest earns) or *Passing*. No condition changes
the standing. Under it the dashboard has one line, **To fix**: each condition that is not met in a
few words with its count (*11 open CAT I STIG findings*, *18 overdue POA&M items*), each a link to
the page it is fixed on. The one whose fixing is worth the most points comes first; the line
holds the first four and then *N more*, which leads to the card *Conditions* with the whole list.
The table of all programs names the first three of each program, the ISSM / SCA tables say
*N to fix*, the status page lists them under *To fix*, and the printed report has the chapter
*Conditions*. The pages say what is there and where it is fixed. They do not say what an assessor
will or will not pass.

**Why beside the score and not in it.** The schemes that have both a score and a prerequisite
keep them apart. CMMC (32 CFR 170.21) asks for a minimum assessment score *and* forbids leaving
certain requirements on a POA&M whatever the score. DoDI 8510.01 does not take points off for a
non-compliant control at a high or very high level of risk: it takes the plain authorization away
(an ATO with conditions then needs the Component CIO). DCSA's security review rating starts from
conformity first and scores second. In each the number says how good the whole is and the
prerequisite says what must be dealt with regardless; a prerequisite bent into the number makes
the number say something its parts do not. What a prerequisite decides is the Authorizing
Official's to decide, so here the list decides nothing: it is shown, and the score and the rating
are left to the arithmetic.

**What meeting a condition is worth.** For every condition that is not met the card *Conditions*
states the points the score gains once it is met the way it normally is (the findings closed or
patched, the missing POA&M items written, the evidence brought up to date). It is computed by
scoring the system again with that weakness fixed, so it is what the same work does to the
measures. It is an estimate, and a careful one: closed findings are not assumed to satisfy any
control.

The known-exploited mark is read from the scan file (the plugin's CISA KEV attribute). The
application carries no list of its own, so a scanner with an old plugin feed under-reports it.

A vulnerability inside its remediation window is ordinary patching and needs no POA&M item. Once
it has outlived the window it is a known, unremediated weakness, and that is when it must be on
the POA&M. An open CAT I STIG finding needs an item from the day it is found: one that names its
Vuln ID (the finding is then [set aside](#what-is-on-the-poam)), or one that names its control
without listing specific checks (the finding stays open, with a plan).

Scores recorded before 5.6 are scored again from the evidence stored with them, once, so that the
trend is one line and not two: the history shows what each day's evidence scores under the rules
in force now.

## The grading scale

Every figure from 0 to 100 is read on **one scale of five bands**, wherever it is shown: the
posture score, each area, each measure in the ledger, and each share on the inspection checklist.

| Grade | Rating | Reads | | Colour |
|---|---|---|---|---|
| **A** | **Superior** | 90 and above | passing | dark green |
| **B** | **Commendable** | 80 to 89.9 | passing | green |
| **C** | **Satisfactory** | 70 to 79.9 | passing | yellow |
| **D** | **Marginal** | 60 to 69.9 | not passing | orange |
| **F** | **Unsatisfactory** | under 60 | not passing | red |
| – | **No data** | nothing has been uploaded | | grey |

The letter and the word are two names for one band. The words are the five ratings DCSA gives a
security review ("superior, commendable, satisfactory, marginal, or unsatisfactory"); the
ten-point bands are the ones a letter grade is ordinarily read on. There is no plus or minus:
research on grading scales finds that readers tell four or five levels apart reliably and that
finer steps add "only the illusion of precision", and the number is printed beside the band for
anybody who wants to see it move.

Up to 5.5 three scales lay on the same number: eleven letter grades with their own boundaries,
four ratings, and colours that changed at 90, 80, 70 and 60 whatever the ratings were set to. An
area could be a green "B+" on one page and a yellow "Satisfactory" on another. There is one
definition now: the letter, the word and the colour are read from the
same four thresholds on every page, and the thresholds are part of the fixed method.

The dashboard shows the whole scale with the ATO's place on it, and the points to the next band.
A posture rated Satisfactory or better is **passing**. The rating is the band the score falls in:
no condition and no setting holds it or moves it.

The rating is this tool's summary of the evidence it was given. The authorization decision is
the Authorizing Official's, and a DCSA security rating is DCSA's.

## A fixed method

Nothing in the method can be changed on any page, by anybody. The weights, the curves, the
deadlines, the credits, the thresholds of the conditions and the bands of the scale are
the same for every program on every
installation. Up to 5.5 an administrator could change them on a page called *Tailoring*. That page
is gone: a method that a program can adjust may be seen as the program altering its numbers,
and a grade that the graded program can adjust is a grade nobody else has a reason to believe. A
parameter now changes with a release, where it is argued for in this document, and it then
changes for everybody at once.

*How the score is worked out* (*Administration → Grading*, at `/scoring/`) is the method as the
application reads it, in the order somebody reads who has to explain a grade: the method in short,
one worked example scored as the page is opened, what each part follows, and then the score, the
rating, what a finding weighs, each of the five areas, risk acceptance and the POA&M, and the
conditions, every number with its reason. Everybody
who is signed in can read it and nobody can change it. The old address `/tailoring/` leads to it.

What an installation stored as its tailoring up to 5.5 is ignored: the row is left in the
database and is not read. A program that had tailored its method is scored by the fixed one from
the first start of 5.6, and its history is scored again with it.

## Where the parameters come from

The parameters follow how DCSA assesses a system; they are this tool's, not a DCSA rule. The Risk
Management Framework has no numeric grade: the Authorizing Official determines the risk and decides
whether it is acceptable (NIST SP 800-37 Rev. 2, Tasks R-2 and R-4), and DoDI 8510.01 of 19 July
2022 names the decisions (section 3.2.f): an authorization to operate, one with conditions, an
interim authorization to test, or a denial. The words "score" and "grade" do not occur in
SP 800-37, in DoDI 8510.01 or in SP 800-53A. The score is an aid to the people who prepare and
assess a package. It is not the Authorizing Official's decision.

The page *How the score is worked out* carries this list as a table ("What it follows": the part
of the method, the source, what the source says). Where no standard gives a number, the number is
the application's own choice, and the table and this list say so in those words. A document is
cited by a task, a section or a table that was read, in the edition named. The parameters lean on:

* **The DAAPM** (DCSA Assessment and Authorization Process Manual), Version 2.2 of 31 August 2020,
  the edition the parameters were checked against. The self-assessment is run with DISA's SCAP
  Compliance Checker and the applicable STIGs (Task A-1); a control is compliant, non-compliant or
  not applicable (Task A-6); the POA&M "addresses all non-compliant controls" (Task A-7); the
  on-site assessment includes the manual and the Not Reviewed checks and identifies
  "remediation/mitigation actions for the POA&M" (Task A-10); a POA&M identifies tasks, resources,
  milestones, scheduled completion dates and mitigating actions (Task A-12); the AO applies an
  ATO, an ATO with conditions, an IATT or a DATO (Task R-6); the frequency of monitoring follows
  the continuous monitoring strategy the AO approved (Task M-1). The M-L-L control table and its
  overlay are Appendix A of the same edition. DCSA now has cleared contractors follow its
  Assessment and Authorization Guide (DAAG), which it distributes through NISP eMASS: the method
  was not checked against the DAAG. Where the edition or the Continuous
  Monitoring Strategy your ISSP works to asks for something else, the score here is still worked
  out the way this document says: read it as this tool's summary, not as the assessment.
* **The application's own choice**, because no standard weighs one kind of evidence against
  another or turns a count of findings into a number: the five weights, the curves, the mixes
  inside an area, the credit for a partially satisfied control, how long a completed POA&M item
  stays in the plan, the credit for evidence one period late, the thresholds of the conditions,
  and what the score does while evidence is missing (a provisional score; POA&M health not in use
  until a POA&M is uploaded).
* **DISA's severity categories** (Vendor STIG Process, Version 4 Release 1, 15 August 2022,
  Table 4-2): the exploitation of a CAT I weakness "will directly and immediately result in loss
  of confidentiality, availability, or integrity"; that of a CAT II weakness "has a potential to
  result in" such a loss; a CAT III weakness "degrades measures to protect against" it. The table
  gives the categories no weights: the weights 10 / 4 / 1, and that a critical or high scan
  finding weighs what a CAT I does, are the application's own choice.
* **Remediation deadlines** of 30 / 90 / 180 days are the days FedRAMP gives its providers
  ("Critical and High risks ... within 30 days of discovery, Moderate risks within 90 days of
  discovery, and Low risks within 180 days of discovery"); to use them here is the application's
  own choice. They are not days DoD or DCSA set: DoDI 8531.01 (15 September 2020, section 3.5)
  sets no number of days, and the DAAPM (Appendix A, SI-2 c) has security updates installed
  "within thirty (30) days of the release", whatever the severity. CISA's directives set other
  days for federal civilian agencies and do not apply to national security systems.
* **Evidence currency**: a scan every 30 days follows the DAAPM (Appendix A, RA-5 a: "at least
  monthly") and DoDI 8531.01 (section 3.6.d: monthly scans, for DoD Components, to monitor
  systems after a remediation). A checklist
  every 90 days follows the DAAPM's example of continuous monitoring (Appendix A, CA-7: "SCAP
  with associated benchmarks conducted quarterly"). The frequency a system is held to is the one
  in its own continuous monitoring strategy (Task M-1): one period for every program is the
  application's own choice.
* **Control status**: a finding of an assessment is "satisfied" or "other than satisfied" (NIST
  SP 800-53A Rev. 5, section 3.3), and a control is compliant, non-compliant or not applicable
  (DAAPM Task A-6). The partially satisfied status and its credit are the application's own
  choice.
* **Risk accepted, or on the POA&M**: a risk is answered by accepting it or by mitigating it, a
  planned mitigation is tracked in the POA&M, and the acceptance of risk is the Authorizing
  Official's and cannot be delegated (NIST SP 800-37 Rev. 2, Tasks R-3 and R-4). That such a
  finding counts neither for nor against is the application's own choice.
* **CNSSI No. 1253** (Categorization and Control Selection for National Security Systems,
  29 July 2022), Appendix D, for the Revision 5 Moderate-Low-Low baseline. The table is read from
  the published PDF and checked against NIST's catalog and SP 800-53B. DCSA's own guide has changed since
  the DAAPM (cleared contractors now follow the DCSA Assessment and Authorization Guide) and DCSA
  decides which revision and which control set a given system is assessed against: compare the
  set here with what eMASS shows for the system, and upload that list where they differ.
* **The rating words** (Superior, Commendable, Satisfactory, Marginal, Unsatisfactory) are the five
  ratings DCSA gives the security review of a cleared contractor's facility (Security Rating Score
  Process, effective 1 October 2024). DCSA's own scale is not this one: a review in general
  conformity starts at 100 points, and Satisfactory is 100 to 130, Commendable 131 to 150,
  Superior 151 to 160. It rates a facility's security review, not a system. The bands here, their
  thresholds, the letters and the pass mark are the application's own choice.
* **DISA's CCI list** for which requirement belongs to which control in each revision, and
  **NIST's OSCAL catalogs** for the controls, baselines and withdrawn-control successors.
* **DISA's SRG-STIG library** (October 2026) for every benchmark's rules, severities and CCIs, and **VMware's STIG Readiness Guides** for the VMware products
  DISA has no STIG for.
* **The capability catalog** is this project's reading of DISA's STIGs and SRGs and of VMware's
  guides (`capability_check` proves the loaded mappings against their sources). A mapping
  is a starting point for your implementation statement, not an assessor's finding: check the ones
  you rely on, and use the capability's page to take out what does not hold in your enclave.
* **CISA's Known Exploited Vulnerabilities catalog** for why a known-exploited finding weighs more
  than its severity: Binding Operational Directive 22-01 (3 November 2021) gave federal civilian
  agencies two weeks for a vulnerability in the catalog, and BOD 26-04, which replaced it in June
  2026, has whether a vulnerability is in the catalog among the four questions that set its
  deadline. Neither applies to national security systems and neither gives a weight: the two
  factors are the application's own choice.
* **How the score is put together** (5.6) rests on:
  * the OECD and JRC *Handbook on Constructing Composite Indicators* (2008) for a composite that
    can be taken "back to the details", for weights as stated value judgements with a sensitivity
    analysis, and for the warning against counting one thing twice;
  * the property aggregation theory calls internality (an aggregate lies between its lowest and
    its highest part), which a capped score does not have;
  * NIST SP 800-55 (2024 edition) for measures that are obtainable and repeatable; it prescribes
    no formula for combining them, and neither does any DoD issuance, so the formula here is this
    tool's and is stated in full;
  * the DoD NIST SP 800-171 Assessment Methodology and CMMC (32 CFR 170.21, 170.24) for a score
    kept apart from its prerequisites;
  * DoDI 8510.01 (section 3.2.f) and NIST SP 800-37 Rev. 2 (Task R-4) for a decision that is
    taken on risk and not on a number (neither contains a score, and DoDI 8510.01 does not
    mention a CAT I finding), and the DAAPM (Task R-6: "An ATO cannot be issued if a non-compliant
    security control has a HIGH or VERY HIGH residual risk level") for why the open CAT I
    findings are the first condition on the list;
  * DCSA's security review rating and LEED's prerequisites for the same separation outside DoD;
  * studies of letter grading (New York City's restaurant grades for what a step in a scale does;
    Guskey for how many bands a reader can tell apart) for a scale of five bands with no cliffs.
