# The inspection readiness checklist, System verification, and how each item is answered

RMF Ready carries the **2026 Consolidated MR-Inspection Readiness Checklist** as a working part of the
application: every item of every tab, answered once per ATO, with what the data on file says of it standing beside
the question. The checklist that ships names no site, so it serves any program; a program that keeps a workbook of
its own loads it in place of this one. This document says what the checklist holds, how each item is answered,
where the IT self-inspection and the ISSM checklist overlap, and what System verification adds.

Pages: **Inspection Checklist**, the fourth tab at the top (5.6), with one page in the menu on the left:
**Checklist** (where it is answered, assessed and signed off: one page for the ISSO, the ISSM, the validator and
the SCA, each doing on it what their role may); **ISSO → Overview → To do** (what to do next for
an ATO); **ISSO → Systems → Health → Approved versions** (System verification). Up to 5.5 the checklist was a page
of *ISSO → Overview* and, for an assessor, of *ISSM / SCA → Reviews*; those addresses still open it.

## Since 5.7: only what the data answers, answered by itself

* **The checklist lists the items the data answers**, in whole or in part (*Automated* and *Pre-filled*: 45 of the
  ISSM checklist's 70 items, 13 of the IT self-inspection's 21). The items nothing on file can answer (a letter, a
  binder, a walk-through) are not listed, counted or exported, and the CPSO review, which is all such items, is not
  shown. The page says how many are left out. An administrator lists them again with **Show manual checks**
  (*Administration → Settings → Inspection checklist*). An answer given to one of them before is kept.
* **Where the data answers an item plainly, the answer is applied by itself**: no button. It is applied when a page
  that shows the answers is opened (the checklist, *To do*, System health, *Approved versions*, the export, a
  sign-off), once for each state of the data and each day (`services.sync`). Such an answer is the data's own
  (`Response.from_data`): it names nobody, reads *from the data*, follows the data to its other answer when the data
  changes, and goes back to *Not answered* when the data no longer answers plainly. A person's answer replaces it and
  stands: where the data then says otherwise, the item says so (*Answer differs from the data*), and *Use the data's
  answer* takes the person's answer back. The data's answers are not carried to the same question of another
  checklist (that item reads the same data itself, or needs a person). Each application is one entry of the audit
  log (`readiness.answered_from_data`, with the items). An answer the data changes after a sign-off changes nothing
  of the sign-off, which is kept as it stood; the sign-off counts it among *changed since this sign-off*.
* **Three filters**: *All*, *Not answered*, *Data says no*. *Answer differs from the data* and *Borne out by the
  data* are tiles that open their own list; *System health* leads to its own items. A list opened that way is named
  beside the three, with a cross to leave it.
* **SCA review needed** (*Administration → Settings*, off by default): on, the SCA concurs or does not with each
  answer and the SCA sign-off waits for all of them, as before. Off, nothing waits for the SCA: no SCA column, tile,
  filter or count on the checklist, no checklist answers awaiting review on *All programs → Status*, no SCA columns in
  the export; the SCA may still sign the checklist off.
* **Neither switch moves a score.** The inspection checklist is no part of the posture score, and *Borne out by the
  data* is the mean of the items the data measures, which a manual item never is. The switches are the
  installation's, set by an administrator and audited (`readiness.options`); no program sets them.

## The first page of an ATO

Choosing an ATO opens *ISSO → Overview → To do* (the page is headed *Readiness*): is it
ready for an inspection, is it secure, and what to do next.

* **Three figures**: the checklist (answered of how many, how many the data says no to, how many were answered
  from the data, and how many are automated and pre-filled), the systems (healthy, needing attention, not verified; drives
  encrypted, agents reporting, signatures current; open CAT I and critical), and the network (assets on file, what
  is on the network and on no list, what nothing has seen for 90 days, how many devices have their own output on
  file).
* **What to do next**, the most pressing first, each with the one click that does it: open CAT I and critical
  findings; systems without an encrypted drive, with old signatures, with an agent that does not report; addresses
  on the network that are on no list; checklist items the data says no to; computers no host scan has read (*Scan them*, where a credential is on file); network
  devices without their own output; subnets no discovery has asked in 35 days; assets not seen in 90 days; answers
  that differ from the data; what is written of the network that the network says otherwise.
* **Where the answers come from**, and how fresh each is: host scans, vulnerability scans, STIG checklists, Trellix
  ePO, the network devices' own output, discoveries.
* **The checklist, section by section**: answered, what the data says no to, what was answered from the data.

The scores behind the rating, their trend and the breakdown by area are one page up in the menu: *ISSO → Overview →
Score*.

## What the workbook holds, and what became of each tab

| Tab | State | Read as | Items |
|---|---|---|---|
| `Revised Updates` | visible | the **ISSM / ISSO Inspection Readiness** checklist. Its `MR` column marks the items that are also part of the Management Review: 35 of 70. | 70 |
| `IT` | visible | the **IT self-inspection** (the Classified IT Management Review Checklist) | 21 (19 numbered, plus 15a and 17a) |
| a site's reference sheet (a tab with an *Additional resources* column) | any | **left out**, and named as left out. It is one site's: its shares, its people, the versions its own board approved, numbered by a revision of the checklist only that site can tie to today's. | – |
| `CPSO` | **hidden**, dated 2023 | the **Program Security Management Review** (area appearance 5, management continuity book 20, personnel security 1, Top Secret control 7, compliance items 6). Physical and program security: every item is manual. Carried as a third checklist and marked as read from a hidden tab. | 39 |

Three things about the checklist that ships, and are worth knowing:

* **It names no site.** The questions are those of the 2026 workbook. What pointed at one site's shares, group
  policy objects, SharePoint pages, applications and standard operating procedures was taken out of them in 5.0,
  so that the same checklist serves any program: sixteen items lost a pointer or had it replaced by neutral words
  (*the organization's … policy*, *Site SAP SOP*). They are ISSM 19, 31, 32, 33, 42, 62 and 68, and the
  program-security items A.1, B.7, B.13, B.14, C.1, D.2, D.3a, D.6 and E.2. An answer already given to one of them
  stands: it is the same question. A program whose own workbook says more loads its own (below).
* **How an item is verified by hand is the program's own note**, under *How to verify it* on the item: the commands
  a reviewer runs for data-at-rest encryption, the BIOS settings to look at, inactive accounts, the Splunk search
  for the logs of every host, monthly patching, the DTA configuration.
* **The versions a Configuration Control Board approved are each program's to enter.** A fresh installation has a
  row for each common operating-system STIG and each security product, and **no version in any**; a program adds
  the network devices it has. They are entered under *ISSO → Systems → Health → Approved versions*, and the items that ask whether
  something is at the approved version say *not entered yet* until they are. (An installation upgraded from 4.x
  keeps the versions it had; only the note that said where they came from changes.)
* **The hidden `CPSO` tab restarts its numbers in each lettered section**, so its items are numbered `A.1` … `E.6`.

A program's own workbook, or a revised one, is loaded under **Administration → Checklists → Inspection**
(administrators) or with
`docker exec rmfready-app rmfready-entrypoint manage readiness_catalog --load <file>`: it is read first and what would change is shown; an item keeps its
answers by its checklist and number, a reworded item says so on every answer given before, and an item the new
workbook no longer has is retired, never deleted. `--check <file>` reads a workbook and loads nothing.

## How an item is answered

| | Count (ISSM + IT) | What it means |
|---|---|---|
| **Automated** | 17 + 4 | The data on file answers it: host scans, network evidence, STIG checklists, vulnerability scans, Trellix ePO, Splunk. Where it answers plainly the answer is applied by itself (5.7, above); a person's answer replaces it. |
| **Pre-filled** | 28 + 9 | The data answers part of it or shows where to look (the hosts a STIG check fails on, the versions in use, the connections out of the boundary, the accounts on the devices); a person completes it. |
| **Manual** | 25 + 8 (and all 39 CPSO items) | Evidence a person holds: a letter, a binder, a walk-through, a demonstration. Not listed unless *Show manual checks* is on (5.7). |

**The best source that speaks of a machine answers for it, and says which.** What System health and the
checklist say of a computer (is its drive encrypted, is its clock set, do its logs leave it) is asked in this order:

1. **the machine itself**: a host scan read it ([COLLECT.md](COLLECT.md)). A scan that pulls the hardware and the
   software also pulls the drives and their encryption, so one scan feeds the hardware list, the software baseline
   and a dozen checklist items at once;
2. **Trellix ePO**: what its agent and its encryption product reported ([EPO.md](EPO.md));
3. **its own STIG checklist**: where neither has spoken, the result of the rule that asks for it. *Is the drive
   encrypted* is `WN11-00-000030` on a Windows 11 host (BitLocker) and `RHEL-09-231190` on a RHEL 9 one (LUKS), and
   its result is on file. The rule is found by what its title says, among the rules of operating-system STIGs only
   (a database's STIG asks for "information at rest" too, and means its own files), so a STIG that is published
   next year is found as well. *Not a Finding* answers yes and says the machine itself has not been read; *Open*
   answers no, with the checklist's comment; *Not Applicable* is shown as worth a look, with the checklist's comment or *The checklist gives
   no reason*; *Not Reviewed* answers nothing. The answer links to the rule.
4. **nothing**: *not read*, and what would read it.

An item says how many of its answers are a checklist's and not a reading of the machine. A machine nothing has seen
for 90 days is left out of the items that ask something of every computer, and named beside them
([VALIDATION.md](VALIDATION.md), *Network evidence*).

What the data says of an item is one of *yes*, *no*, *confirm by hand*, *no data yet* or *for reference*, with the
figures behind it, the systems it fails on, the page that has the detail, where it was read from and how old the
newest reading is. Where it answers plainly, its answer is applied as the data's own (5.7); it never stands in for a
person's answer.

**Where it was counted, it is a percentage (5.5).** An item that holds on 29 of 30 hosts reads **97%**, with *29 of
30 systems* beside it, in the colour of the rating that share earns on the scale the posture score is rated on
(*Administration → Grading*; since 5.6 the five bands of the grading scale: 90 Superior is dark green,
80 Commendable green, 70 Satisfactory yellow, 60 Marginal orange, less is red). The share is rounded; only all of them is 100, and an item the data still says
no to never reads 100. Until 5.5 such an item read *Partly*, in yellow, whatever the share. The state is as strict
as it was: an item at 97% is still among *Data says no*, because one host fails it; the percentage says how far.
An item with several readings shows the lowest share of the worst. *Borne out by the data* at the top of the page
is the mean of the items that were counted, with its rating; *Below 100%* lists the ones that fall short.

**The STIG results on file answer an item where its mapping ties them (5.5).** An item cites controls; a STIG rule
cites CCIs; the CCI list says which control each CCI belongs to. That chain is followed for the
checklists the ATO has on file: the rules tied to a control an item cites (and to its enhancements, when the item
cites the base control), and on every host what they say. A host holds when none of its tied results is *Open* or
*Not Reviewed*; *Not Applicable* is left out (the rule does not apply to that host); an *Open* result that is risk
accepted or on the POA&M is set aside: it counts neither for the host nor against it, and is shown as *Risk accepted
or on the POA&M (not counted)*. A host whose tied results are all set aside is left out of the hosts counted. Two
things follow from it:

* **Seventeen items take that reading as a result of their own**: the ones whose
  question is what the tied rules check, such as audit logs protected from change (AU-9), patching of network
  devices (SI-2 on network devices) and of computers, time synchronization (AU-8), unsupported software (SA-22).
  Where a control is broader than the question, only the rules about the question are taken, and
  a question about network devices is kept to their checklists. The reading combines with whatever else
  answers the item; with no result on file it says nothing and the item stands as before.
* **Every item shows what the STIGs say of each control it cites**, under *STIG results tied to this item*: the
  share of hosts that pass every tied rule, how many rules and results, how many are open, and a link to the
  findings. That is for the reviewer: it changes no state.

**CM-6 is never followed.** Every STIG rule without a control of its own cites CCI-000366 (CM-6), so "the rules
tied to CM-6" is nearly every rule of every STIG and answers nothing in particular. When an answer of record and the data disagree, the item is marked and the
page counts them (*Answer differs from the data*): that is where an assessor looks first.

Three people work on the same page, by role:

| Role | Does |
|---|---|
| ISSO (analyst), ISSM | answer Yes / No / N/A with a note and where the evidence is. The ISSM also **signs the checklist off** once every item is answered. |
| Validator | answers the items marked *Health* (the ones that decide a deployment) and signs system health off (System health). |
| SCA | where *SCA review needed* is on (5.7: off by default), records **Concur / Do not concur** on every answer (a reason is required for the second) and signs the assessment off once every answer is assessed; an answer changed afterwards loses its concurrence. Where it is off, signs the checklist off as it stands. |

A sign-off records who, when and the counts as they stood, and is never altered; an answer changed later shows
beside it; the sign-off records too whether manual checks were listed and whether the SCA reviewed each answer.
*Export* writes the checklists of the ATO, as listed, as a workbook laid out like the one they came from, with
the answers, the notes, what the data said and the sign-offs.

## Where the self-inspection and the ISSM checklist overlap

The IT self-inspection and the ISSM checklist were written by different hands and overlap on fourteen subjects. An
item that overlaps names the other when it is opened, under *Same question* or *Related*, with its answer. (Up to
5.6 a page, *Alignment*, put them side by side; 5.7 took it out, and its address opens the checklist.)

* **= the same question (9 subjects).** An answer to either item is carried to the other and says where it came
  from; nobody answers it twice. An answer somebody gave to the other item themselves is never overwritten.
  BIOS protection (ISSM 48 = IT 1), monthly patching (36 = 3), antivirus within 30 days (26 = 4), switch port
  security (54 = 9), switch firmware (55 = 10), event log permissions (19 = 12), logs archive when full (20 = 13),
  data-at-rest encryption (49 = 16), service account passwords (60 = 18).
* **≈ related (5 subjects).** The same subject, a different question (a backup that is made; a backup that is
  tested): named on each other, each answered on its own. Unsupported hardware and software (ISSM 3 ≈ IT 17,
  17a), backups of audit data (18 ≈ 14), backups of program data (22, 23 ≈ 15, 15a), endpoint security (25, 27 ≈
  11), DTA accounts and functions (67 ≈ 5).

The six items the self-inspection asks alone (screen lock and banner, the ISSO's general user account, necessary
services against the PPSM, the PPSM's annual update, repeat findings, and the separate DTA account where it is not
tied to ISSM 67) have no counterpart. The `MR` column of the ISSM tab is the workbook's own statement of
overlap with the Management Review and is shown on every item.

## System verification

**ISSO → Systems → Health → Approved versions** (the page is headed *System verification*) is the page for the two
things an inspection verifies on the systems themselves, each held against what the Configuration Control Board approved.

**Network device information.** For every switch, router and firewall: the model, the **software version** and the
**firmware version** (the boot loader under it), where each came from, and whether it is an approved version.
A device is not logged in to like a host, so its own words are taken: paste the output of `show version` (Cisco IOS,
IOS XE, NX-OS, ASA; Brocade / Ruckus FastIron), `show system info` (Palo Alto), `show version` (Juniper) or
`get system status` (Fortinet) under *Describe*, and the fields are read from it; or type them. *Take versions from
the scans* fills in the software version a vulnerability scan reported for devices nobody has described (a scan
does not name the firmware). What a person entered is never replaced by a scan.

**Security software.** For every host: Nessus Agent, Trellix Agent, Trellix Endpoint Security and the Splunk
forwarder: installed or not, at which version, read from a host scan's software list and from ePO's product list,
with the Nessus scanner, Security Center, Splunk Enterprise, the ePO server and Trellix DLP shown where they are
found. Green is an approved version, red another one, a ring a version with nothing approved to hold it against,
amber a host that listed its software without this on it.

**CCB-approved versions.** One list for every ATO, edited in place. Versions are written as the product writes
them, several separated by commas: `10.7.19` exactly, `10.7.*` any that begins so, `>= 9.2.1` that or later, `V2R7`
a STIG release.

**On the checklists.** The page ends with the items it answers (ISSM 25, 29, 37, 44, 55; IT 4, 10, 11), what the
data says of each and how each is answered: the self-inspection's answer is the ISSM checklist's where they ask the
same thing, so the data is pulled once and the question answered once.

## Every item of the two cyber checklists

*Answered* is how the item is answered; *From* is what speaks to it (for a manual item: what a reviewer is shown);
*=* marks the item of the other checklist that asks the same thing and *≈* one that is related; *Health* marks
the items shown on System health.

### ISSM checklist (tab “Revised Updates”, 70 items)

| # | Item | Controls | MR | Answered | From | Same as / related | Health |
|---|---|---|---|---|---|---|---|
| 1 | Are Information System security books consistent and following site best practices? | PL-2 |  | Manual | The SSP binder / eMASS package |  |  |
| 2 | Does the Information System have a current ATO (or IATT)? (Note approval and expiration date) | CA-6 | ✓ | Automated | the ATO's record (authorization, dates) |  | ✓ |
| 3 | Are there any customer approval letters for exceptions (RAL, 254's, Legacy, co-mingling, etc.… | PM-10, SA-22 | ✓ | Pre-filled | risk acceptances; assets on an end-of-life OS | ≈ IT 17, ≈ IT 17a |  |
| 4 | Is there an Appointment Letter on file for the ISSM and ISSO? | PM-2 | ✓ | Manual | ISSM and ISSO appointment letters |  |  |
| 5 | Does the ISSM, ISSO, and IT have pertinent certifications on file? (Verify certifications are… | AT-3 | ✓ | Manual | Certificates of the ISSM, the ISSO and IT, with their expirations |  |  |
| 6 | Does the ISSM and ISSO have all required training (CDSE RMF Courses)? | AT-3 |  | Manual | CDSE RMF course certificates (DAAG 3.6, table 1800-2) |  |  |
| 7 | Is the Information System approved for Unattended Processing? | AU-11 |  | Manual | The approval for unattended processing |  |  |
| 8 | Does the program have an ATC, MOU or ISA for External Connections? (Note approval and expirat… | CA-3, CA-9 | ✓ | Pre-filled | the connections out of the boundary that the picture of the enclave shows (network evidence, checklists, links entered); the ATC, MOU or ISA of each is shown on paper |  |  |
| 9 | Are POA&Ms being reviewed quarterly and are milestones included? (Verify there are no expirat… | CA-5 | ✓ | Pre-filled | eMASS POA&M export |  |  |
| 10 | Has the Risk Assessment Report (RAR) been reviewed and resigned annually? | CA-6, PM-10 |  | Manual | The Risk Assessment Report, re-signed within the year |  |  |
| 11 | Does the Software Baseline match boundary documentation? (10% Spot check) | CM-7(5) | ✓ | Pre-filled | software baseline report / host scans |  |  |
| 12 | Does the Hardware Baseline match boundary documentation and does it include all required fiel… | CM-8 | ✓ | Pre-filled | host scans (maker, model, serial) |  |  |
| 13 | Has a 100% hardware inventory been conducted annually? | CM-8 |  | Pre-filled | host scans (maker, model and serial number of every machine read) and the network devices' own output; the record of the annual inventory is shown |  |  |
| 14 | Is hardware labeled properly? (10% spot check) | MP-3 | ✓ | Manual | A 10% spot check of hardware labels |  |  |
| 15 | Is server and network hardware in a lockable rack? Is it locked? | PE-3, PE-3(4), SC-28 | ✓ | Manual | A look at the racks |  |  |
| 16 | If encryptor is utilized, is it grounded? Does it have a double shielded cable installed? | PE-19, SC-13 | ✓ | Manual | A look at the encryptor: grounding and the double-shielded cable |  |  |
| 17 | Are unclassified headsets within the space? Have they been vetted by the ISSO/ISSM? |  | ✓ | Manual | A look at the space; the ISSO's vetting of any headset |  |  |
| 18 | Is audit data being cleared and backed up weekly (Windows: System, Application and Security l… | AU-5, CP-4, CP-9… |  | Manual | The weekly audit backups (hosts and switches) and where they are kept | ≈ IT 14 |  |
| 19 | Are audit log folder security settings configured to the organization's security-relevant obje… | AU-9 | ✓ | Pre-filled | STIG rules about: permissions on audit and event logs; STIG results tied to AU-9 (the rules about it) | = IT 12 |  |
| 20 | Are audit logs configured to archive when full? (i.e. not set to overwrite) | AU-4, AU-4(1) |  | Pre-filled | STIG rules about: event logs: size, and archiving rather than overwriting; STIG results tied to AU-4 (the rules about it) | = IT 13 |  |
| 21 | Are audit records maintained for a minimum of: 1 year (Collateral) and 5 years (SAP) | AU-11 |  | Pre-filled | Splunk (reference only); STIG results tied to AU-11 |  |  |
| 22 | Is program data being backed up at least monthly? (Domains, Peer-to-peer, and Standalones) | CP-9 |  | Manual | The monthly backups of program data | ≈ IT 15, ≈ IT 15a |  |
| 23 | Are backups being tested monthly and documented in ConMon responses? | CP-9(1) | ✓ | Manual | The monthly backup tests in the ConMon responses | ≈ IT 15, ≈ IT 15a |  |
| 24 | Review Malicious Code Protection Tools - Trellix Endpoint Security \ ePO | AT-3 | ✓ | Pre-filled | ePO connection |  |  |
| 25 | Do Trellix Endpoint Security \ ePO product versions align with approved CCB? | SI-2 |  | Automated | Trellix versions on hosts (host scans, ePO) vs CCB | ≈ IT 11 | ✓ |
| 26 | Are Anti-virus signature definition files within 30 days (DATs, AMCore, MEDDAT)? | SI-3 | ✓ | Automated | host scans; ePO content date | = IT 4 | ✓ |
| 27 | Are weekly full scans scheduled and being completed? Note any exempt files\folders and if the… | SI-3, AU-6 |  | Pre-filled | ePO (managed, last communication); host scans (agent) | ≈ IT 11 | ✓ |
| 28 | Review Audit Enhancement Tools - Splunk \ Qmulos \ PSAudit | AT-3 | ✓ | Pre-filled | Splunk connection |  |  |
| 29 | Does Splunk Enterprise, Splunk Forwarders, Splunk Apps (run LMSA health check), PSAudit softw… | AU-6, SI-2 |  | Automated | Splunk versions on hosts (host scans, ePO) vs CCB |  | ✓ |
| 30 | Do all applicable hosts have a Splunk forwarder installed? All applicable devices sending log… | AU-6 | ✓ | Automated | host scans (forwarder); Splunk (hosts reporting) |  | ✓ |
| 31 | Are all applicable logs (Windows - Security, Application, System \| Linux - messages, secure,… | AU-6 |  | Automated | Splunk (logs per host) |  |  |
| 32 | Are switch and firewall audit logs being captured in Splunk and Qmulos? | AU-2, AU-6 | ✓ | Pre-filled | Splunk (devices reporting) |  |  |
| 33 | Are SROs implemented in Group Policy, defined in Splunk lookup file, and reporting in Q-Audit… | AU-2 |  | Pre-filled | The SROs in group policy, in the Splunk lookup file and in Q-Audit; STIG results tied to AU-2 |  |  |
| 34 | Review Vulnerability Assessment Tools - Tenable Nessus \ Security Center | AT-3 |  | Pre-filled | vulnerability scans |  |  |
| 35 | Have the ISSO show the reviewer the patch management process, and explain the plan (logical f… | RA-5, SI-3 |  | Manual | The ISSO's walk through the patch management process |  |  |
| 36 | Verify applicable systems are being patched monthly. Are systems up-to-date and does LM LogBo… | SI-2, MA-2 | ✓ | Pre-filled | host scans (last update); patched findings still open; STIG results tied to SI-2 on computers | = IT 3 |  |
| 37 | Does Nessus Manager, Security Center, Nessus Agent software versions align to approved CCB? | SI-2 |  | Automated | Nessus versions on hosts (host scans, ePO) vs CCB |  | ✓ |
| 38 | Are the Nessus plugins current for most recent CCB? | RA-5(1) | ✓ | Automated | scan plugin-feed date |  |  |
| 39 | Has a Host Discovery scan been created and executed that captures all applicable subnets? **I… | RA-5 |  | Automated | the discoveries of the network on file (nmap, or the one built in) held against the subnets on file; what answered and is on no list |  |  |
| 40 | Has a vulnerability scan template(s) been created to capture all hosts on the network? | RA-5 |  | Pre-filled | scans vs assets |  |  |
| 41 | Have vulnerability scans been ran monthly? Successful results? | RA-5 |  | Automated | scan dates |  |  |
| 42 | Are critical and highs from vulnerability scans mitigated, closed out or documented on POA&M?… | CA-5, RA-5 |  | Automated | scan findings vs 7/21/45-day deadlines, POA&M |  | ✓ |
| 43 | Review Compliance Tools - SCAP \ eSTIG \ STIG Viewer | AT-3 |  | Pre-filled | STIG checklists |  |  |
| 44 | Do DISA STIG checklist versions align to approved CCB? | SI-2 |  | Automated | STIG checklists vs CCB releases |  |  |
| 45 | Are configuration scans (STIGs) conducted quarterly on all endpoints within IS Boundary (Comp… | CM-6, RA-5 | ✓ | Automated | checklist dates vs assets |  |  |
| 46 | Have STIG Checklists been reviewed after automated checks completed? (Verify Open\Not Reviewe… | CM-6, RA-5 | ✓ | Automated | Open / Not Reviewed results and their comments |  |  |
| 47 | Are STIG Non-Compliance Justifications documented? (10% spot check) | CM-6 | ✓ | Pre-filled | open findings vs POA&M, risk acceptances, comments |  |  |
| 48 | Are system BIOS protected and do configurations align with security hardening best practices? | AC-19(5), MP-4, MP-6… |  | Pre-filled | host scans (firmware password, Secure Boot) | = IT 1 | ✓ |
| 49 | Are hard drives encrypted using BitLocker, LUKS, or physically self-encrypting? | SC-13, SC-28(1) | ✓ | Automated | host scans (LUKS; BitLocker, volume by volume over SSH); ePO encryption product; else the rule of the machine's own STIG checklist that asks for it | = IT 16 | ✓ |
| 50 | Are BitLocker (Windows) Keys protected at level of IS? Sealed and on seal log or have stored… | AC-19(5), MP-4, MP-6… |  | Pre-filled | host scans over SSH: BitLocker's protectors, and whether policy stores recovery keys in the directory; the seal log is shown |  |  |
| 51 | Is the LUKS (Linux) password protected at level of IS? Sealed and on seal log or have stored… | AC-19(5), MP-4, MP-6… |  | Pre-filled | host scans: how each LUKS volume is unlocked (a passphrase, the TPM, a token); the seal log is shown |  |  |
| 52 | Verify the system time is accurate. (If applicable, is NTP configured to allow systems to syn… | AU-8 | ✓ | Pre-filled | host scans (NTP); STIG results tied to AU-8 |  | ✓ |
| 53 | Does the ISSO have an account on network devices to perform manual audits (If necessary)? | AC-6, AU-6 | ✓ | Pre-filled | the network devices' own configuration: local accounts by name, and whether logins are checked by a server (TACACS+, RADIUS) |  |  |
| 54 | Are switch ports locked down (managed) and blocked properly (physically and/or via software)? | CM-7, AC-6(1) | ✓ | Automated | the switches' own configuration (unused ports shut, port security or 802.1X on the rest); STIG rules about switch port security | = IT 9 |  |
| 55 | Is switch firmware up to date? | SI-2 |  | Automated | network device information vs CCB versions; STIG results tied to SI-2 on network devices | = IT 10 | ✓ |
| 56 | Are all accounts disabled after 90 days of inactivity? | AC-2(3) | ✓ | Pre-filled | STIG rules about: inactive accounts; STIG results tied to AC-2(3) (the rules about it) |  |  |
| 57 | Have disabled accounts exceeding 1 year been deleted from Active Directory or at frequency de… | AC-2 | ✓ | Manual | Disabled accounts older than a year, in Active Directory |  |  |
| 58 | Do all users have a current (within the last year) General, Privileged, DTA User Agreement on… | AC-2(7), SA-5, PS-6 |  | Manual | User agreements, eSARFs, briefings and training of a 10% sample of general, privileged and DTA users |  |  |
| 59 | Are group / service accounts being used and documented in the SSP or related control? | AC-2, AC-2(9), AC-2(10)… | ✓ | Manual | The group and service accounts as the SSP documents them |  |  |
| 60 | Have service account passwords been rotated in the past year? Should be referenced in the Mai… | IA-2(5), IA-5 |  | Manual | The maintenance log entry of the last service-account password rotation | = IT 18 |  |
| 61 | Is the Breakglass, Service Account, or root password protected at level of IS? Sealed and on… | AC-2 |  | Manual | Where the break-glass, service-account and root passwords are kept |  |  |
| 62 | Does the system enforce least privilege? Non-Privileged Users (General User Accounts): | AC-6, AC-6(1) |  | Pre-filled | STIG rules about: least privilege and privileged functions; STIG results tied to AC-6 (the rules about it) |  |  |
| 63 | Has a Media Custodian been formally trained? | AC-3(2), AT-3 |  | Manual | The Media Custodian's training record |  |  |
| 64 | Is media being accounted for and labeled properly IAW the Media Control Plan? (10% spot check) | MP-3 | ✓ | Manual | A 10% spot check of media against the Media Control Plan |  |  |
| 65 | If there are hard drives in the safe, are they labeled, sealed, tracked on dormant \ seal log… | AU-6, MP-3 | ✓ | Manual | The dormant / seal log and the weekly audit of drives in the safe |  |  |
| 66 | Has a DTA been formally trained and are certificates placed in the Data Transfer book or stor… | AT-3 |  | Manual | DTA training certificates in the Data Transfer book |  |  |
| 67 | Validate DTA functions while logged in as a general user and a privileged user to determine i… | AC-6 |  | Manual | A sign-in as a general user and as a privileged user, at the removable media | ≈ IT 5 |  |
| 68 | Is Continuous Monitoring being adhered to for required frequencies? (Weekly, Monthly, Quarter… | CA-7 | ✓ | Pre-filled | evidence dates; monitoring feeds |  |  |
| 69 | Is there at least 1 year of Continuous Monitoring? | CA-7 |  | Pre-filled | posture history |  |  |
| 70 | Is the ISSO performing audits weekly and logging completion? | AC-6(9), AU-6, AU-6(1)… | ✓ | Manual | The weekly audit log, and an MFR for every audit that was missed |  |  |

### IT self-inspection checklist (tab “IT”, 21 items)

| # | Item | Controls | MR | Answered | From | Same as / related | Health |
|---|---|---|---|---|---|---|---|
| 1 | Is the BIOS protected with a password? (15 chars/complexity enforced (**if HW supports) | AC-19(5), MP-4, MP-6… |  | Pre-filled | host scans (firmware password, Secure Boot) | = ISSM 48 | ✓ |
| 2 | Is the screen lock and classification banner being utilized? | AC-11 |  | Pre-filled | STIG rules about: screen lock and the classification / consent banner; STIG results tied to AC-11 (the rules about it) |  |  |
| 3 | Has Patching been conducted, up-to-date and reflected in the Maintenance Log? | SI-2 |  | Pre-filled | host scans (last update); patched findings still open; STIG results tied to SI-2 on computers | = ISSM 36 |  |
| 4 | Is Anti-Virus current within 30 days to include DATs, engine and content? | RA-5(1), MA-3 |  | Automated | host scans; ePO content date | = ISSM 26 | ✓ |
| 5 | Does Sys Admin have a separate DTA account established? | AC-5 |  | Manual | The system administrator's separate DTA account | ≈ ISSM 67 |  |
| 6 | Has a General User account been established for the ISSO, if needed? | AC-2(7), AC-2(8), AC-2(9)… |  | Manual | The ISSO's general user account |  |  |
| 7 | Validate only necessary services are running (compare to PPSM)? | CM-7 |  | Pre-filled | the services that answer a discovery, to hold against the PPSM; STIG rules about unnecessary services, ports and protocols; STIG results tied to CM-7 (the rules about it) |  |  |
| 8 | Has the PPSM been updated at least annually? | CM-7(1) |  | Manual | The PPSM and the date of its last update |  |  |
| 9 | Are managed switches configured for port security? | AC-6(1) |  | Automated | the switches' own configuration (unused ports shut, port security or 802.1X on the rest); STIG rules about switch port security | = ISSM 54 |  |
| 10 | Is switch firmware up to date? | SI-2 |  | Automated | network device information vs CCB versions; STIG results tied to SI-2 on network devices | = ISSM 55 | ✓ |
| 11 | Is the IS meeting Non-Tailorable Control End Point Security requirements? | AC-6(1) |  | Pre-filled | ePO + host scans + CCB versions | ≈ ISSM 25, ≈ ISSM 27 | ✓ |
| 12 | Event Logs security permissions are configured read only for SA's and full control for Audito… | AU-9 |  | Pre-filled | STIG rules about: permissions on audit and event logs; STIG results tied to AU-9 (the rules about it) | = ISSM 19 |  |
| 13 | Are security event logs set to archive and not overwrite when maximum log size is reached? | AU-4 |  | Pre-filled | STIG rules about: event logs: size, and archiving rather than overwriting; STIG results tied to AU-4 (the rules about it) | = ISSM 20 |  |
| 14 | Is backup audit data being archived and backed up at least monthly to include switches? | CP-4, CP-9, CP-10 |  | Manual | The monthly backup of audit data, switches included | ≈ ISSM 18 |  |
| 15 | Is program data being backed up at least monthly? | CP-9 |  | Manual | The monthly backup of program data | ≈ ISSM 22, ≈ ISSM 23 |  |
| 15a | Verify backup method (tapes, NAS, padlock). | CP-4, CP-9, CP-10 |  | Manual | The backup method: tapes, NAS, padlock | ≈ ISSM 22, ≈ ISSM 23 |  |
| 16 | Is the IS meeting Non-Tailorable Control Data-at-Rest requirements (256-Bit Encryption)? | SC-28 |  | Automated | host scans (LUKS; BitLocker, volume by volume over SSH); ePO encryption product; else the rule of the machine's own STIG checklist that asks for it | = ISSM 49 | ✓ |
| 17 | Is the IS meeting Non-Tailorable Control Unsupported Hardware and Software requirements? | SA-22 |  | Pre-filled | assets on the CCB's end-of-life list; scans; POA&M; STIG results tied to SA-22 | ≈ ISSM 3 |  |
| 17a | If unsupported hardware and/or software is used is it on POAM or on a RAR? | SA-22 |  | Pre-filled | assets on the CCB's end-of-life list; scans; POA&M; STIG results tied to SA-22 | ≈ ISSM 3 |  |
| 18 | Have service account passwords been reset in the past year? | CM-6 |  | Manual | The maintenance log entry of the last reset | = ISSM 60 |  |
| 19 | Are there any repeat findings from the most recent USG Audit? |  |  | Manual | The findings of the most recent USG audit |  |  |
