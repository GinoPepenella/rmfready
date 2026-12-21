# The inspection checklist and System verification

RMF Ready carries the **2026 Consolidated MR-Inspection Readiness Checklist**, answered once per ATO, with what the
data on file says beside each question. The checklist is no part of the posture score.

| Page | What it is |
|---|---|
| **Inspection checklist** | the checklist: answered, assessed, signed off and exported. One page for every role; each does what the role allows |
| *Overview → To do* | the first page of an ATO: checklist progress and what to do next |
| *Systems → Health* | System health: the checklist items that decide whether a system is ready to deploy, and the validator's sign-off |
| *Systems → Approved versions* | System verification: software and firmware held against what the Configuration Control Board (CCB) approved |

## What the checklist holds

| Workbook tab | Read as | Items |
|---|---|---|
| `Revised Updates` | the ISSM / ISSO Inspection Readiness checklist; its `MR` column marks 35 items that are also part of the Management Review | 70 |
| `IT` | the IT self-inspection (Classified IT Management Review) | 21 (19 numbered, plus 15a and 17a) |
| `CPSO` (a hidden tab) | the Program Security Management Review, numbered `A.1` … `E.6`. Every item is manual | 39 |
| a site's reference sheet (a tab with an *Additional resources* column) | left out, and named as left out | – |

The ISSM / ISSO checklist and the IT self-inspection are shown and exported as **one list**, *ISSO and IT*. Their 91
items hold 82 questions: nine are asked by both and are one row that shows both numbers (*48* and *IT 1*), opens
to both wordings, and is answered once. A question only the IT list asks stands after the ISSM item it belongs
with, under its own number (*IT 17*).

Each item is answered one of three ways:

| | ISSM + IT items | Meaning |
|---|---|---|
| **Automated** | 17 + 4 | the data on file answers it: host scans, network device output, STIG checklists, vulnerability scans, Trellix ePO, Splunk |
| **Pre-filled** | 24 + 9 | the data answers part of it or shows where to look; a person completes it |
| **Manual** | 29 + 8, and all 39 CPSO items | evidence a person holds: a letter, a binder, a walk-through, a demonstration |

By default the checklist lists only the Automated and Pre-filled items: 46 questions (41 ISSM and 13 IT items, eight
of them shared). The 36 manual questions, and with them the CPSO list, appear only with **Show manual checks**
([Settings](#settings)); the page says how many are not listed, and an answer given to one before is kept. ISSM 24,
28, 34 and 43 ask the ISSO to give a demonstration of a tool, which no scan can show, so they are manual.

**Where each item's sources are.** `app/readiness/mapping.py` (`ITEMS`) is the one place that says, item by item,
how it is answered, what data speaks to it, which controls' STIG results count toward it, whether it is a Health
item and what a reviewer is shown. On the checklist page, an opened item shows its mode (*Pre-filled*, *Manual*;
Automated has no tag), the controls it cites, *MR* and *Health* tags, *Evidence* (what a reviewer is shown), *Same
question* or *Related* items with their answers, *Verification* (how to check it by hand, where there is a usual
way), what the data says with *From:* (the sources it was read from), and *STIG ties*. The export carries the mode
(*How it is answered*) and *What the data on file says* for every item. `sudo ./deploy.sh manage readiness_catalog`
with no arguments prints, per checklist, how many items are automated, pre-filled and manual.

## How an item is answered

**The data's answer, and a person's.** Where the data answers an **Automated** item plainly, its answer is applied
by itself when a page that shows answers is opened (the checklist, *To do*, System health, Approved versions, the
export, a sign-off), once per state of the data and per day. Such an answer names nobody and reads *from the
data*; it follows the data, and goes back to *Not answered* when the data no longer answers plainly. Each run that
applies or withdraws answers is one audit log entry (`readiness.answered_from_data`). Pre-filled and manual items
are never answered by the data.

A person's answer (Yes / No / N/A, with a note and where the evidence is) replaces the data's and stands. Where the
data then says otherwise, the item is counted under *Differs from data*; *Use data* takes the person's answer back.
The answer to a question both lists ask is recorded on both items.

**What the data says** of an item is one of *Data says yes*, *Data says no*, *Confirm by hand*, *No data yet* or *For
reference*, with the figures behind it, the systems it fails on, a link to the detail, its sources and the date of
the newest reading. Where it was counted, it is a percentage (29 of 30 hosts reads 97 %), coloured on the
[grading scale](SCORING.md#the-grading-scale); only all of them is 100 %, and an item the data says no to never
reads 100 %. The *Measured* tile is the mean of the items that were counted; *Below 100%* lists the ones that fall
short.

**For a computer, the best source answers, and says which.** Is the drive encrypted, is the clock set, do the logs
leave it, are asked in this order:

1. a host scan that read the machine ([COLLECT.md](COLLECT.md));
2. Trellix ePO: what its agent and products reported ([EPO.md](EPO.md));
3. the machine's own STIG checklist: the result of the operating-system STIG rule that asks for it, found by its
   wording (for disk encryption, `WN11-00-000030` on Windows 11, `RHEL-09-231190` on RHEL 9). *Not a Finding*
   answers yes, *Open* answers no, *Not Applicable* is shown as worth a look, *Not Reviewed* answers nothing;
4. nothing: *not read*, and what would read it.

A machine nothing has seen for 90 days is left out of the items that ask something of every computer, and named
beside them.

**STIG results tied to an item.** An item cites controls; a STIG rule cites CCIs; DISA's CCI list places each CCI
under a control. Following that chain, every item shows under *STIG ties* what the checklists on file say of each
control it cites. For 17 items whose question is what the tied rules check (for example AU-9 for ISSM 19, SI-2 on
network devices for ISSM 55, SA-22 for IT 17) the tied results also count toward the item. A host holds when none
of its tied results is Open or Not Reviewed; Not Applicable results are left out; an Open result that is risk
accepted or on the POA&M is set aside. CM-6 is never followed: it is the control a rule cites when no other fits.

## Roles and sign-offs

| Role | On the checklist |
|---|---|
| Analyst (ISSO), ISSM, Administrator | answer any item |
| Validator | answer the items marked *Health*, and sign System health off (*Systems → Health*); ISSM and Administrator may sign it too |
| ISSM, Administrator | sign the checklist off, once every listed item is answered |
| SCA, Administrator | with *SCA review needed* on: record *Concur* or *Do not concur* (a reason is required) on each answer, and sign the assessment off once every answer is assessed; an answer changed afterwards loses its concurrence. With it off: sign the checklist off as it stands |
| Viewer | read |

A sign-off records who, when, the counts as they stood, whether manual checks were listed and whether the SCA
reviewed each answer. It is never altered: answers changed later are counted beside it as changed since. *Export*
writes the listed items as a workbook laid out like the one they came from, with the answers, notes, where the
evidence is, who answered (or *The data on file*), what the data said, and a sheet of sign-offs.

## Settings

*Administration → Settings → General*, card **Inspection checklist** (administrators). Both switches apply to the
whole installation, are recorded in the audit log (`readiness.options`), and change no score.

| Switch | Default | On |
|---|---|---|
| **Show manual checks** | off | the manual items, and the CPSO list, are listed, counted and exported |
| **SCA review needed** | off | the SCA concurs or not with each answer, and the SCA sign-off waits for all of them. Off, nothing waits for the SCA: no SCA column, tile, filter or count on the checklist, no answers awaiting review on *All programs → Reviews*, no SCA columns in the export |

## The same question on both lists

- **The same question (9):** BIOS protection (ISSM 48 = IT 1), monthly patching (36 = 3), antivirus signatures
  within 30 days (26 = 4), switch port security (54 = 9), switch firmware (55 = 10), event log permissions
  (19 = 12), logs archive when full (20 = 13), data-at-rest encryption (49 = 16), service account passwords
  (60 = 18). One row, one answer.
- **Related (5 subjects):** unsupported hardware and software (ISSM 3 ≈ IT 17, 17a), backups of audit data
  (18 ≈ 14), backups of program data (22, 23 ≈ 15, 15a), endpoint security (25, 27 ≈ 11), DTA accounts (67 ≈ 5).
  Named on each other, each answered on its own.
- **Health items (17):** ISSM 2, 25, 26, 27, 29, 30, 37, 42, 48, 49, 52, 55 and IT 1, 4, 10, 11, 16.

## Overview → To do

The first page of an ATO (headed with the ATO's name and *readiness*): the checklist's progress (answered, what the data says no to, what was
answered from the data), the systems (healthy, needing attention), the network, and **Next steps**, the most
pressing first, each with a link to where it is done: open CAT I and critical findings, systems without disk
encryption or with old antivirus signatures, addresses on the network that are on no list, checklist items the data
says no to, computers no host scan has read, subnets not asked in 35 days, assets not seen in 90 days, answers that
differ from the data. *Sources* shows how fresh each source is. The score is on *Overview → Score*.

## System verification

*Systems → Approved versions* (headed *System verification*) holds two things an inspection verifies against what
the CCB approved.

- **Network devices:** for each switch, router and firewall, the model, the software version and the firmware
  version (the boot loader), where each came from, and whether it is approved. Paste the device's `show version`
  (Cisco IOS, IOS XE, NX-OS, ASA; Brocade / Ruckus FastIron; Juniper), `show system info` (Palo Alto) or `get
  system status` (Fortinet) under *Describe*, or type the values; output loaded under *Network → Device files* is
  read the same way. *Use scanned versions* fills in the software version a vulnerability scan reported for devices
  nobody has described (a scan does not name the firmware); what a person entered is never replaced.
- **Security software:** on each host, Nessus Agent, Trellix Agent, Trellix ENS and the Splunk forwarder, installed
  or not and at which version, from host scans and ePO; the Nessus scanner, Security Center, Splunk Enterprise, the
  ePO server and Trellix DLP where found. Green: an approved version. Red: another version. A ring: nothing approved
  to hold it against. Amber: the host listed its software and this was not on it.
- **CCB-approved versions:** one list for every ATO, edited in place. A fresh installation has a row for each common
  operating-system STIG and security product with no version entered; each program enters its own. Write versions
  as the product does, several separated by commas: `10.7.19` exactly, `10.7.*` any that begins so, `>= 9.2.1` that
  or later, `V2R7` a STIG release.

The page ends with the items it answers: ISSM 25, 29, 37, 44, 55 and IT 4, 10, 11.

## Loading a workbook

A program that keeps its own workbook, or a revised one, loads it in place of the one that ships. Items are matched
by checklist and number: an item keeps its answers and its mapping; a reworded item marks the answers given before
as *reworded since*; an item the new workbook no longer has is retired, never deleted.

- **Administration → Checklists → Inspection** (administrators): upload the `.xlsx`; the page shows the items that
  would be added, reworded and retired, and loads only on confirmation. Recorded in the audit log
  (`readiness.workbook_loaded`).
- From the command line, with the file in the `import/` folder beside `docker-compose.yml` (seen as `/import` in
  the container):

  ```
  sudo ./deploy.sh manage readiness_catalog                              # what is on file, with counts
  sudo ./deploy.sh manage readiness_catalog --check /import/<file>.xlsx  # read it and say what it holds; loads nothing
  sudo ./deploy.sh manage readiness_catalog --load /import/<file>.xlsx   # load it at once, without the preview
  ```

  (`--build` writes the checklist file a release bundles; an installation does not need it.)
