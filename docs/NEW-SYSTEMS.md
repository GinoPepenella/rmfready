# New System Certification

Bringing new systems into a program: each on a short checklist of its own, its files in the evidence repository, and
a gate the server keeps. In the menu it is **New systems**: *Certifications* (every deployment, how far it is, what is
left) and *Approvals* (what is ready for the ISSM, requests waiting for a decision, what was decided). Addresses and
records keep the word "deployment".

A deployment is one page, worked from top to bottom:

1. **Add the systems.** A host name is enough; an address and what it runs help choose its checklist.
2. **Upload the files** (STIG checklists, vulnerability scans, device configurations). Each is matched to its system
   by the name inside it and ticks its own line.
3. **Work each system's checklist**: the files, a few *Yes* / *No* / *N/A* questions, and the ISSM's part.
4. **The ISSM** fixes or accepts what is left open, reads every "not applicable", and presses **Authorize
   Deployment**.

**This is not an Authorization to Operate.** Every approval carries the statement that it is an internal readiness
approval: not an authorization to operate, not an approval to connect, not a decision of the Authorizing Official. The
AO's decision can be recorded beside it (authorized or denied, the document it is in, its date). Nothing here sets the
program's own authorization status.

## Starting one

*New systems → Certifications → New deployment*: a name and the program it adds to; a change or work order, expected
number of systems, planned date and description are optional. A link on the form makes **a new program that joins a
domain** instead (its record is made "not yet authorized" first).

A system already on file for the program (by host name, else by address) is that record, never a second one. A system
is in one open deployment at a time; a deployment holds at most 2,000.

**One inventory.** A deployment's system *is* the inventory record. While pending it is listed under *Systems →
Systems* behind *Pending deployment*, and its checklists and findings are counted in none of the program's figures
(score, control status, POA&M). **Only an authorization makes it active**; removing it from a deployment or cancelling
the deployment leaves it pending. An undo that would take a deployment's system off the inventory is refused.

## The checklists

Five checklists ship with RMF Ready, each in three parts:

| Part | Lines | How a line is ticked |
|---|---|---|
| **Files** | *STIG checklist on file* (good for 90 days) · *Vulnerability scan on file* (30 days; for a server or workstation, made with a login) · for a network device, *Running configuration on file* (90 days) | by uploading the file; nobody answers "yes" for a file |
| **Answers** | a few hardening questions (below) | read off the machine where a host scan, ePO or Foreman has read it; else answered *Yes*, *No* or *N/A* |
| **The ISSM's** | *Open CAT I findings fixed or accepted* · *Critical and high vulnerabilities fixed or accepted* | met while nothing at that severity is open without a POA&M item or risk acceptance; else the ISSM's to accept |

| Checklist | For | The answers |
|---|---|---|
| Server or workstation | servers, workstations, hypervisors | BIOS / UEFI password · Secure Boot · Disk encryption · Endpoint protection reporting · Default passwords changed · Security updates · Registered with Foreman · Can reach its update repositories |
| Network or security device | switches, routers, firewalls | Management access restricted · Logging and time source · Default passwords changed · Approved software version |
| Cisco IOS / IOS XE; Cisco NX-OS | the same | the same four; the first two **read by rule out of the uploaded running configuration** |
| Other infrastructure | storage, appliances, anything without an agent | Default passwords changed · Approved software version (the STIG line may be N/A) |

A system gets the checklist of its kind (else its operating system decides; a system known only by name is taken for a
server). Whoever manages the deployment can move it to another checklist.

### How a line is settled

Every line is worked out from what is on file each time it is shown; no form field sets a status. Each line says why
it stands as it does (which file, whose answer, whose acceptance).

* **A file ticks its line**; an older file leaves it open and says how old; an unreadable file ticks nothing.
* **What was read off the machine stands**: where a scan, ePO or the configuration says no, a person's "yes" does not
  stand over it.
* **An answer** is *Yes*, *No*, or *N/A* with a reason (at least 10 characters), under the name of who gave it. *N/A*
  is not offered where a line always applies (*Default passwords changed*, the files of a server or device).
* **The ISSM accepts what is left open** (a CAT I finding, a critical or high vulnerability, a "no", a failed rule, a
  missing file) with a reason (at least 10 characters). It covers what was open then: a finding that turns up later is
  open again. It can be taken back until the system is approved.
* **A CAT I rule nobody reviewed still holds the system** until it is reviewed or accepted.

Before authorizing, the ISSM sees across the systems what is left open, what was accepted, and every "not applicable"
with its reason and a button that sends it back. All of it is written into the approval.

A system's own page also allows, for a line that needs more: a note, a document uploaded for the line, a reviewer's
assessment on evidence on file, and a **request** for *N/A* or an exception (justification of at least 30 characters,
optional expiry and reference) that somebody else decides.

### Checklist templates

*Administration → Checklists → New systems* (every role reads; administrators edit).

* A line has a key, title, part, **validation method** and its parameters, severity, whether it is mandatory, how
  fresh its evidence must be, and whether *N/A* and acceptance are allowed. Methods: `stig`, `stig_findings`,
  `stig_rules`, `vuln_scan`, `vuln_findings`, `config` (rules over a device configuration), `host_fact` (what a host
  scan, ePO or Foreman read), `record` (what the program's or system's record says), `manual` (assessed by a reviewer
  on a document). A template holds no code.
* **Versions**: a template is edited as a draft and takes effect when published; a published version never changes. A
  system keeps the version it was given; moving it to a newer one is a deliberate step that keeps what was done on the
  lines the new version still has.
* Templates can be exported as JSON and loaded into another installation as a draft.

## The evidence repository

*Evidence → Documents*, and *All files* on a deployment. Files are kept for the program, a deployment, or one system.

* **The original is kept**, named by its SHA-256 under `evidence/` in the data volume (nothing serves or executes from
  it). **Device configurations are sealed** (encrypted with the installation's key) because they hold credentials.
* **A file's content decides what it is**, not its name. Refused before anything is stored: an empty file, a program
  or script, an archive (upload the files inside it), a file whose content does not match its extension, a kind that
  is not evidence, anything over `RMF_MAX_UPLOAD_MB`.
* **Processing has a state** (*Uploaded, Queued for processing, Processing, Successfully parsed, Partially parsed,
  Processing failed, Requires manual review*). The worker reads STIG checklists (`.ckl`, `.cklb`, XCCDF / SCAP,
  InSpec), scans (`.nessus`, CSV) and device output with the importers of *Evidence → Import*. A deployment's file is
  applied **only to the deployment's own systems**. A PDF or screenshot ticks nothing by itself.
* A newer checklist or scan of the same system supersedes the older one, which stays, marked superseded.
* A file can be withdrawn with a reason (by the ISSO who uploaded it, or an ISSM or administrator) unless an approval
  rests on it; the file is deleted, its record stays.

## Where a deployment stands

Nobody sets a status. A **system** is *Blocked* (a "no", a failed rule, a top-severity finding without a
disposition), *Pending*, *Ready* or *Approved*. A **deployment** is *Deployment blocked*, *Pending approval*,
*Partially ready*, *Ready for approval*, *Partly approved* or *Approved* (or *In progress*, *No systems yet*,
*Cancelled*).

Whatever a checklist says, an open CAT I STIG finding or critical vulnerability without a disposition (a POA&M item, a
risk acceptance, the ISSM's acceptance) blocks the system, and a high vulnerability too unless the policy says
otherwise. No template can be edited to let one through.

## Authorize Deployment

Offered when the deployment is ready; what it does is decided by the server.

* The gate is worked out again inside the transaction that records the decision. A request sent while anything is
  outstanding is refused; no field of the request names a status. It needs the ISSM or administrator role.
* **Partial approval** (the ready systems only) only where the policy allows it.
* The decision is kept as taken: who, when, comments, the statement, and a snapshot of every line, the evidence (with
  hashes), what was accepted and what was "not applicable". Later changes do not alter it.
* A deployment can be **returned** with comments instead. Its workbook export holds systems, lines, evidence,
  dispositions, decisions and history.

### Overrides

An override lets a decision through that the gate would refuse. It never changes a line, a finding, a score or a
grade.

| Stop point | Override? |
|---|---|
| Authorize when not ready; approve a part where the policy allows none; approve a system that is not ready | **Yes**: *Approve anyway, with a justification* |
| Accept a line whose checklist allows no exception | **Yes**: *Accept by override* |
| The two-person rule | **Yes**, with a justification |
| A role that does not decide, a cancelled deployment, a system approved already or not in the deployment | **No** |
| *Satisfied* on a line with no evidence; *N/A* where not allowed | **No**: the ISSM accepts the line instead |
| Anything that sets a score, a grade or a finding | **No** |

Only an ISSM or administrator overrides, with a justification of at least 20 characters. An approval by override reads
*Approved by override* wherever it is listed (including the export), and its page lists what was set aside at that
moment. The audit log records `deployment.approved_override` (with the justification), `deployment.accepted_override`
and `two_person_override`.

## Updates: Foreman, repositories, WSUS

**Registered with Foreman** asks Foreman (or Satellite). Connection: *Administration → Connections → Foreman*
(administrators): the address, a user with the Viewer role, its password or personal access token (stored encrypted),
the certificate check against a CA file (a PEM file in `certs/` beside `docker-compose.yml`, named
`/etc/rmfready/ca/<file>`), the days without a check-in that count as not checking in (7), and how often the worker
reads it (0: only when asked; *Read Foreman* on a deployment reads it now). Requests sent: `GET /api/status`,
`GET /katello/api/ping`, `GET /api/hosts` (paged) and `GET /api/hosts/:id`. Hosts are tied to systems by name, full
name, MAC address, then address.

| What Foreman says | The line |
|---|---|
| a content host, checked in within the days set | satisfied, with its content and the errata that wait |
| not registered for content, or not checked in; not listed (Linux) | failed, with what to do |
| not listed, and the system is not Linux | not applicable (Windows takes its updates from WSUS) |
| no connection, or never read | not done |

**Can reach its update repositories** is read by a host scan, from the host itself:

* **Linux** (read-only): the subscription-manager registration, the `katello-*` packages, every enabled repository,
  and one `curl` GET of each repository's `repodata/repomd.xml` (at most 20, 8 seconds each, output discarded). No yum,
  dnf or subscription-manager command is run.
* **Windows**: the WSUS settings from group policy; over SSH with PowerShell also a TCP connection to WSUS and one
  HEAD of `/selfupdate/wuident.cab`. A host read over SMB alone says *not tried*.

## Policy and roles

The policy is set under *Administration → Settings → General → Deployment policy*. Saving it works every open
deployment out again; an approved deployment stays approved.

| Policy | Default | Meaning |
|---|---|---|
| Partial approval | off | the ready systems may be approved before the rest |
| Two people | on | whoever asks for N/A, an exception or a review does not decide it |
| High findings block | on | an open high vulnerability without a disposition blocks, as a critical one always does |

| Ability | Roles |
|---|---|
| Create a deployment, add systems, answer, ask for N/A or an exception | Analyst (ISSO), ISSM, administrator |
| Upload files | Analyst (ISSO), ISSM, validator, administrator |
| Validate evidence, assess a line | ISSM, SCA, validator, administrator |
| Accept, decide requests, authorize, record the AO's decision | ISSM, administrator |
| Edit the templates and the policy | administrator |

Every rule is checked on the server for every request. Every step (answers, acceptances and their taking back
included) is in the deployment's history and in the audit log.

## What it does not do

* **An answer is a person's word**, recorded under their name; the judgement is the authorizing ISSM's. A site that
  wants a document behind a line writes that into its own checklist.
* **The two-person rule does not apply to the ISSM's acceptance**: an ISSM who answered the checklist may authorize it.
* **A deployment launches no scan and logs in to no device.** It reads what is uploaded and what is on file (host
  scans and Tenable.sc results count, because they land in the same tables).
* **A configuration is checked by rules, not parsed in full.** The shipped rules cover Cisco IOS / IOS XE and NX-OS;
  for other vendors a person answers the same two questions.
