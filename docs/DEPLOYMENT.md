# New System Certification

(Called *System Deployment* until 5.7. The addresses and the records keep the word "deployment".)

Bringing new systems into an ATO: each on a short checklist of its own, its files in the evidence repository, and a
gate that the server keeps.

It is the third tab of the switch at the top, after *ISSO* and *ISSM / SCA* and before *Inspection
Checklist*, and has two entries in the menu on the left:

| Page | What it is for |
|---|---|
| Deployments | Every deployment of the ATO (or of every ATO): how far its checklist is, and what is left |
| Approvals | What is ready for the ISSM, and what was decided |

A deployment is **one page**, worked from top to bottom:

1. **Add the systems.** A host name is enough; an address and what it runs help choose its checklist.
2. **Upload the files.** STIG checklists, vulnerability scans, device configurations, as many at once as there
   are. Each is matched to its system by the name inside it and ticks its own line.
3. **The checklist** of each system: the files, a few questions answered *Yes*, *No* or *N/A*, and what is the
   ISSM's.
4. **The ISSM**: what is left open is fixed or accepted with a reason; what was answered "not applicable" is read;
   **Authorize Deployment**.

Until 5.2 this was five pages and a checklist of thirteen to thirty-four requirements for each system, each needing
a document uploaded and a reviewer's assessment. That longer way is still there for a line that needs it (see
[The longer way](#the-longer-way)); nobody has to take it.

## What it is, and what it is not

A deployment authorization here is the organization's own gate before a system is put on the network: the record
that the checklist is met, the evidence is on file and somebody accountable said so. **It is not an Authorization
to Operate and it does not grant one.** The authorizing official's decision is recorded beside it when it is made
(*The Authorizing Official's decision* on a deployment: the decision, where it is recorded, its date), and every
page that shows an approval says which of the two it is. Nothing the application works out ever sets the ATO's own
authorization status.

## Starting one

*Deployments → New deployment*: a name, and the ATO it adds to (the one selected, unless another is chosen). The
change or work order, the number of systems expected, the planned date and a description are optional. A link on
the form makes **a new ATO that joins a domain** instead: the ATO's record is made first (as "not yet
authorized"), then its systems are added the same way.

A row that names a machine already on file for the ATO (by host name, then by address) refers to that record: it is
never made a second time. A record that is already in the inventory comes into the deployment as it is and stays in
the inventory. What the record says is kept; only what it does not say yet is filled in from the row. A system is
in one open deployment at a time.

## One inventory

A deployment's system **is** the inventory record (`core.Asset`). It is made with `lifecycle = onboarding`, and:

* it is listed under *ISSO → Systems → Inventory → Systems*, behind *Pending deployment*, with its deployment and
  where it stands;
* its checklists and scan findings are imported into the same tables as everybody else's, marked *not counted*, so none of them is in the
  ATO's score, its control status, its POA&M figures or the review until the system is approved;
* **only an authorization makes it `active`**. Removing a system from a
  deployment, or cancelling the deployment, leaves it pending: it never enters the inventory by a side door;
* once approved, the marks are lifted by the same code that keeps every other derived mark,
  and the system is an ordinary asset with its history.

## The checklist

Five checklists ship with the application. Each reads in
three parts, in the order a person works it:

| Part | Lines | How a line is ticked |
|---|---|---|
| **The files** | *STIG checklist on file* · *Vulnerability scan on file* · for a network device, *Running configuration on file* | By handing the file in. Nobody answers "yes" for a file. |
| **The answers** | a handful of hardening questions (below) | Read off the machine where a host scan or ePO has read it; else answered *Yes*, *No* or *N/A* by whoever works the checklist. |
| **The ISSM's** | *Open CAT I findings fixed or accepted* · *Critical and high vulnerabilities fixed or accepted* | By the findings themselves: ticked while nothing at that severity is open without a POA&M item or a risk acceptance; else the ISSM's to accept. |

| Checklist | For | The answers |
|---|---|---|
| Server or workstation | physical and virtual servers, workstations, hypervisors | BIOS / UEFI password set · Secure Boot on · Disk encryption on (BitLocker / LUKS) · Endpoint protection installed and reporting · Default passwords changed · Security updates installed · Registered with Foreman · Can reach its update repositories (both 5.7, see [Updates: Foreman, repositories, WSUS](#updates-foreman-repositories-wsus)) |
| Network or security device | switches, routers, firewalls of any vendor | Management access restricted · Logging and time source set · Default passwords changed · Approved software version |
| Cisco IOS / IOS XE device, Cisco NX-OS device | the same, where the configuration can be read by rule | the same four; the first two are **read out of the running configuration** that was uploaded |
| Other infrastructure | storage, management appliances, anything that takes no agent | Default passwords changed · Approved software version |

A system gets the checklist of its **kind**; where nobody said what kind of system it is, what it runs says (a
network operating system is a network device), and a system of which only the name is known is taken for a server.
Somebody who manages the deployment puts it on another checklist from the system's own page (*Details*).

### How a line is settled

Every line is worked out from what is on file; nothing on a form sets a status.

* **A file ticks its line.** A checklist read for the system ticks *STIG checklist on file* (it says how many of
  its rules are not reviewed yet); a scan of it, no more than thirty days old and made with a login where the
  checklist asks for one, ticks *Vulnerability scan on file*; a device's configuration ticks *Running configuration
  on file*. A file that could not be read ticks nothing, and says why. A file of a machine that is not part of the
  deployment is read for nobody.
* **What was read off the machine stands.** Where a host scan, ePO or the device's configuration says yes, nobody
  has to answer; where it says no, a person's "yes" does not stand over it. It is fixed, or it is the ISSM's.
* **An answer** is *Yes*, *No*, or *N/A* with its reason, under the name of who gave it and when
  (`services.answer`; ability `deploy_manage`). A "no" is something open. *N/A* is not offered on a line the
  checklist says always applies (*Default passwords changed*; the two files of a server or a device), and it is
  never taken without a reason. Clicking the answer that is set takes it back.
* **The ISSM accepts what is left open** (`services.accept`; ability `deploy_decide`: ISSM, administrator): an open
  CAT I finding, a critical vulnerability, a "no", a rule the configuration fails, a scan that did not log in, a
  system that has no scan or no checklist. One step, under their name, with a reason of their own. An acceptance
  covers what was open then: a CAT I finding that turns up afterwards is open again. It can be taken back until
  the system is approved.
* **A CAT I rule nobody reviewed still holds the system.** The file's line is ticked; the line that reads its
  findings waits until the rule is reviewed (or the ISSM accepts the system as it is).
* **A file the checklist no longer asks for leaves nothing to read.** Where *STIG checklist on file* was answered
  "not applicable" (possible for *Other infrastructure*, where no STIG may exist) or the ISSM took the system
  without a scan, the line that reads that file's findings is ticked, and says why.
* **Evidence expires.** A checklist is good for 90 days, a scan for 30; an older one leaves its line open and says
  how old it is. A scan the ISSM accepts as it is, is the scan its findings are read from.

Each line keeps **why** it stands as it does (`explanation`, `trace`): which checklist, which scan, which lines,
whose answer, whose acceptance.

### What the ISSM sees before authorizing

Step 4 of the page lists, across the systems: **what is left open** (each with what is open by name, and the box
for the reason it is accepted); **what was accepted**, by whom and why; and **every line answered "not
applicable"**, with the reason and who gave it, and a button that sends it back. Authorizing accepts those: each is
written into the approval with the others (`gate._snapshot`).

So "not applicable" is not a way round a line: a reason is required, the ISSM reads it where the decision is
taken, and nothing enters the inventory without that decision.

### The longer way

The page of one system (*Details*) shows every line with what it rests on, the system's record, its evidence, its
findings and its history, and keeps the means 5.0 had for a line that needs more than an answer:

* a working note; a document uploaded for one line, or an artifact that is on file tied to it;
* a reviewer's assessment (`deploy_review`: ISSM, SCA, validator, administrator), on evidence that was validated;
* a **request** for *not applicable* or an exception with a justification, an expiry date and a reference, decided
  by somebody else who may decide. The *two people* policy applies to these: whoever asked does not decide.

A checklist an administrator writes may ask for any of it: a line with the method `stig` and `complete` set waits
for every rule to be reviewed; a `manual` line that names kinds of evidence is assessed by a reviewer on a
validated document.

## Checklist templates

*Administration → Checklists → Deployment.* A template is a list of lines for one kind of system.

* A line has a key, a title and description, the part it belongs to (by its method and category), the
  **validation method** and what the method is told, a severity, whether it is **mandatory** (holds the
  deployment) and **required** (asked at all), how fresh its evidence must be, and whether *not applicable* and an
  acceptance are allowed.
* The methods: `stig` (a checklist is on file; with `complete`, every rule reviewed), `stig_findings`,
  `stig_rules`, `vuln_scan` (with `credentialed`), `vuln_findings`, `config` (rules over the device's
  configuration; with `on_file` and no rules, the configuration being on file), `host_fact` (what a host scan or
  ePO read: `bios`, `secure_boot`, `dar`, `agent`, `updates`, and the others), `record`, `manual`.
* **Versions.** A template is edited as a draft and takes effect when it is published; a published version is
  never changed. A system keeps the version it was given and a copy of each line as it stood, so publishing a new
  version rewrites no answer that exists. Moving a system to a newer version is a deliberate step, which keeps
  what was done on every line the new version still has.
* **An update from 5.0 or 5.1.** The seventeen long checklists those releases shipped stay in the database. The
  ones nobody edited are switched off, so that a new system gets a short one; a system that is on one stays on it
  (its lines are shown on the same page, and can be answered the same way); one somebody made their own is left
  as it is. Nothing is asked of a deployment as a whole any more. A deployment that has such requirements from an
  earlier release keeps them, in a card of their own (*The deployment itself*), where somebody did something on
  one of them (an answer, a note, evidence, an assessment, a request) or a decision was taken on the deployment;
  where nobody did, they are taken away by the update, and the deployment's history says so.

## The evidence repository

*ISSO → Evidence → Repository*, and *All files* on a deployment. Files are kept
for the ATO, for a deployment, or for one system.

* **The original is kept**, content-addressed by its SHA-256 under `DATA_DIR/evidence/`, and can be downloaded by
  whoever may read the ATO. Device configurations are sealed where the installation has a secrets key, because
  they hold credentials.
* **What it is, is decided by its content**, not by its name: an executable, a script, an archive, or a file whose
  signature does not match its extension is refused before anything is stored. Size is limited by
  `RMF_MAX_UPLOAD_MB` in `.env`.
* **Processing has a state**, shown wherever the artifact is: *Uploaded, Queued for processing, Processing,
  Successfully parsed, Partially parsed, Processing failed, Requires manual review*, with the importer's own
  message. Reading is done by the import worker; the page of a deployment watches the files that are still being
  read and draws itself again when the last is done, so a line is ticked without anybody reloading.
* **STIG checklists** (`.ckl`, `.cklb`, XCCDF / SCAP, InSpec), **Nessus scans** (`.nessus`, CSV) and **device
  output** (Cisco, Juniper, Palo Alto, FortiGate, Check Point; nmap) are read by the importers the rest of the
  application uses. A deployment's file is applied **only to the deployment's own systems**: a scan of forty hosts
  uploaded for a deployment of four changes four.
* **A rescan replaces, it does not add.** A newer checklist or scan of the same system supersedes the older one;
  the older artifact stays in the repository, marked superseded.
* **What cannot be read waits for a person.** A PDF or a screenshot is *Requires manual review*: it ticks nothing.
  A reviewer validates it where a line of the longer way rests on it.
* An artifact can be withdrawn with a reason, unless an approval rests on it.

## Where a deployment stands

Nobody sets a status: there is no column for one. It is worked out from the systems:

* a **system** is *Blocked* (something is known to be wrong: a "no", a failed rule, a finding at the top severity
  without a disposition), *Pending* (something is still to upload or to answer), *Ready*, or *Approved*;
* a **deployment** is *Deployment blocked* if any system is; *Ready for approval* when nothing at all is
  outstanding; *Partially ready* when some systems are ready and others are not; *Partly approved* or *Approved*
  after a decision.

Independently of any checklist, a system with an open CAT I STIG finding or a critical vulnerability without a
disposition is blocked (and a high one too, unless the policy says otherwise): a template cannot be edited so as
to let one through. The ISSM's acceptance on the checklist is a disposition of the findings it names, as a POA&M
item or a risk acceptance of the ATO is.

The page says in one line how many lines are done and what is left, by whose it is: *files to upload*, *lines to
answer*, *for the ISSM to look at*. The list of deployments says the same of each.

## Authorize Deployment

The button is at the foot of the deployment's page. It is offered when the deployment is ready, and what it does is
decided by the server, not by the button:

* `authorize` works every line out again from the records inside the transaction that records the decision. A
  request sent to its address while anything is outstanding is refused with what is outstanding, whoever sends it
  and whatever fields it carries; no field of the request names a status.
* It needs `deploy_decide` (ISSM, administrator).
* **Partial approval** (the ready systems only) is possible only when the organization's policy allows it
  (*Administration → Settings → General → Deployment policy*); it is off by default.
* The decision is kept as it was taken: who, when, their comments, the statement they agreed to, and a snapshot of
  the systems with every line, the evidence (with hashes), what was accepted and what was answered "not
  applicable". A later change to a template, to a finding or to the evidence does not alter it. An approved
  system's checklist takes no further answer.
* A deployment can be **returned** with comments instead; that too is a record.
* It can be **approved by override** when it is not ready (below).
* The record of a system cannot be taken from under its deployment by History: that undo is refused, and says
  which systems stand in the way.

## Overrides (5.7)

An override lets a decision through that a stop point would refuse. It never changes a line, a finding, a score or a
grade: the line that was not met stays not met, and the approval says so.

| Stop point | Override | Who, and what is asked |
|---|---|---|
| Authorize when the deployment is not ready | **Yes**: *Approve anyway, with a justification*, under the ISSM's part | `deploy_decide` (ISSM, administrator); a justification of at least 20 characters |
| A part of a deployment when the policy allows no part | **Yes**, in the same form (tick the systems) | the same |
| A system named that is not ready, the deployment's own requirements not met | **Yes**, in the same form | the same |
| Accept a failed line whose checklist allows no exception | **Yes**: *Accept by override* in place of *Accept* | `deploy_decide`; at least 20 characters |
| The two-person rule (who asked does not decide; who handed in does not assess) | **Yes**: a field *why you approve it yourself* beside the button, shown only to the person it would refuse | `deploy_decide` only; at least 20 characters |
| A role that does not decide, a cancelled deployment, a system already approved, a system not in the deployment | **No** | these are not judgements: they are who may act and what exists |
| *Satisfied* on a line with no evidence | **No** | the ISSM accepts the line instead (the acceptance is the override, with its reason) |
| *Not applicable* on a line whose checklist does not allow it | **No** | the same: the line goes to the ISSM to accept |
| Anything that sets a score, a grade or a finding | **No** | a program does not change its own numbers |

What an override leaves behind:

* **The approval** (`deployment.Approval`: `override`, `override_reason`, `overridden`): reads *Approved by override*
  wherever an approval is listed (the deployment's page, *Approvals*, the approval's own page, the asset's page, a
  system's page, the export's *Decisions* sheet with *By override*, *Justification* and *Outstanding at the decision*).
  The approval's page says *Approved by override — who — justification* at the top and lists **what was set aside**:
  the gate's conditions that were not met, and every line outstanding on the systems it approved, as they stood.
* **The history** (`deployment.approved_override`, and *approved by override* on each system) and **the audit log**
  (`deployment.approved_override` with the justification, the count of what was outstanding and what was set aside;
  `deployment.accepted_override`; `two_person_override` on an assessment or a disposition).
* `gate.authorize` asks everything again inside the transaction that writes the approval: an override justifies what
  is outstanding at that moment, not what was outstanding when the page was opened. A justification sent when
  nothing needed one is kept as the approval's comments, and the approval is an ordinary one.

## Updates: Foreman, repositories, WSUS

Two lines of the *Server or workstation* checklist, both read from the records:

**Registered with Foreman** (`host_fact`, check `foreman`) asks Foreman itself. *Administration → Connections →
Foreman* holds the connection (behind the settings password, administrators only): the address, a user with the
Viewer role, its password or a personal access token (kept encrypted like the other connections' secrets), whether
to check the certificate and the CA file to check it with, how many days without a check-in count as not checking
in (7), and how often to read it again (0: when asked). RMF Ready sends `GET /api/status`, `GET /katello/api/ping`,
`GET /api/hosts` page by page, and `GET /api/hosts/:id` for a host tied to an asset whose list entry holds no content
facet; nothing else. Each host is tied to its asset by name, full name, MAC address, then
address (as for ePO).

| What Foreman says | The line |
|---|---|
| a content host (content view, lifecycle environment, content source), checked in within the days set | satisfied, with what it is given and the security errata that wait |
| listed, not registered for content | failed: *To fix: register it (Hosts → Register Host, or subscription-manager with the activation key)* |
| registered, not checked in within the days set | failed: *To fix: subscription-manager refresh; see that rhsmcertd runs* |
| not listed (Linux) | failed, with what the host itself says of its registration |
| not listed, and the system is Windows or another non-Linux system | **not applicable by itself** (Windows takes its updates from WSUS) |
| no connection on file, Foreman never read | not done: *To fix: add the connection*, or *read it* |

**Can reach its update repositories** (`host_fact`, check `repos`) is read off the machine by a host scan
(answer *Update source*, SI-2 and CM-11):

* **Linux** (as the account, read-only): the server subscription-manager
  is registered to and its content address (`/etc/rhsm/rhsm.conf`), whether it holds a consumer certificate, the
  `katello-*` and `subscription-manager` packages, every enabled repository (`/etc/yum.repos.d`, with `$releasever`,
  `$basearch` and `/etc/dnf/vars` filled in as dnf does) and, from the host itself, one GET of each repository's
  `repodata/repomd.xml` with curl (at most 20 repositories, all at once, 5 seconds to connect and 8 in all; output to
  /dev/null), with the repository's own certificate, key, CA and proxy where the account may read them. A 403 where
  the entitlement key is root's counts as reached (the server answered); a local `file://` repository is looked at.
  No yum, dnf or subscription-manager command is run.
* **Windows**: over SMB, the WSUS address group policy sets (`WUServer`, `UseWUServer`, the target group) and, on
  2012 R2 and earlier, Windows Update's last successful search and installation. Over SSH with PowerShell
  also a TCP connection to WSUS's port (5 seconds) and one HEAD of
  `/selfupdate/wuident.cab` (8 seconds), and the last search and installation from Windows Update's own agent. A
  host read over SMB alone says *not tried*.

Both are shown on the machine's own page (*Updates*: Foreman's view of it, and each repository with whether the host
reached it), and *Read Foreman* on a deployment's page reads Foreman again when its checklists ask for it.

## Policy, roles and the audit trail

| Policy | Default | Meaning |
|---|---|---|
| Partial approval | off | Systems that are ready may be approved while others are not |
| Two people | on | On the longer way: whoever asks for a disposition does not decide it; whoever hands a line in does not assess it (5.7: set aside by override, with a reason, by whoever may decide) |
| High findings block | on | An open high vulnerability without a disposition blocks, as a critical one always does |

| Ability | Roles |
|---|---|
| Create a deployment, add systems, answer a checklist | ISSO, ISSM, administrator |
| Hand files in | ISSO, ISSM, validator, administrator |
| Validate evidence, assess a line (the longer way) | ISSM, SCA, validator, administrator |
| Accept what is left open, authorize | ISSM, administrator |
| Keep the templates and the policy | administrator |

Everything is checked on the server for every request; the pages only hide what a person
may not do. Every step is in the deployment's own history (who, when, what, about which system
and line) and in the application's audit log: an answer, an acceptance and its taking back included.

## What is not there

* **An answer is a person's word.** 5.0 asked for a document and a reviewer's assessment behind every such line;
  5.2 takes the answer of whoever works the checklist, puts their name and the time on it, and leaves the
  judgement to the ISSM who authorizes. A site that wants a document behind a line writes that line into its own
  checklist (the longer way).
* **The two-person rule does not apply to the ISSM's acceptance on the checklist.** It is the ISSM's own decision,
  recorded under their name with their reason; an ISSM who also answered the checklist may authorize it.
* **No scan is launched and no device is logged in to by a deployment.** It reads what is uploaded and what the
  rest of the application has on file (host scans and Tenable.sc pulls made under *Evidence*
  count, because they land in the same tables).
* **A configuration is checked by rules, not parsed in full.** The shipped rules cover Cisco IOS / IOS XE and
  NX-OS (SSH, services, management access, logging and time). For other vendors the same two questions are
  answered by a person.
* **Enclave** is not a table of its own: an enclave is an ATO inside a domain ATO, with its subnets, and a
  system's place in it is its ATO, its subnet and the *environment* written on the deployment.
