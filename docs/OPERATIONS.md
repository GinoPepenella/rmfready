# Operations guide

Administration of a running installation. Installing, certificates, Active Directory, backups and updating are in
[CONTAINERS.md](CONTAINERS.md). Commands are run in the application's container:
`docker exec rmfready-app rmfready-entrypoint manage <command>`.

- [Users and roles](#users-and-roles) · [Getting evidence in](#getting-evidence-in) · [CINC Auditor results](#cinc-auditor-and-inspec-results) · [Reports](#reports)
- [Exporting data packages](#exporting-data-packages) · [Exporting checklists](#exporting-checklists) · [Remediation checklist](#remediation-checklist) · [STIG library and vendor STIGs](#stig-library-and-vendor-stigs)
- [Checking the capability catalog](#checking-the-capability-catalog) · [Checking the CCI mapping](#checking-the-cci-mapping) · [Undo history](#undo-history) · [Storage and retention](#storage-and-retention) · [Configuration](#configuration) · [Logs and audit](#logs-audit-and-monitoring) · [Troubleshooting](#troubleshooting)

## Users and roles

| Role | May |
|---|---|
| **Viewer** | read every page, export CSV |
| **Analyst** (ISSM / ISSO) | also create and edit ATOs, upload evidence, add STIGs to the library, record risk acceptances, apply capabilities, mark controls not applicable, change the control set, and (with the history password) undo and redo |
| **Administrator** | also manage users, set the history password, read the audit log. Nobody, an administrator included, can change how posture is scored |

Directory users get their role from their groups at every sign-in.

**An account for an assessor.** Give a Security Control Assessor an account with the **SCA** role
(*Administration → Users*; what each role may do is on *Roles*). An SCA reads
every page, as a viewer does, and may also record concur / do not concur on the checklist's answers,
a determination on a control, an assessment of a deployment requirement, and their own sign-off.
Their session opens on *ISSM / SCA → Overview*; the checklist is the fourth tab at the top,
*Inspection Checklist*. Somebody who should only read gets the
**Viewer** role.

```bash
docker exec rmfready-app rmfready-entrypoint manage ensure_admin --username NAME --password-env NONE           # a local administrator; prints a generated password
docker exec rmfready-app rmfready-entrypoint manage ensure_admin --username NAME --password-env NONE --reset   # a new password, and any lockout cleared
```

Account policy: passwords of at least 15 characters with complexity; five failed sign-ins within 15 minutes lock
the account for 15 minutes; a session ends after 30 minutes idle or 10 hours.

## Getting evidence in

(From the hosts themselves, their installed software, hardware and Secure Boot state: see
[COLLECT.md](COLLECT.md). For a whole program at once, a folder for each ATO: *ISSO → Evidence →
Import → Program folder*, which queues one import of a folder of the server per ATO, under the same
`/import` folder as item 3 below.)

Create the ATO first (*ISSO → Overview → All programs → New ATO*: name, acronym, the control set; the catalog is Revision 5 unless you choose
Revision 4). Then:

1. **Browser.** Select the ATO, open *Import* (the button in the top bar, or *ISSO → Evidence →
   Import → Upload*) and drop everything at once: a `.zip` of the whole
   checklist baseline, the `.nessus` scans, the eMASS POA&M export, the software baseline
   workbooks. Each file uploads on its own with a progress bar; together they are **one upload**,
   which *What changed* summarises (score, CAT I, criticals, controls before and after) and which
   *Undo…* on that page reverts in one step (it asks for the history password). The *POA&M* and *Software baseline* pages have their own upload
   boxes for just those files.
2. **Command line.** `docker exec rmfready-app rmfready-entrypoint manage import_files /import/<folder> --system ACRONYM` goes through
   the same queue and is undoable the same way.
3. **A folder of the server.** *From a folder*, on the same page, reads a whole folder, everything
   under it and inside its archives, and *Import → Watched folders* reads one again on a schedule, taking only what
   is new or has changed. It reads only under the `import/` folder beside `docker-compose.yml`, which the application sees
   as `/import`, read-only; links leading out of it are not followed, and nothing in it is changed.

What is recognised, by content rather than by file name:

| Kind | Files |
|---|---|
| STIG checklists | `.ckl` (STIG Viewer 2), `.cklb` (STIG Viewer 3), XCCDF and ARF result `.xml` (SCC, Evaluate-STIG, OpenSCAP), CINC Auditor / InSpec JSON reports ([below](#cinc-auditor-and-inspec-results)). Any benchmark, DISA's or a vendor's: its rules map to controls through the CCIs it cites. |
| A STIG itself | the `.zip` DISA or a vendor publishes (a single STIG, a vendor's readiness guide, or DISA's whole SRG-STIG library) or its `-xccdf.xml`: its rules and CCIs go into the [STIG library](#stig-library-and-vendor-stigs). Nothing of the ATO changes. |
| Vulnerability scans | `.nessus` (Nessus / ACAS); scan results exported as `.csv` from Nessus or from Tenable.sc / ACAS. An export is whatever it was filtered to, so it adds and refreshes findings and closes none; a `.nessus` scan of the same hosts does |
| POA&M | the eMASS POA&M export, `.xlsx` or `.csv`, either template generation |
| Software baseline | the workbook of the eMASS software baseline tool, or its CSV files |
| Continuous monitoring | exports of Qmulos Q-Compliance, Q-Audit and Q-BA2, or of any Splunk search, as `.csv` or `.json` ([Monitoring](MONITORING.md)) |
| Archives | `.zip`, `.tar`, `.tar.gz` / `.tgz`, `.tar.bz2`, `.tar.xz` of any of those, and a single file compressed on its own (`scan.nessus.gz`): up to 5,000 files and 8 GiB unpacked per archive; an archive inside an archive is opened, up to three deep; deeper ones, password-protected members, and `.7z` and `.rar` (which are not opened) are skipped and listed |

Rules: an identical file is skipped; a newer checklist for the same asset and STIG replaces the
one on file, an older one is skipped; a finding keeps the date it was first reported; a
vulnerability a later credentialed scan no longer reports is closed; a POA&M upload replaces the
ATO's POA&M; a newer software report of the same program and platform replaces the older one;
assets are created on first sight and matched by host name (a file that gives only an address is
matched by address). A file that cannot be read fails alone; the rest of the upload is imported.

### CINC Auditor and InSpec results

VMware's STIGs are checked with CINC Auditor (the community build of Chef InSpec) and the profiles
VMware publishes. Run it with the JSON reporter and upload the report as it is:

```bash
cinc-auditor exec ./vsphere/8.0/v2r2-stig/vsphere/inspec/vmware-vsphere-8.0-stig-baseline \
    -t vmware:// --input-file inputs.yml --reporter json:esx01.json
```

* **One checklist per host and guide.** A report holds one profile or a wrapper of several (ESXi,
  vCenter, virtual machines); each profile with results becomes a checklist of the host the
  report is about.
* **Which host.** The host is read from the report's inputs (`vmhostName`, `vmName`, `hostname`
  and the like), then from the target the report names, then from the file name
  (`esx01.json` → `esx01`). A report that names no host anywhere is refused with that
  explanation rather than filed under a made-up name.
* **Which STIG.** A profile is matched to the benchmark in the STIG library that has its rules
  (by STIG ID), and takes that benchmark's name and release. So the JSON report, and a `.ckl`
  made from the same run by a converter (SAF CLI, or your own tooling), land on the same
  checklist: whichever is newer replaces the other.
* **Status.** passed → Not a Finding; failed → Open; an impact of 0 (the profile's way of saying
  the control does not apply) → Not Applicable; skipped, error or waived → Not Reviewed, with the
  reason in the finding details. A waiver in the profile is not a risk acceptance here: record
  that under *ISSO → Risk Acceptance*.
* **Controls.** Rules reach controls through the CCIs the profile tags them with; where a profile
  tags none, through the STIG library's copy of the rule.

Any InSpec profile that tags its controls the way DISA's and MITRE's do (`gid`, `rid`, `stig_id`,
`cci`) is read the same way, not only VMware's.

## Reports

*ISSO → Reports* writes a report of the program that is selected. Six base templates: *Executive summary*, *ATO
readiness*, *STIG compliance*, *Vulnerability report*, *POA&M and risk*, *Controls and defense in depth*.
**Generate** writes a template as it stands. **Tailor** ticks the chapters wanted (sixteen, in six groups), sets
the title and who it is by and for, switches the cover and the contents on or off, and can keep the choice under a
name: a saved report is listed on the page and is written from the data of the day it is opened.

A report opens in a tab of its own with a cover (the product's mark, the title, the program, the date, the
baseline), contents and numbered chapters, and the installation's marking at the top and bottom. *Print or save as
PDF* is the browser's print: every chapter starts a page. STIG findings (CAT I, II, III) and vulnerabilities
(Critical, High, Medium, Low) each have their own chapters; only the executive summary shows both, side by side.
Generating and saving are written to the audit log (`report.generated`, `report.saved`).

## Counting vulnerabilities: unique or cumulative

*Vulnerabilities* counts each vulnerability once, however many hosts have it (**unique**, the default), or every
finding (**cumulative**): one missing Windows update on 27 hosts is 1 critical vulnerability and 27 critical findings.
The switch *Unique · Cumulative* at the top of *ISSO → Vulnerabilities → Summary*, *Critical & High* and the
*ISSM / SCA → Findings → Vulnerabilities* page is each person's and is kept for them. It also counts the number beside *Vulnerabilities* in the menu, *All programs*, the
ISSM's program overview and the reports a person writes. The score is the same either way: it measures findings per
scanned host. The lists of findings, and the sheets, keep counting findings.

## Risk acceptance for selected systems

*ISSO → Risk Acceptance → Apply* takes an acceptance in three steps: **what** (a STIG rule by its SV number, Vuln ID or
STIG ID; a vulnerability by plugin number or CVE; an operating system; all open vulnerabilities; everything open on
the systems selected), **on which systems** (filter the list, tick the ones the RAL names, or *Select all shown*;
with none ticked it applies to every system), and **the decision** (accepted by, the RAL or reference, dates,
justification). *Preview* says what it would cover before anything is recorded. *Risk Acceptance → Systems* lists
every system with something risk accepted, how much, and under which acceptance. What is on an ongoing POA&M item
is not risk accepted and is not closed: it is set aside, counted neither for the program nor against it, and shown
apart as *On the POA&M … not counted* on these pages and everywhere else. The longer form (words, STIG titles,
plugin families) is *Advanced form*.

## Exporting data packages

*ISSO → Evidence → Export* offers one download for each role, for the program that is selected:

| Package | For | What is in it |
|---|---|---|
| ISSO working set | the work on one program | systems, open STIG findings, open vulnerabilities, CAT I and critical, remediation by rule, POA&M, risk acceptances, hardware, software |
| ISSM program view | every program side by side | programs, review status, findings and deficiencies, trends by month, and the POA&M and risk acceptances of the selected program |
| SCA assessment package | control by control | controls, controls by layer, control ties, the evidence index with SHA-256, system health (each system against the health checks), systems, open findings, POA&M, risk acceptances |

A package is a `.zip`. Every sheet in it is the CSV its own page offers, byte for byte, so a figure in a package
cannot differ from the page. `manifest.json` names the program, who made the package and when, and for every
sheet its page, its columns, its row count and its SHA-256; `README.txt` says the same in a few lines and lists
the identifiers the sheets share with eMASS, STIG Viewer, ACAS and Splunk (control, CCI, Vuln ID and Rule ID,
plugin, CVE, host). A sheet the person's role may not open is left out, and the manifest says so. Making a
package is written to the audit log (`export.package`).

## Exporting checklists

*ISSO → STIGs → Checklists* lists the checklists on file, with a box and two buttons per row.

* **One checklist**: `.ckl` or `.cklb` on its row.
* **Several**: tick them (or *all that are listed*, after narrowing by STIG or host) and
  *Export*: one `.zip` with a file per checklist and a `MANIFEST.tsv` that lists each file, its
  host, STIG, release, number of rules and where it was written from. Up to 1,500 checklists per
  archive.

| Format | Opens in |
|---|---|
| `.ckl` | STIG Viewer 2.x, eMASS (*Assets → Import*), Evaluate-STIG, STIG Manager, OpenRMF, the SAF CLI |
| `.cklb` | STIG Viewer 3 |

What is in an exported file:

* **Everything the uploaded file held.** The file is kept (compressed, in the database) when it
  is imported, and the export is that file again: every rule, every field, the finding details
  and comments as the assessor typed them, severity overrides with their justification, the
  asset's role, technology area and web or database marking, the classification. A `.ckl`
  uploaded and exported as `.ckl` holds what the uploaded file held.
* **Nothing recorded here changes a status.** Every status in an exported file is the one the
  tool or the reviewer recorded. A risk acceptance, a POA&M item, a whitelist entry, a capability
  or a place on the remediation checklist does not alter a checklist: those are decisions about a
  finding, and the finding stays Open in the file until a newer checklist reports it fixed.
* **Results that did not come as a checklist** (XCCDF or ARF results, a CINC Auditor report) are
  written from what is on file: the rules of the STIG library with the status, details and
  comments of each result.
* **A checklist of a format other than the one asked for** is converted: `.ckl` to `.cklb` and
  back keep every field both formats have.

Every file is checked before it is offered: a `.ckl` against the element order and value lists of
DISA's checklist schema (`U_Checklist_Schema_V2.xsd`) and against what STIG Viewer 3 requires of
an import; a `.cklb` against STIG Viewer 3's own structure; both against eMASS's limit of 32,767
characters in a field (a longer one is shortened, with a note that says so). A checklist that
cannot be written correctly is left out of the archive and named in the manifest. To check a file
yourself: `xmllint --noout --schema U_Checklist_Schema_V2.xsd file.ckl` (the schema is published
with STIG Viewer; it is not part of this release).

The kept files are what makes the export lossless. Once a checklist has been replaced by a newer
one, the file of the old one is no longer needed: *Administration → Settings → Storage →
Uploaded files of replaced checklists* sets how long such files are kept (the default keeps them).

A checklist imported before 2.4 has no kept file: it is exported from the database, with the rule
text the library holds (the manifest says *rebuilt from the database*). Upload the same file
again to have it exported field for field: the upload is reported as skipped, because nothing of
the ATO changes, and says that the file is now kept.

## Remediation checklist

*ISSO → POA&M → Remediation checklist* holds the STIG rules of an ATO that are being fixed. It is
a to-do list for whoever fixes them. It changes no finding and no score.

1. **Collect.** On the *CAT I and critical* card of *ISSO → Overview → Score*, on *ISSO → STIGs →
   CAT I*, on *ISSO → POA&M → Remediation* or on a rule's own page, tick the rules and choose
   *Add to remediation checklist*; on the checklist itself, *Add CAT I rules* and *Add other
   rules* do the same. Scan findings have no box: a vulnerability is closed by the scan that no
   longer reports it.
2. **Export and fix.** Write beside a rule what its fixer needs to know, save, and export: one
   line per rule with its hosts and the fix text, one line per host and rule, or a workbook with
   both behind a cover sheet.
3. **Upload the evidence.** When a fix is in place, evaluate the host again and upload the new
   checklist. A finding is closed by a newer checklist that reports it fixed (a vulnerability by
   a newer scan), and by nothing else. The page counts the rules that no checklist reports open
   any more (*Fixed since listed*); take them off the list when the work is done.

Nobody's word closes a finding.

Adding rules and saving the list are entries in the audit log (`remediation.added`,
`remediation.saved`), and so is each export.

## STIG library and vendor STIGs

*ISSO → STIGs → Library* lists every benchmark the installation knows, DISA's and vendors'
alike: publisher, newest release seen, how many of its rules reach a control, and the
defense-in-depth layer its results count at.

**DISA's library comes with the release.** Each release carries the SRG-STIG library that was
current when it was built (October 2026 with the STIGs DISA published since, 391 benchmarks,
19,536 rules), reduced to what
maps a rule to a control: the benchmark's identity and release, and for every rule its Vuln ID,
rule ID, STIG ID, SRG requirement, severity, title and the CCIs it cites. It is loaded at
installation and at every update. So every rule is known with its controls before the first
checklist arrives, and a checklist evaluated against an older release than the library's is
flagged as such (*STIG library → evaluated against an older release*). The discussion, check and
fix texts are not in the bundled library: they arrive with the checklists (`.ckl`, `.cklb`), or
with the whole library when you upload it.

**Each quarter, import DISA's new library.** Download `U_SRG-STIG_Library_<Month>_<Year>.zip`
from DISA, carry it across, and either

```bash
docker exec rmfready-app rmfready-entrypoint manage stig_library /import/U_SRG-STIG_Library_January_2027.zip    # about half a minute
docker exec rmfready-app rmfready-entrypoint manage stig_library                                                # which library is on record
```

or upload the same `.zip` on the *STIG library* page (it is larger than most uploads: allow a
minute). A benchmark whose release is newer than the one on file becomes the newest known; its
rules, severities and CCIs replace the older ones; rules new in that release are added; an older
release never replaces a newer one. Every figure that depends on them is worked out again at
once: the rule-to-control mapping, which checklists are a release behind, the capabilities of the
catalog that are mapped from a benchmark that moved, today's scores. No checklist is changed, and
nothing is removed: a rule the newer release no longer has stays on file, marked *not in the
newest release*, because older checklists still report on it.

**VMware's own STIGs come with the release too.** VMware publishes STIG Readiness Guides for the
products and versions DISA has no STIG for, in DISA's format and with the CCIs each rule cites
(`github.com/vmware/dod-compliance-and-automation`, Apache License 2.0). The 82 guides of the
revision that was current when the release was built are loaded beside DISA's library, marked
*VMware*: vSphere 8 and 7, Cloud Foundation 9 and 5 with their appliances, Aria Operations,
Automation and Operations for Logs, NSX, Cloud Director, Avi Load Balancer, Identity Manager. A
guide DISA has since published as a STIG is DISA's. To move to a newer revision of VMware's
repository before the next release, upload the guide's `.zip` or `-xccdf.xml` on the library page
like any other STIG. Results for them come from [CINC Auditor](#cinc-auditor-and-inspec-results).

**Which STIGs count for an ATO.** Every STIG counts from the moment a checklist of it is uploaded.
The *In metrics* box beside a STIG on the library page takes it out for the selected ATO: its
checklists and results stay on file, marked *not counted*, and leave the scores, the conditions,
the controls, the charts and the remediation lists. It stays out when more checklists of it are
uploaded, until the box is ticked again. The choice is per ATO and can be undone from the history.

A benchmark also gets into the library by itself when a checklist of it is imported, and a single
STIG (DISA's or a vendor's) can be uploaded on the library page or with anything else on *Import*.

**Any other vendor's STIG is read exactly like DISA's.** A guide written in DISA's format imports
as it is, checklist or benchmark file. Three things are handled for content that is not DISA's:

* **Identity.** Vendor guides often carry a generic identifier ("Manager", "PostgreSQL", "Tomcat",
  "ESXi"). Such a benchmark is stored under its title instead, so two products never become one.
* **Rules that cite no CCI.** The rule is mapped through the DISA SRG requirement it names (the
  group title, for example `SRG-OS-000480-GPOS-00227`; the release bundles DISA's requirement-to-CCI
  table) or, failing that, through the SP 800-53 control it names. OpenSCAP results from the SCAP
  Security Guide are read this way. Such a rule is marked "from the SRG requirement it names" on
  its page and in the library; a file that later cites the rule's CCIs itself replaces the derived
  ones. A rule with nothing to go by counts toward STIG compliance and is listed as unmapped.
* **Publisher.** DISA's benchmarks are recognised by what the file says, or by DISA's rule
  numbering (`V-230221`) where the file says nothing.

A benchmark's page lists every rule with its CCIs and the controls they reach in the selected
ATO's revision, exports that mapping as CSV, lets an analyst set the layer by hand, and offers
*Use as a capability* (the product then answers controls for an ATO, with your implementation
statement; see [SCORING.md](SCORING.md#capabilities)).

## Checking the capability catalog

A capability answers controls through the CCIs it is mapped to, so those mappings are checked
against what they were taken from:

```bash
docker exec rmfready-app rmfready-entrypoint manage capability_check            # every mapping against its source
docker exec rmfready-app rmfready-entrypoint manage capability_check --sync     # first bring the mappings in line with the library on file
docker exec rmfready-app rmfready-entrypoint manage capability_check --all      # list every difference, not only the first 40
```

It proves, for every built-in entry of the catalog:

* a component mapped from a STIG, an SRG or a vendor's guide names the benchmarks it is mapped
  from, and answers **exactly** the CCIs the rules of those benchmarks cite in the bundled
  libraries: none added, none left out;
* what is loaded in the database is that same set, or, where a newer release of the benchmark has
  been imported since, the set that release cites (it says how many components follow a newer
  release);
* every curated control item (what a kind of technology provides by its nature, such as a
  firewall's deny-by-default for SC-7 (5)) resolves to CCIs of DISA's list, and what is loaded for
  it is what it resolves to;
* a mapping marked system-wide is on a control item its technology is listed as enforcing for
  the whole boundary, and never on one of the three CCIs nearly every rule cites.

It exits 1 and names each difference when there is one. A normal result reads:

```
109 capabilities, 234 components: 198 mapped from 180 benchmarks of the STIG library, 36 from curated control items alone.
9,607 mappings are loaded: 8,757 are CCIs a rule of the component's benchmark cites, 850 come from curated control items; 2,405 are system-wide.
Every mapping is exactly what its source says.
```

Capabilities you added yourself, and what was added to or taken out of a capability for one ATO,
are yours and are not part of this check.

## Checking the CCI mapping

Every finding reaches its controls through DISA's CCI list, so the list as loaded is checked
against its source:

```bash
docker exec rmfready-app rmfready-entrypoint manage cci_check                           # against the list bundled with the release
docker exec rmfready-app rmfready-entrypoint manage cci_check --xml U_CCI_List.zip      # against the file you downloaded from DISA
```

It compares reference by reference, for Revision 4 and Revision 5: everything the list gives is
loaded, nothing else is, and a reference carried over by control number exists only where the
list places the CCI in the other revision alone, names a control NIST has withdrawn, or places
the CCI in neither revision and gives its Revision 3 reference. It also checks that every STIG
rule on file is linked to exactly the CCIs it cites. It exits 1 and names each difference when
there is one. *Administration* shows the result of the first form.

How a CCI reaches a control in each revision:

* **Placed there by DISA's list**: used as it stands.
* **Placed in the other revision only**: carried over by control number. Where NIST withdrew the
  number, its "incorporated into" link is followed; where Revision 5 gave a control a new number
  (`CM-5 (3)` moved to `CM-14`, `AU-8 (1)` to `SC-45 (1)`), NIST's "moved to" statement is read
  backwards, so a CCI DISA places only at `CM-14` is read at `CM-5 (3)` for a Revision 4 ATO.
* **Placed in neither (Revision 3 only)**: 541 such CCIs are read by the control number of their
  Revision 3 reference. A control counts one of them only where a STIG check still cites it;
  twelve are cited by the October 2026 library, in fourteen rules.

With that, every CCI the October 2026 library cites reaches a Revision 5 control. For a Revision 4
ATO, thirty of them (requirements that exist only in Revision 5, such as `SC-45`, `SC-47`,
`SC-7 (29)`, `IA-13`) have no control to go to; the checks that cite only those count toward STIG
compliance and are listed as not mapped.

Two things the check reports that are not errors: the 207 references in DISA's list to the
Revision 4 privacy controls of Appendix J (families AP, AR, DI, DM, IP, SE, TR, UL) are not loaded,
because NIST's Revision 4 control catalog does not contain those controls; and a few hundred CCIs
reach no control at all (the list gives them no reference, or one to a control that no longer
exists).

## Undo history

Every change is recorded with who made it: uploads, capabilities applied or removed, risk
acceptances, the control set, a control marked not applicable, an ATO created, edited or
deleted. *Undo* puts the data back exactly as it was before the change; an undone change can be
redone until a later change touches the same data. Changes to different ATOs are independent.

**The history is out of the navigation and behind a password.** There is no Undo button on the
pages. It is reached from *Administration → History & undo*, from *Undo…* on the result page of
an upload, or at `/history/`, by analysts and administrators only, and it asks for a password:

* the **history password**, when an administrator has set one (*Administration → History and
  undo*): one password, separate from anyone's sign-in, for the people who should be able to undo;
* otherwise the person's **own password**, entered again.

It then stays open for 15 minutes in that browser session and
can be locked at once with the lock button in the top bar. Wrong passwords are counted like failed
sign-ins and lock the prompt; opening, failing and
setting the password are in the audit log. The history password is stored only as a salted hash.

Before each change the affected tables of that ATO are saved to `/var/lib/rmfready/undo`. The
newest 25 changes keep their saved state, within 4 GB of disk; older entries stay in the list but
can no longer be undone. Both limits are set under [Storage and retention](#storage-and-retention). Undo covers data, not accounts
or server configuration. Adding a STIG to the library changes no ATO and makes no entry.

## Storage and retention

*Administration → Settings → Storage* (administrators; the page is headed *Storage and retention*) shows where the disk goes and holds one
keep-period per kind of record, so that what matters longest can outlive what merely piles up:

| Kind | Counted in | Shortest that can be set | As shipped |
|---|---|---|---|
| Audit log: changes and decisions | days | 365 | kept |
| Audit log: sign-ins | days | 90 | kept |
| Audit log: exports | days | 90 | kept |
| Upload records (not the evidence that was imported) | days | 30 | kept |
| Undo history: entries that can no longer be undone | days | 30 | kept |
| Undo history: changes that can still be undone | entries | 1 | 25 |
| Undo history: disk for saved states | MB | 50 | 4096 |
| Daily posture snapshots (the trend charts, and the ISSM review's months, quarters and years) | days | 90 | 1830 |
| Fixed scan findings | days since fixed | 30 | kept |
| Superseded scan records | days | 30 | kept |
| Uploaded files of replaced checklists (kept for the [export](#exporting-checklists)) | days | 7 | kept |
| Nightly backups | backups | 1 | 14 |

**0 keeps everything**, which is how each kind starts: an update removes nothing, and neither does
this page until a period is set. *Preview* shows what the periods typed in would
remove; *Save the policy* stores them; the worker applies the policy once a day, and *Clean up
now* applies it at once. What was removed is an entry in the audit log (`retention.cleaned`).
Removal is final: it is not part of the undo history. Open findings, current checklists, the
POA&M and the risk acceptances are never removed.
Expired sign-in sessions and uploads that were never started are always cleared.

From a shell: `docker exec rmfready-app rmfready-entrypoint manage retention` prints the same table, and `retention --apply` cleans up now.

The containers' logs are outside the application's reach: how long they are kept is the container engine's setting.
Removing records frees space inside the database for new ones; the database files shrink when PostgreSQL next
reorganises them.

## Configuration

Settings are the commented lines of `.env`, beside `docker-compose.yml`. After a change:
`docker compose down && docker compose up -d`.

**Banners.** The consent banner of the sign-in page and the classification marking of every page
are set by an administrator under *Administration → Settings → General → Banners*: type or paste the consent text, or
press *Use the standard DoD Notice and Consent Banner*; choose the marking
(UNCLASSIFIED, CUI, CONFIDENTIAL, SECRET, TOP SECRET, TOP SECRET//SCI, or one of your own) and,
if needed, a colour. What is saved there is kept in the database, survives updates and restores,
takes effect at once, and is used instead of `RMF_CLASSIFICATION` in `.env`; *Use the configuration file's again* returns to those.

How posture is scored is not configuration at all: the method is fixed and the same for every
installation, and *Administration → Grading* shows it
(see [SCORING.md](SCORING.md)).

## Logs, audit and monitoring

```bash
docker compose ps                    # what is running, and whether it is healthy
docker compose logs -f app           # requests and errors
docker compose logs worker           # imports, undo, daily snapshots
docker compose logs nginx
docker exec rmfready-app rmfready-entrypoint manage verify_install    # checks the installation
```

The audit trail (sign-ins, uploads, changes, undo, exports) is in the database
(*Administration → Audit log*) and in the container log as `AUDIT {...}` JSON lines for forwarding.
`GET /healthz` answers `{"status": "ok"}` for monitoring.

The worker also writes one posture snapshot per ATO per day (scores change as findings age even
when nothing is uploaded) and clears uploads that were started and never finished.
`docker exec rmfready-app rmfready-entrypoint manage snapshot` writes today's snapshots by hand.

## Troubleshooting

| Symptom | What to do |
|---|---|
| An upload stays *Queued* | `docker compose logs worker`; the worker heartbeat is shown on the Administration page. If the worker service is down, the web service works the queue itself on the next upload or status poll. |
| A file in an upload *Failed* | The upload's page says why for each file (not a recognised format, unreadable, damaged). Fix or re-export that file and upload it again; the others were imported. |
| *Cannot undo: its saved state has been cleared* | The change is older than the newest 25, or the database was restored from a backup since. |

