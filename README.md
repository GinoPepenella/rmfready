# RMF Ready

A readiness tool for the people of an authorization: the ISSO who works a boundary, the ISSM who answers for the
program, the validator who says a system may deploy, and the SCA who assesses it. Point it at the evidence (STIG
checklists, SCAP results, Nessus / ACAS scans, the eMASS POA&M, software baselines, what Qmulos, Splunk and Trellix
ePO report, and the hosts themselves); it works out what that adds up to against NIST SP 800-53, answers what it can
of the site's inspection readiness checklist, and shows where a system is not ready.

**Version 5.7.0** · [Documentation](#documentation) · [Releases](#releases)

## What is in it

Three modules, each somebody's part of the work, and the inspection checklist, which is everybody's. They are a switch
in the top bar; the menu on the left shows the pages of the one that is on. An entry of the menu opens in place and
lists its pages under it, one entry at a time. That is as far as the menu opens: a page with views of its own
(*Systems → Inventory*: Systems, Hardware, Software) shows them as a row of tabs at the top of the page.

| Module | For | Pages |
|---|---|---|
| **ISSO** | the day-to-day work on a boundary | Overview · Systems · Scans · Controls · STIGs · Vulnerabilities · POA&M · Risk Acceptance · ConMon · Reports · Evidence |
| **ISSM / SCA** | oversight and assessment | Overview · Controls · Defense in Depth · Evidence queue · Findings (all of one program) · All programs |
| **New System Certification** | bringing new systems in | Deployments · Approvals |
| **Inspection Checklist** | answering, assessing and signing off the inspection checklist of one program | Checklist |

The top bar also holds the program menu, the days the ATO has left, *Import*, light / dark, and the profile menu,
which leads to **Administration**: Users, Roles, Settings, Connections, Checklists, Grading, the audit log, backups,
and history and undo. *Grading* is the page *How the score is worked out*: a plain account of the grading, a worked
example, what each part follows, and every number the posture score is made of with its reason. The method is the
same for every program and cannot be changed on any page.

```
https://<host>:8443/                sign in; your role decides what you may change
ISSO > Overview                     the score with what is left to fix, what to do next, every program side by side
ISSO > Systems                      the inventory (systems, hardware, security settings, software), system health, and
                                    the network map (off until you switch it on)
ISSO > Scans                        host scans: what each machine says of itself, read over SSH or SMB, read only
ISSO > Evidence                     the evidence repository, imports, export packages, Trellix ePO
ISSO > Reports                      six report templates, printed or saved as PDF by the browser
ISSM / SCA > Overview … Findings    one program: its standing, controls, layers, evidence queue and what is not compliant
ISSM / SCA > All programs           every program side by side: status, posture, trends, evidence age, findings, POA&M
New System Certification > Deployments   new systems into an ATO on one page: add them, upload their files, answer a short
                                    checklist, and the ISSM authorizes
Inspection Checklist                one program's inspection checklist: every item, what the data says of it, its
                                    answer and its sign-off
```

## Run it

Three containers and a worker on Red Hat UBI 9: nginx for TLS, the application, PostgreSQL. One script and one switch:

| | What it does |
|---|---|
| `./deploy.sh` | gets a machine ready, **no network needed**: loads the images, writes the settings (`.env`), prints the first account |
| `docker compose up -d` | turns it on |
| `docker compose down` | turns it off; the data stays |
| `./deploy.sh bundle` | writes one file for a machine without a network: `dist/rmfready-<version>-offline.tar` |

On the machine without a network:

```
unzip rmfready-<version>.zip && cd rmfready
./deploy.sh
docker compose up -d
```

Needs podman or Docker; with podman, `docker` is the package `podman-docker` (or type `podman compose`).

**Signing in.** On a server that was joined to a domain with `realm join`, `deploy.sh` finds the domain and people sign
in with their Active Directory account; their AD groups give the role. Active Directory is asked first, the local
accounts after it. Not joined: `./deploy.sh --ad-domain corp.example.mil`. Local accounts only: `--ad-domain none`.

Everything else (roles, your own certificate, backups, updating) is in [docs/CONTAINERS.md](docs/CONTAINERS.md).

## What it reads

Name a folder (a drive, a share such as `\\server\share\scans` or `smb://server/share/scans`, a mounted NFS export)
or drop files on the page. Everything under it is read, as deep as it goes, and inside `.zip`, `.tar`, `.tar.gz` and
`.gz` archives. Each file is recognised by its content, not its name; a file that is not evidence is left out and
counted, and a broken one fails alone. *Keep watching this folder* imports again by itself, reading only what is new.
An Evaluate-STIG output folder is read as it comes, at any depth: its checklists (`.ckl`, `.cklb`) and SCAP results;
its logs and summary reports are left out.

| Evidence | Files |
|---|---|
| STIG results | `.ckl`, `.cklb` (STIG Viewer, Evaluate-STIG, STIG Manager); SCAP results as XCCDF or ARF `.xml` (SCC, OpenSCAP, Evaluate-STIG); CINC Auditor / InSpec `.json` |
| Vulnerability scans | `.nessus` (Nessus, ACAS); scan results exported as `.csv` from Nessus or Tenable.sc |
| POA&M | the eMASS export as `.xlsx`, `.xlsm` or `.csv` |
| Software baseline | the reports of the eMASS software baseline tool, `.xlsx` or `.csv` |
| Continuous monitoring | exports of Qmulos Q-Compliance, Q-Audit and Q-BA2, or of any Splunk search, as `.csv` or `.json` |
| Network devices | Cisco `show tech-support`; Juniper, Palo Alto, Fortinet and Check Point configurations; nmap output |
| STIGs themselves | the `.zip` DISA or a vendor publishes, or its `-xccdf.xml`: added to the STIG library |

## What it does

* **Controls from CCIs.** Every rule of every checklist reaches its controls through the CCIs it cites (DISA's list,
  both revisions). DISA's October 2026 STIG library (391 benchmarks, 19,536 rules) and VMware's 82 STIG Readiness
  Guides are built in. Baselines: NIST SP 800-53B, CNSSI No. 1253, DCSA and its overlays, FedRAMP, CMS ARS, the list
  from eMASS, and your own from any OSCAL profile or a spreadsheet of control numbers.
* **CAT I and Critical first.** *STIGs → CAT I* lists every open CAT I rule; *Vulnerabilities → Critical & High*
  every critical or high vulnerability: where, since when, past its deadline, known exploited, on the POA&M or not.
  STIG categories and vulnerability severities are kept apart, except on the executive summary. A vulnerability is
  counted once however many hosts have it, or once per finding: each person's switch.
* **A score that can be checked by hand.** The posture score is the weighted average of five areas (STIG compliance
  35, vulnerability management 30, control satisfaction 15, POA&M health 10, evidence currency 10) and nothing else;
  *Where the points go* lists every measure with the points it carries and the points it loses. It is read on one
  scale of five bands, A Superior to F Unsatisfactory; passing starts at C Satisfactory (70). Under the score a page
  says the standing (Passing, Provisional or Not passing) and what is left to fix, each with a link to the page it is
  fixed on. The method is the same for every program and cannot be changed. [docs/SCORING.md](docs/SCORING.md).
* **The POA&M and risk acceptance.** A finding an ongoing POA&M item lists is marked *On POA&M* and set aside: it is
  not satisfied and it is not held against the program, so it is counted neither for nor against. What is risk
  accepted is set aside the same way; *Risk Acceptance* accepts a rule or a vulnerability for the hosts selected, or
  for all of them. POA&M health grades the plan itself, from the first POA&M uploaded for the ATO; until then it is
  not in use and takes no part in the score.
* **The inspection readiness checklist, mapped item by item**, and answered from the data where the data can answer;
  the ISSM, the SCA and the validator sign off. Its questions name no site. [docs/READINESS.md](docs/READINESS.md).
* **New System Certification as one short checklist.** *STIG checklist on file* and *Vulnerability scan on file* tick
  themselves on upload; BIOS password, Secure Boot, BitLocker / LUKS, endpoint protection and the rest are answered
  *Yes*, *No* or *N/A*, unless a host scan already read them; **Authorize Deployment** is the ISSM's and is refused
  while anything is open. [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
* **Defense in Depth as layers.** For each thing protected (data, accounts and access, the network path, the
  endpoint, audit and detection), how many layers stand in front of it, as a share of the applicable controls.
* **The network map** (off until switched on, for yourself): enclave boundaries, coloured lines and placement drawn
  from the devices' own routes and firewall rules, and *Who can reach whom* with the rule that decides it.
  [docs/VALIDATION.md](docs/VALIDATION.md).
* **From the hosts themselves.** A host scan logs in to Windows over SMB (or OpenSSH) and to Linux over SSH and reads
  the software, the hardware, the firmware and whether Secure Boot is on, changing nothing on the host and keeping
  accounts from locking out; every RPM is held against your repositories. [docs/COLLECT.md](docs/COLLECT.md).
* **Qmulos and Splunk** through Splunk's REST interface with a read-only token: Q-Compliance's answers beside the
  evidence, audit coverage, alerts. **Trellix ePO** on-premises or SaaS, every system tied to its asset; where
  Trellix Endpoint Security Firewall is a program's host firewall, its ISSO says so and the hosts' firewall is read
  from ePO.
  **Tenable.sc** over its API. [docs/MONITORING.md](docs/MONITORING.md), [docs/EPO.md](docs/EPO.md),
  [docs/TENABLE.md](docs/TENABLE.md).
* **Reports and exports.** Six report templates with chapters to choose from; data packages for the ISSO, the ISSM
  and the SCA (each page's own CSV sheets and a manifest); checklists back out as `.ckl`.
* **Undo.** Every import and every change can be put back exactly; decisions (risk acceptances, whitelists)
  persist across every later import.

The search box in the top bar (`/` or `Ctrl+K`) finds a page by any word of its path (*ISSO › Systems › Inventory ›
Hardware*) and whatever is on file by its name or number: a control (`ac-2(1)`), a CCI, a Vuln ID, a CVE, a host, a
program, a STIG, a POA&M item, an inspection item (`issm 19`).

## Documentation

| | |
|---|---|
| [docs/CONTAINERS.md](docs/CONTAINERS.md) | the container deployment: setup, Active Directory and the six roles, certificates, backups, updating, what to settle before production |
| [docs/READINESS.md](docs/READINESS.md) | the inspection readiness checklist: how every item is answered, where the self-inspection and the ISSM checklist overlap, System verification |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | New System Certification (System Deployment until 5.7): the one page and its four steps, the five short checklists, what the ISSM accepts, the evidence repository, the gate |
| [docs/VALIDATION.md](docs/VALIDATION.md) | System health (ATOs, domains, subnets, health scans), network evidence, and the network map |
| [docs/COLLECT.md](docs/COLLECT.md) | host scans: targets, credentials and lockout protection, what is read from Windows and Linux, package repositories |
| [docs/PORTS.md](docs/PORTS.md) | Scans → Ports: what the hosts listen on, port scans, the PPSM and the comparison |
| [docs/USERS.md](docs/USERS.md) | Users, Groups and Group Policy: the directory and the hosts' own accounts, last logons, the inactive window |
| [docs/DELTAS.md](docs/DELTAS.md) | Systems → Deltas: the team's hardware and software lists held against the scans |
| [docs/CONTAINER-AWARENESS.md](docs/CONTAINER-AWARENESS.md) | containers on the hosts, Nessus's marks, Trivy and Grype reports |
| `security/` | the scan reports of this release: `sast-report.log` and `container-image-scan.log`; `cve-status.csv` says for every CVE what was done or why it is still listed |
| [docs/SEARCH.md](docs/SEARCH.md) | Advanced search: one question across every program |
| [docs/MONITORING.md](docs/MONITORING.md) | continuous monitoring with Qmulos on Splunk: the connection, Q-Compliance's answers over the controls, audit coverage, exports |
| [docs/EPO.md](docs/EPO.md) | Trellix ePO on-premises and SaaS: what is read, how a system is tied to an asset |
| [docs/TENABLE.md](docs/TENABLE.md) | Tenable.sc: its repositories, its scans over its API, which ATO each goes to |
| [docs/SCORING.md](docs/SCORING.md) | control status, capabilities, what is on the POA&M, the score and the rules it keeps, the conditions, the grading scale, the fixed method, and where its parameters come from |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | administration: accounts, imports, reports, exports, the STIG library, undo, storage and retention, logs |

## Releases

| | |
|---|---|
| **5.7** | the ISSM / SCA review of one program as 3.2 had it (its name large, its pages a row of tabs with their grades); New System Certification: scan a deployment's systems, overrides with a justification, Foreman and whether each host reaches its updates; Scans an entry of its own with Ports (open ports held against the PPSM) and Credentials (sudo by default, sudo su -, su -, su then sudo); Users and Group Policy from Active Directory and the hosts, with last logons and an inactive window, Active Directory read by every scan as its own account (a To review tab, a Program column, All programs); Deltas, the team's own hardware and software lists against the scans; package history and pending restarts read without running yum; containers and their image reports, and Trivy run on them by a scan (an option); container images, `os:` and a table of the hosts a program is on in Advanced search; whole rows that click, short titles with an ⓘ, a left menu that opens to the side, page numbers above and below every list, a short tour on first sign-in; the inspection checklist answered by the data by itself; Defense in Depth measured layer by layer; Advanced search across every program; risk acceptance from the CAT I lists; reports in percent satisfied; column names that stay in view |
| **5.6** | the grading rebuilt: the score is the weighted average of its areas and nothing else, with a ledger of where every point goes; one scale of five bands (A Superior to F Unsatisfactory) on every page; the conditions as one list that changes neither score nor rating, with what is left to fix linked under the score; POA&M health counted once a POA&M is uploaded, and what is on the POA&M counted neither for nor against; a fixed method, with no tailoring; no validation of fixes by hand; the inspection checklist as a tab of its own; one menu on the left that opens one step, with a page's views as tabs at the top; the grading explained under Administration, Grading; a program's host firewall read from ePO where it is Trellix's; System validation renamed System health |
| **5.5** | inspection items as a percentage in the colour of their rating; STIG results answer the items their controls tie them to; search in the top bar; drop-down tabs; ISSM / SCA about one program, with *All programs* apart; Defense in Depth layers by the controls they answer; every line of the network map ends on a device |
| **5.4.1** | vulnerabilities counted unique or cumulative (each person's switch; unique by default) |
| **5.4** | Defense in Depth as layers; a network map drawn from routes and firewall rules; risk acceptance for selected systems; POA&M items count as closed; reports; STIG findings and vulnerabilities kept apart |
| **5.3** | a simpler shell (seven things in the top bar), Monitoring and Defense in Depth as sections of their own, plain wording, export packages per role |
| **5.2** | a deployment is one short checklist on one page |
| **5.1** | the module switch at the top; first pages laid out for the eye; a network map that can be read |
| **5.0** | three modules; System Deployment; the evidence repository; review across the ATOs; installation on a machine without a network |
| **4.x** | containers on UBI 9 with Keycloak; the inspection readiness checklist; system validation; Trellix ePO; network evidence |

## Notice

RMF Ready is an internal tool and carries no licence: add a LICENSE file that matches your organisation's policy.
The logos and the host-reading modules belong to the organisation that develops it,
and the bundled reference data keeps its publishers' terms: see [NOTICE](NOTICE). RMF Ready is not affiliated with or
endorsed by NIST, DISA, DCSA, Tenable, Splunk or Qmulos.
