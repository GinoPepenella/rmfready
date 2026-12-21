# Tenable.sc

Vulnerability findings reach a program in three ways:

* **Files**: `.nessus` scan files and `.csv` exports, on *Evidence → Import*.
* **[Repositories in Splunk](#repositories-in-splunk)**: where Tenable.sc logs to Splunk, its findings are read through
  the Splunk connection, by repository.
* **[Scans over the API](#scans-over-the-api)**: Tenable.sc is asked for its scans and their results, with API keys.

Both of the last two only read, and need no program to exist first: what they find is held until somebody says which
program it belongs to. Analysts (ISSO) and above work the pages; an administrator sets up the connections. Every step
is in the audit log.

## Repositories in Splunk

Tenable's add-on for Splunk, and Qmulos's for SecurityCenter, write one record per finding per host into an index,
each naming the **repository** of its host. That index is read with the Splunk connection that monitoring uses
(*Administration → Connections → Splunk*), with the same token. The page is *Repositories in Splunk*
(`/tenable/splunk/`).

* **Which index**: `sc_vulnerability` and its last 30 days, unless an administrator names another on the page (with
  Tenable's own add-on it is often `tenable`).
* **When**: the list of repositories is a feed of the Splunk connection, read by the worker every four hours, and on
  *Refresh*.
* **Which program**: a repository named as a program is named (short name, name or eMASS ID) goes to it, and the row
  says so. Any other **waits**: choose a program, make one on the spot (it gets the NIST SP 800-53 Rev. 5 Moderate
  control set, changeable under *All programs*), or **hold** it. Nothing of a repository is imported until it has a
  program.
* **The import**: the newest record of every finding of every host (at most 500,000) is imported as a scan of those
  hosts: findings marked fixed or mitigated are not open, findings no longer reported are closed. It is listed under
  *Evidence → Import*, can be undone there, and runs again when the list shows a newer record.
* Configuration-audit checks (plugin IDs from 1,000,000 up, family type *compliance*) are counted and left out.
* Add-ons name fields differently, so each value is looked for under every known name (the repository as
  `repository.name`, `repository_name` or `repository`; the plugin as `pluginID` or `plugin_id`; the address as `ip`,
  `dest_ip` or `dest`). A record that names no host is left out.

## Scans over the API

**Connection** (*Administration → Connections → Tenable.sc*): the address of Tenable.sc's web page (`https://`
required) and a pair of **API keys**. In Tenable.sc an administrator allows API keys once (*System → Configuration →
Security → Allow API Keys*) and a user generates them (*API Keys → Generate*). The keys act as that user: give it a role
that can see the results to pull, and nothing more. The secret key is stored encrypted and never shown again. The
certificate is checked against the authority file named on the connection (a PEM file in the `certs/` folder beside
`docker-compose.yml`, named `/etc/rmfready/ca/<file>`); turning the check off is recorded in the audit log.

| Request | What for |
|---|---|
| `GET /rest/system`, `GET /rest/currentUser` | which Tenable.sc, and who the keys are |
| `GET /rest/scan` | the active scans, with repository, schedule and targets |
| `GET /rest/scanResult` | the scan results of the last 30 days (changeable) |
| `POST /rest/scanResult/<id>/download` | one result, as the `.nessus` file Tenable.sc keeps |

**The page** (*Vulnerabilities → Tenable.sc*, listed once the connection exists) shows the active scans and the scan
results.

* **Follow a scan**: send its results to a program, with every host or only some (`192.0.2.3`, `192.0.2.10-40`,
  `192.0.2.0/24`, `web-01`, `web-*`); one scan can go to several programs. Or **hold** its results for a program made
  later.
* **When**: on *Refresh*, and every hour, 6 hours, day or week if set on the connection (by the worker). Each time,
  the newest finished result of every followed scan is downloaded once and imported into each program it goes to.
* **A result on its own** can be pulled by hand (it is then held) and applied to one or more programs.

Applying a result is an import like an upload of its file: listed under *Evidence → Import*, and undone there. The
downloaded files are kept in the data volume under `tenable/`; they can always be pulled again.

## Limits

* Scans over the API follow Tenable's documentation for Security Center 6.x and have not been verified against a live
  Tenable.sc.
* The Splunk searches were verified on Splunk Enterprise 10.4.4, but not against an index holding Tenable.sc data. If
  the repositories or hosts are not what you expect, look at the field names first.
