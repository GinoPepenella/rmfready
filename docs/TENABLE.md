# Tenable.sc

Vulnerability findings reach an ATO in three ways. Files are taken on the *Import* page as before
(`.nessus` scan files, and results exported as `.csv`). The other two need nobody to export
anything, and are under *ISSO → Vulnerabilities → Tenable.sc* (*Repositories* and *Scans*):

- [Repositories in Splunk](#repositories-in-splunk): where Tenable.sc logs to Splunk, its findings
  are read through the Splunk connection, by repository.
- [Scans over the API](#scans-over-the-api): Tenable.sc itself is asked for its active scans and
  their results, with API keys.
- [Limits](#limits)

Neither needs an ATO to begin with. Both keep what they found until it is said which ATO it is.

## Repositories in Splunk

Tenable's add-on for Splunk, and Qmulos's for SecurityCenter, write one record per finding per
host into an index, in the shape of Tenable.sc's own vulnerability records. Every record names the
**repository** its host is in. That index is read with the Splunk connection that monitoring
already uses (*ISSO → Monitoring → Connection*), with the same token: nothing else is set up.

**Which index.** `sc_vulnerability` unless another is named under *Where it is read from* (an
administrator; with Tenable's own add-on it is often `tenable`), and the last 30 days of it.

**What is asked, and when.** The list of repositories is one of the connection's feeds
(*Tenable.sc repositories in Splunk*): every four hours, on *Sync now*, and on *Look now* on the
page. One row per repository: its hosts, its records, its newest record.

**Which ATO a repository is.**

| | |
|---|---|
| called as an ATO is called (its short name, its name or its eMASS ID, whatever the case and punctuation) | that ATO, without being asked. The row says *matched by its name*, and it can be changed. |
| anything else | it **waits**: the page says how many repositories have no ATO yet. Choose an ATO, make **a new ATO** then and there (a short name and a name; it gets the NIST Moderate control set of Revision 5, to be changed under *All ATOs*), or **hold** it for an ATO that is made later. |

Nothing of a repository is imported until it has an ATO. A held repository stays in Splunk, where
it is: it is imported on the day it is given its ATO.

**The import.** For a repository with an ATO, the newest record of every finding of every one of
its hosts is asked of Splunk, and imported as a scan of those hosts is: the hosts become assets of
the ATO; a finding whose newest record says *fixed* (or mitigated) is not open; a finding that is
no longer reported is closed; a host with nothing open is still a host that was scanned. It is
listed under *Import* and can be undone from the history. It is done again by itself whenever the
list shows a newer record for the repository.

**Audit checks are not vulnerabilities.** Tenable.sc numbers the checks of a configuration audit
(a STIG or CIS audit file) from one million up and calls their family type *compliance*; Qmulos's
add-on for SecurityCenter (`securitycenter:config_scans`) writes exactly these. They are counted
and left out, as they are when a scan file is imported: the repository's row says how many. The
host they were made on is still a host that was scanned.

**Field names.** Add-ons name their fields differently, so each value is looked for under every
name it is known to go by: the repository as
`repository.name`, `repository_name` or `repository`; the plugin as `pluginID` or `plugin_id`; the
address as `ip`, `dest_ip` or `dest`; the severity as `severity.id` (0 to 4) or by its name; and
so on. A record that names no host is left out. If your index names something another way, say
so: it is one more name in that table.

## Scans over the API

*Administration → Connections → Tenable.sc* (an administrator): the address of Tenable.sc's web page,
and a pair of **API keys**. In Tenable.sc a user generates them under their name at the top right
(*API Keys → Generate*), after an administrator has allowed API keys once (*System →
Configuration → Security → Allow API Keys*). The keys act as that user: give the user a role that
may see the scan results to pull, and nothing more. The secret key is stored protected and never
shown again. Only reading is done on Tenable.sc.

*ISSO → Vulnerabilities → Tenable.sc → Scans* then lists

* the **active scans** (the scans set up there), with repository, schedule, targets and newest
  result, filtered by name, repository, owner or address;
* the **scan results** of the last 30 days (running ones included), filtered by name and by what
  became of them here.

**Following a scan.** Under *Its results go to*, say where an active scan's results go:

* an **ATO**, with every host of the scan, or with **only some** of them: addresses
  (`10.1.2.3`), ranges (`10.1.2.10-40`), networks (`10.1.2.0/24`), names (`web-01`) or names with a
  star (`web-*`). A scan of a whole network goes to several ATOs: add each with its hosts.
* **Hold**: its results are pulled and kept, for an ATO that is made later.

Each time new results are looked for (the button, or *every hour / day / week* on the
connection), the newest finished result of every followed scan is downloaded once, as the
`.nessus` file Tenable.sc keeps of it, and imported into each ATO it goes to.

**A result on its own.** Any finished result can be pulled by hand (it is then *held*), and a
held result is applied to an ATO from its row, with all of its hosts or some. The same result can
be applied to more than one ATO.

**No ATO is needed.** With no ATO on file at all, scans can be followed and results pulled: they
are held, and applied when the ATO exists.

Applying a result is an import like an upload of its file: listed under *Import*, undone from the
history. The files that were pulled are in the data folder (`tenable/`); they are not part of a
backup, since they can be pulled again.

## Limits

* **Scans over the API** follow Tenable's documentation for Security Center 6.x; they have not been verified against a live
  Tenable.sc.
* **Repositories in Splunk**: the searches were verified on Splunk Enterprise 10.4.4, but not against an index that holds
  Tenable.sc data. If the list of repositories is empty or the hosts are not what you expect, look at the field names first.
