# Continuous monitoring

Between assessments something else keeps watching: for many programs that is Qmulos (Q-Compliance, Q-Audit), which
runs on Splunk. RMF Ready reads what Splunk and Qmulos say and holds it against the evidence on file. It only reads.

* **Connection**: *Administration → Connections → Splunk* (administrators).
* **Pages**: *Monitoring* (Overview, Qmulos, Splunk), listed once a Splunk connection or a feed (an imported export) exists. Every role reads them;
  analysts (ISSO) and above may read a feed again (*Sync now*).

## What the pages show

| | |
|---|---|
| **Overview** | how many controls Q-Compliance holds and how many differ from the evidence here, how many systems send every log, a daily trend, and every feed with when it was last read |
| **Qmulos** | per control: Q-Compliance's two reviews (*assessment* and *audit*: Passed, Failed or Not Reviewed, with the reviewer's words), implementation, last control record, parameters and technical evidence, beside the status the evidence here gives it; CSV. *ISSO review*: what Q-Audit counted in seven days (privileged escalations, account and audit policy changes, failed logins) and its unacknowledged alerts |
| **Splunk** | *Logs by asset*: whether Security, Application and System (Windows) or messages, secure and audit (Linux) arrived in the last 24 hours; *Unlisted hosts* (sending logs, in no program); *Incoming data* per index; *Retention* per index (AU-11); Splunk's alerts |

A host is found in Splunk by its name, full name or address, whatever the case.

## How Q-Compliance's status is used

**It counts in each control's status**, and so in the score's *Control satisfaction* share. Where nothing on file
speaks to a control, the status Q-Compliance gives it is the control's status (compliant or inherited is satisfied,
shown with **Q** on the control wall). A control the evidence here has satisfied is not satisfied where Q-Compliance's
assessor found it not compliant. Open findings on the hosts are never talked away by an assessment. These rules are
part of the fixed scoring method, the same for every program; the table is in
[SCORING.md](SCORING.md#control-status).

The Qmulos page always holds **the evidence alone** against Q-Compliance: where the two differ, one of them is out of
date or sees what the other cannot, and that is the finding. Controls Q-Compliance holds that are not in the program's
control set are listed there and held against nothing.

**The control set can follow Q-Compliance**: *Controls → Control set → The controls Q-Compliance holds for it*. The
program's set is then the controls applied to the system in Q-Compliance, as last read.

## How Qmulos is read

Q-Compliance, Q-Audit and Q-BA2 are Splunk applications: their records are in Splunk's KV store, its indexes and its
saved searches. All of it is reached through Splunk's REST interface on its **management port** (8089 unless it was
changed; not the web interface on 8000). Every request is a `GET`, or the `POST` that runs a search. Nothing is
written to Splunk or Qmulos, and no alert is acknowledged.

Read from Q-Compliance's KV store, and joined into one row per system and control: `kv_systems`, `kv_control`,
`kv_system_info` (the two statuses and findings, their dates, how the control applies, the last control record),
`kv_assessment_notes` and `kv_audit_notes` (every review), `kv_compliance_descriptions` (control records),
`kv_implementation_notes` and `kv_control_element_implementation`, `kv_system_control_inheritance`,
`kv_organization_defined_parameters`. From Q-Audit: its two summary indexes of review events and alerts.

**One status per control**: the review that was made (Passed is compliant, Failed not compliant); where both were made
and differ, the worse; where neither was, *Inherited* for an inherited control, else *Not assessed*. What a reviewer
typed (the finding, the control records) is shown as a person's words and never read as a status.

A Q-Compliance that keeps its records elsewhere (another version) is not guessed at: the connection is **looked at**
(which collections each Qmulos app defines, and a sample of their records), and what reads as control status is taken.

## Connecting

| Field | |
|---|---|
| Splunk address | name or IP address (an address copied from the browser works; the management port is found). `https://` is required. |
| User name | empty to sign in with a token |
| Password or token | the user's password, or an **authentication token** (Splunk: *Settings → Tokens*), which is preferred |
| Check the server's certificate | against the authority file named under *More options*: a PEM file put in the `certs/` folder beside `docker-compose.yml`, named `/etc/rmfready/ca/<file>`. Clear it only for a Splunk that still has its installation certificate. |

**Connect** finds the management port, signs in, lists the Qmulos apps, makes the standard feeds (below), says which
program each Q-Compliance system is, and reads every feed once. **Sync now** does it again; nothing is made twice.
*Discover feeds* lists every other collection and saved search of the Qmulos apps, to be ticked; *Add a custom search*
adds a search of your own. When it does not connect the page says why (management port closed, token not yet valid or
expired, password refused, certificate not trusted). Every change to a connection or a feed is in the audit log.

## Feeds

A feed is one thing read again and again. *Connect* makes these:

| Feed | Read every |
|---|---|
| Q-Compliance: control status | hour |
| Q-Compliance: assets of each system; parameters each system has set | 4 hours |
| Q-Audit: what the ISSO reviews | hour |
| Q-Audit: alerts it raised | 30 minutes |
| Hosts that send records to Splunk | hour |
| Logs each host sends | hour |
| What arrives in each index | 4 hours |
| How long each index keeps its records | day |
| Alerts that fired | 30 minutes |
| Tenable.sc repositories in Splunk ([TENABLE.md](TENABLE.md)) | 4 hours |

Other feeds can be a KV store collection, a search, or a saved search (at least every five minutes, at most 500,000
rows). The **worker** reads the feeds that are due: it looks every 15 minutes, between imports. What a feed returned is
kept as it came (the newest 12 results; an identical result is not stored twice). A feed that cannot be read keeps what
it read before and says why.

**Columns** are read by their names and by what is in them (a column of control numbers is the control, a column of
status words the status); the feed's page shows the reading and lets an administrator change it. A control reported in
several rows is compliant when every row is, partially when some are, not compliant when none is. A status word that is
not recognised is counted as such on the feed.

## Which program a system is

A Q-Compliance system named as a program is named (short name, name or eMASS ID) is that program; any other is chosen
on the Splunk connection page. Where each side has exactly one, they are taken to be the same (shown, and changeable).
Rows of a system linked to nothing are left out, and the feed says how many.

## Without a connection: exports

A site that cannot reach Splunk can still bring its exports in through *Evidence → Import* or a watched folder. A
`.csv` or `.json` is taken for a monitoring export when its name matches a file-fed feed's pattern, it is Splunk's own
output, its name says so (`qmulos`, `q-compliance`, `q-audit`, `q-ba2`, `splunk`), or it is a table of control numbers
with a status beside each. The first such file makes a feed for itself. The same export again is skipped; a newer one
replaces what the older one said. An export changes none of the program's evidence, so it has no undo entry. The
*Monitoring* entry is listed once a Splunk connection or a feed exists, so the first imported export brings it.

## The account and the token

Make the token for an account whose role can read the Qmulos apps, their KV store collections and the indexes behind
them, and nothing more; give it an expiry. No write or administrative capability is needed. The token (or password) is
typed once, never shown again, stored encrypted with the installation's own key (`RMF_SECRETS_KEY` in `.env`), and sent
only to its connection's address, over HTTPS.

## Limits

Verified with Splunk Enterprise 10.4.4, Q-Compliance 4.7.6 and Q-Audit 3.9.0. Q-Compliance's implementation and
inheritance tables were empty on the system checked: they are read by the fields they declare, and were not seen with
content. Another version may keep its records elsewhere: it is then looked at, and the feed's page is where a reading
is put right.
