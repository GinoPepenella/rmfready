# Continuous monitoring

Between assessments the evidence on file goes stale and something else keeps watching: for many
programs that is Qmulos, whose products run on Splunk. RMF Ready reads what it says and holds it
against the evidence, in one section per boundary: *Monitoring* (Overview, Qmulos, Splunk, Connection).

- [What the pages show](#what-the-pages-show) · [How Qmulos is read](#how-qmulos-is-read) · [Connecting](#connecting) · [What is read: feeds](#what-is-read-feeds)
- [Which column is which](#which-column-is-which) · [Which ATO a system is](#which-ato-a-system-is) · [Without a connection: exports](#without-a-connection-exports)
- [The token](#the-token) · [What it does not do](#what-it-does-not-do)

## What the pages show

*Monitoring* is an overview and two sections, all read with the one token of the Splunk connection.

| | |
|---|---|
| **Overview** | How many controls Q-Compliance holds and how many differ from the evidence here, how many assets have every log in Splunk, what waits for review, one figure a day over time, and every feed with when it was last read (each opens as the rows it returned). |
| **Qmulos** | *Control answers*: for every control Q-Compliance holds for the ATO, its two reviews (the **assessment** and the **audit**: Passed, Failed or Not Reviewed, with what the reviewer wrote), the **implementation** somebody wrote for it and its **last control record**, how many of its parameters have a value, and its **technical evidence** (whether panels are defined for it and how many have data), beside the status the evidence here gives it. Filter by family, by what differs, by what is not reviewed, by what waits for data; search what was written; CSV. Then *For the ISSO's review*: what Q-Audit counted in seven days (privileged escalations, account changes, audit policy changes, failed logins, ...), zeroes included, and the alerts it raised with how many nobody has acknowledged. |
| **Splunk** | *Logs from each asset*: whether Security, Application and System (Windows) or messages, secure and the audit log (Linux) arrived within the last day, went quiet, or never came. Then the hosts that send logs and are an asset of no ATO, what arrives in each index, **how long each index keeps its records** (AU-11), and Splunk's own alerts. |

**Q-Compliance's answer is laid over the controls.** The list of controls has a column *Qmulos
says*, and a control's page shows the whole answer: both reviews with who made them, when, and
what they wrote (and every earlier review under a fold), how the control applies to the system
(its own, hybrid, or inherited and from which system), the implementation somebody wrote, the last
control record, the values of its parameters, its technical evidence and how often it is due. Controls Q-Compliance holds that are
not in the ATO's control set (another baseline or revision) are listed on the Qmulos page and held
against nothing.

**Which logs a host should send** follows from what the host is: a scan says so, else its
operating system does. A Linux host that sends its journal sends what messages and secure hold. A
host is found in Splunk by its name, its full name or its address, whatever the case.

**Q-Compliance's status counts on the control wall.** Where nothing on file speaks to a control,
the status Q-Compliance gives it is the control's status (compliant or inherited: satisfied, with
**Q** on the wall), and a control its assessor found not compliant is not satisfied here either.
Open findings on the hosts are never talked away. Both rules are part of the fixed method by which
posture is scored: they are the same for every program and cannot be switched off. The table of
what becomes what is in [SCORING.md](SCORING.md#control-status). The
Qmulos page always holds the evidence alone against Q-Compliance: where the two differ, one of
them is out of date or sees what the other cannot, and that is the finding.

**The control set can follow Q-Compliance.** *Controls → Control set → The controls Q-Compliance
holds for it* (also on the ATO's form): the ATO's set is then the controls applied to the system
in Q-Compliance, as last read, and changes when they change there.

## How Qmulos is read

Q-Compliance, Q-Audit and Q-BA2 are Splunk applications. What they know is in Splunk:

| Where | What |
|---|---|
| the **KV store** of each app | the systems, the controls and their assessments, the findings: the records the product's own pages edit |
| **indexes**, behind data models | the events the technical controls and the audit dashboards are computed from |
| **saved searches** | the reports, and the searches that alert |

All of it is reached through Splunk's REST interface on its **management port** (8089 unless it
was changed; not the web interface on 8000), which is how Qmulos's own pages reach it. RMF Ready
only reads: every request is a `GET`, or the `POST` that runs a search. It writes nothing to the
platform.

**Q-Compliance is read as it keeps its records**. Its KV store is a set of
tables that point at each other: `kv_systems` names the systems, `kv_control` holds the control
libraries, and `kv_system_info` has one row per control applied to a system, which holds two keys
and the status (`Assessment_Status`, `Audit_Status`, their findings and dates) and neither a
control number nor a system's name. The rows are put together once into what the rest of the
program reads: one row per system and control, with the control's number, the system's name and
the status in words.

**Which status a control has.** Q-Compliance keeps two reviews of every control, the *assessment*
and the *audit*, each *Passed*, *Failed* or *Not Reviewed*, and its own dashboards show the one or
the other. Here a control has one status:

| | |
|---|---|
| one of the two was made | its status: Passed is compliant, Failed is not compliant |
| both were made and they differ | the worse of the two: a control one review failed is not called compliant |
| neither was made, and the system inherits the control | Inherited |
| neither was made | Not assessed |

What the reviewer typed beside the status (the *finding*) is shown as what it is, a person's own
words, and is never read as a status. The same goes for the *control records* ("Control Applied",
"Monitored technical indicators for control AC-02", whatever a person writes): they are the journal
of what was done for a control, shown as its last record, and not its implementation statement,
which Q-Compliance keeps in a table of its own.

| Read from | What |
|---|---|
| `kv_system_info` | the two statuses and findings, their dates, how the control applies (`applicability_type`: 0 inherited, 1 hybrid, 2 baseline, 3 overlay, 4 tailored), the last control record, the last evidence |
| `kv_assessment_notes`, `kv_audit_notes` | every review that was made: who, when, the status, the note |
| `kv_compliance_descriptions` | the control records, with who wrote the last |
| `kv_implementation_notes`, `kv_control_element_implementation` | the implementation somebody wrote (status, summary, notes) |
| `kv_system_control_inheritance` | the system an inherited control comes from |

Checked on Q-Compliance 4.7.6 against a control that a person had reviewed (status, finding, notes,
records). The numbers of `applicability_type` are those of Q-Compliance's own control configuration
page. The implementation and inheritance tables were empty on that system: they are read by the
fields they declare, and were not seen with content.

A Q-Compliance of another version that keeps its records elsewhere is not guessed at: the
connection is then **looked at** (which collections each Qmulos app defines and what a sample of
their records looks like), and what reads as control status is taken. Two feeds are read on any
Splunk, with or without Qmulos, because every Splunk can answer them: the hosts that send it
records, and the alerts that fired.

## Connecting

*Monitoring → Connection*. Three things are asked:

| Field | |
|---|---|
| Splunk address | The server's name or IP address. An address copied from the browser (`https://splunk.example.mil:8000/en-US/app/…`) works too: what answers on each port is asked without signing in, and the management port (8089) is the one used and kept. |
| User name | Leave empty to sign in with a token. |
| Password or token | The password of that user name, or an **authentication token** (Splunk: *Settings → Tokens*). A token made for the purpose, with a read-only role and an expiry, is the form to prefer. A token is known by its shape: pasted here beside a user name, it is still used as a token (Splunk takes it as nothing else). |
| Check the server's certificate | Against the authorities Windows trusts. Clear it for a Splunk that still has the certificate it was installed with, or name the issuing authority under *More options*. |

**Connect** does the rest in one step, and says what came of it:

1. finds the management port;
2. signs in, and says which Splunk it is and as whom;
3. lists the Qmulos apps that are installed;
4. makes the feeds: *Q-Compliance: control status*, *Q-Compliance: assets of each system*, *Hosts
   that send records to Splunk*, *Alerts that fired*;
5. says which ATO each system of Q-Compliance is (below);
6. reads every feed once.

The page then shows the connection, the systems, and what is read with how many rows and when.
**Sync now** does all of it again; nothing is made twice. *Read more from it* lists every other
collection and saved search of the Qmulos apps, to be ticked, and a search of your own can be
added as a feed.

When it does not connect, the page says why in words that can be acted on:

| What it says | What to do |
|---|---|
| *…is Splunk's web page, but its management port (8089) does not answer from this computer* | the port is closed between this computer and Splunk: have it opened |
| *Splunk did not accept the token: it is not valid yet…* | the token's *Not Before* date is in the future: make one without it, or use a user name and password until then |
| *Splunk did not accept the token: it expired on…* | make a new token |
| *Splunk did not accept the user name and password* | the password; whether the account may sign in to Splunk's REST interface |
| *The certificate of … is not trusted* | clear *Check the server's certificate*, or name the issuing authority |

## What is read: feeds

A feed is one thing read again and again.

| Kind | Reads | Typical use |
|---|---|---|
| Q-Compliance | Q-Compliance's own tables, put together into one row per system and control (or per system and host) | control status; the assets of each system. Made by *Connect* |
| KV store collection | the records of one collection of one app | another collection of a Qmulos app, ticked under *Read more from it* |
| Search | any search you write, over a look-back period | a `| pivot` or `| tstats` over a Qmulos data model; `| inputlookup` of one of its lookups |
| Saved search | a search the platform already defines, by its name | a Q-Audit report |
| Alerts that fired | Splunk's record of triggered alerts | Q-Audit and Q-BA2 alerts |
| Hosts that report | `| metadata type=hosts index=*` | audit coverage |
| Logs each host sends | one search that sorts every record's source into the six logs, on Splunk | *Logs from each asset* |
| What arrives, how long it is kept | `| tstats ... by index sourcetype`; the indexes with their retention | the Splunk page |
| Q-Audit | its summary indexes of review events and of alerts, in the last seven days | *For the ISSO's review* |
| Tenable.sc repositories | the index Tenable.sc logs to, by repository | [TENABLE.md](TENABLE.md) |
| Exported files | files that are imported ([below](#without-a-connection-exports)) | an enclave this computer cannot reach |

The feeds in this table from *Q-Compliance* down to *Tenable.sc repositories* are made by *Connect*.
A connection made by an earlier version gets the ones it lacks the first time the program runs.

Each feed has an interval (not less than five minutes) and is read while the program is open; it
waits while an import is running. What it returned is kept as it came: the newest twelve results,
and an identical result is not stored twice. A feed that cannot be read keeps what it read before
and says why on the page.

*A search of your own* adds any search. For example, which hosts send which kinds of records:

```
| tstats count where index=* by host, sourcetype
```

## Which column is which

A table is read the way a person would read it: by what its columns are called, and by what is in
them. A column whose values are control numbers is the control column, whatever its name; a column
whose values are status words is the status. The reading is shown on the feed's page, where each
part is a drop-down of the table's own columns; changing it reads the feed's last result again at
once.

* **Control**: read however it is written (`AC-2`, `ac-02(01)`, `AC-2 (1)`, `AC-2(1)(a)`); a
  field with several values counts for each. A control the platform reports in several rows (one
  per requirement) gets one status: compliant when every row is, partially when some are, not
  compliant when none is.
* **Status**, from the platform's own words:

  | Read as | Words |
  |---|---|
  | Compliant | compliant, satisfied, implemented, pass, met, effective, in place |
  | Not compliant | non-compliant, not compliant, other than satisfied, not satisfied, not implemented, fail, deficient, planned, open |
  | Partially compliant | partial, partially compliant / implemented / satisfied, at risk, in progress |
  | Not assessed | not assessed, not reviewed, pending, no data, unknown, empty |
  | Not applicable | not applicable, N/A, out of scope, tailored out |
  | Inherited | inherited, common, hybrid, provided |

  A word that is none of these is shown as *not recognised* and counted on the feed; with only a
  score column, 100% reads as compliant, 0 as not compliant and anything between as partially.
* **Host**: compared with an asset by its short name without the domain (`CORP\WS-31`,
  `ws-31.example.mil` and `WS-31` are one host), its FQDN, or its address.

## Which ATO a system is

Q-Compliance knows every system by a name of its own. A row that names a system is read into the
ATO with that acronym, name or eMASS ID. Any other name is chosen on the *Splunk connection* page,
which lists the systems of Q-Compliance, each with the ATO it is: choosing one reads the control
status again at once. Where Q-Compliance has one system and this program one ATO, they are taken
to be the same when the connection is made (a fresh Q-Compliance calls its system *Default
System*), and the page shows the link so that it can be changed. Rows of a system that is linked
to nothing are left out, and the feed says how many and of which systems. A feed whose rows name
no system at all is set to one ATO.

## Without a connection: exports

A workstation that cannot reach the Splunk (another enclave, an air gap) is still handed its
exports. They are imported like any other file: dropped on *Import*, or lying in a watched folder.
A `.csv` or `.json` is taken for a monitoring export when

* its name matches the pattern of a feed that is fed by files (`*control*status*.csv`), or
* it is Splunk's own output (the export stream, a table with Splunk's time and server columns), or
* its name says so (`qmulos`, `q-compliance`, `q-audit`, `q-ba2`, `splunk`), or
* it is a table of control numbers with a status beside each, which is what a compliance report
  is, whatever it is called.

The first such file makes a feed for itself and says so on the import's result page; the feed's
page shows how its columns were read. The same export again is skipped; a newer one replaces what
the older one said. Importing an export changes none of the boundary's evidence, so it makes no
entry in the undo history.

## The token

In Splunk, make the token for an account whose role can read the Qmulos apps, their KV store
collections and the indexes behind them, and nothing more; give it an expiry. RMF Ready needs no
write capability and no administrative one.

The token is typed once and never shown again. It is stored sealed with the installation's own key (`RMF_SECRETS_KEY` in
`.env`), and is sent to the address of its connection only, over HTTPS.

A token that Splunk refuses shows as *Splunk did not accept the token*, with the reason where the
token itself gives one: it is not valid before its *Not Before* date, or it has expired. Save a
new one on the connection (leave the field empty to keep the stored one).

## What it does not do

* It does not write to Qmulos or Splunk, acknowledge alerts, or change an assessment there.
* It does not count the platform's opinion in the score. That is deliberate in this version: the
  two are shown side by side so that a difference is seen, not averaged away.
* It was verified with Splunk Enterprise 10.4.4, Q-Compliance 4.7.6 and Q-Audit 3.9.0. Another version may keep its records
  in other tables: it is then looked at instead, and the feed's page is where a reading is put right.
