# Advanced search

The search box in the top bar finds a page, or one thing by its name. **Advanced search** (the button at the foot of
the left menu, `/search/`) answers a question about everything on file, in every program at once: *is php anywhere?*,
*who still has CVE-2024-4577?*, *where is SV-230221 open?*, *what is on 192.0.2.?*

It is a plain GET form: a search can be bookmarked or sent, and it changes nothing. Every role may use it; CSV
downloads are in the audit log.

## What the page shows

* **A question**: first the answer, *In your environment*: in how many programs it is found; for software, on how many
  hosts and in which versions; for scan findings, how many are open, past their deadline, risk accepted or on the
  POA&M; for STIG findings, how many are open and on how many hosts. Then each kind that found something, with its
  first five rows.
* **One kind** (a tab, or `kind:`): every row, 50 to a page, and a CSV of all of them.

The kinds: software, scan findings, STIG findings, hosts, containers (by name and host), POA&M items, risk acceptances,
controls, inspection checklist items, evidence (*Evidence → Documents*), New System Certification deployments, and the
application's pages.

## How to search

| | |
|---|---|
| Words | each has to fit, in any order: `google chrome`; `"use after free"` is a phrase |
| Identifiers | as you have them: `CVE-2024-4577` or `2024-4577`; `SV-230221r858734_rule`, `V-230221`; `CCI-000015`; `AC-2(1)`; `192.0.2.21`, `192.0.2.` or `192.0.2.0/24` |
| Field words | `software:` `version:` (also `version:<125`, `version:>=7.4`) `cve:` `sv:` `plugin:` `host:` `ip:` `os:` `control:`, and `program:` `severity:` `status:` `kind:`, which set the boxes under the search box |
| Operating systems | `os:alpine`, `os:"redhat 9"`: hosts by their operating system (`distro:` is the same) |

At most 200 characters and 12 terms are read. *Still there* (the default state) means on a host now: open, not
reviewed, risk accepted or on the POA&M. A row of another program than the one chosen in the top bar opens in that
program, and the page says so.

## Hosts with it

For a search that finds software (`php`, `software:openssl`), a table lists each host that has it: program, host,
address, operating system, name, vendor, version, when last seen, and where from, in this order: the package list a
host scan read; an open scan finding about it (the version the plugin says is installed); a software list naming its
hosts. 15 rows under the answer, up to 500 on the Software tab, all of them in its CSV.
