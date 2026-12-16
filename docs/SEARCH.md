# Advanced search

The search box in the top bar finds a page, or one thing by its name, and goes there. **Advanced search** (the gold
button at the foot of the left menu, `/search/`) answers a question about everything on file, in every program at
once: *is php anywhere?*, *who still has CVE-2024-4577?*, *where is SV-230221 open?*, *what is on 10.50.30.?*

It is a plain GET form: a search can be bookmarked or sent to somebody, and it changes nothing.

## What the page shows

* **Nothing asked**: the box, a few examples to click, and the kinds to search in.
* **A question**: first the answer, *In your environment*: in how many of the programs searched it is found, and for
  software on how many hosts and in which versions, for scan findings how many are open, late, risk accepted or on
  the POA&M, for STIG findings how many are open and on how many hosts. Then each kind that found something, with its
  first rows and a link to all of them.
* **One kind** (a tab, or `kind:`): every row, a page at a time, and a CSV of all of them. For software, which host has
  which version.

The kinds: hosts, software, scan findings (vulnerabilities), STIG findings, controls, POA&M items, risk acceptances,
inspection checklist items, evidence, deployments and the application's own pages.

## How to search

| | |
|---|---|
| Words | each has to fit, in any order: `google chrome`; `"use after free"` is a phrase |
| Identifiers | as you have them: `CVE-2024-4577` or `2024-4577`; `SV-230221r858734_rule`, `V-230221`; `CCI-000015`; `AC-2(1)`; `10.50.30.21`, `10.50.30.` or `10.50.30.0/24` |
| Field words | `software:` `version:` (also `version:<125`, `version:>=7.4`) `cve:` `sv:` `plugin:` `host:` `ip:` `os:` `control:`, and `program:` `severity:` `status:` `kind:`, which set the boxes under the search box |
| Operating systems | `os:alpine`, `os:"redhat 9"`, `os:rocky`: hosts by their operating system, container images by the distribution inside them (`distro:` is the same) |

The program, severity and state boxes narrow the search. *Still there* (the default state) means on a host now,
whether open, not reviewed, risk accepted or on the POA&M.

A row of another program than the one chosen in the top bar opens in that program: the program is switched, and the
page says so.

## Hosts with it (5.7)

Under the answer, for a search that finds software (`php`, `software:openssl`): one row a host a program is on, with
the program, host, IP address, operating system, the software's name, vendor and version, when it was last seen, and
its source, in this order: the host scan's package list; an open scan finding naming it (the version from the
plugin's "Installed version", else "older than" the version in its name), for a host not already listed; a software
list (an uploaded report) that names its hosts. A software list that only counts hosts is said under the table. The
versions found, with on how many hosts each, above it. 15 rows on the overview, up to 500 on the Software tab, and
all of them in the CSV (`?kind=software&format=csv&table=hosts`). `kinds.Software.hosts()`.

## Container images (5.7)

**Container images** is a kind of its own (`kind:images`, after Hosts): an image is found by its name and tag, its id,
its labels, the hosts that hold it, and the distribution inside it. The distribution is what the image's newest Trivy
or Grype report says (`alpine 3.19.1`); an image without a report is known by its name and labels, and the row says so
(*alpine (from its name)*). A row gives the hosts, the containers made of it (and how many run) and its critical and
high findings, and opens the image's page. `alpine` alone finds the images and the hosts; `os:alpine` finds hosts
running Alpine and Alpine images, and nothing else.
