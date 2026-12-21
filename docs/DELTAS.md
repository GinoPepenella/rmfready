# Compare: the team's own list, held against the scans

*Systems → Compare*. A program's team keeps its own list of machines or software in a spreadsheet. This page holds
that list against what RMF Ready knows of the program and says where they differ. It changes neither the inventory nor
the score.

## Steps

1. **Upload** a CSV or `.xlsx` (up to 10 MB; the first 20,000 rows and 100 columns are read). The header is looked for
   in the first 25 rows. Hardware or software is guessed from the column names, and can be changed.
2. **Match the columns.** Each field gets a drop-down of the file's columns, with **N/A**. The page guesses first and
   says why (the column's name, what it holds, or the last comparison). Other columns can be ticked to be shown.
3. **Compare.** The result is kept (History); the matching can be changed and the comparison made again.

| | Hardware list | Software list |
|---|---|---|
| Matched on | host name (short or full, any case), then serial number, MAC address, IP address: the first that names exactly one machine | title, tidied of versions, architectures and punctuation; by host where a host column is matched |
| Compared | host name, IP and MAC address, serial number, manufacturer ("Dell" is "Dell Inc."), model, operating system, OS version (9.4 is 9.4.0), owner | version (120 is 120.0.6099.71), count of installs |
| Shown only | location, asset tag | vendor |

What the scans know comes from host scans, vulnerability scans and checklists; for software, the host scans' package
lists, else the software reports on file.

## The groups

| | Hardware | Software |
|---|---|---|
| **Missing** / **Not installed** | on the list; no scan or checklist has read the machine | on the list, not installed (with a host column: not on that host) |
| **Unlisted** | read by a scan, on no row | installed, on no row (every host it is on) |
| **Different** | a field the list and the scans give differently | another version, or more installs than the count |
| **Matching** | every field the same | the same version |

## Actions

* **Scan these** (missing machines): a new host scan with their addresses (or names), to add a credential to and launch.
* **Ignore**: not shown again in this program's comparisons of that kind; *Show again* undoes it.
* **CSV for the list** (unlisted rows): under the list's own column names, to add to the team's list.
* **CSV**: every difference.

Analysts (ISSO), ISSMs and administrators upload, match and act; every role reads. Uploads, comparisons, ignores,
deletions and downloads are in the audit log.
