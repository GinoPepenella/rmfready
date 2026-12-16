# Deltas: the team's own lists, held against the scans

*Systems → Deltas* (5.7). A program's team keeps its own list of machines or of software, in a spreadsheet of its own
making. The page holds that list against what RMF Ready knows of the program and says where the two differ. Nothing
here is part of the score, and nothing here changes the inventory.

## Steps

1. **Upload** a CSV or an `.xlsx` (up to 10 MB, 20,000 rows, 100 columns). The header is looked for in the first rows,
   so a title above it is fine. Whether it lists hardware or software is guessed from its column names, and can be
   changed on the next page.
2. **Match the columns.** Each field RMF Ready knows gets a drop-down of the file's columns, with **N/A**. The page
   guesses first, and says why: by the column's name ("Computer Name" is the host name), by what it holds ("23 of 25
   values are host names on file", IP and MAC addresses, serial numbers and models a scan read, software titles on
   file), or because it is the column used the last time a list of this kind was compared. A column holds one field.
   Columns left over are ignored unless ticked, and a ticked one is shown beside each delta as it is in the list.
3. **Compare.** The result is kept (History), and the matching can be changed and the comparison made again.

| Field | Hardware list | Software list |
|---|---|---|
| Matched on | host name (short or full, any case), then serial number, MAC address, IP address: the first that names one machine | title, tidied of versions, architectures and punctuation; the list's title may be the start of the installed one; by host where a host column is matched |
| Compared | host name, IP and MAC address, serial number, manufacturer ("Dell" is "Dell Inc."), model, operating system (by product and release), OS version (9.4 is 9.4.0), owner | version (120 is 120.0.6099.71), count (installed on more hosts than the list allows) |
| Shown, not compared | location, asset tag | vendor |

## The three groups

| Hardware | Software |
|---|---|
| **On the list, not seen by any scan**: no machine matches, or the one that does has never been read (a system a deployment named) | **On the list, not installed** (with a host column: not on that host, or that host's software was never read) |
| **Seen by scans, not on the list**: a machine a host scan, a vulnerability scan or a checklist read, that no row matches | **Installed, not on the list**: every host it is on |
| **On both, but different**: each field the two give differently, a machine listed twice | **On both, but different**: another version than the list's, other versions besides it, more installs than the count |

What the scans read comes from the host scans (`collect.HostFacts`, `HostSoftware`) and the inventory (`core.Asset`).
Where no host scan has read software, a software list is held against the software reports on file.

## What to do with the extra rows

* **Scan these** (machines on the list only): a new scan with their addresses (their names where the list has no
  address), to add a credential to and launch.
* **Ignore**: not shown again in this program's deltas of that kind; *Show ignored* lists them, *Show again* undoes it.
* **CSV to add to the team's list** (what the scans see and the list lacks): written under the list's own column names.
* **CSV**: every delta of the comparison.

ISSO, ISSM and administrators upload, match and act; every role reads. Uploads, comparisons, ignores and exports are
in the audit log.
