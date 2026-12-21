# Ports and the PPSM

*Network → Ports* holds the ports open on the program's hosts against its PPSM (Ports, Protocols and Services
Management registration); *Network → Open ports* lists them host by host, with the port scans; *Network → PPSM* holds
the registration. For the ISSO, the ISSM and the administrator. Nothing here is part of the score.

## Where the open ports come from

| Source | What it says |
|---|---|
| Host scan ([COLLECT.md](COLLECT.md)) | every listening TCP and UDP socket, its bound address and process. Linux: `ss -tuln` as the scan account, `ss -tulpn` as root (`netstat` where `ss` is missing). Windows over SSH: `Get-NetTCPConnection -State Listen`, `Get-NetUDPEndpoint`. A Windows host read over SMB does not say |
| Port scan | which TCP ports accept a connection from the RMF Ready server (below) |
| Device files | open ports in an imported nmap file or a discovery, read where they are (*Network → Device files*) |

A port bound only to the loopback address is listed apart and needs no registration. A host is one line whatever saw
it; scanned again, its rows from that source are replaced, keeping when each port was first seen.

## The port scan

*Open ports → Scan ports*: RMF Ready's own full TCP connection to each port, closed at once. No packet is crafted,
nothing is sent over the connection, no login is tried, no other program is run.

* **Targets**: the program's systems, a host scan's targets, or typed addresses, names, subnets and ranges.
* **Ports**: *Common ports* (110), *1–1024 and the usual higher ports*, *Every port*, or a list (`22, 443, 8000-8100`).
* **Limits**: 1,024 hosts per scan (64 for every port, or a list of over 20,000); 256 connections at once; 1.5
  seconds per port; one port scan at a time; *Stop* ends it after the current host. Start and stop are audited.
* A port something on the way answers for every address (a proxy on 80 and 443) is not taken as open.

UDP comes only from a host's own reading or an nmap file.

## The PPSM

Upload a CSV or workbook as the program keeps it (up to 5,000 rows). The header row is found and each field matched to
a column: **Port** (required; `443`, `8000-8100`, `443/tcp`, `TCP 22`, `Any`), Protocol (none given means TCP and
UDP; ICMP or ESP lines are skipped), Service, Direction, Boundary, Data service, Approved, Note. The guess is shown,
can be changed, and the lines are previewed before anything is kept. Each upload is an audited version; an earlier one
can be used again.

## The comparison

| | |
|---|---|
| Not in the PPSM | an open port (not loopback only) no line covers, or only a line marked not approved. To fix: register it, or turn the service off |
| In the PPSM, not seen | a line no host was seen with. Outbound lines are not looked for |
| In the PPSM and open | covered by a line that is approved or does not say |

Clear-text services (Telnet, FTP, TFTP, rexec / rlogin / rsh, VNC, Docker's unencrypted API) are called out. Each list
has a CSV.

With a PPSM on file, inspection checklist item IT 7 reads this comparison: *No* when an open port is not in the PPSM,
*Yes* when every one is (*Partial* with clear-text services among them). Without a PPSM it reads the services that
answered in the device files ([VALIDATION.md](VALIDATION.md)).
