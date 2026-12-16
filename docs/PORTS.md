# Ports and the PPSM (5.7)

*Scans → Ports* shows which ports are open on the hosts of the program chosen in the top bar, and holds them against
the program's PPSM (Ports, Protocols and Services Management registration). Three views: **PPSM comparison**,
**Open ports**, **PPSM**. ISSO and above. Nothing here is part of the score.

## Where the open ports come from

| Source | What it says | How |
|---|---|---|
| Read on the host | Every listening socket, TCP and UDP, the address it is bound to, the process | A host scan that reads security settings. Linux: `ss -tuln` as the scan account, and `ss -tulpn` again as root where the credential uses sudo (`netstat` where `ss` is missing). Windows read over SSH with PowerShell: `Get-NetTCPConnection -State Listen` and `Get-NetUDPEndpoint`, with the owning process. A Windows host read over SMB (registry) does not say. |
| Port scan | Which TCP ports accept a connection from the RMF Ready server | *Scan ports*: the program's systems, a host scan's targets, or typed hosts; common ports (about 100), 1–1024 plus the usual higher ports, every port (at most 64 hosts), or a list. nmap `-sT -Pn -n` with an explicit port list where nmap is installed (no scripts, no version probes, no raw packets); else RMF Ready's own full-connection scan, 256 connections at a time, 1.5 s each. |
| Network evidence | Open ports in an nmap result brought in, or a discovery | Read where it is (*Systems → Network → Device evidence*); nothing is copied. |

All three are read-only: lists the operating system keeps, or a TCP connection closed at once. A port that something
on the way answers for every address (a proxy taking every connection to 80 and 443) is not taken as open. A port
bound to the loopback address only is listed apart and is not held against the PPSM.

A host is one line whichever source saw it (by its asset, else its address). A host scanned again has its rows from
that source replaced; when each port was first seen is kept.

## The PPSM

Upload a CSV or workbook as the program keeps it. The header row is found (a title block above it is skipped) and
each field is matched to a column by the header's words, then by what the cells hold: **Port** (required; `443`,
`8000-8100`, `443/tcp`, `TCP 22`, `80, 443`, `Any`), Protocol (`TCP`, `UDP`, `TCP/UDP`, `Both`; a line naming
neither is TCP and UDP, said on the line), Service, Direction, Boundary, Data service, Approved, Note. The guess is
shown with samples; any field can be changed or set to N/A, and the lines are previewed before anything is kept.
Each upload is a version (date, who, file); an earlier one can be held again.

## The comparison

| | |
|---|---|
| Not in the PPSM | An open port (not loopback only) no line covers, or only a line marked not approved. By port (with hosts and processes) or by host. To fix: register it or turn the service off. |
| In the PPSM, not seen | A line no host was seen with: it may no longer be used. Outbound lines are not looked for (a host does not listen for what it sends out). UDP is seen only from a host's own reading. |
| In the PPSM and open | Covered by a line that is approved or does not say. |

Clear-text services (Telnet, FTP, TFTP, r-services, VNC, Docker's unencrypted API) are called out. Each list has a CSV.

## The inspection checklist

With a PPSM on file, the item that holds the running services against the PPSM (IT 7) reads this comparison: *No*
when a port is open that is not in the PPSM, *Yes* when every open port is, with how many of the ports are covered.
Without a PPSM it reads the network evidence as before.
