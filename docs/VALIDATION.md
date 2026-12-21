# System health, the network map and device files

Pages: *Systems → Health* (System health), *Network → Map* (Beta), *Network → Subnets* and *Network → Device files*.
Every role can open them. Launching a health scan, keeping subnets and links, bringing device files in and running a
discovery is for the ISSO, the ISSM, the administrator and the validator.

## System health

How the systems of a program stand: a bar of how many are **healthy**, **need attention** and are **not verified**
(each a link to those systems), then:

* **Open CAT I** STIG findings and **critical** vulnerabilities, by rule and by plugin, with their hosts.
* **Every system**, under its subnet, with its standing and what protects it:

  | Column | Says | From |
  |---|---|---|
  | ePO agent | installed and reporting, quiet, not managed, not in ePO | Trellix ePO; host scan |
  | Data at rest | LUKS on every volume / BitLocker | host scan; ePO's encryption product; else the machine's STIG checklist |
  | AV signatures | within 30 days | host scan; ePO |
  | BIOS / UEFI | firmware password set; Secure Boot | host scan |
  | Time, Log forwarding | synchronised; a Splunk forwarder or log forwarding | host scan; else its STIG checklist |
  | Read | when the machine itself was last read, linked to what was read | a host scan; a device's own output |
  | Security software | Nessus, Trellix, Splunk versions against the approved ones | host scan; ePO |
  | (network devices) | software and firmware against the approved versions | *Systems → Approved versions* |

  **Healthy**: nothing CAT I or critical is open and nothing that protects it fails. **Needs attention**: something
  is, or does; the badge says what. **Not verified**: something that decides it has not been read. A network device
  is not asked what a computer is asked; a hypervisor or filer takes no agent and stands on its checklist and scan.
* **Health checks**: the 17 inspection checklist items that decide whether a system may deploy (ISSM 2, 25, 26, 27,
  29, 30, 37, 42, 48, 49, 52, 55; IT 1, 4, 10, 11, 16), each with what the data says, answered Yes / No / N/A where the
  role may.
* **Health scans** and the **validator's sign-off**.

Filters: standing, *not scanned*, *not seen* (nothing has seen it in 90 days), subnet, kind, *CAT I or critical only*,
search. *CSV* gives the list as shown. Where programs sit inside a domain, the page lists them as a tree with each one's
standing.

### Programs, domains and subnets

A program names its **Parent ATO (domain)** on its own record (*All programs → Programs*, edit): the domain whose
directory, ePO, Splunk and scanner it relies on. A machine listed by both (same name, same address) is read once, in
the domain, and counts for both.

**Subnets** (*Network → Subnets*) belong to a program: a name, the network, optionally a VLAN, zone and gateway, and
whether the programs under it share it. A system is on the narrowest subnet that holds its address. Subnets the STIG
checklists name are listed under *From checklists* and put on file with *Add* (one that is on file, or overlaps one,
is left alone). Imported device output puts its interfaces' subnets on file, or corrects those read from checklists;
a subnet a person entered is never changed.

### Health scans

A health scan is a host scan ([COLLECT.md](COLLECT.md)) aimed from this page: at **the whole program**, at **a
subnet** (its systems on file, or *every address*, up to 1,024), or at **the systems ticked**. It logs in to
**computers only**: network devices, hypervisors, filers and appliances are left out (a refused login counts against
the credential), and so is a machine nothing has seen in 90 days unless it is ticked. In a scan of every address,
what answers is identified first and a device or ESXi host is not sent a login. For the ISSO, ISSM and administrator
the buttons open the new-scan form filled in (nothing is saved until it is saved or launched); a validator launches
from the page. Scans started here are named *Health: <what was scanned>*. The page shows what each found.

## Network map (Beta)

A picture of a program and the programs inside it (or, when asked, the whole domain), built from everything on file,
the network's own word first.

**What it shows.** Each program is a boundary; its network devices stand in tiers from the edge inwards; subnets are
tiles with how many systems each holds. Two layouts: *Topology* (enclaves, devices and subnets) and *Systems* (every
machine in its subnet). A node's colour is its standing; a count on it is its open CAT I and critical findings. A
machine several programs list is drawn once, in its owner's boundary, and marked. Selecting a node, subnet or line
shows what it holds, its findings and protection, which sources know it, and why a line is drawn. Filters: CAT I /
critical only, needs attention only, infrastructure only, cross-boundary only, dependencies, assumed links, names on
the lines, and a search. Assets nothing has seen in 90 days stand apart, dimmed; addresses on no list are drawn with a
question mark.

**Lines** are drawn once, from the best source that has them; where a lesser source disagrees, the difference is
listed under *Conflicts*:

| Line | Means |
|---|---|
| From the devices (solid) | a device says so: CDP / LLDP neighbour, shared point-to-point subnet, gateway interface, MAC table, default route |
| Observed (green) | the gateway machines gave when a host scan read their adapters |
| Stated (dotted) | entered under *Links entered* on the page (also to something outside every program); kept as entered |
| Recorded (blue) | paperwork: STIG checklist comments, ePO agents, a subnet's gateway on file |
| Assumed (dashed) | nothing on file: drawn from the kinds of device, and says so |

**Reachability**, under the map, lists every pair of enclaves as *permitted*, *denied*, *routed,
rules not on file* or *no route*, with the device and rule that decide. It follows the best route hop by hop through
the devices' connected interfaces, static and default routes, and on each filtering device the first matching rule:
Palo Alto security rules, Juniper SRX policies, FortiGate policies, Cisco ASA and IOS / NX-OS extended access lists.
A rule's ports are not read: it says which enclave reaches which, not on which service.

**STIG checklists draw it without typing.** The *target comment* of a `.ckl` / `.cklb` asset block is read as
`Key: value` lines: `Function`, `Site`, `Subnet` (with its name), `VLAN`, `Gateway`, `Zone`, `Uplink`, `Connected to`
(the switch port), `Hosted on`, `Managed by`, `Storage`, `HA peer`, `Serves`, `Serial`. Anything else is kept as a
note and changes nothing. A machine's role comes from *Approved versions* where someone set it, then `Function:`,
then the STIGs it is checked against, then its name and operating system.

**Off until each person switches it on.** The map is the most expensive thing the application works out, so it is
off for everybody until they switch it on with the switch on its page; the choice is kept with their own account.
While it is off, nothing is worked out for it and its drawing script is not sent; the address its data comes from
answers *409*. Switching it off drops the pictures kept in memory. With it on, the page opens at once and the browser
then asks for the picture, once. The inventory, subnets, device files, discovery, System health and links all work
with the map off.

**Why it is Beta.** Cabling is known only where devices' output is on file, checklist comments state it, or links
were entered; elsewhere it is assumed (and says so). A stale comment draws a stale line until a device disagrees. A
checklist holds no network mask: without a `Subnet:` line or a subnet on file, a /24 is offered as a guess.
Dependencies between boundaries are only those the data shows. Very large domains are slow to draw.

## Device files (network evidence)

*Network → Device files* brings in what the network says of itself. Drop files on the page (up to 200 at a time) or
include them in a folder or archive under *Evidence → Import*. A file is recognised by its content:

| From | Bring | Read |
|---|---|---|
| Cisco IOS, IOS XE, NX-OS, ASA (Arista EOS alike) | `show tech-support`, a log of show commands, or a configuration | name, model, serial, versions; interfaces, VLANs, port security, 802.1X, port status; CDP / LLDP; ARP and MAC tables; static routes; HSRP / VRRP, vPC; NTP, syslog, AAA, DNS, SNMP servers; local account names; access lists |
| Juniper Junos | `show configuration` (braces or `display set`), `request support information` | the same, with zones and security policies |
| Palo Alto PAN-OS | `running-config.xml` or `set` format; `show system info` | interfaces, zones, static routes, HA peer, servers, administrator names, security rules |
| Fortinet FortiOS | a backup or `show full-configuration`; `get system status` | interfaces, zones, routes, HA, servers, administrator names, firewall policy |
| Check Point Gaia | `show configuration` | interfaces, static routes, servers, user names |
| nmap | XML (`-oX`) or greppable (`-oG`) output made elsewhere | addresses that answered, names, MAC addresses, open ports and services, the operating system nmap guessed, traceroute hops |

**Only facts are kept.** The file is parsed in memory and not stored; no password, hash, community string, key or
pre-shared secret is kept (that one is configured is kept as a note, never its value). A device's output is tied to
the asset of that name (or makes one), and its model, serial number and versions go to *Approved versions*. A newer
reading of the same device replaces the older, which is kept, marked. Each import and removal is audited.

### Discovery

*Discovery* on the same page asks subnets on file or typed networks (`192.0.2.0/24`, `192.0.2.10-40`, an address) what
is on them, with **RMF Ready's own questions** only; no other program is run. **No login is made and no account is
named.** Two depths:

* *Only which addresses answer*: a TCP connection to 16 ports that tell the kinds of machine apart, a ping where the
  container may send one, reverse DNS;
* *What answers, and what it is* (default): 29 ports, then what the servers on them say before any login: an SSH
  server's first line, the names and Windows build a host gives in the first step of an NTLM handshake (no account,
  no password), TLS certificate names, a web page's title, port 902's greeting (ESXi), reverse DNS.

At most 4,096 addresses per discovery, 48 asked at a time; one discovery runs at a time and can be stopped (what
answered is kept). A proxy answering ports 80 and 443 for every address is detected and those ports ignored. Every
discovery is audited with what was asked. Its result is kept like an imported nmap file. A host scan in which hosts did
not answer offers a discovery of their subnets.

**Limits.** A file says what the device knew when it was made (a MAC table holds minutes, an ARP table hours).
Dynamic routing (OSPF, BGP) is not followed. A discovery sees only what the RMF Ready containers can reach; a subnet
behind a firewall that drops it shows as "nothing answered", not "nothing is there". An nmap file made elsewhere, with
raw packets, tells more (operating systems, MAC addresses).

## How it is put together

Worked out once per domain and kept until any data changes. Sources are believed in this order:

| | Source |
|---|---|
| 1 | the devices' own output (a switch knows which port a machine is on; a router which subnets it routes) |
| 2 | what answered on the network (discovery, nmap files) |
| 3 | a host scan (the machine's adapters, gateway, MAC) |
| 4 | Trellix ePO |
| 5 | a vulnerability scan |
| 6 | a STIG checklist's asset block (right when written) |
| 7 | nothing on file: assumed, and said to be |

What a person entered (a subnet, a link) is kept as entered; where a device disagrees, both are listed.

* **Who is who**: a machine is matched by MAC address, then name, then address. An address two machines claim belongs
  to the one seen with it last.
* **Who is there**: an asset nothing has seen for **90 days** is *not seen*: what is open on it still counts, but it
  stands as *not verified*, is in no count of what is protected, and shapes nothing in the picture.
* **On no list**: an address in a subnet on file that answered a discovery, is in a router's ARP table or is heard by
  a switch, and is no asset of the domain, is listed with what it most likely is and the switch port it was learned
  on. Tick it to make it an asset.
* **What it is**: what a machine says before a login (port 902, the NTLM names, an SSH banner), else its name (`esx`,
  `fw`, `sw`, `dc`, `nas`…). A hypervisor, filer or device scanned without credentials is *scanned without a login, as
  expected*.
* **Where it hangs**: a machine is on the switch port its MAC address was learned on (not counting ports to other
  devices); a subnet is a device interface with an address and prefix; its gateway is the HSRP / VRRP address, else
  where the devices route, else `.1` or `.254`.

**What it feeds**: System health (*Not seen*, *Not scanned*, the *Read* column); a host scan's hint of where a silent
host was seen since; and the inspection checklist ([READINESS.md](READINESS.md)): ISSM 8 (connections out of the
boundary), 13 (hardware list), 39 (discovery), 53 (device accounts), 54 and IT 9 (unused switch ports shut, port
security or 802.1X), IT 7 (services that answer, against the PPSM: [PORTS.md](PORTS.md)), and the time and logging
items take the devices' NTP and syslog settings.
