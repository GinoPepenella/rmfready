# System health and the network map

Pages: **ISSO > Systems > Health** (System health; until 5.6 it was called System validation), **ISSO > Systems >
Network > Map** (Network map, Beta) and **ISSO > Systems > Network > Device evidence** (Network evidence). The menu of
ISSM / SCA no longer lists a copy of System health; its address (`/review/validation/`) still opens it.

## The map's Topology layout, routes and rules (5.4)

*Systems → Network → Map* opens on **Topology**: every enclave a boundary of its own, its network devices in
tiers from the edge inwards (boundary, routing and core, distribution, access), its subnets as tiles with how many
systems each holds, and one line between two enclaves that have a route. *Systems* is the layout that shows every
machine in its subnet.

What the lines between enclaves say is read from the devices' own output (*Device evidence*): their routes, and
since 5.4 their **rules**: a Palo Alto's security rulebase, a Juniper SRX's security policies, a FortiGate's
firewall policy, a Cisco ASA's and IOS / NX-OS extended access lists as applied. From a device of one enclave the
best route towards a subnet of the other is followed hop by hop; on every filtering device on the way the first
rule that matches decides. A line is **permitted**, **routed** (no filtering device's rules are on file), or the
pair is **denied** and has no line unless it is cabled. *Who can reach whom*, under the map, has every pair with
the device and the rule that decides. A rule's port is not read: the table says which enclave reaches which, not
on which service.

**Every line ends on something that is drawn (5.5).** A line inside an enclave runs from a device to a device or to
the edge of a subnet's tile, in straight stretches, around the devices and tiles that are not its own. A line
between two enclaves runs from the device at one end of the cable or route to the device at the other (until 5.5 it
ran from frame to frame and so stopped in the open); where the devices are not known it runs from each enclave's
boundary device. The tiles of an enclave stand in columns with a gap between them, so a line has a way down. In
*Systems*, what stands outside every boundary (the far end of a default route) is placed above the picture and no
longer among a boundary's devices, where its line crossed whatever stood between.

## System health

How the systems of an ATO stand. The page shows it at the top (a bar of how many are healthy, need attention and are
not verified, each a link to those systems; from 4.2 it no longer pronounces a verdict in red over the whole ATO), an
index of its parts, and what the standing rests on:

* **Open CAT I** STIG findings and **critical** vulnerabilities, by rule and by plugin, each with its hosts.
* **Every system**, under the subnet it is on, with its standing and what protects it:

  | Column | Says | From |
  |---|---|---|
  | ePO agent | installed and communicating with ePO, gone quiet, not managed, not in ePO | Trellix ePO; host scan |
  | Data at rest | LUKS on every volume / BitLocker (on the system drive from the registry; on every volume over SSH) | host scan; ePO's encryption product; else the rule of the machine's own STIG checklist that asks for it |
  | AV signatures | within 30 days | host scan; ePO |
  | BIOS / UEFI | a firmware password is set; Secure Boot | host scan |
  | Time, log forwarding | synchronised; a Splunk forwarder or log forwarding | host scan; else its STIG checklist |
  | Read | when the machine itself was last read, and a link to everything that was read | a host scan of a computer; the own output of a network device |
  | Security software | Nessus, Trellix, Splunk: version, against the CCB's | host scan; ePO |
  | (network devices) | software and firmware version, against the CCB's | System verification |

  **Healthy**: nothing CAT I or critical is open on it and nothing that protects it fails. **Needs attention**:
  something is, or does, and resting on the badge says what. **Not verified**: something that decides it has not been
  read. (The map's data keeps the earlier words for the three: `ready`, `blocked`, `unverified`.) A network device is
  not asked what a computer is asked; an appliance (a hypervisor, a filer) takes no agent and stands on its checklist
  and its scan.
* **Health checks**: the 17 items of the inspection checklist that decide a deployment (ISSM 2, 25, 26, 27, 29,
  30, 37, 42, 48, 49, 52, 55; IT 1, 4, 10, 11, 16), each with what the data says and Yes / No / N/A where your role
  answers them.
* **Health scans** and the **validator's sign-off**.

Filters: standing, *not scanned* (computers no host scan has read), *not seen* (nothing has seen them in 90 days),
subnet, kind of system, *CAT I or critical only*, and a search. The standing is in the address as
`?show=attention`, `?show=healthy` or `?show=unverified`; a link kept from before 5.6 (`?show=blocked`,
`?show=ready`) still opens the same list. A subnet folds: it is open where something in it needs attention or is not
verified. A row says, where a scan tried the machine and did not read it, what that scan said. The ATO box at the top
chooses the boundary; where ATOs sit inside a domain the page lists them as a tree with each one's standing. *CSV*
gives the list as shown (`<ATO>_system_health_<date>.csv`): each system with its standing and, under *What is open*,
what the badge says.

### ATOs, domains and subnets

An ATO names its **parent ATO** on its own record (*Overview > All programs*, edit): the Domain ATO whose directory, ePO, Splunk and
scanner it leans on. A machine that an ATO lists and its domain lists too (same name, same address) is read once, in
the domain; what was read of it there is the enclave's as well, and the row says so.

**Subnets** (*Systems > Network > Subnets*) belong to an ATO: a name, the network as a router writes it, optionally a
VLAN, a zone, a gateway, and whether the ATOs under it share it. A system is on the narrowest subnet that holds its
address.

### Health scans

A health scan is a host scan ([COLLECT.md](COLLECT.md)) aimed from this page: at **the whole ATO** (*Scan <ATO>*), at **a subnet** (the
systems on file in it, or *every address* of it to find what is there and not on file, up to 1,024 addresses), or at
**the systems you tick**. It logs in with the scan credentials (*Scans > Credentials*), reads, and logs off; nothing is
changed on a host. **It logs in to computers only**: a network device, a hypervisor, a filer or another appliance is
left out (a login there is only refused, and a refused login counts against the credential), and so is a machine
nothing has seen in 90 days unless it is ticked by name. In a scan of every address of a subnet, what answers is
asked what it is first, and a device or an ESXi host is not sent a login ([COLLECT.md](COLLECT.md)). The page shows what the scan found when it finishes and
keeps how the systems stood. The ISSO, the ISSM, an administrator and the validator may launch one. (5.7) For the ISSO, the ISSM and an
administrator the buttons open the new-scan form filled in with what they scan: nothing is saved until it is saved or
launched ([COLLECT.md](COLLECT.md), "Scanning from System health"); the validator launches it from the page as before. Where scans are
listed (*Scans*) one is named *Health: <what was scanned>*; those an installation ran before 5.6 were
named *Validation: …* and are renamed once, when the application first starts after the update (`bootstrap`,
`validation.services.rename_scopes`).

### What became of the switch

Until version 5 a switch at the top of every page, *System validation mode*, narrowed the sidebar and the review to
this one question. The menu is now the same whoever is looking, so there is nothing to narrow: the switch is gone.
What it led to: this page (*Systems > Health*), *System verification* (*Systems > Health > Approved versions*), the
open CAT I findings and critical vulnerabilities (*STIGs > CAT I*, *Vulnerabilities > Critical & High*) and the
checklist's health items (the *Inspection Checklist* tab, **System health** in its filter, or `?show=validate`). A
validator's session opens on *ISSM / SCA → Overview*, as an ISSM's and an SCA's do.

## Network map (Beta)

A picture of an ATO and the ATOs inside it (or, when asked, of the whole domain it belongs to), put together from
everything on file, the network's own word first: what its switches, routers and firewalls print of themselves and
what answers on it (*Network evidence*, below), then host scans, Trellix ePO, vulnerability scans, STIG checklists,
System verification and what was entered on the page.

### Reading it

The picture is drawn to be read, not to show everything at once:

* **A subnet is drawn the way a network diagram draws a segment.** It has one line of its own: along a level
  under the row of devices, down a lane beside the subnets, and into the subnet from its side. Every device the
  subnet hangs off (its gateway, its switches) drops onto that line, and a dot marks where. A subnet that is not
  the first of its row is reached over the gap above the row. **No line runs behind a box**, and the lanes are
  ordered so that a subnet's line turns into it without crossing another's.
* **A line between two devices that are not neighbours passes over the row**, at a height no other line over that
  stretch has. Two neighbours keep their straight line.
* **The name of a line** (the ports, the VLAN, the service it carries) is shown for what is selected or pointed
  at. *Names on the lines* shows them all; so many at once write over each other, which is why they are off.
* **Words have a halo** of the surface behind them: a line that passes under a name is cut by it, not struck
  through it.
* **It opens at a size its words can be read in**: the width of the picture, from its top; the reader moves down
  it, or presses the target in the bar for the whole of it. A whole domain opens as a whole, to be moved into.
* What one machine takes from another (who manages it, where its storage is, the services it leans on) is drawn
  for what is selected, or with *Dependencies*: straight, because it is not cabling. A machine that is dragged
  takes its lines with it, straight.

### Off until you switch it on

The map is the most expensive thing the application works out: every system it draws is joined to every source on
file and then laid out (about two seconds and two megabytes for a domain of 560 machines). So:

* **It is off for everybody until they switch it on**, with the switch on its own page. The choice is the
  person's own and is remembered with their account (`preferences["network_map"]`); somebody new has it off,
  whatever anybody else chose. There is no setting that turns it on for everyone.
* **Off means nothing is done for it.** The page of the map is then a short page that says so: no picture is
  worked out, no data for one is sent, and the script that draws it (`js/topology.js`) is not in the page. The
  address the picture is fetched from answers *409* to somebody who has the map off. No other page works the
  picture out: until 5.0 the first page of an ATO, the network evidence page and one item of the inspection
  checklist each built the whole domain's picture in passing; they read the conflicts and the counts they need
  from the correlation alone now (`correlate.conflicts_of`), and that checklist item is worked out when it is
  asked for (*Auto-detect now*).
* **On, the page is a frame and the picture comes after it.** The page opens at once; the browser then asks for
  the picture (`/topology/data/`) and draws it. There is no timer and nothing is asked again: the picture is as of
  when the page was opened. Leaving the page drops the request if it is still running.
* **It draws this ATO by default** and the whole domain when asked (*Whole domain*), which is the expensive one.
* **Switching it off gives back what it took**: the pictures kept in memory for the ATO and its domain are dropped.
  (A picture is kept until the data changes, so opening the map twice costs once.)

Everything else works without it: the inventory, subnets, network evidence and discovery, System health, and
the links between devices (they are entered on the map's page and kept whether the map is on or off).

Drawn of one enclave, what is on no list is shown only where it is on that enclave's own subnets, or was seen by
one of its devices. (Until 5.0 an enclave drawn by itself failed with an error when its domain had an unlisted
device on another ATO's network: the device was given to the enclave with a subnet the picture did not have.)

* **A node** is an asset: a switch, a firewall, a router, a server, a workstation, a service (directory, ePO, Splunk,
  scanner). Its colour is how it stands (open CAT I or critical findings; something else needs attention; not verified
  yet; healthy, nothing is open); a count on it is its open CAT I and critical findings.
* **A boundary** is an ATO; an ATO inside a domain is drawn inside it. **A subnet** is a box inside its ATO.
* **A shared resource** is a machine several ATOs list. It is drawn once, in the ATO that owns it, and marked.
* **An edge** says what it rests on, in the picture and when selected:

  | | Drawn | Means |
  |---|---|---|
  | **From the devices** | solid, dark | a device of the network says so itself: it hears the other as a neighbour (CDP, LLDP), both have an interface on one point-to-point subnet, its interface is a subnet's gateway, its MAC address table has the machine on a port, its default route points there |
  | **Observed** | solid, green | where no device's configuration says who routes a subnet: the gateway the machines on it gave when a host scan read their adapters |
  | **Stated** | dotted, dark | somebody entered it under *Links* (also to something outside every ATO: an upstream router, a customer WAN). Kept as entered, whatever else is on file |
  | **Recorded** | solid, blue, thin | paperwork: what a machine's STIG checklists say it is wired to (below); this ePO server manages those agents; this subnet's gateway is that device's address; this ATO lists that machine of its domain |
  | **Assumed** | dashed | drawn from the kinds of device because **nothing is on file** for that device or subnet: the firewall in front of the router, the router on the core switch, a subnet on a switch |
  | crossing a boundary | purple | either end is in another ATO |

  A line is drawn once, from the best source that has it. Where a lesser source says something else (a checklist
  names another switch port than the switch's own table does), the better one is drawn and the difference is listed
  under *What does not agree*.
* **Not seen in 90 days**: an asset no scan, agent, switch or checklist has seen for three months stands apart in a
  strip of its own, dimmed, with no lines: it may be gone, and nothing is worked out from it.
* **On no list**: an address that answers, or that a switch has in its tables or hears as a neighbour, and that no
  ATO lists as an asset is drawn where it is (its subnet, the switch port it was learned on, behind the unlisted
  switch it is behind) with a question mark.

Select a node for its findings (with links to them), its protection, its security software, which sources know it
and how recently, the ATOs that share it and its connections; a boundary or a subnet for what is in it, worst first;
a line for why it is drawn. Drag to move, scroll to zoom, drag a system aside. **Boundaries** draws boxes inside
boxes from a layout computed on the server (the same picture every time); **Mesh** lets the systems arrange
themselves by what they are connected to. Filters: CAT I or critical only, needs attention only, network devices and
services only, cross-boundary only, dependencies on or off, assumed links on or off, what was not seen in 90 days
and what is on no list on or off; and a search by name or address.

### What the checklists say: the picture without typing

Every `.ckl` and `.cklb` has an asset block: the host's name, address, MAC address and FQDN, a role, a technology
area, and a free-text **target comment**. A site that fills the comment in gets the picture from its checklists
alone. The application reads the comment as lines (or parts parted by a semicolon) of `Key: value`:

| Line | Read as | Used for |
|---|---|---|
| `Function: Domain controller and DNS` | what the machine is for | its role in the picture, before its name is asked (a "firewall", a "vCenter", a "filer", "ePO", "Splunk", "ISE"…) |
| `Site: Bldg 400, Rm 102, Rack R03 U22` | where it stands | shown with the machine |
| `Subnet: 10.60.1.0/24 (Domain services)` | its subnet and the name it goes by | the subnets of the ATO (below) |
| `VLAN: 20`, `Gateway: 10.60.1.1 (prgm1-core01)`, `Zone: Servers` | of that subnet | the same; the gateway's device hangs the subnet off it |
| `Uplink: prgm1-core01 Eth1/11, prgm1-core02 Eth1/11` | of a network device: where it goes up | a line each, labelled with the port |
| `Connected to: prgm2-asw02 Gi1/0/14` | the switch port a machine is patched to | one line from its subnet to that switch for all the machines that say so ("24 ports"); the machine's own line when it is selected |
| `Hosted on: prgm2-esx03 (cluster PRGM2-CL01)` | of a virtual machine: its hypervisor | the machine is marked virtual; selecting it (or the hypervisor) draws the line |
| `Managed by: prgm1-vc01` | of a hypervisor: its vCenter | a dependency |
| `Storage: prgm2-nas01 (NFS datastores)` | where its datastores are | a dependency |
| `HA peer: prgm1-fw02` | the other half of a pair | a line between the two |
| `Serves: every enclave of example.mil` or `Serves: PRGM2, PRGM6` | of a shared service: who leans on it | a dependency from each ATO it names to the subnet the service is on |
| `Serial: FDO2521X0AB` | | shown with the machine |

Other words are taken for each key (`Location` for `Site`, `Switch port` for `Connected to`, `vCenter` for `Managed
by`, `Datastore` for `Storage`). A device is named as its own checklists name
it, with or without its domain; a name that is no asset of any ATO on file is drawn as something outside (write
`(external)` after it to say so of a name that might be a typo). What is not understood is kept as a note and
changes nothing; a comment with none of these lines is simply not used.

A host has several checklists. The comment that says the most speaks for it (a checklist kept by hand that only
notes the day of its review does not replace the one that describes the machine), the technology area is the
operating system's or the network's rather than an application's, and the asset's page shows all of it under *As
its checklists say*.

* **The role of a machine** is taken, in this order, from what was said under System verification, from `Function:`,
  from the STIGs it is checked against (an ESXi STIG makes a hypervisor, a vCenter STIG a virtualization manager, a
  NetApp ONTAP STIG storage, a switch or router or firewall STIG that device, the Active Directory STIGs a domain
  controller), and last from its name and operating system. The Windows Defender Firewall STIG makes nothing a
  firewall.
* **Subnets** named by the checklists and not on file are listed on *Subnets* (and announced on the picture), with
  how many machines name each. *Put them on file* creates them, with their VLAN, gateway and zone; a subnet that is
  on file, or overlaps one that is, is never changed from there. Machines whose checklists name no subnet are offered
  the /24 their addresses share, marked as a guess.
* **Nothing is assumed where something is stated.** A device with an `Uplink:` line, a subnet whose machines name
  their switch or their gateway's device, an ATO whose firewall names the device above it: none of them gets a
  dashed line. What nobody states is still assumed, and still says so.
* **Dependencies** (managed by, storage, serves, ePO's agents) run across the whole picture, so they are drawn for
  whatever is selected and all at once only when *Dependencies* is ticked.
* **A crowded subnet** (more than twelve machines) draws its ordinary servers and workstations small and close
  together, named by what tells them apart ("ws07"); devices, hypervisors, storage and services keep their size.
* **An ATO with others inside it** keeps its own subnets in a column on the left and the ATOs beside them, under one
  row of its devices that runs from the access switches over its subnets, through the core the ATOs come up to, to
  the routers, the firewalls and whatever is outside.

### Why it is Beta

* The cabling is known where the devices' own output is on file (*Network evidence*), where somebody said it in the
  checklists' target comments, or as links entered on the page. Everywhere else the network part of the picture is
  assumed from the kinds of device, and says so on every such line. What a comment says is taken at its word until
  a device says otherwise: a stale comment draws a stale line, and is listed once the switch disagrees.
* What a machine *is* comes from System verification where somebody said, then from its checklists (`Function:`,
  the STIGs applied), and only then from its name and operating system (`fw`, `sw`, `dc`, `epo`, `splunk`, `nessus`
  in a name; Cisco IOS, Junos, PAN-OS in an operating system). A machine with neither is drawn as what its name
  suggests until its kind is set.
* Dependencies between boundaries are the ones the data shows (shared machines, ePO's agents, `Serves:`, `Managed
  by:`, `Storage:`). Others have to be entered as links.
* A checklist holds no network mask. A subnet comes from a `Subnet:` line, or is entered; without either, a /24 is
  offered as a guess.
* Very large domains (thousands of systems) will be slow to draw; the *one ATO only* view and the filters are the
  way through until grouping is added.

## Network evidence: what the network says of itself

*Systems → Network → Device evidence.* Three things are brought together there, and the picture, System health and
eight checklist items are worked out from them.

### What can be brought in

Drop the files on the page (or put them in a folder or an archive and use *Import*, which recognises them among
everything else). A file is read by what is in it, whatever it is called:

| From | What to bring | What is read from it |
|---|---|---|
| **Cisco** IOS, IOS XE, NX-OS, ASA (Arista EOS is read the same way) | a `show tech-support`, a log of show commands, or a configuration by itself | name, model, serial number, software and boot loader; interfaces with their addresses, VLANs, mode, port security and 802.1X, shut or not, in use or not (`show interfaces status`); CDP and LLDP neighbours; the ARP and MAC address tables; static routes; HSRP / VRRP addresses and vPC, failover; the NTP, syslog, AAA, DNS, SNMP and DHCP-relay servers it is configured for; the names of its local accounts |
| **Juniper** Junos (SRX, EX, QFX) | `show configuration` in braces or `| display set`, or a `request support information` | the same, with security zones, `show lldp neighbors` and `show arp` where the file has them |
| **Palo Alto** PAN-OS | the exported `running-config.xml`, or `set` format; `show system info` beside it for the version | interfaces, zones, virtual routers' static routes, management address, HA peer, servers, administrators' names |
| **Fortinet** FortiOS | a configuration backup or `show full-configuration`; `get system status` beside it | interfaces and their roles, zones, static routes, HA, servers, administrators' names |
| **Check Point** Gaia | `show configuration` | interfaces, static routes, servers, users' names |
| **nmap** | its XML output (`-oX`) or greppable output (`-oG`), run from wherever it may be run, with whatever options suit the network | which addresses answered, their names, MAC addresses and vendors (same subnet), open ports and services, what nmap takes the operating system for, `smb-os-discovery` and `ssl-cert` names, the route to each (`--traceroute`) |

**Only facts are kept.** No line of a configuration is stored, and no password, hash, community string, key or
pre-shared secret survives the reading: the file is parsed in memory and what is written to the database is the
list above. An account is kept by its name; that an SNMP community or a clear-text password is
configured is kept as a note, never which.

The more of these sections a file holds, the more is drawn from it: `show running-config` gives interfaces and
subnets, `show cdp neighbors detail` / `show lldp neighbors detail` the links, `show mac address-table` which port
every machine is on, `show ip arp` which address goes with which MAC address, `show interfaces status` which ports
are in use, `show version` and `show inventory` the model, serial number and versions, `show clock` when it was made
(without it the day it was brought in is taken, and the reading says so).

A device's output is tied to the asset of that name (in this ATO, else in the ATO of its domain that lists it: the
domain's core switch is the domain's asset whoever brings its output in), or makes the asset. Its model, serial
number, software and firmware go to *System verification* (a verification somebody recorded is withdrawn when the
device says another version). A newer reading of the same device takes the older one's place; the older one is
kept, marked, and comes back if the newer is removed.

### Asking the network (discovery)

*Ask the network what is on it*, on the same page: tick subnets on file or type networks (`10.1.20.0/24`,
`10.1.30.10-40`, an address), choose how much to ask, start. A validator, the ISSO, the ISSM or an administrator
may; every discovery is in the audit log with what was asked. **No login is made to anything and no account is
named**, by either tool:

* **nmap**, where it is installed on the computer RMF Ready runs on (the containers carry it; on a server or a
  Windows computer it is installed separately and found on the path). It is started with a command line written in
  the program: never with words from a form, and its targets are networks
  the program parsed and wrote out again itself. In the containers it runs unprivileged: TCP connect scans, service
  detection, `smb-os-discovery` and `ssl-cert`. Where RMF Ready runs as root, or the installation says nmap was
  given the capability (`RMFREADY_NMAP_PRIVILEGED=1`), it also pings, SYN-scans, tells the operating system and
  traces the route. What nmap could not name or tell apart is then asked what it is, on the ports nmap found open
  and no other, with the questions below: a Windows 11 host gives its name and build over SMB 2, which nmap's own
  script reads over SMB 1 only.
* **RMF Ready's own questions**, where nmap is not installed: which addresses answer on a few
  dozen ports, the line an SSH server says of itself, the names and the Windows build a Windows host gives before a
  login is completed, the names on a TLS certificate, a web page's title, what port 902 greets with (an ESXi host),
  reverse DNS, and a ping where one can be sent.

One discovery asks at most 4,096 addresses; one runs at a time; it can be stopped, and what had answered is kept.
A network whose proxy answers ports 80 and 443 for every address is noticed (two addresses nobody has are asked
first), and those ports are then not taken as a sign that a host is there. The result is kept like an nmap file
that was brought in.

A scan of hosts in which some did not answer offers the discovery of their subnets from its result page: an
address handed out by DHCP changes, and the discovery shows where the machine answers now.

### How it is put together

Worked out once for a domain, and kept until any data changes.

**Who is believed.** Seven kinds of source speak of an enclave, in this order:

| | Source | Why it is believed in that place |
|---|---|---|
| 1 | the devices' own output | a switch knows which port a machine is on, and a router which subnets it routes; nobody else does |
| 2 | what answered on the network (nmap, the discovery) | it is there now |
| 3 | a host scan | the machine's own adapters, gateway and MAC address |
| 4 | Trellix ePO | the address and MAC address its agent last reported |
| 5 | a vulnerability scan | the address, the names, and when it was last seen |
| 6 | a STIG checklist's asset block | paperwork: right when it was written |
| 7 | nothing on file | assumed from the kinds of device, and said to be |

What a person entered (a subnet, a link) is outside that order: it is kept as entered and never changed by a
reading, and where a device says otherwise the two are listed side by side.

**Who is who.** A source names a machine by its MAC address, its name or its address, and they are tried in that
order: a MAC address is the machine, a name nearly always is, an address is whoever holds it now. An address two
machines are on file with belongs to the one that was seen with it last, and of two sightings of one day to the one
the better source made; the other is listed under *What does not agree*.

**Who is there.** Every asset is dated by whatever saw it last. One that nothing has seen for **90 days** (an old
vulnerability scan result is often all there is of it) is *not seen*: it stays on file and what is open on it
still counts, but it stands as *not verified*, is in no count of what is protected, is left out of the checklist
items that ask something of every computer (and named beside them), and shapes nothing in the picture. Anything
that sees it again brings it back. An asset nothing ever dated is not known, which is not the same.

**What is on no list.** An address in a subnet on file that answered a discovery, that a router has in its ARP
table, or that a switch hears as a neighbour, and that is no asset of any ATO of the domain, is listed with what it
most likely is and why, the switch port it was learned on, and what it is behind where that is a switch nobody
listed either. Tick it to make an asset of it; something that should not be on the network is a finding, not an
asset.

**What it is.** A machine no scan logs in to still says a good deal: an ESXi host greets on port 902, a Windows
host gives its name and build, a switch's SSH server names its maker. Where a host tells nothing of the kind, its
**name** is asked: one with `esx` in its name is taken for a hypervisor (vulnerability scans do not log in to
ESXi hosts, and their name is often all that says what they are), and so on for `fw`, `sw`, `dc`, `nas`… A
hypervisor, a filer or a network device that a scan result shows without credentials is *scanned without a login,
as is expected*, not a host the scans miss.

**Where it hangs.**

* *The port a machine is on* is the port of a switch on which its MAC address was learned, not counting the ports
  that lead to another device (where a switch, router or firewall is heard as a neighbour, and the bundle such a
  port is in); of several, the one with the fewest addresses behind it. A machine on a pair of switches is on a
  port of each. Several addresses on one port with a hypervisor among them are its guests.
* *A subnet* is an interface of a device with an address and a prefix; its VLAN and its name come with it. Its
  gateway is the address a pair answers together (HSRP, VRRP), else the address the devices on it route through
  (their default routes), else by habit `.1` or `.254`. An interface a device is only managed over (`mgmt0`,
  `fxp0`, `Management1/1`, the management VRF) is on its subnet as a host is, and routes nothing: so is a switch
  whose own default route points into the subnet.
* *A link between devices* is a neighbour heard (CDP, LLDP), two devices with an interface on one point-to-point
  subnet, or a route whose next hop is on the link a neighbour is heard on.
* *The way out* is a default route to an address no asset has. Where the device's checklists name what is out there
  (`Uplink: SITE-WAN (external)`), that line and the route are one; else the next hop is drawn as what it is,
  named by what the device calls the interface.

Subnets on file that were read from checklists are put right from the devices (VLAN, gateway, the device that
routes them); a link out of the enclave and a link between two devices are not subnets and are not put on file.

### What it changes elsewhere

* **System health**: a *Not seen* filter and tag, *Not scanned*, and on each row when the machine itself was
  last read (a host scan of a computer, the own output of a device), one click from what was read.
* **A host scan** says of a host nothing answers for where the network saw it since, by its MAC address or name
  (*It was seen at 10.1.20.136 since (nmap, 23 Nov 2026)*). Nothing is asked of that address on a hint.
* **The checklist** ([READINESS.md](READINESS.md)): ISSM 8 (connections out of the boundary), 13 (the hardware
  list takes devices' models and serial numbers), 39 (the discovery scan and the subnets it covers), 53 (accounts
  on the devices), 54 and IT 9 (unused switch ports shut, port security or 802.1X on the rest), IT 7 (the services
  that answer, to hold against the PPSM), and the time and log items take the devices' own NTP and syslog settings.

### What it does not do

* It reads what a file says, and a file says what the device knew when it was made: a MAC address table holds
  what spoke in the last few minutes, an ARP table a few hours. A machine that was switched off is not in them.
* Routing protocols are not followed: static and default routes are read, OSPF and BGP neighbours are not, so a
  subnet's way out through a dynamic route is drawn only where a neighbour or a shared subnet shows the link.
* Firewall rules are not read. The picture shows what is connected, not what may talk to what.
* Where a proxy answers ports 80 and 443 for every address (it is noticed, and the discovery's log says so), those
  two ports say nothing of a host. The questions RMF Ready asks itself then leave them out for every host, a real
  web server's included; nmap's result lists them as nmap saw them.
* A discovery sees what the computer RMF Ready runs on can reach. From inside a container that is what the
  container's network can reach; a subnet behind a firewall that drops it answers nothing, which is said as
  "nothing answered", not as "nothing is there".

