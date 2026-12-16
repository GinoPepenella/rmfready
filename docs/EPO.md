# Trellix ePO

RMF Ready reads Trellix ePolicy Orchestrator, keeps what it says of every system, and ties each system to the asset
it is. ePO is only ever read. Pages: **ISSO → Evidence → Trellix ePO** (the systems), **Administration → Connections →
Trellix ePO** (administrators).

## What it is for

A host scan says whether an agent is *installed*. Only ePO says whether it is *reaching ePO*. Together:

| On a system's row | From |
|---|---|
| **ePO agent**: communicating (last contact within the limit, 30 days unless changed), gone quiet, in ePO and not managed, installed and unknown to ePO, not in ePO at all | ePO first, the host scan second |
| **Data at rest**: LUKS / BitLocker as the host said; where it was not scanned, what ePO's encryption product reports. A disagreement between the two is shown. | host scan first, ePO second |
| **Signatures**: the age of the Endpoint Security content (AMCore / DAT) | whichever reading is newer |
| **Security software**: the Trellix products on it and their versions, held against the CCB's | host scan and ePO |

These feed System health, System verification, the asset's own page, the topology, and the checklist items about
endpoint protection: ISSM 25 (product versions against the CCB), 26 (signatures within 30 days), 27 (all hosts
reporting to and managed by ePO), 24 (the tool is in use), and IT 4 and 11.

Two more lists are findings in themselves: **systems ePO manages that are an asset of no ATO**, and **assets ePO has
never heard of**.

## Connecting

*Administration → Connections → Trellix ePO*.

| Kind | Address | Account | What is asked |
|---|---|---|---|
| **ePO on-premises** | the console's address, `https://epo.example.mil:8443` | an ePO user with a read-only permission set over the System Tree and the queries; HTTP Basic over TLS | the Web API ("remote commands"): `epo.getVersion`, `core.listTables`, `core.executeQuery` |
| **Trellix ePO SaaS** | `https://api.manage.trellix.com` | a client ID and secret (client credentials) and the API key; a token from `https://iam.cloud.trellix.com/iam/v1.1/token` | `GET /epo/v2/devices`, a page at a time |

ePO installs with a certificate of its own authority: export it (Server Settings > Server Certificate) and name the
file on the connection (in the container deployment: put it into `certs/`, and name it `/etc/rmfready/ca/<file>`), or
have the certificate replaced by one your organisation's authority issued. Switching the check off is for a lab.

What is read on-premises, and from which of ePO's tables:

| Table | Columns | Gives |
|---|---|---|
| `EPOLeafNode` (with `EPOComputerProperties`, `EPOBranchNode`) | `NodeName`, `AgentGUID`, `AgentVersion`, `LastUpdate`, `ManagedState`, `Tags`; `DomainName`, `IPHostName`, `IPAddress`, `NetAddress`, `OSType`, `OSVersion`; `NodeTextPath2` | every system, its agent, when it last communicated, where it sits in the System Tree |
| `EPOProductPropertyProducts` | `ProductCode`, `ProductVersion`, `Hotfix` | the Trellix products on each system |
| `AM_CustomProps` | `ManifestVersion`, `AMCoreContentDate`, `V2DATVersion`, `V2DATDate`, `V2EngineVersion` | the Endpoint Security content and its date |
| `EPE_SystemProperties`, `MNE_SystemProperties` | state / compliance | what Drive Encryption or Management of Native Encryption reports of the drive |

Which tables a server offers depends on its version and on the extensions checked in to it, so `core.listTables` is
asked first: a table that is not there is not asked for, a query the account may not run is noted, and the reading
goes on. The connection's page lists what could not be read.

## Where ePO is the host firewall

On most hosts the firewall is the operating system's own (Windows Firewall; `firewalld`, `nftables` or `ufw` on
Linux), and a host scan reads whether it is on. A program that runs **Trellix Endpoint Security Firewall** has Windows
Firewall switched off on purpose, so a scan there reads "Off" of the wrong product. The program's ISSO says which
product it is: **ISSO → Evidence → Trellix ePO → Host firewall of *the program***, one of two:

| Choice | Where a host's firewall is read |
|---|---|
| **The operating system's own firewall** (the default) | the host scan, as before |
| **Trellix Endpoint Security Firewall, managed by ePO** | ePO: see below |

With ePO chosen, a host's firewall reads:

| ePO says of the host | Reads |
|---|---|
| lists the firewall module, and the agent reports within the limit (30 days unless changed) | **Trellix ENS Firewall *version* (ePO)**, good |
| lists no firewall module, or holds no system for the host | what the host scan read of the operating system's firewall: on is good, off is not. The answer says that both were looked at |
| lists the module, and the agent has gone quiet or is not managed | the operating system's firewall where it is on; else **Not verified** |

* The choice says **where to look**. It never says what the answer is: there is no tick for one host and no text that
  turns a reading good. It moves no figure of the posture score (the firewall reading is not part of it).
* The ISSO, the ISSM and an administrator set it; an SCA, a validator and a viewer see it. Each change is in the
  audit log (`epo.host_firewall`, with what it was and what it became) and in the history, where it can be undone.
* **What is read is that the module is installed** (ePO's product list, `EPOProductPropertyProducts`), not whether it
  is enabled or what its policy lets through. The page and each answer say so.
* It is followed wherever a host's firewall is shown: the table of machines under *Systems → Hardware* and its CSV,
  the page of one scan and of one asset, the facts under a control (SC-7), Defense in Depth for one host ("Read from
  ePO"), System health and a New System Certification requirement that asks for the host firewall. A host no scan has read
  is still answered where ePO lists the module on it.
* A machine the program above lists too (a domain's servers in an enclave's package) is read where ePO ties it: to
  the asset of the program above. The enclave's choice decides which product is looked at; ePO's record of the
  machine is the same one.
* ePO SaaS lists no products for a device, so under it every host is read from its operating system's firewall.
* The view **No firewall module** of the systems table lists the systems ePO holds that have none.

## How a system is tied to an asset

By its short host name, as every importer keys an asset; else by its full name; else by its MAC address; and by its
address alone only where the asset is itself known by nothing but that address. Two assets with the same name in two
ATOs are told apart by address or full name, and where nothing tells them apart the system is tied to neither. One
machine that several ATOs list (a domain's servers are in every enclave's package) belongs to the asset of the ATO
that sits above the others, and the enclaves see its record through that one.

## Limits

* The SaaS client follows Trellix's published API; it has not been verified against a live tenant. The device list there carries no product versions or content dates.
* The column names of the encryption products' tables differ between versions; the two most common are read and
  anything else reads as "not reported".
* A reading replaces what was known and marks systems ePO no longer lists as gone; history is not kept.
