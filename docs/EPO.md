# Trellix ePO

RMF Ready reads Trellix ePolicy Orchestrator and ties each system ePO holds to the system on file that it is. ePO is
only ever read. Pages: *Administration → Connections → Trellix ePO* (administrators), and *Systems → Trellix ePO*,
listed once a server is connected.

## What it is for

A host scan says whether an agent is *installed*; only ePO says whether it is *reaching ePO*. From the two together:

* **ePO agent**: communicating (last contact within 30 days, changeable on the connection), gone quiet, not managed,
  or not in ePO at all. ePO first, the host scan second.
* **Data at rest**: what the host scan read (LUKS, BitLocker), else what ePO's encryption product reports; a
  disagreement is shown.
* **Signatures**: the age of the Endpoint Security content (AMCore / DAT), from the newer reading; over 30 days is out
  of date.
* **Security software**: the Trellix products and versions, held against *Systems → Approved versions*.

These feed *Systems → Health*, each system's page, the network map, and the inspection checklist items on endpoint
protection (ISSM 24 to 27, IT 4 and 11). The page also lists **systems ePO manages that belong to no program** and
**systems on file ePO has never heard of**, filters its table (*Not communicating*, *Unmanaged*, *Old content*,
*Unencrypted*, *No firewall module*), and downloads it as CSV.

## Connecting

Several servers can be connected.

| Kind | Address | Account | What is asked |
|---|---|---|---|
| **ePO on-premises** | the console, `https://epo.example.mil:8443` | an ePO user with a read-only permission set over the System Tree and the queries (HTTP Basic over TLS) | the Web API: `epo.getVersion`, `core.listTables`, `core.executeQuery` |
| **Trellix ePO SaaS** | `https://api.manage.trellix.com` | a client ID and secret (scopes `epo.device.r epo.tags.r`) and the API key; token from `https://iam.cloud.trellix.com/iam/v1.1/token` | `GET /epo/v2/devices`, 200 at a time |

On-premises, `core.listTables` is asked first, and only these of ePO's tables are queried where present:
`EPOLeafNode`, `EPOComputerProperties`, `EPOBranchNode` (the systems, their agent, last contact, System Tree place),
`EPOProductPropertyProducts` (the Trellix products and versions), `AM_CustomProps` (the content version and date),
`EPE_SystemProperties` / `MNE_SystemProperties` (what the encryption product reports). A query the account may not run
is noted on the connection's page and the reading goes on.

The password or client secret and the API key are stored encrypted and never shown again. Connection changes, checks
and every reading are in the audit log.

**Certificates.** The server's certificate is checked against the authority file named on the connection: put the PEM
file in the `certs/` folder beside `docker-compose.yml` and name it `/etc/rmfready/ca/<file>`. Left empty, the public
authorities the app image carries (Alpine's CA bundle) are used:

* **On-premises**: ePO installs with its own authority. Export it (*Server Settings → Server Certificate*), or have the
  certificate replaced by one your organization's authority issued.
* **SaaS**: its certificates come from public authorities, so no file is needed, unless a proxy in between presents
  certificates of its own: then name that proxy's authority.

Turning the check off is for a lab. An on-premises `http://` address is accepted only with a warning.

**When it is read**: on *Sync now* (*Systems → Trellix ePO*, analysts and above), and every *n* hours if set on the
connection (by the worker). A reading replaces what was known of each system and marks those ePO no longer lists as
gone.

## The host firewall

Where **Trellix Endpoint Security Firewall** is the host firewall, Windows Firewall is off on purpose, and a host
scan reads "Off" of the wrong product. So each program says which product it uses, in the **Host firewall** box of
*Systems → Trellix ePO* (with that program chosen in the top bar):

* **The operating system's own firewall** (the default): read by the host scan.
* **Trellix Endpoint Security Firewall, managed by ePO**: *in place* where ePO lists the firewall module on the host
  and its agent reports within the limit; where ePO lists no module (or holds no system for the host), the operating
  system's firewall as the scan read it; where the module is listed but the agent is quiet or unmanaged, the operating
  system's firewall if on, else **Not verified**.

The choice says **where to look**, never what the answer is: there is no per-host tick and no text that turns a
reading good. What is read is that the module is **installed** (ePO's product list), not whether it is enabled or what
its policy allows; the pages say so. ePO SaaS gives no product list, so under it every host is read from its operating
system. Analysts (ISSO), ISSMs and administrators set it; each change is in the audit log (`epo.host_firewall`, old and
new value) and can be undone on *Administration → Changes*. It is followed wherever a host's firewall is shown
(*Systems → Protection*, *Hardware*, *Health*, a system's page, the inspection checklist, a New System Certification
line).

## How an ePO system is tied to a system on file

By its short host name (where two programs hold the name, the one whose address or full name agrees); else by its full
name; else by its MAC address; and by address alone only where the system on file is known by nothing but that
address. Where nothing tells two apart, it is tied to neither. A machine several programs list (a domain's servers in
every enclave's package) is tied to the system of the program above the others.

## Limits

* The SaaS client follows Trellix's published API and has not been verified against a live tenant. Its device list
  carries no product versions or content dates.
* The encryption products' column names differ between versions; the two most common are read, anything else reads as
  "not reported".
