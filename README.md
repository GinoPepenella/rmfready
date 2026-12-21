# RMF Ready 5.9.0

RMF Ready is a web application for the people who keep a system's authorization (the ISSO, the ISSM, the validator
and the SCA). It reads the evidence a program already has (STIG checklists and SCAP results, Nessus / ACAS scans and
Tenable.sc, the eMASS POA&M, software baselines, network device output, Splunk / Qmulos, Trellix ePO, Active Directory)
and what read-only scans of the hosts say of themselves, works out what that means against NIST SP 800-53 through
DISA's CCIs, scores each program by one fixed method, answers what the data can of the inspection readiness checklist,
and shows what is left to fix. It runs as four containers on one Linux server and needs no internet access.

5.9.0 keeps 5.8.1's pages and abilities, simplified, on the official Alpine images of Python, PostgreSQL and nginx.
What was removed and why: [docs/DECISIONS.md](docs/DECISIONS.md).

## What is in the package

`rmfready-5.9.0.zip` (with `rmfready-5.9.0.zip.sha256`) unpacks to a folder `rmfready/`:

| | |
|---|---|
| `deploy.sh` | sets it up, starts, stops, upgrades; the only command an administrator needs |
| `docker-compose.yml` | the four containers, their networks and volumes; needs no editing |
| `images.tar.gz` | the three images: `rmfready-app`, `rmfready-db`, `rmfready-nginx` |
| `app/`, `build/`, `requirements.txt`, `.dockerignore` | the source the images are built from (`./deploy.sh build`) |
| `docs/` | the documents below |
| `security/` | the software bill of materials: `sbom.cdx.json` (CycloneDX) and `packages.csv`, every package of the three images with its version, licence and source |
| `NOTICE`, `VERSION`, `README.md` | |

## Install

The server needs podman (or Docker) and a compose command (`podman-compose`, or the Docker Compose plugin). Nothing
is downloaded.

```
sha256sum -c rmfready-5.9.0.zip.sha256
unzip rmfready-5.9.0.zip && cd rmfready
sudo ./deploy.sh                       # or: sudo ./deploy.sh --hostname rmf.example.mil --ad-domain example.mil
```

`deploy.sh` loads the images, writes `.env` (every setting and the generated secrets), starts the containers and
prints the address and the first account. `sudo ./deploy.sh status` and `sudo ./deploy.sh stop` do what they say.

* **Without a network**: the zip is all the server needs. A new zip is made on a machine that has the images with
  `sudo ./deploy.sh bundle`.
* **Upgrade from 5.8.1**: take a backup, unpack 5.9.0 in a folder of its own, copy the old `.env` (and `certs/`,
  `import/`) into it, `sudo ./deploy.sh`. It takes the installation over in place: data, settings and certificate stay.
* **Where RMF Ready 6.0 runs**: `sudo ./deploy.sh` replaces 6.0's containers. 6.0's data stays in its own volumes and
  is not carried over.

Step by step, with backups, rollback and troubleshooting: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## First sign-in

Open `https://<host>:8443/`. The certificate is self-signed until you install your own (`--cert` / `--key`). Sign in
as `admin` with the password `deploy.sh` printed (also `RMF_ADMIN_PASSWORD` in `.env`); it has to be changed at once.
On a server joined to a domain, people sign in with their Active Directory account and their AD groups give their role
(`rmf-admin`, `rmf-issm`, `rmf-isso`, `rmf-validator`, `rmf-sca`, `rmf-viewer`); local accounts are made under
*Administration → Users*.

**The menu** is the same for everybody: *Program* (Overview, Inspection checklist, New systems), *Inventory* (Systems,
Network, Users), *Compliance* (STIGs, Vulnerabilities, Controls, POA&M and risk, Monitoring), *Data* (Scans, Evidence,
Reports) and *All programs*. An entry's pages are tabs along the top of the page. Trellix ePO and Tenable.sc are
listed once their connection exists, Monitoring once a Splunk connection or an imported export does. *Administration*, from the profile menu, has its own list. A page
shows each person the actions their role allows.

## Documents

| | |
|---|---|
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | install, settings, certificates, Active Directory, commands, backup, upgrade, rollback, ports, troubleshooting |
| [docs/DESIGN.md](docs/DESIGN.md) | the containers, networks, volumes and application parts; secrets; the security posture |
| [docs/DECISIONS.md](docs/DECISIONS.md) | what 5.9 removed or simplified, and why |
| [docs/SCORING.md](docs/SCORING.md) | control status, the score and its grading scale: the fixed method |
| [docs/READINESS.md](docs/READINESS.md) | the inspection readiness checklist and System verification |
| [docs/NEW-SYSTEMS.md](docs/NEW-SYSTEMS.md) | New System Certification |
| [docs/COLLECT.md](docs/COLLECT.md) | host scans: what is read from Windows and Linux, credentials, lockout protection, repositories |
| [docs/VALIDATION.md](docs/VALIDATION.md) | system health, network evidence, discovery and the network map |
| [docs/PORTS.md](docs/PORTS.md) | open ports and the PPSM |
| [docs/USERS.md](docs/USERS.md) | users, groups and Group Policy from Active Directory and the hosts |
| [docs/CONTAINERS.md](docs/CONTAINERS.md) | containers on the scanned hosts (names only) |
| [docs/DELTAS.md](docs/DELTAS.md) | a team's own hardware and software lists held against the scans |
| [docs/MONITORING.md](docs/MONITORING.md) | Splunk and Qmulos |
| [docs/TENABLE.md](docs/TENABLE.md) | Tenable.sc |
| [docs/EPO.md](docs/EPO.md) | Trellix ePO |
| [docs/SEARCH.md](docs/SEARCH.md) | Advanced search across every program |

## Notice

RMF Ready is an internal tool and carries no licence: add a LICENSE file that matches your organisation's policy.
Third-party software and the bundled reference data keep their own terms: see [NOTICE](NOTICE).
