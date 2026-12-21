# Decisions

What 5.9 removed or simplified, and why. Everything else of 5.8.1 is kept: STIGs, vulnerabilities, controls, the
POA&M and risk acceptance, the inspection checklist, New System Certification, host scans, Active Directory, Splunk
and Qmulos, Tenable.sc, Trellix ePO, Foreman, network evidence, the map, ports and the PPSM, users, reports, search
and the scoring method.

## Removed in 5.9

| Removed | Why | What is left |
|---|---|---|
| Container image scanning (Trivy and Grype reports, image findings, image layers read from the hosts) | It needed a vulnerability scanner and its database in the image, and a scan that copied files of image layers off the hosts: much to review and keep patched for one page. | The host scan lists the **names** of the containers on a Linux host, and Nessus's marks that an engine is installed ([CONTAINERS.md](CONTAINERS.md)). |
| Running nmap | No program is started from the product to probe a network. | Discovery and the port scan use RMF Ready's own TCP connections. nmap XML or greppable files made elsewhere are still **read** as network evidence. |
| The ISSM / SCA copy pages, their separate menus and the module switch | Two copies of the same pages, with their own navigation, doubled what had to be learned and reviewed. | One menu for every role; a page shows each person the actions their role allows. Old `/review/...` addresses redirect. The SCA's assessment is on each control's page; what needs attention is on *All programs*. |
| The first-sign-in tour | Script and state for something the plainer menu no longer needs. | — |
| Single sign-on (Keycloak / OIDC) | A second sign-in path, and an identity provider to run and review. Active Directory and local accounts remain. | Accounts that signed in that way become local accounts without a usable password: an administrator sets one (*Administration → Users*). |
| In-app backups and the backup settings | They copied the built-in SQLite database of the desktop and native installations. The containers keep their data in PostgreSQL, which is backed up from outside. | A database dump with `rmfready-db backup`, a copy of the appdata volume and `.env` ([OPERATIONS.md](OPERATIONS.md#backup-and-restore)). |
| The History and Settings passwords and their locks | A second password in front of pages a role already guards; it added prompts, lockouts and state, not protection. | Roles decide: undo is *Undo upload* on an import's page and *Administration → Changes* (ISSO and above); settings are the administrator's. |
| The demo mode and the stand-in servers | Not product code. | The stand-in servers are test fixtures (`app/tests/fakes/`), not in the package. |
| The native (non-container) install and `rmfreadyctl` | Two ways to install meant two to document, test and review. | Containers only, set up by `deploy.sh`. |
| The bundled docker-compose binary | A third-party binary in the package to keep patched. | The host's own compose command: podman-compose or the Docker Compose plugin. |

## Choices

**The official images, with Alpine's updates applied, rather than a base image of our own.** The images start
`FROM` the Docker official images of Python, PostgreSQL and nginx on Alpine Linux, which are maintained and rebuilt
upstream. Each build runs `apk upgrade` first, so an image has every fix Alpine had published on the day it
was built, and then removes the package manager. A rebuild (`./deploy.sh build`) is how fixes are taken in; it uses
no cached layer.

**The images are not flattened.** Each keeps its layers, so its first layers and its base name label are exactly the
official image's: a reviewer or a scanner can tell what came from upstream and what this release added.

**gosu, su-exec and PostgreSQL's LLVM JIT library are removed from the database image.** The image never starts as
root, so it never changes user and has no use for gosu or su-exec. JIT is switched off (`jit=off`), so the LLVM
library and the module that loads it are not needed and are removed. The build fails if any LLVM library is left.

**Pure-Python wheels only, pinned by hash.** Nothing is compiled when the app image is built; psycopg uses its
pure-Python implementation over Alpine's `libpq`. `build/app/sitecustomize.py` tells psycopg where `libpq` is, because
the image has no `ldconfig` cache or compiler for Python to find it with.

**Undo is kept.** Putting an import back exactly as it was is what makes it safe to load evidence; it costs no extra
component, only disk in the appdata volume (limits under *Administration → Settings → Storage*).

**A 5.x installation is taken over in place, with new owners for two volumes.** The containers, volumes and `.env` keep
their names, so `deploy.sh` replaces 5.8.1's containers and keeps its data, settings and certificate. The official
images run PostgreSQL as uid 70 and nginx as uid 101 (5.8.1 used 26 and 1001), so `deploy.sh` changes the owner of the
`rmfready_pgdata` and `rmfready_tls` volumes once, and changes nothing else in them. Going back to 5.8.1 needs the
owners changed back by hand ([OPERATIONS.md](OPERATIONS.md#rollback-to-581)). The database moves from a glibc system
(UBI) to musl (Alpine) unchanged: both releases create it with the locale `C.UTF-8`, which sorts by code point under
either library, so its text indexes stay valid.

**RMF Ready 6.0 is replaced, not converted.** Where 6.0 runs, its containers are removed and 5.9 starts in their place.
6.0's data (volumes `rmfready_database` and `rmfready_files`) is left where it is and is not carried over.
