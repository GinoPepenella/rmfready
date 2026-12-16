# RMF Ready in containers

```
                 ┌──────────── network "edge" ────────────┐
 browser ─HTTPS─▶│ nginx ──▶ app      the web application │──▶ Active Directory, ePO, Splunk, Tenable.sc,
   8443          │ (TLS)     worker   imports, scans      │    the hosts that are scanned
                 └─────────────┬──────────┬───────────────┘
                               └──▶ db ◀──┘   PostgreSQL 16, network "data" (no way out)
```

| Container | Image (Red Hat UBI 9) | What it is |
|---|---|---|
| `rmfready-nginx` | `rmfready-nginx` | nginx 1.30: the only thing that listens outside; TLS 1.2 and 1.3, a rate limit on sign-in |
| `rmfready-app` | `rmfready-app` | the web application; brings the database up to its release at every start |
| `rmfready-worker` | the same image | imports, watched folders, host scans and everything on a schedule |
| `rmfready-db` | `rmfready-db` | PostgreSQL 16 |

The images hold only what their programs need: no package manager, no setuid program and few command-line tools.
None runs as root; each drops every capability. The data is in three volumes: `rmfready_pgdata` (the database),
`rmfready_appdata` (uploads, the undo history) and `rmfready_tls` (the certificate).

## Setting it up

**On a server that runs it already:**

```
./deploy.sh bundle    writes dist/rmfready-<version>-offline.tar (and its .sha256)
```

The archive holds the images, `deploy.sh`, `docker-compose.yml`, a compose tool and the manuals; no setting, secret or data
of the machine it was made on. It needs no network.

**On the server, which needs no network:**

```
unzip rmfready-<version>.zip && cd rmfready          (or tar -xf, for an archive made with ./deploy.sh bundle)
./deploy.sh           loads the images, writes .env, prints the address and the first account
docker compose up -d
```

The server needs podman or Docker of its own (`dnf install podman podman-docker`, from the system's installation media
or local repository). A compose tool is in the archive: `deploy.sh` installs it only where `docker compose` does not
work already. Run both as root, or both as the same ordinary account: root and an account each have their own containers.

| `deploy.sh` option | |
|---|---|
| `--hostname NAME` | the name or address people type; asked for the first time, this machine's name by default |
| `--port 8443` | the HTTPS port (below 1024 needs root) |
| `--ad-domain DOMAIN` | sign in with Active Directory; `none`: local accounts only |
| `--cert FILE --key FILE` | your own certificate (PEM, with its chain) instead of the self-signed one |

It can be run again at any time, and changes only what it is told to. Everything it wrote is in `.env`, one commented
line for each setting.

## Every day

```
docker compose up -d                turn it on
docker compose down                 turn it off; the data stays
docker compose ps                   what is running
docker compose logs app             what a container says
docker compose down && docker compose up -d        after a change to .env
```

It comes back by itself when the server restarts, unless it was turned off. **`docker compose down -v` deletes the
data**: leave out the `-v`.

## Signing in: Active Directory first, then local accounts

A name and password are checked against Active Directory first, then against RMF Ready's own accounts. While Active
Directory cannot be reached, local accounts still sign in.

On a server joined with `realm join`, `deploy.sh` takes the domain from there and looks up its domain controllers. On
any other: `./deploy.sh --ad-domain corp.example.mil`. The containers do not use the server's SSSD or PAM: the application
asks a domain controller itself, over LDAPS, with the name and password of the person who signs in. So there is no
service account and no keytab to look after.

**Roles come from AD groups**, read at every sign-in; nested groups count. Make these groups, or name your own in `.env`:

| In `.env` | Group | Role | May |
|---|---|---|---|
| `RMF_AD_ADMIN_GROUPS` | `rmf-admin` | Administrator | everything: users, settings, connections, the audit log |
| `RMF_AD_ISSM_GROUPS` | `rmf-issm` | ISSM | work every boundary, answer the inspection checklist and **sign it off** |
| `RMF_AD_ISSO_GROUPS` | `rmf-isso` | Analyst (ISSO) | import evidence, work a boundary, answer the checklist, launch scans |
| `RMF_AD_VALIDATOR_GROUPS` | `rmf-validator` | Validator | read everything; launch health scans, answer the health checks and sign system health off |
| `RMF_AD_SCA_GROUPS` | `rmf-sca` | SCA | read everything; record concur / do not concur and sign the assessment off |
| `RMF_AD_VIEWER_GROUPS` | `rmf-viewer` | Viewer | read every page and export |

Somebody in several groups gets the furthest-reaching role. Somebody in none is refused, or is a viewer with
`RMF_AD_DEFAULT_ROLE='viewer'`. Several groups for one role are parted by `;`.

**Switching it off and on:** `RMF_AD_ENABLED='false'` in `.env` leaves local accounts only, `'true'` brings it back.

**Trying it**, step by step with what is wrong in words (also under *Administration → General*):

```
docker exec -it rmfready-app rmfready-entrypoint manage ldap_test jdoe --ask-password
```

* *Certificate verify failed*: the domain controller's certificate comes from an authority this server does not trust.
  Put the authority's certificate (PEM) into `certs/`, run `./deploy.sh` again, then `docker compose down && docker compose up -d`.
* *No directory server could be reached*: the domain controllers are named in `RMF_AD_SERVERS`; each has to answer on
  port 636 (LDAPS). Where only 389 is open, name them as `ldap://…` and set `RMF_AD_START_TLS='true'`.
* Where people may not read the directory with their own account, set `RMF_AD_BIND_USER` and `RMF_AD_BIND_PASSWORD` to a
  read-only service account.

**Local accounts** are made under *Administration → Users*. The first one, `admin`, is made by the first start. Keep one:
it is the way in when Active Directory is down. A name that is a local account is only ever checked as a local account,
so that nobody in the domain can take it over: to let a person of that name sign in with Active Directory, rename or
delete the local one.

## Importing from a folder, and authorities of other servers

Files put into `import/` beside `docker-compose.yml` can be imported: *Import → From a folder*, `/import`. Certificate
authorities (PEM) of ePO, Splunk or Tenable.sc go into `certs/` and are named on the connection as
`/etc/rmfready/ca/<file>`. The files have to be readable by everybody (`chmod a+r`).

## Backups

```
docker exec rmfready-db rmfready-db backup > rmfready.pgdump
cp .env rmfready.env.backup
```

Keep the two together, and keep them safe: without `RMF_SECRETS_KEY` from `.env` the stored credentials (scan accounts,
ePO, Splunk, Tenable.sc) have to be entered again. To put a backup back:

```
docker compose down
docker compose up -d db
docker exec -i rmfready-db pg_restore --clean --if-exists -d rmfready < rmfready.pgdump
docker compose up -d
```

## Updating

Run `./deploy.sh bundle` in the newer release, carry the archive over, take a backup, then unpack it over the folder:

```
docker compose down
tar -xf rmfready-<newer>-offline.tar -C ..          the folder is called rmfready, as it was before
./deploy.sh && docker compose up -d
```

`.env`, the data and the accounts stay.

## When something is wrong

| | |
|---|---|
| *no container with name or ID "rmfready_db_1"* | A `docker-compose.yml` from before this change: `podman-compose` could not read one of its lines and never made the database container. Use the current file. |
| *run ./deploy.sh first* | there is no `.env` in this folder |
| *localhost/rmfready-…: image not known* | The images are not on this machine (an `image prune -a` or `system prune -a` takes them while it is turned off): `./deploy.sh` loads them again. |
| *some dependencies of container … are not started* | `docker compose restart` with `podman-compose` stops the containers in no order. Use `docker compose down && docker compose up -d`. |
| *port is already allocated*, *address already in use* | Another program has the port. The older installation as a system service wants the same one: `sudo systemctl disable --now rmfready-web rmfready-worker`, or `./deploy.sh --port 9443`. |
| the page opens on the server (`curl -k https://localhost:8443/healthz`) but not from another computer | Something between the two drops the port, most often the firewall of the cloud provider or the network: allow TCP 8443 there. |
| a container does not become *healthy* | `docker compose logs app` (or `db`, `nginx`, `worker`) |
| is everything in order inside? | `docker exec rmfready-app rmfready-entrypoint manage verify_install` |

## What to know before production

* **A self-signed certificate is a placeholder.** Install the one your authority issued:
  `./deploy.sh --cert server.crt --key server.key`, then `docker compose down && docker compose up -d`.
* **Published ports and the firewall.** podman (as root) and Docker open a published port in the firewall themselves.
  To listen on one address only, set `RMF_BIND_ADDRESS` in `.env`.
* **FIPS mode.** The application, nginx and PostgreSQL use the image's OpenSSL, which follows a FIPS-mode host.
* **The database is not reached over TLS** inside the `data` network, which has no way out and carries nothing else.
* **Rootless podman cannot publish ports below 1024**; use 8443, or put a port forward in front.
* **Discovery and scans go out from the application's container**, over the `edge` network: what they can reach is
  what that network can reach. The image carries nmap, which runs as the unprivileged account with every capability
  dropped: TCP connect scans and service detection, no raw packets, so no SYN scan, no operating-system detection
  and no traceroute. That is enough to find what answers and what it most likely is. To have the rest, run nmap
  yourself from wherever it may be run as root and bring its XML in (*Network evidence*); giving the container
  `NET_RAW` and setting `RMFREADY_NMAP_PRIVILEGED=1` also works, and is a decision about the container's hardening
  that this deployment does not take for you.
* **`.env` is the key to everything.** Mode 0600, in the backup, never in a repository (`.gitignore` leaves it out).
* **What reaches out, once it runs:** nothing by itself. The application connects only to what an administrator names.
