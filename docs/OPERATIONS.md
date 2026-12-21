# Operations

Installing, configuring, running, backing up and upgrading RMF Ready 5.9. How the parts fit: [DESIGN.md](DESIGN.md).

Commands are run as root (`sudo`) in the folder that holds `deploy.sh`. They are written for podman; with Docker,
write `docker` where they say `podman`.

- [Install](#install) · [Settings (.env)](#settings-env) · [Certificates](#certificates) · [Signing in and Active Directory](#signing-in-and-active-directory)
- [Start, stop, status, logs](#start-stop-status-logs) · [Management commands](#management-commands) · [Administration](#administration)
- [Backup and restore](#backup-and-restore) · [Upgrade](#upgrade) · [Rollback to 5.8.1](#rollback-to-581) · [Ports](#ports) · [Troubleshooting](#troubleshooting)

## Install

**The server needs:** Linux with podman (or Docker), a compose command (`podman-compose`, or the Docker Compose
plugin), `curl` and `unzip`; `openssl` for `--cert`, `zip` for `bundle`, and `realm` / `adcli` / `dig` where present to find the Active
Directory domain. `deploy.sh` installs no package on the server and needs no network: the images are in the package.

```
sha256sum -c rmfready-5.9.0.zip.sha256
unzip rmfready-5.9.0.zip && cd rmfready
sudo ./deploy.sh
```

`deploy.sh` loads the images (`images.tar.gz`), writes `.env` with generated secrets, starts the four containers,
waits until the application answers (the first start loads the control catalogs and DISA's STIG library: a few
minutes), and prints the address and the first account. Asked for the name people will type in the browser, it
offers this machine's name.

| Option | |
|---|---|
| `--hostname NAME` | the name or address people type (also the name on the self-signed certificate) |
| `--port 8443` | the HTTPS port (below 1024 needs root) |
| `--ad-domain DOMAIN` | sign in with Active Directory first, then local accounts; found by itself on a machine joined with `realm join` |
| `--ad-domain none` | local accounts only |
| `--cert FILE --key FILE` | serve this certificate (PEM) instead of the self-signed one |

`deploy.sh` can be run again at any time; it keeps the data, the settings and the certificate, and changes only what
it is told to. Other actions: `build` (build the three images from the source in this folder; needs internet access),
`bundle` (write `rmfready-<version>.zip` and its `.sha256` for a machine without a network), `status`, `stop`,
`manage`.

With podman, `deploy.sh` enables `podman-restart.service` so that RMF Ready comes back after the server restarts;
Docker does that by itself.

## Settings (.env)

Every setting is a line of `.env` beside `docker-compose.yml` (mode 0600). After a change: `sudo ./deploy.sh`.
Keys marked *optional* are not written by `deploy.sh`; add the line to use one.

| Key | Default | |
|---|---|---|
| `RMF_HOSTNAME` | asked at the first run | the name or address people type |
| `RMF_HTTPS_PORT` | `8443` | the HTTPS port |
| `RMF_HTTP_PORT` | `8080` | a port that only redirects to HTTPS |
| `RMF_BIND_ADDRESS` | `0.0.0.0` | *optional*: the host address the two ports are published on |
| `RMF_TIME_ZONE` | `UTC` | |
| `RMF_ORG_NAME` | empty | shown beside the product name and on the sign-in page |
| `RMF_CLASSIFICATION` | empty | the marking at the top and bottom of every page, unless one is set under *Administration → Settings → General → Banners* |
| `RMF_MAX_UPLOAD_MB` | `2048` | *optional*: the largest upload |
| `RMF_LOG_LEVEL` | `INFO` | *optional* |
| `RMF_TLS_EXTRA_NAMES` | empty | *optional*: more names and addresses, comma separated, for the self-signed certificate when it is made |
| `RMF_ADMIN_USER`, `RMF_ADMIN_PASSWORD` | `admin`, generated | the first administrator, made only while there is no account at all; the password is changed at the first sign-in |
| `RMF_AD_ENABLED` | `false` | `true`: Active Directory is asked first at every sign-in |
| `RMF_AD_DOMAIN`, `RMF_AD_SERVERS`, `RMF_AD_BASE` | found by `deploy.sh` | the domain, its domain controllers (`ldaps://…`, space separated, tried in order), the search base |
| `RMF_AD_START_TLS` | `false` | *optional*: `true` for `ldap://` servers on port 389 with StartTLS |
| `RMF_AD_BIND_USER`, `RMF_AD_BIND_PASSWORD` | empty | *optional*: a read-only service account, only where people may not search the directory with their own account |
| `RMF_AD_ADMIN_GROUPS` … `RMF_AD_VIEWER_GROUPS` | `rmf-admin` … `rmf-viewer` | which AD groups give which role (below) |
| `RMF_AD_DEFAULT_ROLE` | empty | the role of somebody in none of the groups: `viewer`, `analyst`, or empty to refuse them |
| `RMF_SECRET_KEY`, `RMF_SECRETS_KEY`, `RMF_DB_PASSWORD`, `RMF_DB_SUPERUSER_PASSWORD` | generated | not for editing. `RMF_SECRETS_KEY` seals the stored credentials: changed or lost, they must all be entered again |
| `RMF_VERSION`, `RMF_PUBLIC_URL` | written by `deploy.sh` | not for editing |

Account policy, session lengths and the sign-in lockout are fixed in this release ([DESIGN.md](DESIGN.md#security-posture)).

## Certificates

**The certificate people see.** At its first start nginx makes a self-signed certificate for `RMF_HOSTNAME`,
`localhost` and `127.0.0.1` (RSA 3072, 825 days). Replace it with one your authority issued:

```
sudo ./deploy.sh --cert server.crt --key server.key      # PEM; the certificate file may carry the chain
sudo podman exec rmfready-nginx rmfready-web fingerprint # what is being served
```

`deploy.sh` checks that the key belongs to the certificate, copies both into the `rmfready_tls` volume and restarts.

### Certificate authorities of other servers

The application image trusts no certificate authority of its own. Put the authority's certificate (PEM, readable by
everybody: `chmod a+r`) into the `certs/` folder beside `docker-compose.yml`, then:

* **Active Directory**: run `sudo ./deploy.sh` again. It writes `certs/ad-ca.pem` from the authorities this server
  trusts and the certificates in every `certs/*.crt` and `certs/*.pem` (only certificates: a key is never copied); the
  domain controllers' certificates are checked against it.
* **ePO, Splunk, Tenable.sc, Foreman, package repositories**: name the file on the connection as
  `/etc/rmfready/ca/<file>`. With no file named, the certificate check fails, even for a server with a public
  certificate such as Trellix ePO SaaS: name the file of its root authority.

## Signing in and Active Directory

A name and password are checked against Active Directory first, then against RMF Ready's own accounts. While
Active Directory cannot be reached, local accounts still sign in. A name that is a local account is only ever checked
as a local account.

On a server joined with `realm join`, `deploy.sh` takes the domain from there and finds up to three domain controllers
(`adcli`, else the domain's DNS records). Elsewhere: `sudo ./deploy.sh --ad-domain example.mil`. The containers do not
use the server's SSSD: the application binds to a domain controller over LDAPS as the person signing in, so no service
account or keytab is needed.

**Roles come from AD groups**, read at every sign-in; nested groups count; a person in several gets the
furthest-reaching role. Several groups for one role are separated by `;`.

| In `.env` | Group | Role | May |
|---|---|---|---|
| `RMF_AD_ADMIN_GROUPS` | `rmf-admin` | Administrator | everything, including users, settings, connections and the audit log |
| `RMF_AD_ISSM_GROUPS` | `rmf-issm` | ISSM | what an ISSO may; also sign off the inspection checklist, assess controls, authorize new systems |
| `RMF_AD_ISSO_GROUPS` | `rmf-isso` | Analyst (ISSO) | create and edit programs, import evidence, run scans, keep the POA&M and risk acceptances, undo |
| `RMF_AD_VALIDATOR_GROUPS` | `rmf-validator` | Validator | read everything; launch health scans, answer the health items, sign system health off |
| `RMF_AD_SCA_GROUPS` | `rmf-sca` | SCA | read everything; record determinations and sign the assessment off |
| `RMF_AD_VIEWER_GROUPS` | `rmf-viewer` | Viewer | read every page and export |

What each role may do is also on *Administration → Roles*.

**Testing it:** *Administration → Settings → General → Directory sign-in → Test connection*, or
`sudo ./deploy.sh manage ldap_test jdoe`. It says, step by step, what is wrong:

* a certificate error: put the authority into `certs/` and run `sudo ./deploy.sh` again;
* *No directory server could be reached*: each server in `RMF_AD_SERVERS` must answer on 636 (or 389 with
  `RMF_AD_START_TLS='true'` and `ldap://` addresses);
* people may not search the directory with their own account: set `RMF_AD_BIND_USER` and `RMF_AD_BIND_PASSWORD`.

**Local accounts** are made under *Administration → Users*. Keep one administrator: it is the way in when Active
Directory is down. Local passwords: at least 15 characters with complexity. To make or reset one from the shell:

```
sudo ./deploy.sh manage ensure_admin --username NAME --password-env NONE           # new administrator, prints GENERATED_PASSWORD=…
sudo ./deploy.sh manage ensure_admin --username NAME --password-env NONE --reset   # new password; clears a lockout
```

## Start, stop, status, logs

```
sudo ./deploy.sh                  start, or apply a change to .env (new containers each time; the data stays)
sudo ./deploy.sh stop             stop (the data stays)
sudo ./deploy.sh status           the containers, and whether https://127.0.0.1:<port>/healthz answers
sudo podman logs -f rmfready-app  what the application says (also rmfready-worker, rmfready-nginx, rmfready-db)
```

`GET /healthz` answers `{"status": "ok"}` and nothing more, for monitoring. **Never remove the volumes**
(`podman volume rm`, `docker compose down -v`): they are the data.

## Management commands

`sudo ./deploy.sh manage <command> [arguments]` runs a command in the running application container. A file it reads
goes into `import/` first and is named as `/import/<file>`. `manage help` lists every command.

A command that stores a password reads it from a variable, never from an argument, so no process list or shell history
holds it. `manage` passes on `RMFREADY_SCAN_PASSWORD`, `RMFREADY_EPO_PASSWORD`, `RMFREADY_EPO_API_KEY` and
`RMFREADY_ADMIN_PASSWORD` when they are set:

```
read -rs RMFREADY_SCAN_PASSWORD && export RMFREADY_SCAN_PASSWORD
sudo --preserve-env=RMFREADY_SCAN_PASSWORD ./deploy.sh manage scan_credential --name "Linux scan" --username svc_scan --kind linux
unset RMFREADY_SCAN_PASSWORD
```

| Command | Does |
|---|---|
| `verify_install` | checks the installation from the inside (database, worker, reference data, checklist, parsers, discovery, host reading, stored credentials, ePO client); exit 1 when a check fails |
| `health [--json]` | version, database state, pending migrations, the worker's heartbeat age |
| `inventory [--compare 'LINE']` | how many records of each kind are on file, on one line; with `--compare`, exit 1 when any kind has fewer than that earlier line |
| `stig_library [/import/U_SRG-STIG_Library_<Month>_<Year>.zip]` | import DISA's quarterly library, one STIG's `.zip` or an `-xccdf.xml`; without a file, says which library is on record |
| `import_files /import/<folder> --system ACRONYM` | import files and folders as one upload, the same way as the Import page |
| `readiness_catalog [--check FILE \| --load FILE]` | the inspection checklist on file; read a workbook; load it in place of the one in use ([READINESS.md](READINESS.md)) |
| `retention [--apply]` | the retention policy and what it would remove; `--apply` removes it now |
| `snapshot` | today's posture snapshot of every program (the worker does this daily) |
| `capability_check [--sync] [--all]` | proves every capability mapping is exactly what its STIG, SRG or curated item says |
| `cci_check [--xml /import/U_CCI_List.zip]` | checks the CCI-to-control references against DISA's list |
| `epo_sync [NAME] [--check]` | reads the ePO servers now |
| `ldap_test [USER]`, `ensure_admin` | above |

## Administration

The application's own administration is under *Administration* (the profile menu): Users, Roles, Settings (General,
Storage, About), Connections, Checklists, Grading, Audit log, Changes.

* **Evidence in.** *Evidence → Import* takes files and folders, zipped or not; each file is recognised by its
  content. *From a folder* and *Watched folders* read only under `import/` (`/import` in the containers), read-only.
  Archives are opened up to three deep, up to 5,000 files and 8 GiB unpacked each.
* **The STIG library.** Each release carries DISA's library current when it was built. Each quarter, upload DISA's new
  `U_SRG-STIG_Library_<Month>_<Year>.zip` on *STIGs → Library*, or use `manage stig_library`. A newer release of a
  benchmark replaces the older one's rules and CCIs; nothing is removed, and no checklist changes.
* **Banners.** *Administration → Settings → General → Banners*: the consent text of the sign-in page (one button puts
  the standard DoD notice in place) and the classification marking; saved there, they take the place of `.env`'s.
* **Undo.** Every import and change can be put back exactly: *Undo upload* on an import's page, or
  *Administration → Changes* (ISSO and above). The newest 25 changes keep their saved state, within 4,096 MB; both are
  set under *Settings → Storage*. Undo covers data, not accounts or settings.
* **Storage and retention.** *Administration → Settings → Storage* shows where the disk goes and sets one keep-period
  per kind of record (audit log, upload records, undo history, posture snapshots, fixed findings, superseded scans,
  files of replaced checklists). 0 keeps everything, which is how each starts. The worker applies the policy daily;
  removals are final and audited. Open findings, current checklists, the POA&M and risk acceptances are never removed.
* **Audit log.** *Administration → Audit log*, and the `AUDIT {…}` lines of `podman logs rmfready-app` and
  `rmfready-worker`, for forwarding to a SIEM. How long the container logs are kept is the container engine's setting.
* **Reports and exports.** *Reports → Reports* (seven templates, printed or saved as PDF by the browser);
  *Reports → Downloads* (a package of CSV sheets with a manifest of SHA-256 sums, for the ISSO, the ISSM or the SCA);
  checklists back out as `.ckl` / `.cklb` from *STIGs → Checklists*.
* **New systems** (New System Certification): [NEW-SYSTEMS.md](NEW-SYSTEMS.md).

## Backup and restore

A backup is three things; keep them together, and keep them safe (`.env` and the database together give the stored
credentials away):

```
sudo podman exec rmfready-db rmfready-db backup > rmfready.pgdump          # the database (consistent while it runs)
sudo podman run --rm --network none -v rmfready_appdata:/var/lib/rmfready:ro --entrypoint tar \
     localhost/rmfready-app:5.9.0 -C /var/lib/rmfready -czf - . > rmfready-appdata.tgz
sudo cp -p .env rmfready.env                                                # the settings and keys
```

The appdata volume holds the evidence repository's original files and the undo history; copy it at a quiet time, or
with the application stopped (`sudo ./deploy.sh stop` after the database dump). Your own certificate is in the
`rmfready_tls` volume; keep its files with the backup or install them again with `--cert`.

**Restore** (on the same server, or a new one with the same release unpacked):

```
cp -p rmfready.env .env                       # the .env of the backup
sudo ./deploy.sh                              # starts (on a new server: with an empty database)
sudo podman stop rmfready-nginx rmfready-worker rmfready-app
sudo podman exec -i rmfready-db pg_restore --clean --if-exists -d rmfready < rmfready.pgdump
sudo podman run --rm -i --network none -v rmfready_appdata:/var/lib/rmfready --entrypoint tar \
     localhost/rmfready-app:5.9.0 -C /var/lib/rmfready -xzf - < rmfready-appdata.tgz
sudo ./deploy.sh
```

## Upgrade

**From 5.8.1 (or another 5.x).** `deploy.sh` takes the installation over in place: same container and volume names,
the same `.env`, the same certificate. It stops the old containers, changes the owner of two volumes (`rmfready_pgdata`
to uid 70, `rmfready_tls` to uid 101, nothing else in them), starts 5.9 and migrates the database.

```
# 1. With 5.8.1 still running: a backup, and a count to compare with
sudo podman exec rmfready-db rmfready-db backup > ~/rmfready-5.8.1.pgdump
sudo cp -p /path/to/5.8.1/rmfready/.env ~/rmfready-5.8.1.env
sudo podman exec rmfready-app rmfready-entrypoint manage inventory > ~/inventory-5.8.1.txt

# 2. The new release in a folder of its own, with the old settings and folders
sudo mkdir /opt/rmfready-5.9.0 && cd /opt/rmfready-5.9.0 && sudo unzip /path/to/rmfready-5.9.0.zip && cd rmfready
sudo cp -p /path/to/5.8.1/rmfready/.env .
sudo cp -rp /path/to/5.8.1/rmfready/certs /path/to/5.8.1/rmfready/import .      # where they are used
sudo ./deploy.sh

# 3. Nothing lost
sudo ./deploy.sh manage inventory --compare "$(cat ~/inventory-5.8.1.txt)"
```

Keep the 5.8.1 folder and the dump until 5.9 has been accepted: they are the way back. Single sign-on accounts of
5.8.1 become local accounts without a usable password (an administrator sets one); 5.8.1's container image reports
and in-app backup settings are not carried over ([DECISIONS.md](DECISIONS.md)).

**Where RMF Ready 6.0 runs.** `deploy.sh` removes 6.0's containers and starts 5.9 in their place. 6.0's data (the
volumes `rmfready_database` and `rmfready_files`) is left where it is and is **not** carried over: 5.9 starts with its
own volumes (the 5.x data, if they are still there, or empty ones).

**A newer 5.9 package.** The same as from 5.8.1: a folder of its own, the `.env` copied over, `sudo ./deploy.sh`.

## Rollback to 5.8.1

A manual step. 5.9 changed the database (migrations) and the owners of two volumes, so going back needs both put back:

```
sudo ./deploy.sh stop                                         # in the 5.9.0 folder
sudo podman run --rm --user 0 --network none -v rmfready_pgdata:/v --entrypoint chown \
     localhost/rmfready-db:5.9.0 -R 26:26 /v
sudo podman run --rm --user 0 --network none -v rmfready_tls:/v --entrypoint chown \
     localhost/rmfready-nginx:5.9.0 -R 1001:0 /v
```

Then, in the 5.8.1 folder, start only its database, put back the dump taken before the upgrade, and start the rest
(5.8.1's own commands; with podman, `podman compose` and `podman exec`):

```
docker compose up -d db
docker exec -i rmfready-db pg_restore --clean --if-exists -d rmfready < ~/rmfready-5.8.1.pgdump
docker compose up -d
```

What was imported or changed in 5.9 after the upgrade is lost.

## Ports

| Where | Port | What |
|---|---|---|
| host, published by nginx | `RMF_HTTPS_PORT` (8443) | HTTPS: the application |
| host, published by nginx | `RMF_HTTP_PORT` (8080) | a 308 redirect to HTTPS; nothing else is served |
| `rmfready-app`, network `edge` only | 8000 | gunicorn, plain HTTP, reached by nginx; not published |
| `rmfready-db`, network `data` only | 5432 | PostgreSQL; the `data` network has no way out and is not published |

Allow the two published ports through any firewall between the users and the server. Outbound, the app and worker
containers connect only to what is configured: the domain controllers (636, or 389 with StartTLS), the hosts a scan
names (SSH 22 or the scan's port, SMB 445, and a few ports asked before a login), Splunk's management port (8089
unless changed), Tenable.sc, ePO, Foreman and repositories at the addresses given, and the networks a discovery or
port scan is asked about.

## Troubleshooting

| What you see | What to do |
|---|---|
| `this machine already holds RMF Ready's data … and this folder has no .env` | copy the `.env` of that installation into this folder (deleting the volumes instead deletes the data) |
| `no compose command works here` | install `podman-compose`, or the Docker Compose plugin |
| `it does not answer … after ten minutes` | `sudo podman logs rmfready-app` |
| `image not known` (after an image prune) | `sudo ./deploy.sh` loads the images again from `images.tar.gz` |
| `address already in use` | another program has the port: `sudo ./deploy.sh --port 9443` |
| `an older RMF Ready is also installed here as a system service` | a native installation of an earlier release: `sudo systemctl disable --now rmfready-web rmfready-worker` |
| opens on the server (`curl -k https://localhost:8443/healthz`) but not from elsewhere | a firewall between them drops the port |
| a connection says the certificate is not trusted | its authority is not in `certs/`, or not named on the connection ([above](#certificate-authorities-of-other-servers)) |
| a stored credential *was sealed with another key* | `RMF_SECRETS_KEY` changed, or the database came from another installation: enter the credential again |
| an upload stays *Queued* | `sudo podman logs rmfready-worker`; `sudo ./deploy.sh manage health` shows the worker's heartbeat age |
| *Its saved state has been cleared* (undo) | the change is older than the undo history keeps (*Settings → Storage*) |
| is everything in order inside? | `sudo ./deploy.sh manage verify_install` |
