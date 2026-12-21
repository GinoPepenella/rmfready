# Design

How RMF Ready 5.9 is put together, and what protects it. Installing and running it: [OPERATIONS.md](OPERATIONS.md).
Why it is built this way: [DECISIONS.md](DECISIONS.md).

## The parts

```
                    network "edge"                                      outbound, only to what an
 browser ──HTTPS──▶ nginx ──HTTP──▶ app (web)     ──────────────────▶  administrator names: Active Directory,
   8443 (8080:      (TLS)  :8000    worker (jobs)                       the scanned hosts, Splunk, Tenable.sc,
   redirect only)                     │                                 ePO, Foreman, package repositories
                                      │ network "data" (internal: no way out)
                                      ▼
                                     db (PostgreSQL 16, :5432)
```

Four containers from three images, started by `docker-compose.yml` (project `rmfready`):

| Container | Image, built on | Runs as | Root filesystem | Networks | Does |
|---|---|---|---|---|---|
| `rmfready-nginx` | `rmfready-nginx` on `nginx:stable-alpine-slim` | uid 101 | read-only, `/tmp` in memory | edge | the only thing published on the host: TLS, redirect from HTTP, sign-in rate limit |
| `rmfready-app` | `rmfready-app` on `python:3.12-alpine` | uid 10001 | read-only, `/tmp` in memory | edge, data | the web application (Django under gunicorn, plain HTTP on 8000 behind nginx); at each start it migrates the database and loads the bundled reference data |
| `rmfready-worker` | the same image | uid 10001 | read-only, `/tmp` in memory | edge, data | the job queue (imports, undo) and everything on a schedule: host scans, watched folders, Splunk, Tenable.sc, ePO, Directory and Foreman reads, daily posture snapshots, retention |
| `rmfready-db` | `rmfready-db` on `postgres:16-alpine` | uid 70 | writable (PostgreSQL's own files) | data | the database |

Every container drops all Linux capabilities and runs with `no-new-privileges`. None is privileged or shares the
host's network, processes or container engine socket.

**Volumes.** `rmfready_pgdata` (the database), `rmfready_appdata` (files: uploads waiting to be imported, the undo
history's saved states, the evidence repository's originals stored under their SHA-256, the known SSH host keys,
package repository indexes, Tenable.sc result files), `rmfready_tls` (the certificate and key nginx serves). Two
folders beside `docker-compose.yml` are mounted read-only into app and worker: `import/` as `/import` (where a folder
import, a watched folder, a repository folder or a management command reads host files from) and `certs/` as
`/etc/rmfready/ca` (certificate authorities, PEM). The containers see nothing else of the host's files.

**Settings.** One file, `.env` beside `docker-compose.yml`, written by `deploy.sh` with mode 0600. Its keys are in
[OPERATIONS.md](OPERATIONS.md#settings-env).

## The application

A Django 5.2 project in `app/`, one process type in two roles: `web` (gunicorn, gthread workers) and `worker`
(`manage.py runworker`). They share the database and the appdata volume; the worker holds a lease so that one worker
works the queue. Each Django app is one subject:

| App | Subject |
|---|---|
| `core` | programs (ATOs), assets, navigation, search, settings, export packages, audit log, undo history, retention, stored-secret sealing |
| `accounts` | local accounts, Active Directory sign-in (LDAP), roles, lockout and session policy |
| `ingest` | imports: uploads, folders, watched folders; the job queue and the worker |
| `artifacts` | the evidence repository (originals kept as handed in) |
| `stigs`, `vulns`, `poam`, `risk`, `software` | STIG checklists and the STIG library; vulnerability scans and Tenable.sc; the eMASS POA&M; risk acceptance; software baselines |
| `controls`, `posture`, `reports` | control status from CCIs and capabilities; the score and its history; reports |
| `readiness`, `deployment`, `review` | the inspection readiness checklist; New System Certification; the All programs pages |
| `collect`, `directory`, `containers`, `ports`, `validation`, `deltas` | host scans; users and Group Policy; container names; open ports and the PPSM; system health, network evidence and the map; team lists against the scans |
| `conmon`, `epo`, `foreman` | Splunk and Qmulos; Trellix ePO; Foreman / Satellite |
| `refdata` | the bundled reference data (control catalogs, CCI list, STIG library, baselines) |

Nothing is fetched from the internet at run time: the reference data is in the image, and every outbound connection
goes to an address an administrator or analyst entered, or that follows from one (the domain controllers of a
scanned Windows host's domain). The application starts only programs of its own image:
`ssh` (host scans of Linux, and of Windows over its own OpenSSH server), `openssl` (sealing stored credentials),
`zstd` (reading compressed repository indexes) and `ping` (whether a host that does not answer is there, where the
container may send one). It installs nothing on the hosts it reads; what it runs there is listed in [COLLECT.md](COLLECT.md).

## Secrets

| Secret | Where | Used for |
|---|---|---|
| `RMF_SECRET_KEY` | `.env`, generated | Django's signing key (sessions, CSRF) |
| `RMF_SECRETS_KEY` | `.env`, generated | sealing the credentials RMF Ready stores |
| `RMF_DB_PASSWORD`, `RMF_DB_SUPERUSER_PASSWORD` | `.env`, generated | the application's database account; PostgreSQL's superuser (used only inside the db container, over its socket) |
| `RMF_ADMIN_PASSWORD` | `.env`, generated | the first administrator's first password; changed at the first sign-in |
| `RMF_AD_BIND_PASSWORD` | `.env`, optional | a read-only directory account, only where people may not search the directory with their own |
| stored credentials | database, sealed | scan accounts (and the su password), the Splunk token, Tenable.sc API keys, ePO and Foreman passwords and keys, the Directory connection's password |

**Sealing** (`app/core/secrets.py`). A stored credential is encrypted with AES-256-CBC by the image's OpenSSL under a
key made for that one value (HMAC-SHA-256 of the installation key and the value's random IV), and an HMAC-SHA-256 over
IV and ciphertext is checked before anything is decrypted. The installation key is SHA-256 of `RMF_SECRETS_KEY`. A
copy of the database alone, or a dump of it, gives no credential away; the database together with `.env` does. The
per-value key is handed to `openssl` as an argument, so it is visible to processes of the same account inside the app
container while that command runs. `manage reseal_secrets` runs at every start and seals any credential still stored
in an older form. A stored credential is never shown back on a page.

Passwords of local accounts are stored as PBKDF2-HMAC-SHA256 hashes.

## Security posture

**TLS** (`build/web/nginx.conf`): TLS 1.2 and 1.3 only; for 1.2 only `ECDHE+AESGCM` suites; key exchange on elliptic
curves only (X25519MLKEM768 where the image's OpenSSL offers it, X25519, P-256, P-384, P-521; no finite-field DH);
session tickets off; `server_tokens off`. The HTTP port answers nothing but a 308 redirect to HTTPS. The self-signed
certificate nginx makes when none is installed is RSA 3072 / SHA-256, valid 825 days, and is meant to be replaced.

**Headers.** nginx adds `Strict-Transport-Security: max-age=31536000` and `X-Content-Type-Options: nosniff`. The
application adds, on every page:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
                         font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self';
                         frame-ancestors 'none'
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Cache-Control: no-store
X-Frame-Options: DENY
Referrer-Policy: same-origin
```

No inline or third-party script is served (`script-src 'self'`); inline styles are allowed. Cookies are `Secure`,
`HttpOnly` and `SameSite=Lax`; every form carries Django's CSRF token.

**Sign-in.** Active Directory is asked first, then local accounts; a name that is a local account is never sent to
the directory. `deploy.sh` names the domain controllers as `ldaps://` (StartTLS on 389 where `RMF_AD_START_TLS` is
set), and their certificate is checked against `certs/ad-ca.pem`; a plain `ldap://` address without StartTLS would be
used as written, and the directory test says that passwords then cross the network unencrypted. nginx allows
each client address two sign-in requests a second after a burst of 20 and answers 429 beyond that. The application
locks an account for 15 minutes after 5 failed sign-ins within 15 minutes. Local passwords need at least 15
characters with complexity. A session ends after 30 minutes idle or 10 hours. These values are fixed in this
release (`app/rmfready/settings.py`).

**Behind nginx.** nginx sets `X-Forwarded-For` to the address it saw, replacing what a client sent; only nginx
reaches the application's port. Requests are limited to `RMF_MAX_UPLOAD_MB` (2048 MB by default). Uploaded files are
recognised by their content; executables, scripts and files whose content does not match their extension are refused
by the evidence repository.

**Database.** Reached only on the internal `data` network. Password logins use SCRAM-SHA-256; the superuser may log
in only over the socket inside the db container. The cluster has data checksums; PostgreSQL's JIT is off and its LLVM
library is not in the image. The connection inside the `data` network is not TLS.

**Images.** No package manager (apk-tools removed), no pip, no compiler, no curl, no setuid or setgid file. BusyBox
stays as the base images ship it. The app image holds no public certificate authorities: a server RMF Ready checks
the certificate of is checked against an authority file named on its connection (see
[OPERATIONS.md](OPERATIONS.md#certificate-authorities-of-other-servers)).

**Audit.** Sign-ins, changes, imports, undo, exports, scans and connections are written to the audit log in the
database (*Administration → Audit log*) and to the app container's output as `AUDIT {json}` lines, for forwarding.
