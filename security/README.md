# Security reports

`scan.sh` makes the reports in this folder from the finished images and the committed source of this version. Run it
again after every build: `./deploy.sh build`, then `security/scan.sh`. Trivy, Semgrep and Bandit are tools of the
person who scans; none of them is in an image or needed to run RMF Ready.

| File | What it is |
|---|---|
| `packages.csv` | Everything in the three images, one line each: name, version, license, kind, why it is there, image, **the source code of that version**, the file that was installed, the code repository, the website. "Asked for" are the ones RMF Ready names; the rest come with them or with the official image. This is the table for open-source approval |
| `sbom.cdx.json` | The same list as an SBOM (CycloneDX 1.6): a purl, a license, a `source-distribution` address and, where one exists, a `vcs` address for every component; SHA-256 of every Python wheel |
| `scan-images.txt` | Known vulnerabilities and secrets in the three images (Trivy) |
| `scan-packages.txt` | Known vulnerabilities in the Python packages of `requirements.txt` (Trivy) |
| `scan-secrets.txt` | Passwords, keys and tokens in every file of the source, tests and sample data included (Trivy) |
| `scan-code.txt` | Static analysis of the code (Bandit, Semgrep), every finding listed. What was made of each: below |

`scan.sh`, `sbom.py` and `count.tpl` make these files.

## What was found in 5.9.0 (21 December 2026)

| Report | Result |
|---|---|
| Images (`scan-images.txt`) | **0 known vulnerabilities, 0 secrets** in 105 Alpine packages and 12 Python packages |
| Python packages (`scan-packages.txt`) | **0 known vulnerabilities** |
| Secrets in the source (`scan-secrets.txt`) | nothing found |
| Code, Bandit (`scan-code.txt`) | 55 findings: 0 high, 10 medium, 45 low. None needed a change |
| Code, Semgrep (`scan-code.txt`) | 79 findings. None needed a change |

Every finding was looked up in the code, by the kinds below. No person outside the project has reviewed the code.

| Finding | Why it stands |
|---|---|
| B105, B107 (18) | Words such as `Passing`, punctuation of a parser, empty defaults, the public address of a token service. The one that looks like a key (`settings.py`) is for development: without `RMFREADY_DEBUG=1` the application does not start unless `RMFREADY_SECRET_KEY` is set |
| B404, B603, B607 (12) | The programs RMF Ready runs (ssh, ping, openssl, zstd, rpm; taskkill on Windows) are started with a list of arguments, never through a shell |
| B101, B110, B112 (12) | Checks of the program's own constants and arguments; errors that are passed over on purpose, where one unreadable value must not end a whole reading |
| B104 (4) | `0.0.0.0` read in evidence and compared; nothing listens because of it |
| B113, B608 (2) | Not what they look like: a dictionary named `requests`, and a sentence with the word "update" in it. There is no HTTP call and no SQL there |
| B405, B406, use-defused-xml (6) | The standard library's XML module is imported for writing, for its tree and its error type. What comes from outside is parsed by defusedxml |
| B308, B703, avoid-mark-safe (5) | Small drawings made of numbers; the one text in them, a class name, is reduced to letters, digits, spaces, `_` and `-` |
| django-no-csrf-token (25) | Every one of these forms has the token, further down than the rule looks |
| var-in-href, unquoted-attribute-var (39) | Addresses the server makes itself from its own routes; a "back" address is accepted only when it is on this site (`core/util.py`, `safe_next`). The attributes are quoted, and Django escapes the values |
| open-redirect (6) | Back to the same page (`request.path`), with the number of the record just saved |
| unvalidated-password (4) | The password rules are applied before these lines: in the form, and in the `ensure_admin` command. The other two are the sign-in check, which spends the same time on an unknown name, and the method that notes when a password was changed |
| insecure-file-permissions (1) | The folder for evidence is set to 0700: its owner only |

## Where every component's source is

Reviewers of 5.8.1 could not check 22 of its 32 packages because its SBOM did not say where their source was. In
5.9 every component carries the address of the source of its exact version:

| Kind | Source code of this version | Installed file |
|---|---|---|
| Alpine package | Alpine's build recipe (`APKBUILD`, which names the upstream source and its checksum) at the commit the package was built from: `github.com/alpinelinux/aports/tree/<commit>/<main or community>/<origin>`. The commit is the one the package itself records | `dl-cdn.alpinelinux.org/alpine/<release>/<folder>/x86_64/<name>-<version>.apk` |
| nginx (nginx.org's package in nginx's official image) | `nginx.org/download/nginx-<version>.tar.gz` | `nginx.org/packages/alpine/…/nginx-<version>.apk` |
| Python, PostgreSQL (built from source by their official images) | `python.org/ftp/python/<version>/Python-<version>.tar.xz`, `ftp.postgresql.org/pub/source/v<version>/postgresql-<version>.tar.bz2` | the same |
| Python package | the source release on PyPI (`files.pythonhosted.org/…tar.gz`) | the wheel on PyPI, with its SHA-256 (the one `requirements.txt` pins) |
| Apache ECharts (in the application's static files) | `registry.npmjs.org/echarts/-/echarts-5.6.0.tgz` | the same; SHA-256 of `echarts.min.js` in `app/static/vendor/echarts/VENDOR.json` |

Every address in `packages.csv` was fetched when the files were made and answered (HTTP 200). The three base images
are named with their digest on the first lines of `packages.csv` and in the SBOM's metadata.

## How the containers are closed

| | |
|---|---|
| Base | The official images `python:3.12-alpine`, `postgres:16-alpine` and `nginx:stable-alpine-slim`, unflattened, so the `FROM` line can be checked. Every build runs `apk upgrade` first and uses no cached layer |
| Trimmed | No package manager in a finished image (`apk-tools`, `pip` removed after use); no compiler, no curl. The database image has no LLVM JIT (`jit = off`), no `gosu`, no `su-exec`. Python wheels only (`--only-binary=:all:`), every one pinned by hash |
| No root | PostgreSQL as uid 70, the application and its worker as uid 10001, nginx as uid 101. All capabilities dropped, `no-new-privileges`; the application, the worker and nginx have a read-only root file system |
| Network | Only nginx publishes ports: 8443 (TLS 1.2 and 1.3, ECDHE with AES-GCM) and 8080, which only redirects to HTTPS. The database is on a network with no way out (`internal: true`); it accepts the application's password (SCRAM-SHA-256) and nobody else from outside its container |
| Secrets | Made by `deploy.sh` at the first start, in `.env`, readable by its owner only. No image and no file of the source holds one. Stored credentials (scan accounts, connections) are sealed with `RMF_SECRETS_KEY` (AES-256-CBC with HMAC-SHA-256, `app/core/secrets.py`) |
| Pages | Content-Security-Policy with scripts from the site itself only, `frame-ancestors 'none'`, X-Frame-Options DENY, nosniff, HSTS, Referrer-Policy same-origin; cookies Secure, HttpOnly, SameSite. Sign-in limited per address by nginx and locked per account after 3 failures |
| Outgoing | Every connection to another system checks its certificate against the public authorities in the image, the file named on the connection and `certs/` (there is no switch that turns the check off), follows no redirect, and reads a bounded answer. A scanned host's output is read up to 128 MB |

## If a scan finds something later

1. `./deploy.sh build` takes the newest Alpine packages of the same release. That settles most findings in the images.
2. A Python package: raise its version in `requirements.in`, `pip-compile --generate-hashes`, run the tests, build.
3. Is there no fix yet, write down here what is affected, whether RMF Ready uses the affected part, and what stands in
   an attacker's way.
