#!/usr/bin/env python3
"""The list of everything in the three images of RMF Ready, for people (packages.csv) and for tools (sbom.cdx.json,
CycloneDX 1.6). security/scan.sh runs it; it needs podman (or docker), Python 3 and internet access.

Every component carries where its source is: the source of that exact version ("source-distribution") and the
project's code repository ("vcs"), besides its purl and its license. It reads what the images themselves hold:

  Alpine packages     /lib/apk/db/installed of each image. The source of each is Alpine's build recipe (APKBUILD) at the
                      commit the package was built from, in the folder (main, community) Alpine's own index names
  nginx               nginx.org's package in nginx's official image: nginx.org's source release
  Python, PostgreSQL  built from their source releases by the official images (PYTHON_VERSION, PG_VERSION)
  Python packages     the .dist-info of each package in the app image; the wheel and the source release from PyPI
  Apache ECharts      app/static/vendor/echarts/VENDOR.json

    ENGINE="sudo podman" python3 security/sbom.py VERSION       (security/scan.sh runs it)
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from email.parser import HeaderParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VERSION = sys.argv[1] if len(sys.argv) > 1 else (ROOT / "VERSION").read_text().strip()
ENGINE = os.environ.get("ENGINE", "").split() or (["podman"] if shutil.which("podman") else ["docker"])     # scan.sh says which, with sudo if needed
IMAGES = {"app": "docker.io/library/python:3.12-alpine", "db": "docker.io/library/postgres:16-alpine", "nginx": "docker.io/library/nginx:stable-alpine-slim"}
# The Alpine packages asked for by name (everything else comes with them, or with the official image)
ASKED = {"ca-certificates-bundle", "libpq", "openssh-client-default", "openssl", "zstd"}
ARCH = "x86_64"

# Where each Alpine source package (its "origin") is developed, when that is on GitHub. None: it has no home there; the
# APKBUILD names its source address.
GITHUB = {
    "alpine-base": "alpinelinux/aports", "krb5-conf": "alpinelinux/aports", "libnsl": "thkukuk/libnsl",
    "alpine-baselayout": "alpinelinux/aports", "alpine-keys": "alpinelinux/aports", "alpine-release": "alpinelinux/aports",
    "apk-tools": "alpinelinux/apk-tools", "busybox": "mirror/busybox", "ca-certificates": "alpinelinux/ca-certificates",
    "musl": "kraj/musl", "openssl": "openssl/openssl", "zlib": "madler/zlib", "pcre2": "PCRE2Project/pcre2", "tzdata": "eggert/tz",
    "gettext": None, "libffi": "libffi/libffi", "libbz2": None, "bzip2": None, "xz": "tukaani-project/xz", "zstd": "facebook/zstd",
    "sqlite": "sqlite/sqlite", "ncurses": "ThomasDickey/ncurses-snapshots", "readline": None, "gdbm": None, "mpdecimal": None,
    "libuuid": "util-linux/util-linux", "util-linux": "util-linux/util-linux", "expat": "libexpat/libexpat", "libedit": "NetBSD/src",
    "openssh": "openssh/openssh-portable", "openldap": "openldap/openldap", "cyrus-sasl": "cyrusimap/cyrus-sasl",
    "postgresql18": "postgres/postgres", "postgresql17": "postgres/postgres", "postgresql19": "postgres/postgres", "postgresql-common": "alpinelinux/aports",
    "krb5": "krb5/krb5", "keyutils": None, "e2fsprogs": "tytso/e2fsprogs", "libverto": "latchset/libverto", "icu": "unicode-org/icu",
    "libxml2": "GNOME/libxml2", "libxslt": "GNOME/libxslt", "lz4": "lz4/lz4", "gcc": "gcc-mirror/gcc", "bash": None,
    "nss_wrapper": None, "libgcc": "gcc-mirror/gcc", "libstdc++": "gcc-mirror/gcc", "pax-utils": "gentoo/pax-utils",
    "scanelf": "gentoo/pax-utils", "musl-utils": "kraj/musl", "libtirpc": None, "libcom_err": "tytso/e2fsprogs",
    "brotli": "google/brotli", "nghttp2": "nghttp2/nghttp2", "c-ares": "c-ares/c-ares", "libunistring": None, "libidn2": None,
    "libpsl": "rockdaboot/libpsl", "linux-pam": "linux-pam/linux-pam", "libmd": None, "libbsd": None, "libcap": None,
    "skalibs": "skarnet/skalibs", "utmps": "skarnet/utmps", "libevent": "libevent/libevent", "nginx": "nginx/nginx",
    "icu-data-full": "unicode-org/icu", "libsasl": "cyrusimap/cyrus-sasl", "libeconf": "openSUSE/libeconf", "ldns": "NLnetLabs/ldns",
    "libfido2": "Yubico/libfido2", "libcbor": "PJK/libcbor", "libxcrypt": "besser82/libxcrypt", "pkgconf": "pkgconf/pkgconf",
}


def run(*args: str) -> str:
    return subprocess.run([*ENGINE, *args], check=True, capture_output=True, text=True).stdout


def read(image: str, *command: str) -> str:
    return run("run", "--rm", "--network", "none", "--entrypoint", command[0], f"localhost/rmfready-{image}:{VERSION}", *command[1:])


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "rmfready-sbom"}), timeout=60) as reply:
        return reply.read()


def alpine_index(branch: str) -> dict[str, str]:
    """{package name: the folder of aports it is built in}, from Alpine's own index of that release."""
    where: dict[str, str] = {}
    for folder in ("main", "community"):
        with tarfile.open(fileobj=io.BytesIO(fetch(f"https://dl-cdn.alpinelinux.org/alpine/{branch}/{folder}/{ARCH}/APKINDEX.tar.gz"))) as tar:
            text = tar.extractfile("APKINDEX").read().decode()
        for name in re.findall(r"^P:(.+)$", text, re.M):
            where.setdefault(name, folder)
    return where


def apk_database(text: str) -> list[dict]:
    out = []
    for block in text.split("\n\n"):
        value = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":" and line[0] in "PVTULocm" and line[0] not in value:
                value[line[0]] = line[2:]
        if "P" in value:
            out.append(value)
    return out


rows: dict[str, dict] = {}


def add(row: dict, image: str) -> None:
    known = rows.get(row["purl"])
    if known:
        known["images"].add(image)
    else:
        rows[row["purl"]] = {**row, "images": {image}}


releases: dict[str, str] = {}
image_ids: dict[str, str] = {}
base_digests: dict[str, str] = {}
indexes: dict[str, dict[str, str]] = {}
for image, base in IMAGES.items():
    image_ids[image] = run("image", "inspect", "--format", "{{.Id}}", f"localhost/rmfready-{image}:{VERSION}").strip()
    base_digests[image] = run("image", "inspect", "--format", "{{.Digest}}", base).strip()
    release = read(image, "cat", "/etc/alpine-release").strip()
    releases[image] = release
    branch = "v" + ".".join(release.split(".")[:2])
    if branch not in indexes:
        indexes[branch] = alpine_index(branch)
    for pkg in apk_database(read(image, "cat", "/lib/apk/db/installed")):
        name, version, origin = pkg["P"], pkg["V"], pkg.get("o", pkg["P"])
        if name.startswith("."):            # a virtual package: the list of what an image's build asked for, not software
            continue
        if "nginx-packaging" in pkg.get("m", "") or "nginx.org" in pkg.get("U", "") and name == "nginx":
            upstream = version.split("-r")[0]
            add({"name": name, "version": version, "license": "BSD-2-Clause", "about": pkg.get("T", ""), "website": "https://nginx.org/",
                 "kind": "nginx.org package", "top": False, "github": "https://github.com/nginx/nginx",
                 "source": f"https://nginx.org/download/nginx-{upstream}.tar.gz",
                 "download": f"https://nginx.org/packages/alpine/{branch}/main/{ARCH}/{name}-{version}.apk",
                 "purl": f"pkg:apk/nginx/{name}@{version}?arch={ARCH}&distro=alpine-{release}"}, image)
            continue
        folder = indexes[branch].get(name) or indexes[branch].get(origin)
        if folder is None:
            raise SystemExit(f"{name} {version} ({image}) is in no folder of Alpine's index of {branch}")
        if origin not in GITHUB:
            raise SystemExit(f"say in GITHUB where the source of {origin} (package {name}) is developed, or None")
        add({"name": name, "version": version, "license": pkg.get("L", ""), "about": pkg.get("T", ""), "website": pkg.get("U", ""),
             "kind": "Alpine package", "top": name in ASKED, "github": f"https://github.com/{GITHUB[origin]}" if GITHUB[origin] else "",
             "source": f"https://github.com/alpinelinux/aports/tree/{pkg.get('c', branch.replace('v', '') + '-stable')}/{folder}/{origin}",
             "download": f"https://dl-cdn.alpinelinux.org/alpine/{branch}/{folder}/{ARCH}/{name}-{version}.apk",
             "purl": f"pkg:apk/alpine/{name}@{version}?arch={ARCH}&distro=alpine-{release}"}, image)

# Built from source by the official images
python = read("app", "printenv", "PYTHON_VERSION").strip()
add({"name": "python", "version": python, "license": "PSF-2.0", "about": "The Python interpreter and its standard library (built by the official image)",
     "website": "https://www.python.org/", "kind": "built from source", "top": True, "github": "https://github.com/python/cpython",
     "source": f"https://www.python.org/ftp/python/{python}/Python-{python}.tar.xz", "download": f"https://www.python.org/ftp/python/{python}/Python-{python}.tar.xz",
     "purl": f"pkg:generic/python@{python}?download_url=https://www.python.org/ftp/python/{python}/Python-{python}.tar.xz"}, "app")
postgres = read("db", "printenv", "PG_VERSION").strip()
add({"name": "postgresql", "version": postgres, "license": "PostgreSQL", "about": "PostgreSQL server (built by the official image)",
     "website": "https://www.postgresql.org/", "kind": "built from source", "top": True, "github": "https://github.com/postgres/postgres",
     "source": f"https://ftp.postgresql.org/pub/source/v{postgres}/postgresql-{postgres}.tar.bz2", "download": f"https://ftp.postgresql.org/pub/source/v{postgres}/postgresql-{postgres}.tar.bz2",
     "purl": f"pkg:generic/postgresql@{postgres}?download_url=https://ftp.postgresql.org/pub/source/v{postgres}/postgresql-{postgres}.tar.bz2"}, "db")

# Python packages: their own metadata in the image, their files on PyPI
site = "/opt/rmfready/venv/lib/python3.12/site-packages"
pinned = {line.split("==")[0].strip().lower() for line in (ROOT / "requirements.in").read_text().splitlines() if "==" in line} if (ROOT / "requirements.in").exists() else set()
asked = set(pinned) or {"django", "gunicorn", "whitenoise", "ldap3", "openpyxl", "defusedxml", "psycopg"}
listing = read("app", "sh", "-c", f"for f in {site}/*.dist-info/METADATA; do echo '@@@'; cat \"$f\"; done")
for text in listing.split("@@@\n")[1:]:
    meta = HeaderParser().parsestr(text)
    name, version = meta["Name"], meta["Version"]
    norm = re.sub(r"[-_.]+", "-", name).lower()
    info = json.loads(fetch(f"https://pypi.org/pypi/{norm}/{version}/json"))
    files = info["urls"]
    sdist = next((f for f in files if f["packagetype"] == "sdist"), None)
    wheel = next((f for f in files if f["packagetype"] == "bdist_wheel"), None)
    links = {**(info["info"].get("project_urls") or {})}
    repo = next((u for u in links.values() if u and re.search(r"github\.com/[^/]+/[^/#?]+|gitlab\.com/|bitbucket\.org/|foss\.heptapod\.net/", u)), "")
    repo = re.sub(r"(github\.com/[^/]+/[^/#?]+?)(?:\.git)?(?:[/#?].*)?$", r"\1", repo) if repo else ""
    license_ = meta.get("License-Expression") or ""
    if not license_:
        classifiers = [c.split(" :: ")[-1] for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
        license_ = {"BSD License": "BSD-3-Clause", "MIT License": "MIT", "Apache Software License": "Apache-2.0", "Python Software Foundation License": "PSF-2.0"}.get(classifiers[0], classifiers[0]) if classifiers else (meta.get("License") or "")
    add({"name": norm, "version": version, "license": license_, "about": meta.get("Summary", ""), "website": meta.get("Home-page") or f"https://pypi.org/project/{norm}/",
         "kind": "Python package", "top": norm in asked, "github": repo,
         "source": sdist["url"] if sdist else (wheel["url"] if wheel else ""), "download": wheel["url"] if wheel else "",
         "sha256": wheel["digests"]["sha256"] if wheel else "", "purl": f"pkg:pypi/{norm}@{version}"}, "app")

# Apache ECharts, kept in the application's static files
echarts = json.loads((ROOT / "app/static/vendor/echarts/VENDOR.json").read_text())
add({"name": "echarts", "version": echarts["version"], "license": echarts["license"], "about": "Apache ECharts, the charts of the pages (echarts.min.js)",
     "website": "https://echarts.apache.org/", "kind": "JavaScript library", "top": True, "github": "https://github.com/apache/echarts",
     "source": echarts["source"], "download": echarts["source"], "sha256": echarts.get("sha256", ""), "purl": f"pkg:npm/echarts@{echarts['version']}"}, "app")

everything = sorted(rows.values(), key=lambda r: (not r["top"], r["kind"], r["name"]))
missing = [r["name"] for r in everything if not r["source"]]
if missing:
    raise SystemExit("no source address for: " + ", ".join(missing))

with open(HERE / "packages.csv", "w", newline="") as handle:
    out = csv.writer(handle, lineterminator="\n")
    out.writerow(["Name", "Version", "License", "Kind", "Why it is here", "Image", "Source code of this version", "Download", "Code repository", "Website", "What it is"])
    for image in IMAGES:
        out.writerow([f"Alpine Linux ({image})", releases[image], "that of each package below", "operating system", "the official base image", image,
                      "https://github.com/alpinelinux/aports", f"{IMAGES[image]}@{base_digests[image]}", "https://github.com/alpinelinux/docker-alpine",
                      "https://alpinelinux.org", f"The base of the official image {IMAGES[image]}"])
    for r in everything:
        out.writerow([r["name"], r["version"], r["license"], r["kind"], "asked for" if r["top"] else "comes with it", " ".join(sorted(r["images"])),
                      r["source"], r["download"], r["github"], r["website"], r["about"]])


def licenses(text: str) -> list[dict]:
    if not text:
        return []
    if re.search(r" (AND|OR|WITH) ", text) or re.fullmatch(r"[A-Za-z0-9.+-]+", text) is None:
        return [{"expression": text}] if re.search(r" (AND|OR|WITH) ", text) else [{"license": {"name": text}}]
    return [{"license": {"id": text}}]


root = f"rmfready@{VERSION}"
os_refs = {}
components = []
for image, release in releases.items():
    ref = f"alpine@{release}"
    if ref not in os_refs:
        os_refs[ref] = True
        components.append({"bom-ref": ref, "type": "operating-system", "name": "alpine", "version": release,
                           "description": "Alpine Linux, the base of the official images of " + ", ".join(i for i, v in releases.items() if v == release),
                           "externalReferences": [{"type": "website", "url": "https://alpinelinux.org"}, {"type": "vcs", "url": "https://github.com/alpinelinux/aports"},
                                                  {"type": "distribution", "url": f"https://dl-cdn.alpinelinux.org/alpine/v{'.'.join(release.split('.')[:2])}/releases/{ARCH}/"}]})
for r in everything:
    refs = [{"type": "source-distribution", "url": r["source"]}]
    if r["download"] and r["download"] != r["source"]:
        refs.append({"type": "distribution", "url": r["download"]})
    if r["github"]:
        refs.append({"type": "vcs", "url": r["github"]})
    if r["website"]:
        refs.append({"type": "website", "url": r["website"]})
    component = {"bom-ref": r["purl"], "type": "library", "name": r["name"], "version": r["version"], "description": r["about"],
                 "licenses": licenses(r["license"]), "purl": r["purl"], "externalReferences": refs,
                 "properties": [{"name": "rmfready:image", "value": image} for image in sorted(r["images"])] + [{"name": "rmfready:kind", "value": r["kind"]}]}
    if r.get("sha256"):
        component["hashes"] = [{"alg": "SHA-256", "content": r["sha256"]}]
    components.append(component)
bom = {
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {"component": {"bom-ref": root, "type": "application", "name": "rmfready", "version": VERSION,
                               "properties": [{"name": "rmfready:image", "value": f"localhost/rmfready-{i}:{VERSION} {image_ids[i]} (from {IMAGES[i]}@{base_digests[i]})"} for i in IMAGES]}},
    "components": components,
    "dependencies": [{"ref": root, "dependsOn": [r["purl"] for r in everything if r["top"]] + list(os_refs)}],
}
digest = hashlib.sha256(json.dumps(bom, sort_keys=True).encode()).hexdigest()       # the same images give the same file
bom["serialNumber"] = f"urn:uuid:{digest[:8]}-{digest[8:12]}-5{digest[13:16]}-a{digest[17:20]}-{digest[20:32]}"
(HERE / "sbom.cdx.json").write_text(json.dumps(bom, indent=2) + "\n")
print(f"{len(everything)} components ({sum(r['top'] for r in everything)} asked for by name) and {len(os_refs)} operating system release(s); "
      f"{len({r['license'] for r in everything})} licenses; every one with the address of its source")
