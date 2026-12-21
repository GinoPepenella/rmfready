#!/usr/bin/env python3
"""swb_source.py - RPM source check (beta): which installed packages did not come
from the internal Foreman repositories?

An RPM database does not record where a package came from, and the record dnf
and yum keep is not in it, so a scan (which runs only rpm -qa on an endpoint)
cannot read it. This check works everything out here on the controller instead,
by comparing what is installed with what Foreman offers:

  1. The package lists of the Foreman repositories are read from their metadata
     (repodata/primary.xml), over HTTP(S) or from files on this controller.
  2. Each installed package is looked up by name, version, release and arch.
     The build time must match too, because a rebuilt package can have the same
     name and version as the real one.
  3. A package that is not in Foreman is judged by its signing key. A key seen
     on packages that did match Foreman (or listed in the settings) is trusted.

  Result           Meaning
  In Foreman       Same build as a package in the repositories
  Likely outside   Same version as Foreman but another build, or not in Foreman
                   and unsigned or signed with a key that is not trusted
  Review           Not in Foreman, signed with a trusted key: often a version
                   since removed from the content view, or install media

What it cannot show: a package copied in by hand that is identical to one in
Foreman looks the same as one installed from Foreman (it is the same package).

As a script (no menu), for inventories from the playbook or collect_software.sh:

    python3 swb_source.py --repo URL_OR_PATH [--repo ...] --inventory DIR --out DIR

Standard library only, Python 3.6+.
"""

import collections
import configparser
import csv
import getpass
import glob
import gzip
import hashlib
import http.client
import json
import os
import platform
import posixpath
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET            # (its ParseError only: a repository's XML is read with defusedxml)
import zlib

from defusedxml import DefusedXmlException, ElementTree as SafeET

try:                                    # only needed for repositories whose lists use them
    import bz2
except ImportError:
    bz2 = None
try:
    import lzma
except ImportError:
    lzma = None

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "files"))

UNSIGNED = "unsigned"
# Windows software has no repository and no signing key to compare with. In the rows of not_signed() its
# Signature says so, and where a row's signing key is asked for (the whitelist), it is this word.
WINDOWS = "windows"
WINDOWS_SIGNATURE = "Windows software"
WINDOWS_PER_USER = WINDOWS_SIGNATURE + ", in one user's profile"       # installed for that user only, not for everyone


def is_windows_row(row):
    """Is this row of not_signed() a Windows program?"""
    return row[7].startswith(WINDOWS_SIGNATURE)


def date_only(epoch, row=None):
    """A Windows program's install date is a day, with no time: swb_win writes it as noon UTC, so that it is that
    day wherever the controller is. Shown as the day alone."""
    return row is not None and is_windows_row(row) and str(epoch).isdigit() and int(epoch) % 86400 == 43200


def when_text(epoch, row=None):
    """An install or build time as the screens and CSV files show it."""
    if not str(epoch).isdigit():
        return ""
    if date_only(epoch, row):
        return time.strftime("%Y-%m-%d", time.gmtime(int(epoch)))
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(epoch)))
OUTSIDE, REVIEW, HIDDEN = "Likely outside", "Review", "Hidden"
HIDDEN_FINDINGS = "source_hidden.json"
_COMMON = "{http://linux.duke.edu/metadata/common}"
_RPMNS = "{http://linux.duke.edu/metadata/rpm}"
_REPO = "{http://linux.duke.edu/metadata/repo}"
_ARCHES = "x86_64|noarch|i386|i486|i586|i686|aarch64|ppc64le|ppc64|s390x"
_NEVRA = re.compile(r"^(?:\d+:)?(?P<n>.+)-(?:\d+:)?(?P<v>[^-:]+)-(?P<r>[^-]+)\.(?P<a>%s)(?:\.rpm)?$" % _ARCHES)
MAX_DOWNLOAD = 2 * 1024 ** 3
RETRY_WAITS = (2, 5)                    # seconds before trying a busy server again
_READ_ERRORS = (OSError, EOFError, zlib.error) + ((lzma.LZMAError,) if lzma else ())
NO_PROGRAM = "Unassigned"
COLUMNS = ("Program", "Result", "Package", "Version", "Arch", "Vendor", "Signing Key", "Key Owner", "Foreman Has", "Why",
           "Host Count", "First Installed", "Built", "Build Host", "Hostname(s)", "IP Address(es)")
REQUIRED = ("Program", "Result", "Package", "Version")


class SourceError(Exception):
    pass


# --------------------------------------------------------------------------- repository sources
def is_url(source):
    return source.lower().startswith(("http://", "https://"))


def check_source(text):
    """Validator for one repository source: None if usable."""
    t = (text or "").strip()
    if is_url(t):
        parts = urllib.parse.urlsplit(t)
        if not parts.hostname:
            return "That URL has no server name."
        if parts.username or parts.password:
            return "Do not put a login in the URL: this setting is not encrypted."
        return None
    if not os.path.exists(os.path.expanduser(t)):
        return "Not found. Enter a repository URL, a folder or a file (Tab completes)."
    return None


# --------------------------------------------------------------------------- this controller's yum repositories
YUM_REPO_DIR = "/etc/yum.repos.d"
_MIRROR = re.compile(r"^(mirrorlist|metalink)\+(.+)$")
_NO_BINARIES = re.compile(r"(?i)[-_](source|src|debug|debuginfo)([-_]|$)")     # hold no installable packages


def yum_variables(var_dirs=("/etc/yum/vars", "/etc/dnf/vars")):
    """What $basearch, $releasever and the like mean on this controller."""
    arch = platform.machine()
    values = {"arch": arch, "basearch": {"i486": "i386", "i586": "i386", "i686": "i386"}.get(arch, arch)}
    try:
        out = subprocess.run(["rpm", "-q", "--whatprovides", "system-release(releasever)", "--provides"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        out = ""
    for m in re.finditer(r"system-release\((releasever\w*)\)\s*=\s*(\S+)", out):
        values[m.group(1)] = m.group(2)
    for folder in var_dirs:                  # a pinned $releasever (subscription-manager) overrides
        for path in glob.glob(os.path.join(folder, "*")):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    values[os.path.basename(path)] = fh.read().strip()
            except (IOError, OSError):
                pass
    return values


def expand_yum_vars(text, values):
    """$var, ${var}, ${var:+word} and ${var:-word}, as dnf expands them."""
    def sub(m):
        if m.group(1):
            return values.get(m.group(1), m.group(0))
        name, op, word = m.group(2), m.group(3), m.group(4)
        have = values.get(name, "")
        if op == ":+":
            return word if have else ""
        if op == ":-":
            return have or word
        return values[name] if name in values else m.group(0)
    return re.sub(r"\$(\w+)|\$\{(\w+)(?:(:[+-])([^}]*))?\}", sub, text)


def yum_repos(folder=YUM_REPO_DIR, values=None):
    """Every repository in the .repo files, whether enabled there or not: dicts of id, source, enabled,
    tls, file. One with no usable location has "skip" saying why. One of source or debug packages only
    has "off_by_default": it is not synced unless chosen."""
    values = yum_variables() if values is None else values
    out, seen = [], set()
    for path in sorted(glob.glob(os.path.join(folder, "*.repo"))):
        cp = configparser.RawConfigParser(strict=False)
        try:
            cp.read(path, encoding="utf-8")
        except (configparser.Error, OSError, UnicodeError) as exc:
            out.append({"id": os.path.basename(path), "source": "", "enabled": False, "tls": {}, "file": path,
                        "skip": "could not be read: %s" % exc})
            continue
        for rid in cp.sections():
            if rid == "main" or rid in seen:
                continue
            seen.add(rid)
            get = lambda k: expand_yum_vars((cp.get(rid, k, fallback="") or "").strip(), values)
            source = ""
            base = re.split(r"[\s,]+", get("baseurl"))[0]
            if base:
                source = base
            elif get("metalink"):
                source = "metalink+" + get("metalink")
            elif get("mirrorlist"):
                source = "mirrorlist+" + get("mirrorlist")
            repo = {"id": rid, "source": source, "file": path,
                    "enabled": get("enabled").lower() not in ("0", "false", "no"),
                    "tls": {"ca": get("sslcacert"), "cert": get("sslclientcert"), "key": get("sslclientkey")}}
            if not source:
                repo["skip"] = "no baseurl, metalink or mirrorlist"
            elif "$" in source:
                repo["skip"] = "has a variable this controller does not define: %s" % source
            elif _NO_BINARIES.search(rid):
                repo["off_by_default"] = True
            out.append(repo)
    return out


def display_source(source):
    m = _MIRROR.match(source)
    return m.group(2) if m else source


def _resolve_mirror(kind, url, tls, tmp):
    """A mirrorlist or metalink -> the repository URLs it offers, best first."""
    _download(url, tmp, tls)
    with open(tmp, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    if kind == "metalink":
        urls = [u.strip().split("/repodata/")[0] for u in re.findall(r"<url[^>]*>\s*(https?://[^<\s]+)\s*</url>", text)]
    else:
        urls = [l.strip() for l in text.splitlines() if l.strip().lower().startswith(("http://", "https://"))]
    if not urls:
        raise SourceError("%s lists no mirrors" % url)
    return urls


def _inside(url, base):
    """Is url under base? Compared cleaned up: mirrors can have // in their paths."""
    u, b = urllib.parse.urlsplit(url), urllib.parse.urlsplit(base)
    return (u.scheme, u.netloc) == (b.scheme, b.netloc) and \
        (posixpath.normpath(u.path) + "/").startswith(posixpath.normpath(b.path) + "/")


def cache_file(cache_dir, source):
    return os.path.join(cache_dir, hashlib.sha256(source.encode("utf-8")).hexdigest()[:24] + ".tsv.gz")


def _opener(tls, url):
    handlers = [urllib.request.ProxyHandler({})]            # internal server: never through a proxy
    if url.lower().startswith("https://"):
        ctx = ssl.create_default_context(cafile=tls.get("ca") or None)
        if tls.get("cert"):
            ctx.load_cert_chain(tls["cert"], tls.get("key") or None)
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


class _BusyServer(SourceError):
    """A failure worth trying again: the server was busy or dropped the connection."""


def _download(url, dest, tls, timeout=60):
    """Saves a URL to a file. A busy server gets two more tries, a moment apart; anything else, such
    as a wrong address or a refused connection, fails at once."""
    for wait in RETRY_WAITS + (0,):
        try:
            return _download_once(url, dest, tls, timeout)
        except _BusyServer:
            if not wait:
                raise
            time.sleep(wait)


def _download_once(url, dest, tls, timeout):
    try:
        with _opener(tls, url).open(url, timeout=timeout) as resp, open(dest, "wb") as out:
            want = resp.headers.get("Content-Length") or ""
            total = 0
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    if want.isdigit() and total < int(want):     # read(n) does not report a short download
                        raise _BusyServer("%s: the connection ended after %d of %s bytes" % (url, total, want))
                    return
                total += len(chunk)
                if total > MAX_DOWNLOAD:
                    raise SourceError("%s is larger than %d GiB" % (url, MAX_DOWNLOAD // 1024 ** 3))
                out.write(chunk)
    except urllib.error.HTTPError as exc:
        text = "%s: HTTP %d %s" % (url, exc.code, exc.reason)
        if exc.code in (429, 500, 502, 503, 504):
            raise _BusyServer(text)
        raise SourceError(text + (" (the repository may need a client certificate)" if exc.code in (401, 403) else ""))
    except http.client.HTTPException as exc:            # the connection ended part way through
        raise _BusyServer("%s: %s" % (url, exc.__class__.__name__))
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        text = "%s: %s" % (url, reason)
        if isinstance(reason, (ConnectionResetError, ConnectionAbortedError)):
            raise _BusyServer(text)
        raise SourceError(text)


def _decompressed(path):
    """A binary stream of a file's contents, whatever it is compressed with."""
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic[:2] == b"\x1f\x8b":
        return gzip.open(path, "rb")
    if magic[:4] == b"\xfd7zX":
        if lzma is None:
            raise SourceError("its package index is compressed with xz, which this Python cannot read")
        return lzma.open(path, "rb")
    if magic[:3] == b"BZh":
        if bz2 is None:
            raise SourceError("its package index is compressed with bzip2, which this Python cannot read")
        return bz2.open(path, "rb")
    if magic == b"\x28\xb5\x2f\xfd":
        tool = shutil.which("zstd")
        if not tool:
            raise SourceError("its package index is compressed with zstd, which is not installed here (dnf install zstd)")
        return subprocess.Popen([tool, "-dcq", path], stdout=subprocess.PIPE).stdout
    return open(path, "rb")


def _read_repomd(path):
    """(location, checksum type, checksum) of the package list a repomd.xml points to."""
    try:
        root = SafeET.parse(path).getroot()
    except (ET.ParseError, DefusedXmlException) as exc:
        raise SourceError("repomd.xml could not be read: %s" % exc)
    for data in root.findall(_REPO + "data"):
        if data.get("type") == "primary":
            loc = data.find(_REPO + "location")
            chk = data.find(_REPO + "checksum")
            if loc is not None and loc.get("href"):
                return loc.get("href"), (chk.get("type") if chk is not None else ""), \
                    ((chk.text or "").strip() if chk is not None else "")
    raise SourceError("repomd.xml does not list a package index (primary)")


def _verify(path, kind, want):
    if not kind or not want:
        return
    try:
        h = hashlib.new("sha1" if kind == "sha" else kind)
    except ValueError:
        return                                              # a checksum type this Python does not have
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    if h.hexdigest() != want:
        raise SourceError("the package index does not match the checksum in repomd.xml")


def _parse_primary(stream):
    """Yields (name, version-release, arch, build time, build host) from a primary.xml stream."""
    for _event, el in SafeET.iterparse(stream, events=("end",)):
        if el.tag != _COMMON + "package":
            continue
        ver, tm = el.find(_COMMON + "version"), el.find(_COMMON + "time")
        arch = el.findtext(_COMMON + "arch") or ""
        name = el.findtext(_COMMON + "name") or ""
        if name and ver is not None and arch != "src":
            host = ""
            fmt = el.find(_COMMON + "format")
            if fmt is not None:
                host = fmt.findtext(_RPMNS + "buildhost") or ""
            yield name, "%s-%s" % (ver.get("ver"), ver.get("rel")), arch, (tm.get("build") if tm is not None else "") or "", host
        el.clear()


def _parse_list(stream):
    """Yields the packages named in a text or CSV list (hammer package list, repoquery, ls *.rpm)."""
    for raw in stream:
        line = raw.decode("utf-8", "replace").strip()
        if not line or line.startswith("#"):
            continue
        for field in next(csv.reader([line])):
            m = _NEVRA.match(os.path.basename(field.strip()))
            if m and m.group("a") != "src":
                yield m.group("n"), "%s-%s" % (m.group("v"), m.group("r")), m.group("a"), "", ""
                break


def _entries_of_file(path):
    """Package entries of a local file: primary.xml in any compression, or a package list."""
    stream = _decompressed(path)
    try:
        head = stream.read(4096)
    finally:
        stream.close()
    stream = _decompressed(path)
    is_xml = b"<metadata" in head or b"<?xml" in head[:64]
    if is_xml and b"<repomd" in head:
        raise SourceError("%s is a repomd.xml: give the repository folder instead" % path)
    try:
        for row in (_parse_primary(stream) if is_xml else _parse_list(stream)):
            yield row
    except (ET.ParseError, DefusedXmlException) as exc:
        raise SourceError("%s could not be read: %s" % (path, exc))
    finally:
        stream.close()


def _local_repo_index(folder):
    """The package index file of a repository folder, checksum verified."""
    md = os.path.join(folder, "repodata", "repomd.xml")
    if not os.path.isfile(md):
        raise SourceError("%s has no repodata/repomd.xml" % folder)
    href, kind, want = _read_repomd(md)
    path = os.path.normpath(os.path.join(folder, href))
    if not path.startswith(os.path.normpath(folder) + os.sep):
        raise SourceError("repomd.xml in %s points outside the repository" % folder)
    if not os.path.isfile(path):
        raise SourceError("%s is listed in repomd.xml but missing" % path)
    _verify(path, kind, want)
    return path


def refresh_source(source, cache_dir, tls=None):
    """Reads one repository's package list into the cache. Returns the number of packages. On
    any failure the source's earlier list is left as it was."""
    tls = tls or {}
    os.makedirs(cache_dir, 0o750, exist_ok=True)
    final = cache_file(cache_dir, source)
    tmp = "%s.%d.part" % (final, os.getpid())
    idx = "%s.index" % tmp
    md = "%s.repomd" % tmp
    try:
        where = source
        mirror = _MIRROR.match(source)
        candidates = _resolve_mirror(mirror.group(1), mirror.group(2), tls, md)[:3] if mirror else [source]
        if source.lower().startswith("file://"):
            where = urllib.parse.unquote(urllib.parse.urlsplit(source).path)
        if is_url(candidates[0]):
            for n, where in enumerate(candidates):
                base = where if where.endswith("/") else where + "/"
                try:
                    if re.search(r"\.(xml|gz|xz|bz2|zst|csv|txt)$", urllib.parse.urlsplit(where).path, re.I):
                        _download(where, idx, tls)
                    else:
                        _download(urllib.parse.urljoin(base, "repodata/repomd.xml"), md, tls)
                        href, kind, want = _read_repomd(md)
                        url = urllib.parse.urljoin(base, href)
                        if not _inside(url, base):
                            raise SourceError("repomd.xml at %s points outside the repository" % where)
                        _download(url, idx, tls)
                        _verify(idx, kind, want)
                    break
                except SourceError:
                    if n == len(candidates) - 1:
                        raise
            path = idx
        else:
            local = os.path.abspath(os.path.expanduser(where))
            path = _local_repo_index(local) if os.path.isdir(local) else local
        count = 0
        seen = set()
        with gzip.open(tmp, "wt", encoding="utf-8") as out:
            out.write("#source\t%s\n#fetched\t%d\n" % (source, int(time.time())))
            for row in _entries_of_file(path):
                if row[:4] not in seen:
                    seen.add(row[:4])
                    out.write("\t".join(x.replace("\t", " ") for x in row) + "\n")
                    count += 1
        if not count:
            raise SourceError("no installable packages were found in %s" % display_source(source))
        os.replace(tmp, final)
        return count
    except _READ_ERRORS as exc:
        raise SourceError("%s: %s" % (display_source(source), exc))
    finally:
        for f in (tmp, idx, md):
            if os.path.exists(f):
                os.remove(f)


class Catalog(object):
    """What the Foreman repositories offer, from the cached lists of the given sources."""

    def __init__(self, cache_dir, sources, optional=()):
        self.optional = set(optional)   # not expected to be readable: a disabled yum repository
        self.builds = {}                # (name, version-release, arch) -> set of build times ("" = not known)
        self.versions = {}              # name -> set of version-release
        self.status = []                # dicts: source, fetched, packages (fetched 0 = never read)
        for src in sources:
            st = {"source": src, "fetched": 0, "packages": 0}
            self.status.append(st)
            try:
                with gzip.open(cache_file(cache_dir, src), "rt", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        f = line.rstrip("\n").split("\t")
                        if f[0] == "#fetched":
                            st["fetched"] = int(f[1])
                        elif not f[0].startswith("#") and len(f) >= 4:
                            self.builds.setdefault((f[0], f[1], f[2]), set()).add(f[3])
                            self.versions.setdefault(f[0], set()).add(f[1])
                            st["packages"] += 1
            except (IOError, OSError, EOFError, ValueError):
                st["fetched"] = st["packages"] = 0

    def missing(self):
        return [display_source(s["source"]) for s in self.status
                if not s["fetched"] and s["source"] not in self.optional]

    def missing_disabled(self):
        """Ticked repositories, disabled on the controller, that have no list."""
        return [display_source(s["source"]) for s in self.status if not s["fetched"] and s["source"] in self.optional]

    def oldest(self):
        got = [s["fetched"] for s in self.status if s["fetched"]]
        return min(got) if got else 0


# --------------------------------------------------------------------------- inventories
class HostInventory(object):
    def __init__(self):
        self.path = self.host = self.os = self.target = ""
        self.ips = []
        self.collected = 0
        self.fingerprint = ""
        self.keys = {}                  # short key id -> owner
        self.programs = [NO_PROGRAM]    # the program(s) this host is reported under
        self.rows = []                  # (name, verrel, arch, vendor, install, build, buildhost, sigkey)
        self.platform = "linux"         # or "windows": then rows is empty and software holds what it has
        self.software = []              # Windows software: (name, version, arch, vendor, install, "user" or "")


def read_inventory(path):
    """An inventory .tsv -> HostInventory, or None. Inventories from before 2.6 have no build host
    or signing key: those stay blank and the build time is still compared."""
    inv = HostInventory()
    inv.path = path
    header = False
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                f = line.rstrip("\r\n").split("\t")
                if f[0] == "#host":
                    header = True
                elif f[0] == "#meta":
                    for kv in f[1:]:
                        k, _s, v = kv.partition("=")
                        if k == "collected" and v.isdigit():
                            inv.collected = int(v)
                        elif k == "ips":
                            inv.ips = [a for a in v.split(",") if a]
                        elif k == "target":
                            inv.target = v
                        elif k == "rpmdb":
                            inv.fingerprint = v
                        elif (k == "platform" and v == "windows") or (k == "collector" and v == "winreg"):
                            inv.platform = "windows"
                elif f[0] == "#key" and len(f) >= 3:
                    inv.keys[f[1].lower()] = f[2]
                elif header and not f[0].startswith("#") and len(f) >= 12:
                    inv.host = inv.host or f[0]
                    if f[3] == "os":
                        inv.os = ("%s %s" % (f[1], f[2])).strip()
                    elif f[3] == "rpm":
                        inv.rows.append((f[4], f[5], f[6], f[7], f[10], f[11], f[12] if len(f) > 12 else "",
                                         f[13] if len(f) > 13 else ""))
                    elif f[3] == "win":
                        inv.software.append((f[4], f[5], f[6], f[7], f[10], f[13] if len(f) > 13 else ""))
    except (IOError, OSError):
        return None
    if inv.software and not inv.rows:
        inv.platform = "windows"
    return inv if header and inv.host and (inv.rows or inv.software) else None


def linux_only(inventories):
    """The inventories of RPM-based hosts: what the repositories and signing keys can be compared with."""
    return [i for i in inventories if i.platform != "windows"]


def read_inventories(folder):
    """Every usable inventory in a folder, each machine once (the newest copy). Windows hosts too:
    linux_only() leaves them out."""
    best = {}
    try:
        names = sorted(n for n in os.listdir(folder) if n.endswith(".tsv"))
    except OSError:
        return []
    for n in names:
        inv = read_inventory(os.path.join(folder, n))
        if inv is None:
            continue
        key = (inv.host.lower(), inv.fingerprint or inv.path)
        if key not in best or inv.collected > best[key].collected:
            best[key] = inv
    return sorted(best.values(), key=lambda i: i.host.lower())


# --------------------------------------------------------------------------- the check
def _key_trusted(key, trusted):
    return any(key.endswith(t) or t.endswith(key) for t in trusted)


def repo_keys(inventories, catalog, extra_trusted=()):
    """(trusted keys, keys seen on repository packages). Keys on packages that match Foreman are the
    keys Foreman content is signed with. A match by name and version alone (a plain package list)
    is weaker: used only when nothing better."""
    extra = [k.strip().lower() for k in extra_trusted if k.strip()]
    verified, nameonly = set(), set()
    for inv in inventories:
        for name, verrel, arch, _v, _i, build, _h, key in inv.rows:
            got = catalog.builds.get((name, verrel, arch))
            if got and key and key != UNSIGNED:
                if build and build in got:
                    verified.add(key)
                elif "" in got or not build:
                    nameonly.add(key)
    seen = verified or nameonly
    return set(seen) | set(extra), seen


def run_check(inventories, catalog, extra_trusted=(), hide=None):
    """Returns a dict with: findings, keys, counts, by_os, warnings, hosts, oldest, newest. hide((name, version-release, arch,
    signature, build time)) -> True: a finding that is left out and counted (Astra Approved Software or the whitelist), and kept
    apart as hidden_findings, for when it is taken off the list."""
    inventories = linux_only(inventories)
    trusted, seen_on_foreman = repo_keys(inventories, catalog, extra_trusted)
    extra = [k for k in extra_trusted if k.strip()]

    owners = {}
    for inv in inventories:
        owners.update(inv.keys)

    def owner_of(key):
        return owners.get(key[-8:], "") if key and key != UNSIGNED else ""

    def classify(name, verrel, arch, build, key):
        got = catalog.builds.get((name, verrel, arch))
        if got:
            if build and build in got or "" in got or not build:
                return "", ""
            return OUTSIDE, "Same version as Foreman but a different build (rebuilt or altered package)"
        where = "No package with this name in Foreman" if name not in catalog.versions else \
            "This version is not in Foreman"
        if not key:
            return REVIEW, where + "; signing key not collected yet (scan again to judge it)"
        if key == UNSIGNED:
            return OUTSIDE, where + "; the package is not signed"
        if _key_trusted(key, trusted):
            return REVIEW, where + "; signed with a trusted key (version removed from Foreman, or install media?)"
        return OUTSIDE, where + "; signed with a key not seen on Foreman packages"

    counts = collections.Counter()
    found = {}
    left_out = {}
    keys = {}
    by_os = {}
    for inv in inventories:
        osrow = by_os.setdefault(inv.os or "Unknown", {"hosts": 0, "packages": 0, "matched": 0})
        osrow["hosts"] += 1
        for name, verrel, arch, vendor, install, build, bhost, key in inv.rows:
            result, why = classify(name, verrel, arch, build, key)
            hidden = bool(result and hide is not None and hide((name, verrel, arch, key, build)))
            osrow["packages"] += 1
            if not result:
                osrow["matched"] += 1
            counts[HIDDEN if hidden else (result or "In Foreman")] += 1
            kk = keys.setdefault(key or "", {"key": key or "", "owner": owner_of(key), "packages": set(), "hosts": set(),
                                             "trusted": bool(key and key != UNSIGNED and _key_trusted(key, trusted))})
            kk["packages"].add((name, verrel, arch))
            kk["hosts"].add(inv.path)
            if not result:
                continue
            for program in inv.programs:
                f = (left_out if hidden else found).setdefault((program, name, verrel, arch, build, key), {
                    "program": program, "result": result, "name": name, "version": verrel, "arch": arch,
                    "vendor": vendor, "key": key, "owner": owner_of(key), "why": why, "hosts": [], "first": "",
                    "built": build, "buildhost": bhost, "foreman": sorted(catalog.versions.get(name, ()))[-3:]})
                f["hosts"].append(inv)
                if install.isdigit() and (not f["first"] or int(install) < int(f["first"])):
                    f["first"] = install
    order = {OUTSIDE: 0, REVIEW: 1}
    in_order = lambda f: (f["program"].lower(), order[f["result"]], f["name"].lower(), f["version"])
    findings = sorted(found.values(), key=in_order)
    warnings = []
    for os_name, row in sorted(by_os.items()):
        if row["packages"] and row["matched"] * 2 < row["packages"]:
            warnings.append("%s: only %d%% of its packages matched. The repositories for this OS may be missing from "
                            "the list, so its results are not reliable."
                            % (os_name, row["matched"] * 100 // row["packages"]))
    if catalog.missing():
        warnings.append("Never read, so its packages count as not in Foreman: " + ", ".join(catalog.missing()))
    unread = len(catalog.missing_disabled())
    if unread:
        warnings.append("%d %s disabled on the controller %s selected to sync but %s no list, so %s packages count as not "
                        "in Foreman." % (unread, "repository" if unread == 1 else "repositories",
                                         "is" if unread == 1 else "are", "has" if unread == 1 else "have",
                                         "its" if unread == 1 else "their"))
    if not seen_on_foreman and not extra:
        warnings.append("No installed package with a signing key matched Foreman, so no key could be trusted.")
    if any(not r[7] for inv in inventories for r in inv.rows):
        warnings.append("Some inventories are from before version 2.6 and have no signing keys. Scan them again.")
    times = [i.collected for i in inventories if i.collected]
    return {"findings": findings, "hidden_findings": sorted(left_out.values(), key=in_order),
            "keys": sorted(keys.values(), key=lambda k: (-len(k["packages"]), k["key"])),
            "counts": counts, "by_os": by_os, "warnings": warnings, "hosts": len(inventories),
            "oldest": min(times) if times else 0, "newest": max(times) if times else 0}


# --------------------------------------------------------------------------- RPMs not signed by the repositories
def unique_inventories(paths):
    """The inventories in these files, each machine once (the newest copy)."""
    best = {}
    for p in paths:
        inv = read_inventory(p)
        if inv is not None:
            key = (inv.host.lower(), inv.fingerprint or inv.path)
            if key not in best or inv.collected > best[key].collected:
                best[key] = inv
    return list(best.values())


def saved_host_inventories(saved_hosts, latest):
    """Saved scans hold no signing data, so a report built from them (Combine, Compare) takes it from
    each host's latest inventory, for the packages that host had in the saved scan. A host with no
    such inventory, or whose packages have changed since, has fewer rows or none."""
    by_name, by_ip = {}, {}
    for inv in latest:
        by_name.setdefault(inv.host.lower(), inv)
        for a in inv.ips:
            by_ip.setdefault(a, inv)
    out = []
    for h in saved_hosts:
        src = by_name.get((h.orig or h.name).lower()) or by_name.get(h.name.lower()) or \
            next((by_ip[a] for a in sorted(h.ips()) if a in by_ip), None)
        inv = HostInventory()
        inv.host, inv.ips = h.name, sorted(h.ips())
        # Windows software needs no signing data: the saved scan itself says what the host had.
        inv.software = [(r[1], r[2], r[3], r[4], r[7], "") for r in h.rows if r[0] == "win"]
        if src is not None and src.platform == "windows":       # a saved scan does not say which were one user's own
            own = set(x[:3] for x in src.software if x[5])
            inv.software = [x[:5] + ("user" if x[:3] in own else "",) for x in inv.software]
        if inv.software or h.meta.get("platform") == "windows" or h.meta.get("collector") == "winreg":
            inv.platform = "windows"
            inv.ips = inv.ips or (src.ips if src is not None else [])
        elif src is not None:
            had = set((r[1], r[2]) for r in h.rows)
            inv.rows = [r for r in src.rows if (r[0], r[1]) in had]
            inv.keys = src.keys
            inv.ips = inv.ips or src.ips
        out.append(inv)
    return out


def not_signed(inventories, catalog, trusted, unsigned_only=False, windows=False):
    """Installed RPMs that are unsigned, or signed with a key the repositories do not use, one row
    per program, host and package (build_xlsx.NOT_SIGNED_COLUMNS). Returns (rows, stats). An RPM with no
    signing data (collected before 2.6) cannot be judged and is only counted.

    Windows hosts are left out altogether: they have no repository or signing key to compare with. windows: list
    every program on them too, with WINDOWS_SIGNATURE as its Signature, for the approved list and the whitelist to
    judge (swb_approved.mark). The menu did that until 3.3.0 and no longer does."""
    rows = []
    windows_hosts = [i for i in inventories if i.platform == "windows"]
    inventories = linux_only(inventories)
    stats = {"hosts": len(inventories) + (len(windows_hosts) if windows else 0), "no_data": 0, "unsigned": 0,
             "other_key": 0, "hosts_affected": 0}
    if windows:
        stats["windows_hosts"] = len(windows_hosts)
        for inv in windows_hosts:
            for name, version, arch, vendor, install, scope in inv.software:
                for program in inv.programs:
                    rows.append([program, inv.host, ", ".join(inv.ips), name, version, arch, vendor,
                                 WINDOWS_PER_USER if scope else WINDOWS_SIGNATURE, "", "", "", install, "", ""])
    owners = {}
    for inv in inventories:
        owners.update(inv.keys)
    for inv in sorted(inventories, key=lambda i: i.host.lower()):
        affected = False
        if not any(r[7] for r in inv.rows):
            stats["no_data"] += 1
        for name, verrel, arch, vendor, install, build, bhost, key in inv.rows:
            if not key or (key != UNSIGNED and (unsigned_only or _key_trusted(key, trusted))):
                continue
            got = catalog.builds.get((name, verrel, arch))
            inrepo = "No" if not got else ("Yes" if not build or build in got or "" in got else "Other build")
            sig = "Unsigned" if key == UNSIGNED else "Key not used by the repositories"
            stats["unsigned" if key == UNSIGNED else "other_key"] += 1
            affected = True
            for program in inv.programs:
                rows.append([program, inv.host, ", ".join(inv.ips), name, verrel, arch, vendor, sig,
                             "" if key == UNSIGNED else key, "" if key == UNSIGNED else owners.get(key[-8:], ""),
                             inrepo, install, build, bhost])
        stats["hosts_affected"] += 1 if affected else 0
    rows.sort(key=lambda r: (r[0].lower(), r[1].lower(), r[3].lower(), r[4]))
    return rows, stats


def write_not_signed(path, rows, stats, note="", basis=""):
    """The file build_baseline.sh --not-signed reads."""
    os.makedirs(os.path.dirname(path), 0o750, exist_ok=True)
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        for k, v in stats.items():
            fh.write("#%s\t%s\n" % (k, v))
        fh.write("#note\t%s\n#basis\t%s\n" % (note, basis))
        for r in rows:
            fh.write("\t".join(x.replace("\t", " ").replace("\n", " ") for x in r) + "\n")


def write_not_signed_csv(path, rows, hidden, approved=False):
    """rpms_not_signed_by_repo.csv. approved: the rows hold the approval columns too, and those on a list are left out."""
    import build_xlsx as X
    plain = X.parse_hidden("|".join(sorted(hidden)))["unsigned"]
    _write_signing_csv(path, X.flagged_rows(rows) if approved else rows, X.signing_columns(plain, {"approved": approved}))


def write_unapproved_csv(path, rows, hidden):
    """unapproved_software.csv: the rows not signed by the repositories, not in Astra Approved Software and not whitelisted."""
    import build_xlsx as X
    plain = X.parse_hidden("|".join(sorted(hidden)))["unsigned"]
    _write_signing_csv(path, X.flagged_rows(rows), X.signing_columns(plain, {"approved": True}, flagged_only=True))


def read_not_signed_rows(path):
    """A report's not_signed.tsv -> (all its rows, the flagged ones). Empty when it has none."""
    import build_xlsx as X
    try:
        rows = X.read_not_signed(path)[1]
    except (IOError, OSError):
        return [], []
    return rows, X.flagged_rows(rows)


def flagged_only(rows):
    import build_xlsx as X
    return X.flagged_rows(rows)


def _write_signing_csv(path, rows, keep):
    with open(path, "w", newline="", encoding="utf-8", errors="replace") as fh:
        w = csv.writer(fh)
        w.writerow([name for _i, name in keep])
        for r in rows:
            w.writerow([when_text(r[i], r) if name in ("Installed", "Built") else _csv_text(r[i]) for i, name in keep])


def _csv_text(text):
    """A package's vendor, build host and so on are whatever its builder wrote, and these files are opened in
    Excel: a value starting like a formula is kept as text."""
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


# --------------------------------------------------------------------------- reports
def _date(epoch):
    return time.strftime("%Y-%m-%d", time.localtime(int(epoch))) if str(epoch).isdigit() else ""


def _uniq(values):
    return "; ".join(sorted(set(v for v in values if v)))


def finding_row(f):
    return {"Program": f["program"], "Result": f["result"], "Package": f["name"], "Version": f["version"], "Arch": f["arch"],
            "Vendor": f["vendor"], "Signing Key": f["key"] or "not collected", "Key Owner": f["owner"],
            "Foreman Has": ", ".join(f["foreman"]) or "none", "Why": f["why"], "Host Count": len(f["hosts"]),
            "First Installed": _date(f["first"]), "Built": _date(f["built"]), "Build Host": f["buildhost"],
            "Hostname(s)": _uniq(i.host for i in f["hosts"]),
            "IP Address(es)": _uniq(a for i in f["hosts"] for a in i.ips)}


def visible_columns(hidden):
    return [c for c in COLUMNS if c in REQUIRED or "source:%s" % c not in hidden]


def write_reports(res, catalog, out_dir, title, label, hidden, work_dir=None, not_signed_file=""):
    """Writes the workbook and CSV, honoring the hidden report columns. Returns the workbook's path.
    Host names go only to work_dir (not copied or exported), for the on-screen host list."""
    import build_xlsx as X
    cols = visible_columns(hidden)
    rows = [finding_row(f) for f in res["findings"]]
    stamp = time.strftime("%Y-%m-%d")
    safe = lambda t: re.sub(r"[^A-Za-z0-9._-]+", "_", t).strip("_")
    base = "%s_RPM_Source_Check_%s%s" % (safe(title), safe(label) + "_" if label else "", stamp)
    with open(os.path.join(out_dir, "rpm_source_check.csv"), "w", newline="", encoding="utf-8", errors="replace") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in rows:
            w.writerow([r[c] for c in cols])

    book = X.Book(title, ("RPM Source Check" + (" - " + label if label else "")))
    s1 = X.Sheet("Summary")
    s1.header_text = book.full_title
    sw = X.SummaryWriter(book, s1)
    sw.title_block("BETA check   |   Generated %s" % time.strftime("%B %d, %Y %H:%M"))
    c = res["counts"]
    sw.section("Results", ["Result", "", "Installed Packages"])
    sw.metric_rows([("Likely outside", c.get(OUTSIDE, 0), 3), ("Review", c.get(REVIEW, 0), 3)] +
                   ([("Hidden (approved or whitelisted)", c.get(HIDDEN, 0), 3)] if c.get(HIDDEN) else []) +
                   [("In Foreman", c.get("In Foreman", 0), 3)])
    sw.r += 1
    sw.section("Scope", ["Field", "Value", ""])
    sw.field_rows([("Hosts", str(res["hosts"])), ("Inventories From", "%s to %s" % (_date(res["oldest"]), _date(res["newest"]))),
                   ("Repositories", str(len(catalog.status))),
                   ("Repository Lists Read", _date(catalog.oldest()) or "never")])
    sw.section("By Operating System", ["Operating System", "Hosts", "Packages in Foreman"])
    sw.table_rows([(k, v["hosts"], "%d of %d" % (v["matched"], v["packages"])) for k, v in sorted(res["by_os"].items())],
                  ["text", 3, "text"])
    ns_meta, ns_rows = X.read_not_signed(not_signed_file)
    X.not_signed_summary(sw, ns_meta, ns_rows)
    for t in res["warnings"]:
        sw.note("WARNING: " + t, 30)
    sw.note("Beta. Compares what is installed with the Foreman repository lists, build time included. A package "
            "copied in by hand that is identical to one in Foreman cannot be told apart from it, and a package "
            "removed from Foreman since it was installed shows as Review.", 44)
    sw.finish()

    s2 = X.Sheet("RPM Source Check")
    s2.header_text = book.full_title
    st = book.st
    for j, col in enumerate(cols, 1):
        s2.set(1, j, col, book.hdr)
    width = dict((col, len(col) + 2) for col in cols)
    for i, r in enumerate(rows):
        for j, col in enumerate(cols, 1):
            s2.set(i + 2, j, r[col], st.get(fill=X.Book.band(i), border=True, halign="left"))
            width[col] = max(width[col], len(u"%s" % r[col]) + 2)
    s2.widths = dict((j, float(min(width[col], 70))) for j, col in enumerate(cols, 1))
    s2.freeze = (2, 2)
    if rows:
        s2.autofilter = "A1:%s%d" % (X.col_letter(len(cols)), len(rows) + 1)

    s3 = X.Sheet("Signing Keys")
    s3.header_text = book.full_title
    khead = ["Signing Key", "Key Owner", "Trusted", "Packages", "Hosts"]
    for j, col in enumerate(khead, 1):
        s3.set(1, j, col, book.hdr)
    for i, k in enumerate(res["keys"]):
        vals = [k["key"] or "not collected", k["owner"], "Yes" if k["trusted"] else "No", len(k["packages"]), len(k["hosts"])]
        for j, v in enumerate(vals, 1):
            s3.set(i + 2, j, v, st.get(fill=X.Book.band(i), border=True, halign="left"))
    s3.widths = {1: 20.0, 2: 70.0, 3: 10.0, 4: 11.0, 5: 9.0}
    s3.freeze = (1, 2)
    xlsx = os.path.join(out_dir, base + ".xlsx")
    tabs = [s1, s2, s3]
    tabs += X.not_signed_sheets(book, ns_rows, X.parse_hidden("|".join(sorted(hidden)))["unsigned"], "yyyy-mm-dd", ns_meta)
    X.save_workbook(xlsx, tabs, st, book.full_title)

    if work_dir:
        os.makedirs(work_dir, 0o750, exist_ok=True)
        with open(os.path.join(work_dir, "source_hosts.tsv"), "w", encoding="utf-8", errors="replace") as fh:
            for f in res["findings"] + res.get("hidden_findings", []):
                for inv in f["hosts"]:
                    fh.write("\t".join((f["program"], f["result"], f["name"], f["version"], f["arch"], inv.host, ",".join(inv.ips),
                                        f["buildhost"], f["why"], f["key"] or "", f["built"] or "")) + "\n")
        if res.get("hidden_findings"):
            with open(os.path.join(work_dir, HIDDEN_FINDINGS), "w", encoding="utf-8") as fh:
                json.dump([{"cells": finding_row(f), "identity": [f["name"], f["version"], f["arch"], f["key"], f["built"]]}
                           for f in res["hidden_findings"]], fh)
    return xlsx


def read_hidden_findings(work_dir):
    """What write_reports kept of the findings it left out: [(cells by column, identity)]. Empty for a report that has none."""
    try:
        with open(os.path.join(work_dir, HIDDEN_FINDINGS), encoding="utf-8") as fh:
            return [(item["cells"], tuple(item["identity"])) for item in json.load(fh)]
    except (IOError, OSError, ValueError, KeyError, TypeError):
        return []


def _distinct(res, result):
    """Package versions with this result, each counted once however many programs have it."""
    return len(set((f["name"], f["version"], f["arch"], f["built"], f["key"]) for f in res["findings"]
                   if f["result"] == result))


def summary_counts(res):
    c = res["counts"]
    return {"outside": c.get(OUTSIDE, 0), "review": c.get(REVIEW, 0), "foreman": c.get("In Foreman", 0),
            "hidden": c.get(HIDDEN, 0), "outside_titles": _distinct(res, OUTSIDE),
            "review_titles": _distinct(res, REVIEW), "hosts": res["hosts"]}


# --------------------------------------------------------------------------- command line
def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="RPM source check (beta): installed packages not in the Foreman repositories.")
    ap.add_argument("--repo", action="append", default=[], help="repository URL or folder, primary.xml, or package list")
    ap.add_argument("--yum-repos", action="store_true", help="also every repository in /etc/yum.repos.d on this machine")
    ap.add_argument("--inventory", required=True, help="folder of host inventories (*.tsv)")
    ap.add_argument("--out", required=True, help="folder for the reports")
    ap.add_argument("--cache", help="folder for the repository lists (default: <out>/.data/catalog)")
    ap.add_argument("--trusted-key", action="append", default=[], help="signing key ID to trust")
    ap.add_argument("--ca"), ap.add_argument("--cert"), ap.add_argument("--key")
    ap.add_argument("--title", default="Linux Software Baseline")
    ap.add_argument("--show-hosts", action="store_true", help="put host names and addresses in the reports")
    a = ap.parse_args(argv)
    os.umask(0o027)
    os.makedirs(a.out, 0o750, exist_ok=True)
    work = os.path.join(a.out, ".data")
    cache = a.cache or os.path.join(work, "catalog")
    bad = 0
    tls = {"ca": a.ca, "cert": a.cert, "key": a.key}
    jobs = [(src, tls, True) for src in a.repo]
    if a.yum_repos:
        jobs += [(r["source"], dict(tls, **dict((k, v) for k, v in r["tls"].items() if v)), r["enabled"])
                 for r in yum_repos() if not r.get("skip") and not r.get("off_by_default")]
    if not jobs:
        ap.error("give --repo or --yum-repos")
    for src, src_tls, needed in jobs:
        try:
            print("%s: %d packages" % (display_source(src), refresh_source(src, cache, src_tls)))
        except (SourceError, ssl.SSLError, OSError, ValueError) as exc:
            print("%s: %s" % ("ERROR" if needed else "not read (disabled)", exc), file=sys.stderr)
            bad += 1 if needed else 0
    catalog = Catalog(cache, [j[0] for j in jobs], [j[0] for j in jobs if not j[2]])
    inventories = read_inventories(a.inventory)
    if not inventories or not catalog.builds:
        print("ERROR: %s" % ("no inventories in " + a.inventory if not inventories else "no repository could be read"),
              file=sys.stderr)
        return 1
    res = run_check(inventories, catalog, a.trusted_key)
    hidden = set() if a.show_hosts else set("source:%s" % c for c in ("Hostname(s)", "IP Address(es)", "Build Host"))
    xlsx = write_reports(res, catalog, a.out, a.title, "", hidden, work)
    with open(os.path.join(a.out, "run_info.json"), "w", encoding="utf-8") as fh:
        json.dump(dict(summary_counts(res), type="source", user=getpass.getuser(), finished=int(time.time())), fh)
    s = summary_counts(res)
    print("%d hosts: %d likely outside, %d to review, %d in Foreman (installed packages)"
          % (s["hosts"], s["outside"], s["review"], s["foreman"]))
    for w in res["warnings"]:
        print("WARNING: %s" % w)
    print("Report: %s" % xlsx)
    return 2 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
