#!/usr/bin/env python3
"""swb_rpm.py - the one query a scan runs on an endpoint, and everything done
with its output here on the controller.

The only program a scan runs on an endpoint is rpm:

    rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\t%{SUMMARY}\\t%{LICENSE}\\t%{INSTALLTIME}\\t%{BUILDTIME}\\t
                 %{BUILDHOST}\\t%{RSAHEADER:pgpsig}\\t%{DSAHEADER:pgpsig}\\t%{SIGPGP:pgpsig}\\t%{SIGGPG:pgpsig}\\n'

(the menu's login shell echoes a marker first, a shell built-in that starts no
program, so the controller knows the password worked). Everything else is
worked out on the controller, from that package list:

  operating system  name, version and vendor from the OS release package
                    (redhat-release, rocky-release, ...), architecture from the
                    kernel package, install date from basesystem
  host name         the name an earlier scan of the same address recorded, when
                    the package list shows it is still the same installation;
                    else the name the host is listed by; else forward-confirmed
                    reverse DNS; else the address itself
  IP addresses      the address scanned, plus the ones that earlier scan recorded
  clean-up          gpg-pubkey entries (signing keys, not software) left out of the
                    package rows and kept as "#key" lines, "(none)" blanked, rows sorted
  package source    the build host and signing key of each package, for the RPM
                    source check (lib/swb_source.py)

The inventory written has the layout collect_software.sh writes, so
build_baseline.sh, history, comparisons and combined reports work unchanged.

As a script it converts one host's rpm output (stdin) for the Ansible playbook:

    python3 swb_rpm.py --target web01 --out /opt/sw_baseline/web01.tsv < rpm-output
    python3 swb_rpm.py --print-command        the command line the playbook runs on a host

Standard library only, Python 3.6+.
"""

import collections
import hashlib
import os
import re
import shlex
import socket
import sys
import threading
import time

# rpm expands \t and \n itself; the shell passes them through inside single quotes.
QUERY_FORMAT = (r"%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{SUMMARY}\t%{LICENSE}"
                r"\t%{INSTALLTIME}\t%{BUILDTIME}\t%{BUILDHOST}"
                r"\t%{RSAHEADER:pgpsig}\t%{DSAHEADER:pgpsig}\t%{SIGPGP:pgpsig}\t%{SIGGPG:pgpsig}\n")
QUERY_FIELDS = 13
INV_HEADER = ("#host\tos_name\tos_version\ttype\tname\tversion\tarch\tvendor\tsummary\tlicense\t"
              "install_epoch\tbuild_epoch\tbuild_host\tsig_key")
UNSIGNED = "unsigned"                   # sig_key of a package with no signature ("" = not collected)
SOURCE = "rpm-qa"                       # the "collector" value of inventories made here
SOFTWARE_TYPES = ("rpm", "win")         # the "type" of a software row: an RPM, or Windows software (lib/swb_win.py)

Package = collections.namedtuple("Package", "name version arch vendor summary license installtime buildtime "
                                            "buildhost sigkey")

# OS release package -> (NAME as /etc/os-release has it, how VERSION_ID is formed, vendor if the package has none).
# First match wins, so a rebuild's own release package is used before a Red Hat compatibility one.
RELEASE_PACKAGES = (
    ("oraclelinux-release", "Oracle Linux Server", "plain", "Oracle America"),
    ("rocky-release", "Rocky Linux", "plain", "Rocky Enterprise Software Foundation"),
    ("almalinux-release", "AlmaLinux", "plain", "AlmaLinux"),
    ("centos-stream-release", "CentOS Stream", "major", "CentOS"),
    ("centos-linux-release", "CentOS Linux", "centos", "CentOS"),
    ("centos-release", "CentOS Linux", "centos", "CentOS"),
    ("sl-release", "Scientific Linux", "plain", "Scientific Linux"),
    ("eurolinux-release", "EuroLinux", "plain", "EuroLinux"),
    ("el-release", "EuroLinux", "plain", "EuroLinux"),
    ("redhat-release", "Red Hat Enterprise Linux", "plain", "Red Hat, Inc."),
    ("redhat-release-server", "Red Hat Enterprise Linux Server", "plain", "Red Hat, Inc."),
    ("redhat-release-workstation", "Red Hat Enterprise Linux Workstation", "plain", "Red Hat, Inc."),
    ("redhat-release-client", "Red Hat Enterprise Linux Client", "plain", "Red Hat, Inc."),
    ("redhat-release-computenode", "Red Hat Enterprise Linux ComputeNode", "plain", "Red Hat, Inc."),
    ("fedora-release-common", "Fedora Linux", "major", "Fedora Project"),
    ("fedora-release", "Fedora Linux", "major", "Fedora Project"),
)
_RELEASE_BY_NAME = dict((r[0], r) for r in RELEASE_PACKAGES)
# The running architecture (uname -m) is the kernel's; containers have none, so then bash, rpm or glibc.
_ARCH_PACKAGES = ("kernel-core", "kernel", "kernel-uek-core", "kernel-uek", "kernel-rt-core", "kernel-rt",
                  "bash", "rpm", "glibc")
_ARCH_ORDER = ("x86_64", "aarch64", "ppc64le", "s390x", "ppc64", "i686", "i586", "i386")
GENERIC_HOSTNAMES = ("localhost", "localhost.localdomain", "localhost4", "localhost6",
                     "localhost4.localdomain4", "localhost6.localdomain6", "localhost.local")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
# rpm's messages when the account cannot open the package database (bdb on RHEL 7/8, sqlite on 9+)
_KEY_ID_RE = re.compile(r"Key ID ([0-9A-Fa-f]{8,40})")
_RPMDB_ERROR_RE = re.compile(r"(?i)(cannot open packages (index|database)|unable to open sqlite database|"
                             r"rpmdb|db5 error|db_env|failed to open)")


def is_ipv4(text):
    return bool(_IPV4_RE.match(text or ""))


def clean_field(text):
    """What collect_software.sh does to a field: no tabs or line breaks."""
    return re.sub(r"[\t\r\n]", "", u"%s" % (text or ""))


def rpm_command(sudo=False):
    """The command line the endpoint's login shell runs: rpm and nothing else (exec, so the shell
    is replaced by rpm). With sudo it is "sudo -k -S -p '' rpm ...": sudo reads the password from
    the SSH session (one line, sent by the controller only when it is this host's turn), -k keeps
    sudo from caching it, -p '' prints no prompt."""
    cmd = "rpm -qa --qf %s" % shlex.quote(QUERY_FORMAT)
    if sudo:
        cmd = "sudo -k -S -p '' " + cmd
    return "LC_ALL=C exec " + cmd


# --------------------------------------------------------------------------- parsing
def signature_key(fields):
    """The key ID from rpm's signature fields, the first one that has a signature; UNSIGNED if none."""
    for f in fields:
        m = _KEY_ID_RE.search(f or "")
        if m:
            return m.group(1).lower()
    return UNSIGNED


def key_owner(summary):
    """A gpg-pubkey package's summary, without rpm's decoration (it differs between RHEL versions)."""
    s = (summary or "").strip()
    m = re.match(r"^gpg\((.*)\)$", s)
    if m:
        s = m.group(1)
    return re.sub(r"\s+public key$", "", s)


def parse_rpm_output(text):
    """rpm's output -> ([Package], [other lines]). Anything that is not a package row (an
    error message, login-script output) goes to the second list."""
    rows, other = [], []
    for line in (text or "").replace("\r", "").split("\n"):
        if not line.strip():
            continue
        f = line.split("\t")
        if len(f) < 8:
            other.append(line)
            continue
        tail = 8 if len(f) >= QUERY_FIELDS else 3    # fields after the summary, in this query or an 8-field one
        if len(f) > tail + 5:                        # a tab inside a field: almost certainly the summary
            f = f[:4] + [" ".join(f[4:len(f) - tail])] + f[len(f) - tail:]
        f = ["" if x == "(none)" else x for x in f]
        if not f[0] or not (f[6].isdigit() or f[6] == "") or not (f[7].isdigit() or f[7] == ""):
            other.append(line)
            continue
        if len(f) >= QUERY_FIELDS:
            rows.append(Package(*(f[:9] + [signature_key(f[9:13])])))
        else:
            rows.append(Package(*(f[:8] + ["", ""])))
    return rows, other


def rpmdb_error(text):
    """True when rpm's messages say the package database could not be opened."""
    return bool(_RPMDB_ERROR_RE.search(text or ""))


def fingerprint(packages):
    """A short digest of the package list with install times: the same on two addresses of one
    machine collected together, different on two machines unless one is an untouched clone."""
    h = hashlib.sha256()
    for k in sorted("%s\t%s\t%s\t%s" % (p.name, p.version, p.arch, p.installtime) for p in packages):
        h.update(k.encode("utf-8", "replace") + b"\n")
    return h.hexdigest()[:16]


# --------------------------------------------------------------------------- operating system
def _plain_version(version, release):
    if re.match(r"^\d+(\.\d+)*$", version or ""):
        return version
    m = re.match(r"^(\d+)(\.\d+)?", release or "")          # RHEL 6: redhat-release-server-6Server-6.10.0...
    return m.group(0) if m else (version or "Unknown")


def _centos_version(version, release):
    """CentOS puts the full release (7.9.2009, 8.5.2111) in /etc/redhat-release; the package has
    it as version 7 / release 9.2009.1.el7, or version 8.5 / release 1.2111.el8."""
    parts = (release or "").split(".")
    for i, p in enumerate(parts):
        if re.match(r"^\d{4}$", p):
            base = version
            if "." not in base and i >= 1 and parts[i - 1].isdigit():
                base = "%s.%s" % (base, parts[i - 1])
            return "%s.%s" % (base, p)
    return _plain_version(version, release)


def os_identity(packages):
    """(name, version, vendor, arch, install epoch, release package) as collect_software.sh
    would have read them from /etc/os-release, uname -m and basesystem."""
    by_name = {}
    for p in packages:
        by_name.setdefault(p.name, []).append(p)
    name, version, vendor, rel_pkg = "Unknown", "Unknown", "", None
    for pkg_name, os_name, rule, default_vendor in RELEASE_PACKAGES:
        if pkg_name in by_name:
            rel_pkg = by_name[pkg_name][0]
            ver, _sep, rel = rel_pkg.version.partition("-")
            name = os_name
            if rule == "major":
                version = ver.split(".")[0] or "Unknown"
            elif rule == "centos":
                version = _centos_version(ver, rel)
            else:
                version = _plain_version(ver, rel)
            vendor = rel_pkg.vendor or default_vendor
            break
    if rel_pkg is None:
        # Not a release package this table knows: one whose summary reads "<OS> release file(s)".
        for p in sorted(packages):
            m = re.match(r"(?i)^(.+?)\s+release files?$", p.summary or "")
            if p.name.endswith("-release") and m and "repo" not in p.summary.lower():
                rel_pkg = p
                ver, _sep, rel = p.version.partition("-")
                name, version, vendor = m.group(1), _plain_version(ver, rel), p.vendor or m.group(1)
                break
    if not vendor:
        vendor = name
    arch = ""
    for pkg_name in _ARCH_PACKAGES:
        archs = [p.arch for p in by_name.get(pkg_name, []) if p.arch and p.arch != "noarch"]
        if archs:
            arch = sorted(archs, key=lambda a: (_ARCH_ORDER.index(a) if a in _ARCH_ORDER else 99, a))[0]
            break
    install = ""
    for p in by_name.get("basesystem", []):
        if p.installtime.isdigit():
            install = p.installtime
            break
    return {"name": name, "version": version, "vendor": vendor, "arch": arch, "install": install,
            "release": rel_pkg}


# --------------------------------------------------------------------------- earlier inventory
def read_inventory(path):
    """An inventory .tsv (collect_software.sh or this module) -> dict, or None."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:     # -sig: a file from PowerShell starts with a mark
            text = fh.read()
    except (IOError, OSError):
        return None
    info = {"host": "", "meta": {}, "os": None, "keys": set(), "versions": {}}
    header = False
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if line.startswith("#host\t"):
            header = True
            continue
        if line.startswith("#meta\t"):
            for kv in line.split("\t")[1:]:
                k, _sep, v = kv.partition("=")
                if k:
                    info["meta"][k] = v
            continue
        if not header or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) < 12:
            continue
        if f[3] == "os":
            info["host"] = info["host"] or f[0]
            info["os"] = {"name": f[1], "version": f[2], "arch": f[6], "vendor": f[7], "install": f[10]}
        elif f[3] in SOFTWARE_TYPES:
            info["host"] = info["host"] or f[0]
            info["keys"].add((f[4], f[5], f[6], f[10]))
            info["versions"].setdefault(f[4], f[5])
    return info if header and info["host"] else None


def same_installation(prev, osid, packages):
    """Is an earlier inventory of this address the same installation? Same OS install time
    (basesystem), or at least half of its packages still here with the same install times."""
    if not prev or not prev.get("os"):
        return False
    if osid["install"] and prev["os"]["install"] == osid["install"]:
        return True
    old = prev["keys"]
    if not old:
        return False
    cur = set((p.name, p.version, p.arch, p.installtime) for p in packages)
    return len(old & cur) * 2 >= len(old)


# --------------------------------------------------------------------------- the inventory
def choose_host_name(prev, listed_names, dns_name, addr):
    """(host name, where it came from)."""
    if prev and prev.get("host"):
        return prev["host"], "previous-scan"
    for n in listed_names or ():
        if n and not is_ipv4(n):
            return n, "listed-name"
    if dns_name:
        return dns_name, "dns"
    return addr, ("address" if is_ipv4(addr) else "listed-name")


def make_inventory(rpm_text, target, previous=None, listed_names=(), dns_name="", addresses=(),
                   collected=None):
    """rpm's output for one host -> (inventory text, facts), or (None, facts) when the output
    holds no packages (facts["error"] says why). previous is read_inventory() of the last
    inventory of the same address, used only when it is the same installation."""
    rows, other = parse_rpm_output(rpm_text)
    packages = [p for p in rows if p.name != "gpg-pubkey"]
    facts = {"other": other, "packages": len(packages)}
    if not packages:
        facts["error"] = "no packages in the rpm output"
        return None, facts
    osid = os_identity(packages)
    prev = previous if same_installation(previous, osid, packages) else None
    if prev and prev.get("os"):
        # The earlier inventory read the OS name (and version) on the host itself; keep them
        # while the OS release package is the same, so names never change between scans.
        rel = osid["release"]
        if rel is not None and rel.name in prev["versions"]:
            osid["name"] = prev["os"]["name"] or osid["name"]
            if prev["versions"][rel.name] == rel.version and prev["os"]["version"]:
                osid["version"] = prev["os"]["version"]
        osid["arch"] = osid["arch"] or prev["os"]["arch"]
        osid["vendor"] = osid["vendor"] or prev["os"]["vendor"]
    host, source = choose_host_name(prev, listed_names, dns_name, target)
    host = clean_field(host)
    # Addresses read on the host itself (by collect_software.sh, in an earlier scan of this
    # installation) are kept apart from the ones known here, so "same machine" checks can
    # tell a host's own address list from the address it was reached at.
    host_ips = []
    if prev:
        src = prev["meta"].get("host_ips", "") if prev["meta"].get("collector") == SOURCE \
            else prev["meta"].get("ips", "")
        host_ips = [a.strip() for a in src.split(",") if is_ipv4(a.strip())]
    ips = []
    for a in ([target] if is_ipv4(target) else []) + list(addresses) + host_ips:
        a = a.strip()
        if is_ipv4(a) and a not in ips:
            ips.append(a)
    machine_id = prev["meta"].get("machine_id", "") if prev else ""
    fp = fingerprint(packages)
    meta = [("collector", SOURCE), ("collected", str(int(collected or time.time()))), ("fqdn", host),
            ("ips", ",".join(ips)), ("machine_id", machine_id), ("target", target), ("name_source", source),
            ("rpmdb", fp), ("host_ips", ",".join(host_ips))]
    os_name, os_ver = clean_field(osid["name"]), clean_field(osid["version"])
    out = [INV_HEADER, "#meta\t" + "\t".join("%s=%s" % (k, clean_field(v)) for k, v in meta)]
    # The signing keys imported on the host: names for the key IDs in the RPM source check.
    for p in sorted(r for r in rows if r.name == "gpg-pubkey"):
        out.append("#key\t%s\t%s" % (clean_field(p.version.split("-")[0]), clean_field(key_owner(p.summary))))
    out.append("\t".join((host, os_name, os_ver, "os", os_name, os_ver, clean_field(osid["arch"]),
                          clean_field(osid["vendor"]), "Operating system", "", osid["install"], "", "", "")))
    for p in sorted(packages):
        out.append("\t".join((host, os_name, os_ver, "rpm") + tuple(p)))
    facts.update(host=host, name_source=source, ips=",".join(ips), machine_id=machine_id, rpmdb=fp,
                 host_ips=",".join(host_ips), os="%s %s" % (os_name, os_ver), carried=bool(prev))
    return "\n".join(out) + "\n", facts


def write_file(path, text):
    tmp = "%s.part" % path
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(text)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- reverse DNS
def forward_confirmed_name(addr):
    """The DNS name of an address, only when that name resolves back to the address (a stale
    PTR record for a reused address is not trusted). '' when there is none."""
    try:
        name = socket.gethostbyaddr(addr)[0].rstrip(".")
    except (socket.herror, socket.gaierror, OSError, UnicodeError):
        return ""
    if not name or name == addr or name.lower() in GENERIC_HOSTNAMES:
        return ""
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError):
        return ""
    return name if addr in set(i[4][0] for i in infos) else ""


class ReverseLookups(object):
    """Forward-confirmed reverse DNS for many addresses at once, on background threads, so a
    slow or unreachable DNS server holds nothing up for long."""

    def __init__(self, addrs, workers=24):
        self.todo = collections.deque(sorted(set(a for a in addrs if is_ipv4(a))))
        self.total = len(self.todo)
        self.names = {}
        self.started = time.time()
        self._lock = threading.Lock()
        for _ in range(min(workers, self.total)):
            th = threading.Thread(target=self._work)
            th.daemon = True
            th.start()

    def _work(self):
        while True:
            with self._lock:
                if not self.todo:
                    return
                addr = self.todo.popleft()
            name = forward_confirmed_name(addr)
            with self._lock:
                self.names[addr] = name

    def done(self):
        with self._lock:
            return len(self.names)

    def finished(self):
        return self.done() >= self.total

    def stalled(self, no_answer_after=5.0):
        """No answer at all after a few seconds: no usable DNS server."""
        return self.total > 0 and self.done() == 0 and time.time() - self.started > no_answer_after

    def result(self):
        with self._lock:
            return dict(self.names)


# --------------------------------------------------------------------------- command line (playbook)
def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="Turn one host's rpm -qa output (stdin) into a host inventory.")
    ap.add_argument("--print-command", action="store_true", help="print the command line run on each host")
    ap.add_argument("--target", help="how the host was reached (inventory name or address)")
    ap.add_argument("--out", help="inventory file to write; an earlier file there is used for the host name")
    ap.add_argument("--previous", help="earlier inventory of this host (default: the --out file)")
    ap.add_argument("--no-dns", action="store_true", help="do not look the address up in DNS")
    a = ap.parse_args(argv)
    if a.print_command:
        sys.stdout.write(rpm_command() + "\n")
        return 0
    if not a.target or not a.out:
        ap.error("--target and --out are needed")
    text = sys.stdin.read()
    prev = read_inventory(a.previous or a.out)
    dns_name = ""
    if is_ipv4(a.target) and not a.no_dns:
        look = ReverseLookups([a.target])
        deadline = time.time() + 10
        while not look.finished() and time.time() < deadline and not look.stalled():
            time.sleep(0.05)
        dns_name = look.result().get(a.target, "")
    addresses = []
    if not is_ipv4(a.target):
        try:
            addresses = sorted(set(i[4][0] for i in socket.getaddrinfo(a.target, None, socket.AF_INET)))
        except (socket.gaierror, OSError, UnicodeError):
            pass
    inv, facts = make_inventory(text, a.target, previous=prev, listed_names=[a.target], dns_name=dns_name,
                                addresses=addresses)
    if inv is None:
        why = "the account cannot read the RPM database" if rpmdb_error(text) else facts["error"]
        sys.stderr.write("ERROR: %s: %s\n" % (a.target, why))
        for line in facts["other"][:5]:
            sys.stderr.write("  %s\n" % line[:200])
        return 1
    write_file(a.out, inv)
    sys.stdout.write("%s: %s, %d packages, %s (host name from %s)\n"
                     % (a.target, facts["host"], facts["packages"], facts["os"],
                        facts["name_source"].replace("-", " ")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
