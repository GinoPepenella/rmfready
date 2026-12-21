"""(5.7) A Linux host's package history and whether it needs a restart, read without running yum or dnf.

`yum history` and `dnf history` write as they read (a cache folder under /var/tmp, a lock, a log), and so does
`needs-restarting`, which is a dnf plug-in. A scan writes nothing on a host, so none of them is run. What they show is
read from where they keep it, read-only:

    dnf 4 (RHEL 8, 9)     /var/lib/dnf/history.sqlite                          readable by every account
    dnf 5 (RHEL 10)       /usr/lib/sysimage/libdnf5/transaction_history.sqlite readable by every account
    yum 3 (RHEL 7)        /var/lib/yum/history/history-*.sqlite                root only: read in the turn for root

each opened read-only (SQLite's `mode=ro`, or `immutable` where a read-only open is refused) by the Python the host
has (python3, RHEL 8's platform-python, or RHEL 7's python2), never by a program that could change it. The program is
handed over compressed, in base64, on its command line, so that it holds no quote of either kind.

"Needs a restart" is what `needs-restarting -r` answers, worked out the same way: a package that is only in use after a
restart (the kernel, glibc, systemd, the firmware, the microcode, the libraries of TLS and of the system bus, and any
package a file in /etc/dnf/plugins/needs-restarting.d names) was installed after the machine last started. rpm says
when each was installed (INSTALLTIME), /proc/stat when the machine started (btime). Whether the kernel that runs is
the newest installed is said beside it. Debian and Ubuntu say it themselves (/var/run/reboot-required).

Nothing here changes a score: these are facts shown under Security settings and on each machine's page.
"""
from __future__ import annotations

import base64
import zlib

MARK = "__RMF_SEC__"
SHOWN = 15                      # transactions kept of a host, newest first

# The packages `needs-restarting -r` holds against the time the machine started (dnf-plugins-core's NEED_REBOOT, with
# the names the same packages have on other releases).
NEED_REBOOT = ("kernel", "kernel-core", "kernel-rt", "kernel-rt-core", "kernel-uek", "kernel-uek-core", "glibc", "linux-firmware", "systemd", "systemd-udev",
               "udev", "openssl-libs", "gnutls", "dbus", "dbus-broker", "dbus-daemon", "microcode_ctl", "zlib", "zlib-ng-compat")
KERNELS = ("kernel", "kernel-core", "kernel-rt", "kernel-rt-core", "kernel-uek", "kernel-uek-core")

# The program, for Python 2.6 to 3.x alike. It prints one line per transaction:
#   __RMF_SEC__ pkghist=<source>|<id>|<began>|<ended>|<user>|<result>|<packages>|<action:count,...>|<command line>|<some packages>
READER = r'''
import sys
M = "__RMF_SEC__ "
mode = sys.argv[2] if len(sys.argv) > 2 else "user"
try:
    import glob, os, sqlite3
except Exception:
    print(M + "pkghist_reader=no sqlite module")
    sys.exit(0)
try:
    import pwd
except Exception:
    pwd = None
N = 15
DNF4 = {1: "Install", 2: "Downgrade", 4: "Obsolete", 6: "Upgrade", 8: "Remove", 9: "Reinstall"}
YUM = {"Install": "Install", "True-Install": "Install", "Dep-Install": "Install", "Update": "Upgrade", "Erase": "Remove", "Downgrade": "Downgrade",
       "Reinstall": "Reinstall", "Obsoleting": "Obsolete"}
def user(uid):
    try:
        if pwd is not None and uid is not None and int(uid) >= 0 and int(uid) < 4294967295:
            return pwd.getpwuid(int(uid)).pw_name
    except Exception:
        pass
    return "" if uid is None or str(uid) in ("4294967295", "-1") else str(uid)
def clean(text, room=240):
    try:
        text = text.decode("utf-8", "replace") if isinstance(text, bytes) else text
    except Exception:
        pass
    return " ".join(("%s" % (text if text is not None else "")).replace("|", "/").split())[:room]
def opened(path):
    if sys.version_info[0] >= 3:
        for how in ("?mode=ro", "?mode=ro&immutable=1"):
            try:
                c = sqlite3.connect("file:" + path + how, uri=True)
                c.execute("select count(*) from sqlite_master").fetchone()
                return c
            except Exception:
                pass
        return None
    try:
        return sqlite3.connect(path)
    except Exception:
        return None
def columns(c, table):
    try:
        return [row[1] for row in c.execute("pragma table_info(%s)" % table)]
    except Exception:
        return []
def names(c, table):
    try:
        return dict((row[0], row[1]) for row in c.execute("select id, name from %s" % table))
    except Exception:
        return {}
def show(source, rows):
    rows.sort(key=lambda r: (r[2] or 0, r[1]), reverse=True)
    for r in rows[:N]:
        tid, began, ended, uid, result, cmd, changes = r[1], r[2], r[3], r[4], r[5], r[6], r[7]
        counts, some = {}, []
        for act, name in changes:
            counts[act] = counts.get(act, 0) + 1
            if len(some) < 12:
                some.append(name)
        acts = ",".join("%s:%d" % (k, counts[k]) for k in sorted(counts))
        print(M + "pkghist=" + "|".join([source, str(tid), str(int(began or 0)), str(int(ended or 0)), clean(user(uid), 40), clean(result, 20), str(len(changes)),
                                          acts, clean(cmd), clean(" ".join(some), 400)]))
def libdnf(path, source):
    c = opened(path)
    if c is None:
        print(M + "pkghist_unread=%s %s" % (source, path))
        return True
    t, i = columns(c, "trans"), columns(c, "trans_item")
    cmd = "cmdline" if "cmdline" in t else ("description" if "description" in t else None)
    state = "state" if "state" in t else ("state_id" if "state_id" in t else None)
    act = "action" if "action" in i else ("action_id" if "action_id" in i else None)
    states, acts = names(c, "trans_state"), names(c, "trans_item_action")
    # the packages of a transaction: dnf 4 keeps them in "rpm", dnf 5 in "rpms" with the names and arches apart
    joins = ["select ti.%s, r.name, r.version, r.release, r.arch from trans_item ti join rpm r on r.item_id = ti.item_id where ti.trans_id = ?",
             "select ti.%s, n.name, r.version, r.release, a.name from trans_item ti join rpms r on r.item_id = ti.item_id "
             "join pkg_names n on n.id = r.name_id join arches a on a.id = r.arch_id where ti.trans_id = ?"]
    rows = []
    try:
        found = c.execute("select id, dt_begin, dt_end, user_id, %s, %s from trans order by id desc limit %d" % (cmd or "''", state or "0", N)).fetchall()
    except Exception:
        print(M + "pkghist_unread=%s %s (not a history it knows)" % (source, path))
        return True
    for row in found:
        tid = row[0]
        result = states.get(row[5]) if states else {0: "", 1: "Done", 2: "Error"}.get(row[5], "")
        result = {"Ok": "Done", "Started": "Unfinished"}.get(result, result)
        changes = []
        for sql in (joins if act else []):
            try:
                for a, name, version, release, arch in c.execute(sql % act, (tid,)):
                    word = acts.get(a) if acts else DNF4.get(a)
                    if word and word not in ("Downgraded", "Obsoleted", "Upgraded", "Reinstalled", "Replaced", "Reason Change", "Reason change"):
                        changes.append((word, "%s-%s-%s.%s" % (name, version, release, arch)))
                joins = [sql]
                break
            except Exception:
                changes = []
        rows.append((source, tid, row[1], row[2], row[3], result, row[4], changes))
    try:
        total = c.execute("select count(*) from trans").fetchone()[0]
    except Exception:
        total = len(rows)
    show(source, rows)
    print(M + "pkghist_count=%s %d" % (source, total))
    return True
def yum():
    files = sorted(glob.glob("/var/lib/yum/history/history-*.sqlite"))
    if not files:
        return False
    if not all(os.access(f, os.R_OK) for f in files):
        print(M + "pkghist_unread=yum root only")
        return True
    rows, total = [], 0
    for f in files:
        c = opened(f)
        if c is None:
            continue
        try:
            for tid, began, uid in c.execute("select tid, timestamp, loginuid from trans_beg"):
                total += 1
                end = c.execute("select timestamp, return_code from trans_end where tid = ?", (tid,)).fetchone()
                cmd = c.execute("select cmdline from trans_cmdline where tid = ?", (tid,)).fetchone()
                rows.append(["yum", tid, began, end[0] if end else 0, uid, "" if end is None else ("Done" if not end[1] else "Error"),
                             cmd[0] if cmd else "", None])
        except Exception:
            continue
    rows.sort(key=lambda r: (r[2] or 0, r[1]), reverse=True)
    rows = rows[:N]
    for r in rows:
        changes = []
        for f in files:
            c = opened(f)
            if c is None:
                continue
            try:
                for state, name, version, release, arch in c.execute(
                        "select d.state, p.name, p.version, p.release, p.arch from trans_data_pkgs d join pkg_tups p on p.pkgtupid = d.pkgtupid where d.tid = ?", (r[1],)):
                    if YUM.get(state):
                        changes.append((YUM[state], "%s-%s-%s.%s" % (name, version, release, arch)))
            except Exception:
                pass
            if changes:
                break
        r[7] = changes
    show("yum", [tuple(r) for r in rows])
    print(M + "pkghist_count=yum %d" % total)
    return True
found = False
if mode == "root":
    found = yum()
else:
    for path, source in (("/usr/lib/sysimage/libdnf5/transaction_history.sqlite", "dnf5"), ("/var/lib/dnf/history.sqlite", "dnf")):
        if os.path.exists(path):
            found = libdnf(path, source)
            break
    if not found:
        found = yum()
if not found and mode != "root":
    print(M + "pkghist_none=1")
'''


def _encoded() -> str:
    return base64.b64encode(zlib.compress(READER.strip().encode("utf-8"), 9)).decode("ascii")


ENCODED = _encoded()
_PYTHONS = "python3 /usr/libexec/platform-python python2 python"


def reader(mode: str = "user") -> str:
    """The shell that finds a Python on the host and runs the reader with it. It holds double quotes and dollar signs
    (inside the single quotes of the scan's one line that is as it should be; inside the double quotes of the command
    root runs it has to be escaped: linux.dq)."""
    assert mode in ("user", "root")
    say = f'echo "{MARK} '
    return (f'r=; for p in {_PYTHONS}; do if command -v $p >/dev/null 2>&1; then r=$p; break; fi; done; '
            f'if [ -n "$r" ]; then $r -c "import sys,base64,zlib;exec(zlib.decompress(base64.b64decode(sys.argv[1])))" {ENCODED} {mode} 2>/dev/null; '
            + (f'else {say}pkghist_reader=none"; ' if mode == "user" else "")
            + "fi")


def restart_part() -> str:
    """What `needs-restarting -r` holds against the time the machine started: when each such package was installed,
    when the machine started, the kernel that runs. Every account may read all of it."""
    say = f'echo "{MARK} '
    wanted = " ".join(NEED_REBOOT)
    return "; ".join([
        f'if command -v rpm >/dev/null 2>&1; then {say}reboot_checked=rpm"; n="{wanted}"; '
        f'for f in /etc/dnf/plugins/needs-restarting.d/*.conf; do [ -r "$f" ] && n="$n $(grep -v -e "^#" "$f" 2>/dev/null | tr "\\n" " ")"; done; '
        f'rpm -q --qf "%{{NAME}} %{{VERSION}}-%{{RELEASE}}.%{{ARCH}} %{{INSTALLTIME}}\\n" $n 2>/dev/null | while read -r a b c; do case "$c" in [0-9]*) '
        f'{say}reboot_pkg=$a $b $c";; esac; done; '
        f'elif [ -d /var/lib/dpkg ]; then {say}reboot_checked=deb"; '
        f'[ -e /var/run/reboot-required ] && {say}reboot_flag=1"; '
        f'[ -r /var/run/reboot-required.pkgs ] && while read -r l; do {say}reboot_flag_pkg=$l"; done < /var/run/reboot-required.pkgs; fi',
        f'while read -r a b; do [ "$a" = btime ] && {say}btime=$b"; done 2>/dev/null < /proc/stat',
        f'{say}kernel_running=$(uname -r 2>/dev/null)"',
    ])


# --------------------------------------------------------------------------- #
# What came back -> what the pages show
# --------------------------------------------------------------------------- #
def transactions(facts: dict) -> list[dict]:
    """The transactions a host printed, newest first: [{source, id, began, ended, user, result, packages, actions, command, some}]."""
    out = []
    for line in facts.get("pkghist", []) or []:
        cells = str(line).split("|")
        if len(cells) < 10:
            continue
        source, tid, began, ended, user, result, count, actions, command, some = cells[:10]
        acts = []
        for part in actions.split(","):
            word, _, number = part.partition(":")
            if word and number.isdigit():
                acts.append((word, int(number)))
        out.append({"source": source, "id": tid, "began": int(began) if began.isdigit() else 0, "ended": int(ended) if ended.isdigit() else 0, "user": user,
                    "result": result, "packages": int(count) if count.isdigit() else 0, "actions": acts, "command": command,
                    "some": [name for name in some.split() if name]})
    out.sort(key=lambda row: (row["began"], row["id"]), reverse=True)
    return out


def count_of(facts: dict) -> tuple[str, int | None]:
    """(where the history is kept, how many transactions it holds), as the host said."""
    for line in facts.get("pkghist_count", []) or []:
        source, _, number = str(line).partition(" ")
        if number.strip().isdigit():
            return source, int(number)
    return "", None


def unread(facts: dict) -> str:
    """Why the history was not read, in words ('' when it was, or when the host has none)."""
    if facts.get("pkghist_reader"):
        return "No Python is on the host to read it with (python3, platform-python or python2)."
    said = " ".join(str(value) for value in facts.get("pkghist_unread", []) or [])
    if "root only" in said:
        return "yum keeps it readable by root only: read as root (sudo or su on the credential)."
    if said:
        return f"It could not be opened read-only ({said})."
    if any("no sqlite" in str(value) for value in facts.get("pkghist_reader", []) or []):
        return "The host's Python has no SQLite module."
    return ""


def restart(facts: dict) -> dict:
    """Whether the machine needs a restart, as `needs-restarting -r` would say: {known, needed, packages: [(name, version,
    installed)], kernel_running, kernel_newest, stale_kernel, booted, flag, flagged}. `known` is False when nothing was
    read to tell (a scan from before 5.7, a host with neither rpm nor dpkg)."""
    checked = next((str(value).strip() for value in facts.get("reboot_checked", []) or []), "")
    booted = next((int(value) for value in facts.get("btime", []) or [] if str(value).strip().isdigit()), None)
    running = next((str(value).strip() for value in facts.get("kernel_running", []) or [] if str(value).strip()), "")
    packages, kernels = [], []
    for line in facts.get("reboot_pkg", []) or []:
        parts = str(line).split()
        if len(parts) != 3 or not parts[2].isdigit():
            continue
        name, version, installed = parts[0], parts[1], int(parts[2])
        if name in KERNELS:
            kernels.append((installed, version))
        if booted is not None and installed > booted:
            packages.append((name, version, installed))
    newest = max(kernels)[1] if kernels else ""
    flag = bool(facts.get("reboot_flag"))
    flagged = [str(value) for value in facts.get("reboot_flag_pkg", []) or [] if str(value).strip()]
    stale_kernel = bool(newest and running and newest != running and not running.startswith(newest))
    known = (checked == "rpm" and booted is not None) or checked == "deb"
    return {"known": known, "needed": known and (bool(packages) or flag or stale_kernel), "packages": sorted(packages, key=lambda item: -item[2]),
            "kernel_running": running, "kernel_newest": newest, "stale_kernel": stale_kernel, "booted": booted, "flag": flag, "flagged": flagged, "via": checked}


def for_page(record) -> dict:
    """A machine's package history as its page shows it: {rows, source, total, unread, windows}. Linux: the transactions
    of yum or dnf, newest first. Windows: the updates Get-HotFix lists (read over SSH with PowerShell only)."""
    from datetime import datetime, timezone

    raw = record.security or {}
    if record.platform == "windows":
        hotfix = raw.get("hotfix") if isinstance(raw.get("hotfix"), dict) else {}
        rows = []
        for item in hotfix.get("list") or []:
            try:
                when = datetime.fromisoformat(str(item.get("on") or "")[:19]).replace(tzinfo=timezone.utc)
            except ValueError:
                when = None
            rows.append({"id": item.get("id", ""), "when": when, "user": item.get("by", ""), "command": item.get("what", ""), "result": "", "packages": 1,
                         "actions": [], "some": []})
        return {"rows": rows, "source": "Get-HotFix" if hotfix else "", "total": hotfix.get("count"), "windows": True,
                "unread": "" if hotfix else "Read over SSH with PowerShell (the scan's “Windows hosts are read” option): the registry does not list it."}
    facts = raw.get("facts") or {}
    rows = transactions(facts)
    sources = [row["source"] for row in rows]
    preferred = next((name for name in ("dnf5", "dnf", "yum") if name in sources), "")
    rows = [row for row in rows if row["source"] == preferred]          # (a host upgraded from RHEL 7 may keep yum's old history beside dnf's)
    for row in rows:
        row["when"] = datetime.fromtimestamp(row["began"], timezone.utc) if row["began"] else None
    source, total = count_of(facts)
    return {"rows": rows, "source": preferred or source, "total": total, "windows": False, "unread": "" if rows else unread(facts),
            "none": bool(facts.get("pkghist_none"))}
