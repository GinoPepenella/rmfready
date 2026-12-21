"""How a host is protected, as a scan read it: the answers an ISSO asks a machine for.

A scan brings back plain facts (collect/linux.py: what a few read-only commands printed; collect/windows.py: registry
values). What they *mean* is worked out here, at the moment a page is shown, so that an answer such as "the antivirus
signatures are 12 days old" is always relative to the day the host was read, and so that a better reading of an old
fact needs no new scan.

Every answer is one of

    good      as it should be
    bad       not as it should be
    warn      worth a look (configured but not working, partly covered, not installed)
    unknown   could not be read, and why (often: only root can read it)
    na        does not apply to this machine (a virtual machine has no firmware password of its own)

Nothing here changes a score or a control's status: these are facts about the machines, shown beside them.

One answer can come from somewhere else than the scan. A program whose host firewall is Trellix Endpoint Security
Firewall has Windows Firewall switched off on purpose, so its hosts' firewall is read from ePO (epo/firewall.py; the
program's ISSO says which product it is). `answers` is where that is joined; `windows_answers` and `linux_answers`
stay what the scan read of the operating system.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone as dt_timezone

GOOD, BAD, WARN, UNKNOWN, NA = "good", "bad", "warn", "unknown", "na"
TONE = {GOOD: "good", BAD: "critical", WARN: "warning", UNKNOWN: "muted", NA: "muted"}
STATE_WORD = {GOOD: "Yes", BAD: "No", WARN: "Look", UNKNOWN: "Not read", NA: "Does not apply"}
SIGNATURE_DAYS = 30             # antivirus signatures older than this are out of date
UPDATE_DAYS = 35                # a host that installed nothing for longer than this has missed a month of updates
CONTACT_DAYS = 30               # an ePO agent that has not reached its server for longer than this is not managed
# The columns of the table of machines, in order. The rest is shown with each machine. (5.7: antivirus signatures
# are no column of it any more: the age of the signatures is on each machine's own page and under System health.)
MATRIX = ("disk", "firmware", "grub", "agent", "time", "logging", "firewall", "updates", "reboot")
LABEL = {"disk": "Disk encryption", "firmware": "BIOS/UEFI password", "grub": "GRUB password", "antivirus": "Antivirus signatures", "agent": "ePO agent",
         "time": "Time (NTP)", "logging": "Log forwarding", "firewall": "Firewall", "tpm": "TPM", "selinux": "SELinux", "fips": "FIPS mode",
         "audit": "Audit service", "updates": "Last update", "splunk": "Logs in Splunk", "reboot": "Reboot needed", "repos": "Update source"}
# What each answer is evidence for, for the person who has to say so in a control.
CONTROLS = {"disk": "SC-28", "firmware": "AC-3, CM-6", "grub": "AC-3", "antivirus": "SI-3", "agent": "SI-3, CM-8", "time": "AU-8", "logging": "AU-6, AU-12",
            "firewall": "SC-7", "tpm": "SC-12", "selinux": "AC-3", "fips": "SC-13", "audit": "AU-12", "updates": "SI-2", "splunk": "AU-6, AU-12", "reboot": "SI-2",
            "repos": "SI-2, CM-11"}
NEEDS_ROOT = "Only root can read it: say on the credential how it runs as root (sudo, su), then scan again."
VIRTUAL_WORDS = ("vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "amazon ec2", "google compute", "openstack", "nutanix", "ovirt",
                 "virtual machine", "hyper-v")
# (5.7) A firmware password is asked of workstations: a virtual machine has no firmware of its own, and a server is
# not asked for one. A machine is taken for a server by its chassis, by the type its inventory record declares, or
# by an operating system that calls itself a server; a Linux machine of which none of these is known stays asked.
SERVER_CHASSIS = ("Server chassis", "Rack-mount server", "Blade", "Blade enclosure", "Multi-system chassis")
SERVER_CHASSIS_CODES = {"17", "23", "25", "28", "29"}      # the same, as Windows reports them (SMBIOS chassis types)
SERVER_TYPES = ("physical", "hypervisor")
NOT_ASKED = "Not applicable"
_PAIR = re.compile(r'(\w+)="([^"]*)"')
SMBIOS_STATUS = {0: "disabled", 1: "enabled", 2: "not implemented", 3: "unknown"}


@dataclass
class Answer:
    key: str
    state: str
    value: str
    detail: str = ""
    short: str = ""                 # the answer in a word or two, for the table of machines ('' when the value is that short already)
    source: str = ""                # '' = the host scan read it; "epo" = read from ePO (a program whose host firewall is Trellix's: epo/firewall.py)

    @property
    def brief(self) -> str:
        return self.short or self.value

    @property
    def label(self) -> str:
        return LABEL.get(self.key, self.key)

    @property
    def tone(self) -> str:
        return TONE[self.state]

    @property
    def control(self) -> str:
        return CONTROLS.get(self.key, "")


def is_virtual(manufacturer: str, model: str) -> bool:
    text = f"{manufacturer or ''} {model or ''}".lower()
    return any(word in text for word in VIRTUAL_WORDS)


def declared_type(record) -> str:
    """The system type the inventory record of this host declares ("" when it has none, or no record)."""
    asset = record.asset if getattr(record, "asset_id", None) else None
    return (getattr(asset, "system_type", "") or "") if asset is not None else ""


def is_server(record) -> bool:
    """Whether the machine a scan read is a server (see SERVER_CHASSIS): a firmware password is not asked of one."""
    chassis = (getattr(record, "chassis", "") or "").strip()
    if chassis in SERVER_CHASSIS or set(part.strip() for part in chassis.split(",")) & SERVER_CHASSIS_CODES:
        return True
    if declared_type(record) in SERVER_TYPES:
        return True
    return "server" in (getattr(record, "os_name", "") or "").lower()


def _day(epoch) -> datetime | None:
    try:
        value = float(epoch)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, dt_timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _days_between(then: datetime | None, when: datetime | None) -> int | None:
    if then is None or when is None:
        return None
    return max(0, (when - then).days)


def _first_int(lines) -> int | None:
    for line in lines or []:
        text = str(line).strip()
        if text.isdigit():
            return int(text)
    return None


def _show(when: datetime) -> str:
    return f"{when.day} {when:%b %Y}"


def _signature_answer(product: str, made: datetime | None, when: datetime | None, extra: str = "") -> Answer:
    age = _days_between(made, when)
    if made is None or age is None:
        return Answer("antivirus", UNKNOWN, f"{product}: date not read", extra, "Date not read")
    old = f"{age} day{'s' if age != 1 else ''} old"
    words = f"{product}: {_show(made)} ({old})"
    if age > SIGNATURE_DAYS:
        return Answer("antivirus", BAD, words, f"Older than {SIGNATURE_DAYS} days when the host was read. {extra}".strip(), old)
    return Answer("antivirus", GOOD, words, extra, old)


# --------------------------------------------------------------------------- #
# Linux
# --------------------------------------------------------------------------- #
def sudo_state(raw: dict) -> tuple[str, str]:
    """How reading as root went on a Linux host -> (state, sudo's or su's own words where it refused).

    ok        root read what only root can
    off       neither sudo nor su was used (the credential does not ask for it)
    needs     sudo wants a password and was not given one
    refused   sudo or su did not take the password: a failed login on the host, so it is not tried there again
    denied    the account may not use sudo (or su) on the host
    tty       sudo wants a terminal there (requiretty): the next scan gives it one
    absent    the host has no sudo (or no su)
    failed    sudo or su ran and what it started did not answer
    """
    kept = (raw or {}).get("sudo")
    if isinstance(kept, dict) and kept.get("state"):
        return kept["state"], kept.get("says", "")          # as the scan settled it (a refusal is remembered from scan to scan)
    facts, root = (raw or {}).get("facts") or {}, (raw or {}).get("root") or {}
    said = (facts.get("sudo") or [""])[-1]
    if not said:
        return "off", ""
    if "ok" in root:
        return "ok", ""
    if said == "absent":
        return "absent", ""
    if said == "needs-password":
        return "needs", ""
    words = " ".join(line for line in root.get("", []) if "__RMF_ASK__" not in line)[:300]
    low = words.lower()
    if facts.get("sudo_asked_again"):
        return "refused", (words + " (the password was asked for again: not given a second time)").strip()
    if re.search(r"incorrect password|try again|authentication failure|no password was provided|^sorry|su: sorry", low):
        return "refused", words
    if re.search(r"not in the sudoers|not allowed to|may not run sudo|permission denied", low):
        return "denied", words
    if re.search(r"terminal is required|must have a tty|no tty present", low):
        return "tty", words
    return "failed", words


# (5.7) How a credential reaches root, in the words the results use, and what became of it on one host.
HOW_WORDS = {"sudo": "sudo", "sudo_su": "sudo su -", "su": "su -", "su_sudo": "su, then sudo"}
STATE_WORDS = {"ok": "read as root", "refused": "password refused", "denied": "not allowed on this host", "tty": "wants a terminal (requiretty): the next scan gives it one",
               "absent": "not on this host", "needs": "asks for a password the credential does not give", "failed": "did not run"}


def root_summary(raw: dict, how: str = "sudo") -> str:
    """One line for a scan's results: how root was reached on a Linux host and what came of it ('' when root was not asked)."""
    facts = (raw or {}).get("facts") or {}
    said = (facts.get("sudo") or [""])[-1]
    if not said:
        return ""
    if said == "root":
        return "logged in as root"
    state, words = sudo_state(raw)
    if state == "off":
        return ""
    method = HOW_WORDS.get(how, "sudo")
    text = f"{method}: {STATE_WORDS.get(state, state)}"
    if state in ("refused", "denied", "failed") and words:
        text += f" ({' '.join(words.split())[:160]})"
    return text[:300]


def _why_no_root(raw: dict) -> str:
    state, words = sudo_state(raw)
    mark = raw.get("sudo") if isinstance(raw.get("sudo"), dict) else {}
    su = mark.get("how") in ("su", "su_sudo")                     # (5.7) the way the credential said, as the scan noted it
    tool = "su" if su else "sudo"
    return {"off": NEEDS_ROOT,
            "needs": "Only root can read it, and sudo asks for a password on this host: the credential has none to give (a key), or su is the way in.",
            "refused": ("Only root can read it, and su did not take the password stored for it on this host." if su else
                        "Only root can read it, and sudo did not take the credential's password on this host.")
                       + " It is not tried there again until that password is entered again.",
            "denied": f"Only root can read it, and the scan account may not use {tool} on this host.",
            "tty": "Only root can read it, and sudo on this host wants a terminal (requiretty): the next scan gives it one.",
            "absent": f"Only root can read it, and this host has no {tool}.",
            "failed": f"Only root can read it, and {tool} did not run ({words or 'no reason given'})."}.get(state, NEEDS_ROOT)


def _services(facts: dict) -> dict[str, tuple[str, str]]:
    found = {}
    for line in facts.get("svc", []):
        parts = line.split()
        if parts:
            found[parts[0]] = (parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")
    return found


_UNLOCK = (("tpm2-device", "the TPM"), ("fido2-device", "a FIDO2 token"), ("pkcs11-uri", "a smart card"), ("clevis", "clevis (the TPM or a server on the network)"),
           ("tang", "a Tang server on the network"))


def _dm_crypt(root: dict) -> dict[str, str]:
    """mapping name -> "aes-xts-plain64, 512-bit key", from `dmsetup table --target crypt` (which never prints a key)."""
    found = {}
    for line in root.get("dmcrypt", []):
        name, _, rest = line.partition(":")
        parts = rest.split()
        if len(parts) < 5 or parts[2] != "crypt":
            continue
        cipher, key = parts[3], parts[4]
        bits = 0
        if key.startswith(":"):                             # ":64:logon:cryptsetup:..." - the key is in the kernel's keyring; its size in bytes is given
            size = key.split(":")[1]
            bits = int(size) * 8 if size.isdigit() else 0
        elif key and set(key) <= set("0123456789abcdefABCDEF"):
            bits = len(key) * 4
        found[name.strip()] = cipher + (f", {bits}-bit key" if bits else "")
    return found


def _crypttab(root: dict) -> dict[str, str]:
    """mapping name -> how it is unlocked as the machine starts, in words (/etc/crypttab; a key file is named, never read)."""
    found = {}
    for line in root.get("crypttab", []):
        parts = line.split()
        if len(parts) < 2:
            continue
        key = parts[2] if len(parts) > 2 else "none"
        options = (parts[3] if len(parts) > 3 else "").lower()
        how = next((words for word, words in _UNLOCK if word in options), "")
        if not how:
            how = "a passphrase typed at start-up" if key in ("none", "-", "") else f"a key file ({key})"
        found[parts[0]] = how
    return found


def linux_volumes(raw: dict) -> list[dict]:
    """The mounted volumes of a Linux host, each with whether it is encrypted and how:
    [{mount, device, fs, size, encrypted, how}]. /boot and the EFI partition are not listed: they are clear by design."""
    facts, root = (raw or {}).get("facts") or {}, (raw or {}).get("root") or {}
    rows = [dict(_PAIR.findall(line)) for line in facts.get("blk", [])]
    rows = [row for row in rows if row.get("KNAME")]
    if not rows:
        return []
    by_name = {row["KNAME"]: row for row in rows}
    versions = {}
    for line in facts.get("blkver", []):
        row = dict(_PAIR.findall(line))
        if row.get("KNAME"):
            versions[row["KNAME"]] = row.get("FSVER", "")
    ciphers, unlocks = _dm_crypt(root), _crypttab(root)

    def crypt_of(row) -> dict | None:
        """The LUKS container a volume sits in (walking up through LVM), or None."""
        seen = set()
        while row is not None and row["KNAME"] not in seen:
            seen.add(row["KNAME"])
            if row.get("TYPE") == "crypt" or row.get("FSTYPE") == "crypto_LUKS":
                return row
            row = by_name.get(row.get("PKNAME") or "")
        return None

    clear_by_design = ("/boot", "/boot/efi", "/efi")
    out = []
    for row in rows:
        mount = row.get("MOUNTPOINT") or ""
        if not mount or row.get("TYPE") in ("rom", "loop") or row["KNAME"].startswith(("zram", "sr", "loop")) or mount.startswith(("/run/media", "/media", "/snap")):
            continue
        if mount in clear_by_design:
            continue
        crypt = crypt_of(row)
        how = ""
        if crypt is not None:
            mapping = crypt.get("NAME", "") if crypt.get("TYPE") == "crypt" else ""
            under = by_name.get(crypt.get("PKNAME") or "") if crypt.get("TYPE") == "crypt" else crypt
            version = versions.get((under or {}).get("KNAME", ""), "") if under else ""
            parts = ["LUKS" + (version if version in ("1", "2") else "")]
            if ciphers.get(mapping):
                parts.append(ciphers[mapping])
            how = ", ".join(parts) + (f"; unlocked by {unlocks[mapping]}" if unlocks.get(mapping) else "")
        out.append({"mount": "swap" if mount == "[SWAP]" else mount, "device": row["KNAME"], "fs": row.get("FSTYPE", ""), "size": row.get("SIZE", ""),
                    "encrypted": crypt is not None, "how": how})
    seen, unique = set(), []
    for volume in sorted(out, key=lambda v: (v["mount"] != "/", v["mount"])):
        if volume["mount"] not in seen:
            seen.add(volume["mount"])
            unique.append(volume)
    return unique


def linux_disks(raw: dict) -> list[dict]:
    facts = (raw or {}).get("facts") or {}
    rows = [dict(_PAIR.findall(line)) for line in facts.get("blk", [])]
    return [{"name": row.get("KNAME", ""), "size": row.get("SIZE", ""), "model": ""} for row in rows if row.get("TYPE") == "disk" and not row.get("KNAME", "").startswith(("zram", "loop"))][:32]


def _linux_disk(raw: dict) -> Answer:
    facts = (raw or {}).get("facts") or {}
    if not facts.get("blk"):
        return Answer("disk", UNKNOWN, "Not read", "The host listed no disks (lsblk).")
    volumes = linux_volumes(raw)
    if not volumes:
        return Answer("disk", UNKNOWN, "Not read", "No mounted volume was listed.")
    locked = [v["mount"] for v in volumes if v["encrypted"]]
    open_ = [v["mount"] for v in volumes if not v["encrypted"]]
    detail = "; ".join(f"{v['mount']}: {v['how'] or 'LUKS' if v['encrypted'] else 'not encrypted'}" for v in volumes) + ". /boot is left clear by design."
    if not open_:
        return Answer("disk", GOOD, "LUKS on every volume", detail, "LUKS")
    if locked:
        return Answer("disk", WARN, f"LUKS on {', '.join(locked)}; not on {', '.join(open_)}", detail, "Partly")
    return Answer("disk", BAD, "Not encrypted", detail)


def _linux_firmware(raw: dict, virtual: bool) -> Answer:
    facts, root = raw.get("facts") or {}, raw.get("root") or {}
    if virtual:
        return Answer("firmware", NA, NOT_ASKED, "A virtual machine: its firmware is the hypervisor's, and what it reports of a password says nothing of this machine.")
    roles = {}
    for line in facts.get("fwauth", []):
        path, _, value = line.rpartition(" ")
        if path:
            roles[path.rstrip("/").split("/")[-2]] = value.strip()
    if roles:
        on = sorted(role for role, value in roles.items() if value == "1")
        if on:
            return Answer("firmware", GOOD, f"Set ({', '.join(on)})", "Read from the firmware's own settings (/sys/class/firmware-attributes).")
        return Answer("firmware", BAD, "Not set", "The firmware says no password is set (/sys/class/firmware-attributes).")
    if "dmi24" in root:
        for line in root["dmi24"]:
            if "Administrator Password Status" in line:
                status = line.split(":", 1)[-1].strip().lower()
                if status == "enabled":
                    return Answer("firmware", GOOD, "Set", "The firmware reports an administrator password (dmidecode, type 24).")
                if status == "disabled":
                    return Answer("firmware", BAD, "Not set", "The firmware reports no administrator password (dmidecode, type 24).")
                return Answer("firmware", UNKNOWN, "Not reported", f"The firmware answers “{status}” (dmidecode, type 24).")
        return Answer("firmware", UNKNOWN, "Not reported", "The firmware does not say whether a password is set (no SMBIOS type 24).")
    return Answer("firmware", UNKNOWN, "Needs root", _why_no_root(raw))


def _linux_grub(raw: dict) -> Answer:
    root = raw.get("root") or {}
    if "grub" not in root and "grubcfg" not in root:
        return Answer("grub", UNKNOWN, "Needs root", _why_no_root(raw))
    if (_first_int(root.get("grub")) or 0) > 0 or (_first_int(root.get("grubcfg")) or 0) > 0:
        return Answer("grub", GOOD, "Set", "A password hash is in GRUB's configuration (user.cfg or grub.cfg). Only that it is there was read, not the hash.")
    return Answer("grub", BAD, "Not set", "GRUB's configuration holds no password: anyone at the console can edit a boot entry.")


def _sources(facts: dict) -> list[str]:
    found = []
    for line in facts.get("time_source", []):
        if "=" in line.split()[0]:
            names = line.split("=", 1)[1].split()
        else:
            names = line.split()[1:2]
        for name in names:
            if name and name not in found:
                found.append(name)
    return found


def _linux_time(raw: dict) -> Answer:
    facts, root = raw.get("facts") or {}, raw.get("root") or {}
    sources = _sources(facts)
    said = " ".join(facts.get("time", []) + facts.get("time_status", []) + facts.get("chrony", []) + root.get("chrony", []))
    synced = bool(re.search(r"NTPSynchronized=yes|synchronized:\s*yes|Leap status\s*:\s*Normal", said))
    services = _services(facts)
    running = [name for name in ("chronyd", "ntpd", "systemd-timesyncd") if services.get(name, ("", ""))[0] == "active"]
    from_ = f" ({', '.join(sources[:3])}{'…' if len(sources) > 3 else ''})" if sources else ""
    detail = (f"Time service: {', '.join(running) or 'none running'}. " + (f"Servers: {', '.join(sources)}." if sources else "No server is configured."))
    if synced:
        return Answer("time", GOOD, "Synchronised" + from_, detail, "Synchronised")
    if sources and running:
        return Answer("time", WARN, "Configured, not synchronised" + from_, detail + " The clock had not reached a server when the host was read.", "Not synchronised")
    if sources:
        return Answer("time", WARN, "Configured, service not running" + from_, detail, "Not running")
    if running:
        return Answer("time", WARN, "Service running, no server read", detail)
    return Answer("time", BAD, "Not configured", detail)


def _covered(paths: list[str], wanted: str) -> bool:
    for path in paths:
        path = path.rstrip("/")
        if path == wanted or wanted.startswith(path + "/") or (("*" in path or "..." in path) and wanted.startswith(re.split(r"[*]|\.\.\.", path)[0])):
            return True
    return False


def _linux_logging(raw: dict) -> Answer:
    facts, root = raw.get("facts") or {}, raw.get("root") or {}
    services = _services(facts)
    folders = facts.get("dir", [])
    forwarder = any(folder in ("/opt/splunkforwarder", "/opt/splunk") for folder in folders) or "SplunkForwarder" in services or "splunk" in services
    running = any(services.get(name, ("", ""))[0] == "active" for name in ("SplunkForwarder", "splunk"))
    inputs = [line.split("://", 1)[1].rstrip("]").strip() for line in facts.get("uf_input", []) + root.get("ufinputs", []) if "://" in line and line.startswith("[monitor")]
    journald = any(line.startswith("[journald") for line in facts.get("uf_input", []) + root.get("ufinputs", []))
    servers = sorted({part.strip() for line in facts.get("uf_server", []) + root.get("ufservers", []) for part in line.split("=", 1)[-1].split(",") if part.strip()})
    targets = []
    for line in facts.get("syslog_to", []):
        found = re.search(r"@@?(?:\([a-z0-9]*\))?([A-Za-z0-9_.\-\[\]:]+)", line) or re.search(r'target="?([A-Za-z0-9_.\-:]+)', line, re.I)
        if found and found.group(1) not in targets:
            targets.append(found.group(1))
    audit_out = any(re.search(r"active\s*=\s*yes", line) for line in root.get("audisp", []))
    wanted = {"messages": "/var/log/messages", "secure": "/var/log/secure", "audit": "/var/log/audit/audit.log"}
    parts, detail = [], []
    state = BAD
    if forwarder:
        if inputs or journald:
            got = [name for name, path in wanted.items() if _covered(inputs, path)] + (["the journal"] if journald else [])
            missing = [name for name, path in wanted.items() if not _covered(inputs, path)] if not journald else []
            parts.append(f"Splunk forwarder {'running' if running else 'not running'}: {', '.join(got) or 'none of messages, secure, audit'}")
            state = GOOD if running and not missing else WARN
            if missing:
                detail.append(f"Its inputs do not name {', '.join('/var/log/' + ('audit/audit.log' if m == 'audit' else m) for m in missing)}.")
        else:
            parts.append(f"Splunk forwarder {'running' if running else 'installed, not running'}")
            state = GOOD if running else WARN
            detail.append("Which logs it sends was not readable" + (": " + _why_no_root(raw) if "ufinputs" not in root else " (it has no monitor input)."))
        if servers:
            detail.append(f"It sends to {', '.join(servers)}.")
    if targets:
        parts.append(f"rsyslog to {', '.join(targets[:3])}")
        state = GOOD if state == BAD else state
        detail.append("rsyslog forwards what it is given: by default messages and secure, and the audit log only when auditd hands it over"
                      + (" (it does)." if audit_out else "."))
    if not parts:
        return Answer("logging", BAD, "None found", "No Splunk forwarder and no rsyslog target were found on the host. Whether its logs arrive is said under “Logs in Splunk”.")
    brief = ("Splunk forwarder" if forwarder else "rsyslog") + ("" if state == GOOD else ", look")
    return Answer("logging", state, "; ".join(parts), " ".join(detail), brief)


def _linux_agent(raw: dict, when: datetime | None) -> Answer:
    facts, root = raw.get("facts") or {}, raw.get("root") or {}
    services = _services(facts)
    there = "/opt/McAfee/agent" in facts.get("dir", []) or "ma" in services or "cma" in services
    if not there:
        return Answer("agent", WARN, "Not installed", "No Trellix (McAfee) agent was found: /opt/McAfee/agent is not there and no agent service is.")
    told = {}
    for line in root.get("trellixagent", []):
        name, _, value = line.partition(":")
        told.setdefault(name.strip(), value.strip())
    version = told.get("Version", "")
    server = told.get("EpoServerList") or told.get("EpoServerLastUsed") or told.get("EpoServerIpList") or ""
    last = None
    stamp = re.sub(r"\D", "", told.get("LastASCTime", ""))
    if len(stamp) >= 14:
        try:
            last = datetime.strptime(stamp[:14], "%Y%m%d%H%M%S").replace(tzinfo=dt_timezone.utc)
        except ValueError:
            last = None
    running = any(services.get(name, ("", ""))[0] == "active" for name in ("ma", "cma"))
    words = "Installed" + (f" ({version})" if version else "") + ("" if running or not services else ", not running")
    detail = (f"ePO server: {server}. " if server else "") + (f"Last contact {_show(last)}. " if last else "")
    if not told:
        detail += "Its version and last contact are read with the agent's own command, as root: " + _why_no_root(raw)
    age = _days_between(last, when)
    if age is not None and age > CONTACT_DAYS:
        return Answer("agent", WARN, f"{words}; no contact for {age} days", detail, f"No contact, {age} days")
    return Answer("agent", GOOD if running or not services else WARN, words, detail.strip(), "Installed" if running or not services else "Not running")


def _linux_antivirus(raw: dict, when: datetime | None) -> Answer:
    facts, root = raw.get("facts") or {}, raw.get("root") or {}
    have = set(facts.get("have", []))
    folders = facts.get("dir", [])
    if "/opt/McAfee/ens" in folders or root.get("trellixtp"):
        made = None
        version = ""
        for line in root.get("trellixtp", []):
            name, _, value = line.partition(":")
            if name.strip().lower() == "dat date":
                for pattern in ("%a %b %d %Y", "%b %d %Y", "%Y-%m-%d", "%m/%d/%Y", "%d %b %Y"):
                    try:
                        made = datetime.strptime(value.strip(), pattern).replace(tzinfo=dt_timezone.utc)
                        break
                    except ValueError:
                        continue
            elif name.strip().lower() == "dat version":
                version = value.strip()
        if made is None:
            return Answer("antivirus", UNKNOWN, "Trellix Endpoint Security: date not read",
                          "The date of its signatures is read with its own command, as root: " + _why_no_root(raw) if "trellixtp" not in root else "Its own command did not say.")
        return _signature_answer("Trellix Endpoint Security", made, when, f"DAT {version}." if version else "")
    if have & {"clamscan", "clamdscan", "freshclam"}:
        made = _day((facts.get("clamav_db") or [""])[-1])
        services = _services(facts)
        updating = services.get("clamav-freshclam", ("", ""))[0] == "active"
        return _signature_answer("ClamAV", made, when, "Its signatures are updated by freshclam, which is " + ("running." if updating else "not running on this host."))
    if "mdatp" in have or "/opt/microsoft/mdatp" in folders:
        return Answer("antivirus", UNKNOWN, "Microsoft Defender for Endpoint: date not read", "It is installed; the age of its definitions is not read.")
    return Answer("antivirus", WARN, "None found", "No antivirus was found on the host (Trellix Endpoint Security, ClamAV, Microsoft Defender).")


def linux_answers(raw: dict, *, virtual: bool, when: datetime | None) -> list[Answer]:
    facts, root = raw.get("facts") or {}, raw.get("root") or {}
    services = _services(facts)
    out = [_linux_disk(raw), _linux_firmware(raw, virtual), _linux_grub(raw), _linux_antivirus(raw, when), _linux_agent(raw, when), _linux_time(raw),
           _linux_logging(raw)]
    walls = [name for name in ("firewalld", "nftables", "ufw") if services.get(name, ("", ""))[0] == "active"]
    out.append(Answer("firewall", GOOD, f"On ({', '.join(walls)})", "", "On") if walls else Answer("firewall", BAD, "Off", "Neither firewalld, nftables nor ufw is running."))
    versions = [value for value in facts.get("tpm", []) if value]
    out.append(Answer("tpm", GOOD, "TPM " + ("2.0" if "2" in versions else "1.2")) if versions or "tpm" in facts else Answer("tpm", UNKNOWN, "None found", "The host lists no TPM (/sys/class/tpm)."))
    mode = (facts.get("selinux") or [""])[-1]
    out.append({"1": Answer("selinux", GOOD, "Enforcing"), "0": Answer("selinux", WARN, "Permissive", "SELinux records what it would refuse and refuses nothing.")}
               .get(mode, Answer("selinux", WARN, "Not in use", "SELinux is switched off, or this distribution does not use it.")))
    fips = (facts.get("fips") or [""])[-1]
    out.append({"1": Answer("fips", GOOD, "On"), "0": Answer("fips", WARN, "Off", "The kernel is not in FIPS mode.")}.get(fips, Answer("fips", UNKNOWN, "Not reported")))
    audit = services.get("auditd", ("", ""))[0]
    rules = _first_int(root.get("auditrules"))
    if audit == "active":
        out.append(Answer("audit", GOOD if rules != 0 else WARN, "Running" + (f", {rules} rule{'s' if rules != 1 else ''}" if rules is not None else ""),
                          "auditd is running with no audit rule loaded: it records little." if rules == 0 else ""))
    else:
        out.append(Answer("audit", BAD, "Not running", "auditd is not running."))
    out.append(_linux_repos(raw))
    last = _day((facts.get("last_update") or [""])[-1])
    now = _day((facts.get("now") or [""])[-1]) or when
    # (5.7) the newest transaction of the package history, where it was read (what `dnf history` lists first)
    from . import pkghistory

    history = pkghistory.transactions(facts)
    newest = history[0] if history else None
    if newest is not None and newest["began"]:
        began = _day(newest["began"])
        if began is not None and (last is None or began > last):
            last = began
    age = _days_between(last, now)
    if last is None or age is None:
        out.append(Answer("updates", UNKNOWN, "Not read"))
    else:
        said = "The day a package was last installed or updated."
        if newest is not None:
            said = (f"The last transaction ({newest['source']} history #{newest['id']}, {newest['packages']} package{'s' if newest['packages'] != 1 else ''}"
                    + (f", by {newest['user']}" if newest["user"] else "") + (f": {newest['command']}" if newest["command"] else "") + ").")
        out.append(Answer("updates", GOOD if age <= UPDATE_DAYS else WARN, f"{_show(last)} ({age} day{'s' if age != 1 else ''} before the scan)",
                          said + ("" if age <= UPDATE_DAYS else f" Nothing was installed for more than {UPDATE_DAYS} days."), f"{age} day{'s' if age != 1 else ''} ago"))
    out.append(_linux_reboot(facts))
    return out


def _linux_reboot(facts: dict) -> Answer:
    """(5.7) Whether the machine needs a restart, as `needs-restarting -r` would say (collect/pkghistory.py)."""
    from . import pkghistory

    told = pkghistory.restart(facts)
    if not told["known"]:
        return Answer("reboot", UNKNOWN, "Not read", "Read by a scan of 5.7 or later with the security settings.")
    if told["via"] == "deb":
        if told["flag"]:
            return Answer("reboot", WARN, "Yes", "The system says a restart is needed (/var/run/reboot-required)"
                          + (f": {', '.join(told['flagged'][:8])}." if told["flagged"] else "."), "Yes")
        return Answer("reboot", GOOD, "No", "No update waits for a restart.")
    if not told["needed"]:
        return Answer("reboot", GOOD, "No", "Nothing that is only in use after a restart was updated since the machine started.")
    names = [f"{name} {version}" for name, version, _at in told["packages"][:6]]
    detail = ("Updated since the machine started: " + ", ".join(names) + ("…" if len(told["packages"]) > 6 else "") + "." if names else "")
    if told["stale_kernel"]:
        detail = (detail + f" The kernel that runs is {told['kernel_running']}; the newest installed is {told['kernel_newest']}.").strip()
    count = len(told["packages"])
    return Answer("reboot", WARN, f"Yes ({count} package{'s' if count != 1 else ''})" if count else "Yes (kernel)", detail + " To fix: restart it.", "Yes")


# --------------------------------------------------------------------------- #
# (5.7) Where a host takes its updates from, and whether it reaches them
# --------------------------------------------------------------------------- #
RED_HAT_HOSTS = ("subscription.rhsm.redhat.com", "cdn.redhat.com", "subscription.rhn.redhat.com")
CURL_WHY = {5: "the proxy's name was not found", 6: "the server's name was not found", 7: "it could not connect", 28: "it timed out",
            35: "the secure connection failed", 51: "the server's certificate does not match its name", 52: "the server answered nothing",
            56: "the connection broke off", 58: "the client certificate could not be used", 60: "the server's certificate is not trusted", 77: "the CA file could not be read"}


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def update_repos(raw: dict) -> list[dict]:
    """The enabled repositories a scan read of a Linux host (collect/linux.py UPDATE_SOURCE), each with whether the host
    reached it: [{id, url, host, cert, reached: True | False | None, status, why}]."""
    facts = raw.get("facts") or {}
    reach: dict[str, list] = {}
    for line in facts.get("upd_reach") or []:
        cells = str(line).split("|")
        if cells and cells[0]:
            reach[cells[0]] = cells[1:] + [""] * 3
    out = []
    for line in facts.get("upd_repo") or []:
        cells = (str(line).split("|") + [""] * 7)[:7]
        repo_id, url, cert = cells[0], cells[1], cells[2]
        if not repo_id:
            continue
        status, code, used = (reach.get(repo_id) or [None, "", ""])[:3]
        reached, why = None, "not tried (curl is not on the host)" if "upd_nocurl" in facts else "not tried"
        if status == "local":
            reached, why = True, "a folder on the host"
        elif status == "missing":
            reached, why = False, "its folder is not there"
        elif status is not None:
            http = int(status) if str(status).isdigit() else 0
            if 200 <= http < 400:
                reached, why = True, f"answered {http}"
            elif http in (401, 403) and cert and used != "1":
                # the entitlement key only root reads: the server answered, and the account could not show the certificate dnf shows
                reached, why = True, f"answered {http}: its content needs the host's entitlement certificate, which only root reads"
            elif http in (401, 403):
                reached, why = False, f"refused ({http}){': the host’s certificate was not accepted' if used == '1' else ': it asks for a certificate the repository does not name'}"
            elif http == 404:
                reached, why = False, "not found (404): nothing is published at this address"
            elif http >= 400:
                reached, why = False, f"answered {http}"
            else:
                number = int(code) if str(code).isdigit() else 0
                reached, why = False, CURL_WHY.get(number, f"no answer (curl {number})" if number else "no answer")
        out.append({"id": repo_id, "url": url, "host": _host_of(url), "cert": cert, "reached": reached, "status": status or "", "why": why})
    return out


def update_source(raw: dict) -> dict:
    """What a Linux host says of its registration: {read, rhsm_host, rhsm_url, consumer, packages, repos}."""
    facts = raw.get("facts") or {}
    read = any(name.startswith("upd_") for name in facts)
    return {"read": read, "rhsm_host": ((facts.get("upd_rhsm_host") or [""])[-1] or "").lower(), "rhsm_url": (facts.get("upd_rhsm_url") or [""])[-1],
            "consumer": "upd_consumer" in facts, "packages": [str(name) for name in facts.get("upd_pkg") or []], "repos": update_repos(raw) if read else []}


def _linux_repos(raw: dict) -> Answer:
    found = update_source(raw)
    if not found["read"]:
        return Answer("repos", UNKNOWN, "Not read", "Scanned before RMF Ready 5.7 read it: scan the host again.")
    repos = found["repos"]
    if not repos:
        return Answer("repos", BAD, "No repository enabled", "No enabled yum/dnf repository was found (/etc/yum.repos.d): the host cannot take updates. "
                      "To fix: register it to Foreman, or enable the organization's repositories.", "None enabled")
    hosts = sorted({repo["host"] for repo in repos if repo["host"]})
    where = f"Served by {', '.join(hosts[:3])}{'…' if len(hosts) > 3 else ''}. " if hosts else ""
    count = f"{len(repos)} repositor{'y' if len(repos) == 1 else 'ies'}"
    failed = [repo for repo in repos if repo["reached"] is False]
    untried = [repo for repo in repos if repo["reached"] is None]
    names = lambda rows: "; ".join(f"{repo['id']} ({repo['why']})" for repo in rows[:4]) + ("…" if len(rows) > 4 else "")
    if failed:
        return Answer("repos", BAD, f"{len(failed)} of {count} not reached",
                      f"{where}Not reached from the host: {names(failed)}. To fix: open the way to the repository server, or correct the repository.",
                      f"{len(failed)} not reached")
    if untried:
        return Answer("repos", WARN, f"{count}, not tried", f"{where}Not tried: {names(untried)}.", "Not tried")
    protected = [repo for repo in repos if "entitlement" in repo["why"]]
    return Answer("repos", GOOD, f"{count}, all reached",
                  (f"{where}Each enabled repository answered from the host itself."
                   + (f" {len(protected)} asked for the host's entitlement certificate, which only root reads: the server answered." if protected else "")), "Reached")


def _windows_repos(raw: dict) -> Answer:
    values = raw.get("values") or {}
    server = (values.get("wsus.WUServer") or "").strip()
    used = (values.get("wsusau.UseWUServer") or "").strip()
    reach = raw.get("wsus_reach") if isinstance(raw.get("wsus_reach"), dict) else None
    results = raw.get("wu_results") if isinstance(raw.get("wu_results"), dict) else \
        {"search": values.get("wuresults.detect.LastSuccessTime", ""), "install": values.get("wuresults.install.LastSuccessTime", "")}
    last = " ".join(part for part in (f"Last search for updates: {results['search'][:10]}." if results.get("search") else "",
                                      f"Last installation: {results['install'][:10]}." if results.get("install") else "") if part)
    if not server:
        return Answer("repos", WARN, "No WSUS set", "No WSUS address is set by policy: it takes its updates from Microsoft Update directly, or from a source not "
                      "set by policy (Configuration Manager). To fix: set the WSUS address by GPO (Windows Update, Specify intranet Microsoft update service location). "
                      + last, "No WSUS")
    host = _host_of(server) or server
    if used != "1":
        return Answer("repos", BAD, "WSUS named, not in use", f"WSUS {host} is named, and UseWUServer is not 1: the address is not used. "
                      "To fix: enable the same GPO setting in full. " + last, "Not in use")
    if reach is None:
        return Answer("repos", WARN, "WSUS set, not tried", f"The host is pointed at WSUS {host}. Whether it reaches it is read when the host is scanned over SSH with "
                      "PowerShell (the registry alone does not say). " + last, "Not tried")
    if not reach.get("tcp"):
        return Answer("repos", BAD, "WSUS not reached", f"From the host, WSUS {host} did not answer: {reach.get('error') or 'no answer'}. "
                      "To fix: open the way from the host to WSUS (its port, usually 8530 or 8531). " + last, "Not reached")
    code = str(reach.get("code") or "")
    return Answer("repos", GOOD, "WSUS reached", f"The host reached WSUS {host}{f' (it answered {code})' if code else ''}. " + last, "Reached")


# --------------------------------------------------------------------------- #
# Windows
# --------------------------------------------------------------------------- #
def smbios_security(table: bytes) -> int | None:
    """The settings byte of the firmware's "Hardware Security" structure (SMBIOS type 24) in a raw SMBIOS table, or None
    when the firmware has none. Its bits say whether a power-on and an administrator password are set."""
    at = 0
    size = len(table)
    while at + 4 <= size:
        kind, length = table[at], table[at + 1]
        if length < 4:
            return None
        if kind == 24 and at + 5 <= size:
            return table[at + 4]
        if kind == 127:
            return None
        end = at + length
        while end + 1 < size and not (table[end] == 0 and table[end + 1] == 0):
            end += 1
        at = end + 2
    return None


def _number(values: dict, name: str) -> int | None:
    text = str(values.get(name, "")).strip()
    return int(text) if text.isdigit() else None


_PROTECTOR = {"tpm": "the TPM", "tpmpin": "the TPM and a PIN", "tpmstartupkey": "the TPM and a start-up key", "tpmpinstartupkey": "the TPM, a PIN and a start-up key",
              "recoverypassword": "a recovery password", "externalkey": "an external key", "password": "a password", "adaccountorgroup": "a domain account",
              "publickey": "a certificate (data recovery agent)", "tpmnetworkkey": "the TPM and the network (network unlock)", "sid": "a domain account"}
_METHOD_WORDS = {"xtsaes256": "XTS-AES 256", "xtsaes128": "XTS-AES 128", "aes256": "AES-CBC 256", "aes128": "AES-CBC 128", "aes256diffuser": "AES-CBC 256 with diffuser",
                 "aes128diffuser": "AES-CBC 128 with diffuser", "hardwareencryption": "the drive's own hardware encryption", "none": ""}


def windows_volumes(raw: dict) -> list[dict] | None:
    """The fixed volumes of a Windows host, each with whether BitLocker protects it and how:
    [{mount, encrypted, how, percent, type}]. None when Windows did not tell (only an administrator's PowerShell is told,
    collect/winssh.py; the registry says only whether the system drive was protected when Windows started)."""
    volumes = (raw or {}).get("volumes")
    if not isinstance(volumes, list):
        return None
    out = []
    for item in volumes:
        if not isinstance(item, dict) or not item.get("mount"):
            continue
        status = str(item.get("status") or "")
        method = _METHOD_WORDS.get(str(item.get("method") or "").lower(), str(item.get("method") or ""))
        protectors = [_PROTECTOR.get(str(name).lower(), str(name)) for name in item.get("protectors") or []]
        protected = bool(item.get("protection"))
        if protected:
            how = "BitLocker" + (f", {method}" if method else "") + (f"; unlocked by {' or '.join(dict.fromkeys(protectors))}" if protectors else "")
            if status and status != "FullyEncrypted":
                how += f"; {_words(status).lower()}" + (f" ({item.get('percent')}%)" if item.get("percent") not in (None, "", 0, 100) else "")
        elif status == "FullyEncrypted":
            how = "encrypted, but BitLocker's protection is suspended: the key is on the drive in the clear"
        elif status in ("EncryptionInProgress", "EncryptionPaused"):
            how = f"BitLocker is {'still encrypting it' if status == 'EncryptionInProgress' else 'paused while encrypting it'} ({item.get('percent') or 0}%)"
        else:
            how = "not encrypted"
        out.append({"mount": str(item["mount"]), "encrypted": protected and status in ("FullyEncrypted", ""), "protected": protected, "how": how,
                    "percent": item.get("percent"), "type": str(item.get("type") or "")})
    return out


def _words(camel: str) -> str:
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", camel)


def _windows_disk(raw: dict) -> Answer:
    values = raw.get("values") or {}
    volumes = windows_volumes(raw)
    if volumes:
        detail = "; ".join(f"{v['mount']} {v['how']}" for v in volumes) + "."
        good = [v["mount"] for v in volumes if v["encrypted"]]
        rest = [v["mount"] for v in volumes if not v["encrypted"]]
        if not rest:
            return Answer("disk", GOOD, f"BitLocker on every volume ({', '.join(good)})", detail, "BitLocker")
        if good:
            return Answer("disk", WARN, f"BitLocker on {', '.join(good)}; not on {', '.join(rest)}", detail, "Partly")
        if any(v["protected"] or "encrypting" in v["how"] or "suspended" in v["how"] for v in volumes):
            return Answer("disk", WARN, "BitLocker is not protecting yet", detail, "Look")
        return Answer("disk", BAD, f"Not encrypted ({', '.join(rest)})", detail, "Not encrypted")
    boot = _number(values, "bitlocker.BootStatus")
    why = ""
    if raw.get("via") == "powershell":
        why = (" The state of each volume is only told to an administrator, and the scan account is not one on this host."
               if not raw.get("elevated") else f" The state of each volume was not told ({raw.get('volumes_error') or 'BitLocker is not installed on this edition'}).")
    else:
        why = " Other drives are not readable from the registry: a reading over SSH (PowerShell) names every volume."
    if boot is None:
        return Answer("disk", UNKNOWN, "Not reported", "Windows did not say whether BitLocker protects the system drive." + why)
    if boot:
        return Answer("disk", GOOD, "BitLocker on (system drive)", "Windows started with BitLocker protecting the system drive." + why, "BitLocker")
    return Answer("disk", BAD, "BitLocker off (system drive)", "Windows started without BitLocker protection on the system drive." + why, "Not encrypted")


def windows_answers(raw: dict, *, virtual: bool, when: datetime | None) -> list[Answer]:
    values, there = raw.get("values") or {}, set(raw.get("present") or [])
    times = raw.get("times") or {}
    out = [_windows_disk(raw)]

    security = raw.get("smbios_security")
    if virtual:
        out.append(Answer("firmware", NA, NOT_ASKED, "A virtual machine: its firmware is the hypervisor's, and what it reports of a password says nothing of this machine."))
    elif security is None:
        out.append(Answer("firmware", UNKNOWN, "Not reported", "The firmware does not say whether a password is set (no SMBIOS type 24)."))
    else:
        admin, power = SMBIOS_STATUS[(security >> 2) & 3], SMBIOS_STATUS[(security >> 6) & 3]
        told = f"The firmware reports: administrator password {admin}, power-on password {power} (what Windows shows as AdminPasswordStatus)."
        out.append(Answer("firmware", GOOD, "Set", told) if admin == "enabled" else Answer("firmware", BAD, "Not set", told) if admin == "disabled"
                   else Answer("firmware", UNKNOWN, "Not reported", told))
    out.append(Answer("grub", NA, "–", "Windows does not start through GRUB."))

    # antivirus: Trellix Endpoint Security where it is installed, else Microsoft Defender
    content = values.get("trellix.szContentCreationDate", "")
    legacy = values.get("trellix.AVDatDate", "")
    if content or legacy:
        made = None
        for text, patterns in ((content, ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d")), (legacy, ("%Y/%m/%d", "%Y-%m-%d", "%m/%d/%Y"))):
            for pattern in patterns:
                try:
                    made = made or datetime.strptime(text.strip()[:len("2000-01-01T00:00:00Z")], pattern).replace(tzinfo=dt_timezone.utc)
                except ValueError:
                    continue
        version = ".".join(v for v in (values.get("trellix.dwContentMajorVersion", ""), values.get("trellix.dwContentMinorVersion", "")) if v) or values.get("trellix.AVDatVersion", "")
        out.append(_signature_answer("Trellix Endpoint Security", made, when, f"Content {version}." if version else ""))
    elif "defender" in there:
        told = raw.get("defender") if isinstance(raw.get("defender"), dict) else {}
        off = _number(values, "defender.DisableAntiSpyware") == 1 or _number(values, "defender.DisableAntiVirus") == 1 or _number(values, "defenderpolicy.DisableAntiSpyware") == 1 \
            or _number(values, "windefend.Start") == 4 or told.get("Antivirus") is False
        realtime_off = _number(values, "defender.DisableRealtimeMonitoring") == 1 or _number(values, "defenderpolicy.DisableRealtimeMonitoring") == 1 \
            or told.get("RealTime") is False
        made = _day(times.get("defender.SignaturesLastUpdated"))
        version = values.get("defender.AVSignatureVersion", "")
        extra = (f"Signatures {version}. " if version else "") + ("Real-time protection is switched off." if realtime_off else "Real-time protection is on.")
        if off:
            out.append(Answer("antivirus", BAD, "Microsoft Defender is switched off", extra))
        else:
            answer = _signature_answer("Microsoft Defender", made, when, extra)
            if realtime_off and answer.state == GOOD:
                answer = Answer("antivirus", WARN, answer.value + "; real-time protection off", extra)
            out.append(answer)
    else:
        out.append(Answer("antivirus", WARN, "None found", "Neither Trellix Endpoint Security nor Microsoft Defender was found in the registry."))

    if "trellix.agent" in there or "trellix.service" in there:
        version = values.get("trellix.agent.Version", "")
        name = values.get("trellix.agent.Product Name", "") or "Trellix Agent"
        start = _number(values, "trellix.service.Start")
        out.append(Answer("agent", WARN if start == 4 else GOOD, f"Installed ({name} {version})".replace(" )", ")") + (", service disabled" if start == 4 else ""),
                          "Read from the registry: when it last reached its ePO server is not kept there.", "Disabled" if start == 4 else "Installed"))
    else:
        out.append(Answer("agent", WARN, "Not installed", "No Trellix (McAfee) agent was found in the registry."))

    kind = (values.get("timepolicy.Type") or values.get("time.Type") or "").strip()
    server = (values.get("timepolicy.NtpServer") or values.get("time.NtpServer") or "").strip()
    names = ", ".join(part.split(",")[0] for part in server.split()) if server else ""
    note = "Whether the clock is synchronised at this moment is not kept in the registry."
    status = " ".join(str(line) for line in raw.get("w32tm") or [])
    synced = None
    if status:
        source = re.search(r"Source:\s*(.+?)(?:\s{2,}|$|\s+Poll)", status)
        source = source.group(1).strip() if source else ""
        if re.search(r"Leap Indicator:\s*3|not synchronized", status, re.I) or re.search(r"Local CMOS Clock|Free-running", source, re.I):
            synced = False
            note = f"Windows says the clock is not synchronised at this moment (source: {source or 'none'})."
        elif source:
            synced = True
            last = re.search(r"Last Successful Sync Time:\s*(.+?)\s+Source:", status)
            note = f"Windows says the clock is synchronised with {source}" + (f" (last on {last.group(1).strip()})." if last else ".")
    if _number(values, "timeservice.Start") == 4:
        out.append(Answer("time", BAD, "Time service disabled", "The Windows Time service is disabled."))
    elif kind.upper() == "NOSYNC":
        out.append(Answer("time", BAD, "Not configured", "The Windows Time service is set to synchronise with nothing (NoSync)."))
    elif synced is False and kind:
        out.append(Answer("time", WARN, f"Configured ({'the domain' if kind.upper() == 'NT5DS' else names or kind}), not synchronised", note, "Not synchronised"))
    elif kind.upper() == "NT5DS":
        out.append(Answer("time", GOOD, "Synchronised from the domain" if synced else "From the domain", "It takes its time from the domain's hierarchy (NT5DS). " + note,
                          "Synchronised" if synced else ""))
    elif kind and names:
        out.append(Answer("time", GOOD, f"Synchronised ({names})" if synced else f"Configured ({names})", f"Type {kind}. " + note, "Synchronised" if synced else "Configured"))
    elif kind:
        out.append(Answer("time", WARN, f"Configured ({kind}), no server named", note))
    else:
        out.append(Answer("time", UNKNOWN, "Not read", "The settings of the Windows Time service were not readable."))

    parts, detail = [], []
    state = BAD
    if "splunk.service" in there:
        disabled = _number(values, "splunk.service.Start") == 4
        parts.append("Splunk forwarder installed" + (", service disabled" if disabled else ""))
        state = WARN if disabled else GOOD
        detail.append("Which event logs it sends is in its inputs.conf, which is not read over the registry: “Logs in Splunk” says what arrives.")
    managers = [values[name] for name in sorted(values) if name.startswith("wef.") and values[name]]
    if managers:
        target = re.search(r"Server=([^,;]+)", managers[0])
        parts.append("Event forwarding to " + (target.group(1) if target else "a collector"))
        state = GOOD if state == BAD else state
    out.append(Answer("logging", state, "; ".join(parts), " ".join(detail), "Splunk forwarder" if "splunk.service" in there else "Event forwarding") if parts
               else Answer("logging", BAD, "None found", "No Splunk forwarder and no Windows Event Forwarding subscription were found in the registry."))

    profiles = {"Domain": "firewall.domain", "Private": "firewall.private", "Public": "firewall.public"}
    states = {}
    for label, name in profiles.items():
        policy = _number(values, name.replace("firewall.", "firewallpolicy.") + ".EnableFirewall")
        states[label] = policy if policy is not None else _number(values, name + ".EnableFirewall")
    if all(value is None for value in states.values()) and isinstance(raw.get("firewall"), list):
        states = {str(item.get("name")): (1 if item.get("on") else 0) for item in raw["firewall"] if isinstance(item, dict) and item.get("name")} or states
    if all(value is None for value in states.values()):
        out.append(Answer("firewall", UNKNOWN, "Not read"))
    else:
        off = [label for label, value in states.items() if value == 0]
        out.append(Answer("firewall", BAD, f"Off for {', '.join(off)}", "Windows Firewall is switched off for " + ", ".join(off).lower() + " networks.", "Off") if off
                   else Answer("firewall", GOOD, "On (all profiles)", "", "On"))

    device = values.get("tpm.0", "")
    chip = raw.get("tpm") if isinstance(raw.get("tpm"), dict) else None
    if chip is not None:
        spec = str(chip.get("Spec") or "").split(",")[0].strip()
        label = f"TPM {spec}" if spec else "TPM"
        maker = " ".join(part for part in (str(chip.get("Maker") or ""), str(chip.get("Version") or "")) if part)
        if not chip.get("Present"):
            out.append(Answer("tpm", UNKNOWN, "None found", "Windows reports no TPM."))
        elif chip.get("Ready"):
            out.append(Answer("tpm", GOOD, f"{label}, ready", f"Present, enabled and owned{' (' + maker + ')' if maker else ''}."))
        else:
            out.append(Answer("tpm", WARN, f"{label}, not ready", f"Present{' (' + maker + ')' if maker else ''}, but Windows says it is not ready for use (not enabled, or not owned)."))
    elif device:
        kind = "TPM 2.0" if "MSFT0101" in device.upper() else "TPM 1.2" if "PNP0C31" in device.upper() else "Present"
        out.append(Answer("tpm", GOOD, kind, f"The device Windows runs its TPM driver for: {device}."))
    else:
        out.append(Answer("tpm", UNKNOWN, "None found", "Windows runs its TPM driver for no device."))
    fips = _number(values, "fips.Enabled")
    out.append(Answer("fips", GOOD, "On") if fips == 1 else Answer("fips", WARN, "Off", "The FIPS algorithm policy is not switched on.") if fips == 0
               else Answer("fips", UNKNOWN, "Not reported"))
    out.append(_windows_reboot(raw))
    out.append(_windows_repos(raw))
    hotfix = raw.get("hotfix") if isinstance(raw.get("hotfix"), dict) else None
    if hotfix is not None and hotfix.get("last"):
        try:
            last = datetime.fromisoformat(str(hotfix["last"])).replace(tzinfo=dt_timezone.utc)
        except ValueError:
            last = None
        age = _days_between(last, when)
        if last is not None and age is not None:
            out.append(Answer("updates", GOOD if age <= UPDATE_DAYS else WARN, f"{_show(last)} ({age} day{'s' if age != 1 else ''} before the scan)",
                              f"The day the newest update was installed ({hotfix.get('id') or 'a hotfix'}; {hotfix.get('count') or 0} listed)."
                              + ("" if age <= UPDATE_DAYS else f" Nothing was installed for more than {UPDATE_DAYS} days."),
                              f"{age} day{'s' if age != 1 else ''} ago"))         # (5.7) as short as Linux's in the table
    else:
        out.append(Answer("updates", UNKNOWN, "Not read", "Windows listed no installed update." if raw.get("via") == "powershell" else
                          "Over SMB the registry does not say when updates were last installed; a scan over SSH (PowerShell) reads it."))
    return out


def _windows_reboot(raw: dict) -> Answer:
    """(5.7) Whether Windows waits for a restart to finish installing updates: the keys Windows Update and Component Based
    Servicing leave while one is pending (collect/windows.py SECURITY_KEYS)."""
    present = set(raw.get("present") or [])
    values = raw.get("values") or {}
    if "reboot.rename" not in present:
        # (the Session Manager key is on every Windows machine: a reading without it was made before 5.7 asked)
        return Answer("reboot", UNKNOWN, "Not read", "Read by a scan of 5.7 or later with the security settings.")
    why = [words for tag, words in (("reboot.wu", "Windows Update"), ("reboot.cbs", "Component Based Servicing")) if tag in present]
    renames = bool(str(values.get("reboot.rename.PendingFileRenameOperations", "")).strip())
    if why:
        return Answer("reboot", WARN, "Yes", f"{' and '.join(why)} wait{'s' if len(why) == 1 else ''} for a restart to finish installing updates. To fix: restart it.", "Yes")
    return Answer("reboot", GOOD, "No", "No update waits for a restart." + (" Some files are set to be replaced at the next restart." if renames else ""))


# --------------------------------------------------------------------------- #
# For the pages
# --------------------------------------------------------------------------- #
def answers(record, firewall=None) -> list[Answer]:
    """Every answer for one host (a HostFacts), [] when its security settings were never read.

    The firewall is read where the program says its host firewall is (epo/firewall.py): the operating system's own, as
    the scan read it (the default, and then nothing here differs), or Trellix Endpoint Security Firewall, as ePO lists
    it on the host. A host is read by the choice of the program it belongs to. `firewall` is an epo.firewall.Readers:
    a caller that goes through many hosts makes one and hands it in, so that each program is asked once."""
    raw = record.security or {}
    if not raw:
        return []
    virtual = is_virtual(record.manufacturer, record.model) or declared_type(record) == "virtual"
    when = record.security_at or record.collected_at
    found = windows_answers(raw, virtual=virtual, when=when) if record.platform == "windows" else linux_answers(raw, virtual=virtual, when=when)
    if not virtual and is_server(record):
        found = [Answer("firmware", NA, NOT_ASKED, "A server: a firmware password is asked of workstations.") if answer.key == "firmware" else answer
                 for answer in found]
    if firewall is None:
        from epo.firewall import Reader

        reader = Reader(record.system_id)
    else:
        reader = firewall.of(record.system_id)
    if reader.uses_epo:
        found = [reader.read(record, answer) if answer.key == "firewall" else answer for answer in found]
    return found


def matrix(record, found: list[Answer] | None = None) -> list[Answer | None]:
    """The answers of the table of machines, in the order of MATRIX (None where a host has no such answer)."""
    by_key = {answer.key: answer for answer in (found if found is not None else answers(record))}
    return [by_key.get(key) for key in MATRIX]
