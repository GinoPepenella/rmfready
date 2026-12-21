"""What a host scan reads of a host's accounts, and what it means.

It is part of the one login a scan makes when it reads the security settings (collect/linux.py, collect/windows.py,
collect/winssh.py), and it only reads:

  Linux, as the account       /etc/passwd (the accounts that can log in, root and every account from UID_MIN up; never
                              the whole directory through getent), /etc/group (the groups that have members, and the
                              administrative ones), the last logon of each account (lastlog, or lastlog2), and the
                              latest session of each name in the login records (last -F -w), which also names the
                              directory accounts that logged on
  Linux, as root (sudo)       of /etc/shadow, per account: whether its password is set, locked or empty, the day it
                              was last changed, its maximum age, its inactive and expiry days. The password hash never
                              leaves the host: the line is cut up on the host and only those fields are printed. The
                              sudo rules (/etc/sudoers, /etc/sudoers.d), and who sssd lets log on.
  Windows, over SMB           from the registry, read-only: the profiles (each account that has logged on, by SID, with
                              when its profile was last loaded), the last account that logged on at the console, the
                              GPOs the computer applies (Group Policy\\State\\Machine\\GPO-List), when it last applied
                              them, and its place in the directory. Local accounts are not in what the registry gives
                              an administrator over the network: they are read over PowerShell.
  Windows, with PowerShell    the same, and the local accounts (Get-LocalUser: enabled, last logon, password last set,
                              whether it expires and is required) and the members of the local Administrators, Remote
                              Desktop Users, Backup Operators and Hyper-V Administrators groups.

Nothing is written. What is read is kept with the rest of the security settings (HostFacts.security): on Linux as
facts named acct_*, on Windows under "accounts".
"""
from __future__ import annotations

import re
import struct
from datetime import datetime, timezone as dt_timezone

SAY = '"__RMF_SEC__ '
BUILTIN_LINUX = {"root"}
BUILTIN_WINDOWS_RIDS = {"500", "501", "503", "504"}             # Administrator, Guest, DefaultAccount, WDAGUtilityAccount
LINUX_ADMIN_GROUPS = {"wheel", "sudo", "admin", "root"}
WINDOWS_GROUPS = (("S-1-5-32-544", "Administrators", True), ("S-1-5-32-555", "Remote Desktop Users", False), ("S-1-5-32-551", "Backup Operators", True),
                  ("S-1-5-32-578", "Hyper-V Administrators", True))
WELL_KNOWN = ("S-1-5-18", "S-1-5-19", "S-1-5-20")
PROFILE_LIST = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"
LOGON_UI = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI"
GP_STATE = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\State"
GP_LIST = GP_STATE + "\\Machine\\GPO-List"
GP_CORE = GP_STATE + "\\Machine\\Extension-List\\{00000000-0000-0000-0000-000000000000}"
IDENTITY = "SOFTWARE\\Microsoft\\IdentityStore\\Cache"
REGISTRY_KEYS = (PROFILE_LIST, LOGON_UI, GP_STATE + "\\Machine", GP_CORE, GP_LIST)     # opened on every host read over SMB (and those under them that are there)
MOST_PROFILES = 400
MOST_GPOS = 200


def _dq(text: str) -> str:
    """`text` as it has to stand inside a pair of double quotes in `sh`."""
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")


# --------------------------------------------------------------------------- #
# Linux: the parts of the scan's one line
# --------------------------------------------------------------------------- #
def root_script() -> str:
    """What root reads of the accounts. Of /etc/shadow, the hash stays on the host: E (empty), L (locked) or P (set)."""
    say = "echo " + SAY
    return "; ".join([
        f'{say}acct_root=1"',
        'while IFS=: read -r n p d mn mx w i e r; do case "$p" in "*"|"!*") continue;; "") l=E;; "!"*) l=L;; *) l=P;; esac; '
        f'{say}acct_shadow=$n:$l:$d:$mx:$i:$e"; done < /etc/shadow 2>/dev/null',
        'grep -hsv -e "^#" -e "^Defaults" -e "^[[:space:]]*$" /etc/sudoers /etc/sudoers.d/* 2>/dev/null | head -60 | while read -r l; do '
        f'{say}acct_sudo=$l"; done',
        'grep -hs -e "^access_provider" -e "^simple_allow" -e "^ad_access_filter" -e "^ad_domain" -e "^\\[domain/" /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf '
        f'2>/dev/null | head -20 | while read -r l; do {say}acct_sssd=$l"; done',
    ])


def root_part() -> str:
    """What root reads, as it is added to the command sudo runs inside a pair of double quotes (collect/linux.security_part)."""
    return "; " + _dq(root_script())


def user_part(with_root: bool) -> list[str]:
    """The parts of the scan's line that read the accounts as the account that logged in. `with_root`: what root
    reads is asked for elsewhere in the line (through sudo); without it, an account that is root itself reads it here."""
    say = "echo " + SAY
    parts = [
        'm=1000; while read -r a b; do [ "$a" = UID_MIN ] && m=$b; done < /etc/login.defs 2>/dev/null; '
        'while IFS=: read -r n x u g c h s; do [ "$u" = 65534 ] && continue; case "$s" in */nologin|*/false|*/sync|*/shutdown|*/halt) k=0;; *) k=1;; esac; '
        f'if [ "$k" = 1 ] || [ "$u" = 0 ] || [ "$u" -ge "$m" ] 2>/dev/null; then {say}acct_user=$n:$u:$g:$h:$s:$c"; fi; done < /etc/passwd 2>/dev/null',
        f'n=; while IFS=: read -r a x; do n="$n,$a"; done < /etc/passwd 2>/dev/null; {say}acct_names=$n"',
        'while IFS=: read -r g x i m; do if [ -n "$m" ] || [ "$i" = 0 ]; then :; else case "$g" in wheel|sudo|admin) ;; *) continue;; esac; fi; '
        f'{say}acct_group=$g:$i:$m"; done < /etc/group 2>/dev/null',
        'if command -v lastlog2 >/dev/null 2>&1; then LC_ALL=C lastlog2 2>/dev/null | grep -v "Never logged in" | head -200 | while read -r l; do '
        f'{say}acct_lastlog=$l"; done; elif command -v lastlog >/dev/null 2>&1; then LC_ALL=C lastlog 2>/dev/null | grep -v "Never logged in" | head -200 | '
        f'while read -r l; do {say}acct_lastlog=$l"; done; fi',
        'if command -v last >/dev/null 2>&1; then LC_ALL=C last -F -w 2>/dev/null | awk "NF>3 && !s[\\$1]++" | head -200 | while read -r l; do '
        f'{say}acct_last=$l"; done; fi',
    ]
    if not with_root:
        parts.append('if [ "$(id -u 2>/dev/null)" = 0 ]; then ' + root_script() + "; fi")
    return parts


# --------------------------------------------------------------------------- #
# Linux: what the host printed -> its accounts
# --------------------------------------------------------------------------- #
_LASTLOG_DATE = re.compile(r"([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\s+\d{4})")
_LAST_DATE = re.compile(r"([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})")
_SKIP_LAST = {"reboot", "shutdown", "wtmp", "runlevel", "btmp", "wtmpdb"}


def _when(text: str, fmt: str) -> datetime | None:
    try:
        moment = datetime.strptime(" ".join(text.split()), fmt)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=dt_timezone.utc)


def _day(text: str) -> datetime | None:
    """Days since 1970 (as /etc/shadow counts) as a moment."""
    text = (text or "").strip()
    if not text.isdigit() or int(text) <= 0:
        return None
    return datetime.fromtimestamp(int(text) * 86400, dt_timezone.utc)


def _sudo_grants(lines: list[str]) -> tuple[set, set]:
    """Who the sudo rules let run everything: (users, groups). A rule like `%wheel ALL=(ALL) ALL` or `jdoe ALL=(ALL:ALL) NOPASSWD: ALL`."""
    users, groups = set(), set()
    for line in lines:
        text = " ".join(line.split())
        if not text or text.startswith(("Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias", "#", "@include")):
            continue
        who, _sep, rule = text.partition(" ")
        if not re.search(r"=\s*(\([^)]*\)\s*)?(NOPASSWD:\s*|PASSWD:\s*|SETENV:\s*)*ALL\s*$", rule):
            continue
        for name in who.split(","):
            name = name.strip()
            if name.startswith("%"):
                groups.add(name[1:].lstrip(":"))
            elif name and name not in ("ALL",):
                users.add(name)
    return users, groups


def linux_accounts(raw: dict) -> dict | None:
    """The accounts of a Linux host from what its scan printed (HostFacts.security), or None when they were not read."""
    facts = (raw or {}).get("facts") or {}
    if "acct_user" not in facts and "acct_group" not in facts:
        return None
    users, by_uid, groups = [], {}, []
    for line in facts.get("acct_user", []):
        cells = line.split(":", 5)
        if len(cells) < 5 or not cells[0]:
            continue
        cells += [""] * (6 - len(cells))
        name, uid, gid, home, shell, gecos = cells
        login = not re.search(r"/(nologin|false|sync|shutdown|halt)$", shell or "")
        user = {"name": name, "id": uid, "gid": gid, "home": home, "shell": shell, "display": gecos.split(",")[0].strip(), "login": login, "kind": "local",
                "enabled": login, "locked": None, "password": "", "password_set": None, "max_days": None, "expires": None, "last_logon": None, "from": "",
                "groups": [], "privileged": [], "builtin": name in BUILTIN_LINUX or uid == "0"}
        users.append(user)
        by_uid.setdefault(gid, [])
    by_name = {user["name"]: user for user in users}
    gid_name = {}
    for line in facts.get("acct_group", []):
        cells = (line.split(":", 2) + ["", ""])[:3]
        name, gid, members = cells[0], cells[1], [m.strip() for m in cells[2].split(",") if m.strip()]
        if not name:
            continue
        gid_name[gid] = name
        groups.append({"name": name, "id": gid, "members": members, "privileged": name in LINUX_ADMIN_GROUPS or gid == "0", "grant": ""})
    by_group = {group["name"]: group for group in groups}
    for user in users:
        primary = gid_name.get(user["gid"])
        if primary and primary not in user["groups"]:
            user["groups"].append(primary)
    for group in groups:
        for member in group["members"]:
            if member in by_name and group["name"] not in by_name[member]["groups"]:
                by_name[member]["groups"].append(group["name"])
    root = "acct_root" in facts
    sudo_users, sudo_groups = _sudo_grants(facts.get("acct_sudo", []))
    for name in sudo_groups:
        if name in by_group:
            by_group[name]["privileged"] = True
            by_group[name]["grant"] = "sudo: every command"
        else:
            groups.append({"name": name, "id": "", "members": [], "privileged": True, "grant": "sudo: every command", "directory": True})
    shadow = {}
    for line in facts.get("acct_shadow", []):
        cells = (line.split(":") + [""] * 6)[:6]
        shadow[cells[0]] = cells
    for user in users:
        cells = shadow.get(user["name"])
        if cells:
            _n, lock, changed, most, _inactive, expire = cells
            user["password"] = {"L": "locked", "E": "empty", "P": "set"}.get(lock, "")
            user["locked"] = lock == "L"
            user["enabled"] = user["login"] and lock != "L"
            user["password_set"] = _day(changed)
            user["max_days"] = int(most) if most.strip().isdigit() else None
            user["expires"] = _day(expire)
        user["privileged"] = sorted({g for g in user["groups"] if by_group.get(g, {}).get("privileged")} | ({"sudo: every command"} if user["name"] in sudo_users else set()))
    logons = []
    for line in facts.get("acct_lastlog", []):
        words = line.split()
        if not words or words[0] in ("Username",):
            continue
        found = _LASTLOG_DATE.search(line)
        if not found:
            continue
        at = _when(found.group(1), "%a %b %d %H:%M:%S %z %Y")
        before = line[:found.start()].split()
        name, place = before[0], (before[2] if len(before) >= 3 else "")
        logons.append({"name": name, "at": at, "from": place, "how": "lastlog"})
    # `last` prints the host's local time without its offset: lastlog's lines give the offset, where there are any
    offset = next((logon["at"].utcoffset() for logon in logons if logon["at"] is not None and logon["at"].utcoffset() is not None), None)
    for line in facts.get("acct_last", []):
        words = line.split()
        if not words or words[0] in _SKIP_LAST:
            continue
        found = _LAST_DATE.search(line)
        if not found:
            continue
        at = _when(found.group(1), "%a %b %d %H:%M:%S %Y")
        if at is not None and offset is not None:
            at = at.replace(tzinfo=dt_timezone(offset))
        before = line[:found.start()].split()
        name = before[0]
        place = before[2] if len(before) >= 3 else ""
        logons.append({"name": name, "at": at, "from": "" if place in (":0", ":1") else place, "how": "last"})
    latest: dict[str, dict] = {}
    for logon in logons:
        if logon["at"] is None:
            continue
        held = latest.get(logon["name"])
        if held is None or logon["at"] > held["at"]:
            latest[logon["name"]] = logon
    # (5.7) lastlog2 (RHEL 10) leaves "From" empty for a remote login that `last` names the address of: the same login is
    # then given the address `last` has for it (within a few minutes of it)
    for name, logon in latest.items():
        if not logon["from"]:
            near = [other for other in logons if other["name"] == name and other["from"] and other["at"] is not None
                    and abs((other["at"] - logon["at"]).total_seconds()) <= 600]
            if near:
                latest[name] = {**logon, "from": max(near, key=lambda other: other["at"])["from"]}
    for user in users:
        logon = latest.get(user["name"])
        if logon:
            user["last_logon"], user["from"] = logon["at"], logon["from"]
    # names in the login records that are no account of the host's own (/etc/passwd): directory accounts (sssd, Centrify,
    # ...), or local accounts since removed. The system accounts of the host (gdm at the console) are left out.
    every_name = {name for line in facts.get("acct_names", []) for name in line.split(",") if name}
    directory = bool(facts.get("acct_sssd"))
    seen = [{"name": logon["name"].split("@")[0].split("\\")[-1], "full": logon["name"], "at": logon["at"], "from": logon["from"], "domain": True,
             "directory": directory or "@" in logon["name"] or "\\" in logon["name"]}
            for name, logon in sorted(latest.items()) if name not in by_name and name not in every_name]
    notes = []
    if not root:
        notes.append("read without root: whether each password is set, locked or empty, and its age, were not read")
    return {"platform": "linux", "users": users, "groups": groups, "seen": seen, "root": root, "sssd": list(facts.get("acct_sssd", []))[:20], "notes": notes,
            "gpos": None}


# --------------------------------------------------------------------------- #
# Windows over SMB: the registry
# --------------------------------------------------------------------------- #
def _dword_time(high: str, low: str) -> int:
    """LocalProfileLoadTimeHigh/Low (or EndTimeHi/Lo) as seconds since 1970, 0 when not there."""
    from collect.swb import swb_smb

    try:
        value = (int(high) << 32) | int(low)
    except (TypeError, ValueError):
        return 0
    return swb_smb.filetime_epoch(value) if value else 0


def read_windows_registry(reg, hklm):
    """Generator, inside collect/windows.read_security (the key HKLM open): the profiles, the last logon at the console,
    the computer's GPOs and when they were last applied. Returns the "accounts" part of the security settings."""
    from collect.swb import swb_smb

    out = {"via": "registry", "local": None, "groups": None, "profiles": [], "last_user": {}, "gpos": [], "gp_dn": "", "gp_site": "", "gp_applied": 0}

    def values(key, names):
        got = {}
        for name in names:
            found = yield from reg.value(key, name)
            if found is not None:
                got[name] = swb_smb.reg_text(*found).strip()[:400]
        return got

    key, _error = yield from reg.open_key(hklm, PROFILE_LIST)
    if key:
        found, _why = yield from reg.subkeys_partial(key, MOST_PROFILES)
        yield from reg.close_key(key)
        for sid, written in found:
            if not sid.upper().startswith("S-1-") or sid in WELL_KNOWN:
                continue
            sub, _error = yield from reg.open_key(hklm, f"{PROFILE_LIST}\\{sid}")
            if not sub:
                continue
            got = yield from values(sub, ("ProfileImagePath", "LocalProfileLoadTimeHigh", "LocalProfileLoadTimeLow", "LocalProfileUnloadTimeHigh", "LocalProfileUnloadTimeLow"))
            yield from reg.close_key(sub)
            profile = {"sid": sid, "path": got.get("ProfileImagePath", ""), "written": int(written or 0),
                       "loaded": _dword_time(got.get("LocalProfileLoadTimeHigh"), got.get("LocalProfileLoadTimeLow")),
                       "unloaded": _dword_time(got.get("LocalProfileUnloadTimeHigh"), got.get("LocalProfileUnloadTimeLow")), "dn": "", "name": ""}
            state, _error = yield from reg.open_key(hklm, f"{GP_STATE}\\{sid}")
            if state:
                profile["dn"] = (yield from values(state, ("Distinguished-Name",))).get("Distinguished-Name", "")
                yield from reg.close_key(state)
            ident, _error = yield from reg.open_key(hklm, f"{IDENTITY}\\{sid}\\IdentityCache\\{sid}")
            if ident:
                cached = yield from values(ident, ("SAMName", "UserName"))
                profile["name"] = cached.get("SAMName") or cached.get("UserName") or ""
                yield from reg.close_key(ident)
            out["profiles"].append(profile)
    key, _error = yield from reg.open_key(hklm, LOGON_UI)
    if key:
        got = yield from values(key, ("LastLoggedOnUser", "LastLoggedOnSAMUser", "LastLoggedOnUserSID", "LastLoggedOnDisplayName"))
        yield from reg.close_key(key)
        out["last_user"] = {"name": got.get("LastLoggedOnSAMUser") or got.get("LastLoggedOnUser", ""), "sid": got.get("LastLoggedOnUserSID", ""),
                            "display": got.get("LastLoggedOnDisplayName", "")}
    key, _error = yield from reg.open_key(hklm, f"{GP_STATE}\\Machine")
    if key:
        got = yield from values(key, ("Distinguished-Name", "Site-Name"))
        yield from reg.close_key(key)
        out["gp_dn"], out["gp_site"] = got.get("Distinguished-Name", ""), got.get("Site-Name", "")
    key, _error = yield from reg.open_key(hklm, GP_CORE)
    if key:
        got = yield from values(key, ("EndTimeHi", "EndTimeLo"))
        yield from reg.close_key(key)
        out["gp_applied"] = _dword_time(got.get("EndTimeHi"), got.get("EndTimeLo"))
    key, _error = yield from reg.open_key(hklm, GP_LIST)
    if key:
        found, _why = yield from reg.subkeys_partial(key, MOST_GPOS)
        yield from reg.close_key(key)
        for index, _written in found:
            sub, _error = yield from reg.open_key(hklm, f"{GP_LIST}\\{index}")
            if not sub:
                continue
            got = yield from values(sub, ("GPOName", "DisplayName", "Version", "Link", "FileSysPath", "Options"))
            yield from reg.close_key(sub)
            out["gpos"].append({"guid": got.get("GPOName", "").upper(), "name": got.get("DisplayName", ""), "version": got.get("Version", ""),
                                "link": got.get("Link", ""), "path": got.get("FileSysPath", "")})
    return out


# --------------------------------------------------------------------------- #
# Windows with PowerShell (collect/winssh.py adds this part to its script)
# --------------------------------------------------------------------------- #
POWERSHELL = r"""Read-Part 'accounts' {
  $a = @{ via = 'powershell' }
  try {
    $a.local = @(Get-LocalUser | ForEach-Object {
      $ll = ''; if ($_.LastLogon) { $ll = $_.LastLogon.ToUniversalTime().ToString('s') }
      $ps = ''; if ($_.PasswordLastSet) { $ps = $_.PasswordLastSet.ToUniversalTime().ToString('s') }
      $pe = ''; if ($_.PasswordExpires) { $pe = $_.PasswordExpires.ToUniversalTime().ToString('s') }
      @{ Name = "$($_.Name)"; SID = "$($_.SID)"; Enabled = [bool]$_.Enabled; LastLogon = $ll; PasswordLastSet = $ps; PasswordExpires = $pe;
         PasswordRequired = [bool]$_.PasswordRequired; Description = "$($_.Description)"; FullName = "$($_.FullName)" } })
  } catch { $errors['local_users'] = "$($_.Exception.Message)" }
  $a.groups = @(foreach ($g in @@GROUPS@@) {
    try { @{ SID = $g; Members = @(Get-LocalGroupMember -SID $g -ErrorAction Stop | ForEach-Object { "$($_.Name)|$($_.SID)|$($_.PrincipalSource)|$($_.ObjectClass)" }) } } catch { }
  })
  $a.profiles = @(Get-ChildItem -LiteralPath 'HKLM:\@@PROFILES@@' -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Read-Values $_.PSPath @('ProfileImagePath', 'LocalProfileLoadTimeHigh', 'LocalProfileLoadTimeLow', 'LocalProfileUnloadTimeHigh', 'LocalProfileUnloadTimeLow')
    $s = "$($_.PSChildName)"
    $d = Read-Values ('HKLM:\@@STATE@@\' + $s) @('Distinguished-Name')
    @{ SID = $s; Values = $p; DN = "$($d['Distinguished-Name'])" } } | Select-Object -First 400)
  $a.last_user = Read-Values 'HKLM:\@@LOGONUI@@' @('LastLoggedOnUser', 'LastLoggedOnSAMUser', 'LastLoggedOnUserSID', 'LastLoggedOnDisplayName')
  $a.gp_state = Read-Values 'HKLM:\@@STATE@@\Machine' @('Distinguished-Name', 'Site-Name')
  $a.gp_core = Read-Values 'HKLM:\@@CORE@@' @('EndTimeHi', 'EndTimeLo')
  $a.gpos = @(Get-ChildItem -LiteralPath 'HKLM:\@@GPLIST@@' -ErrorAction SilentlyContinue | ForEach-Object {
    Read-Values $_.PSPath @('GPOName', 'DisplayName', 'Version', 'Link', 'FileSysPath') } | Select-Object -First 200)
  $o.accounts = $a
}
"""
POWERSHELL = (POWERSHELL.replace("@@GROUPS@@", "@(" + ", ".join(f"'{sid}'" for sid, _name, _priv in WINDOWS_GROUPS) + ")")
              .replace("@@PROFILES@@", PROFILE_LIST).replace("@@STATE@@", GP_STATE).replace("@@LOGONUI@@", LOGON_UI)
              .replace("@@CORE@@", GP_CORE).replace("@@GPLIST@@", GP_LIST))


def _iso_epoch(text) -> int:
    try:
        return int(datetime.fromisoformat(str(text or "").strip()).replace(tzinfo=dt_timezone.utc).timestamp())
    except ValueError:
        return 0


def from_powershell(told) -> dict:
    """What the PowerShell part printed -> the "accounts" part of the security settings, in the registry reading's shape
    with the local accounts and groups beside it."""
    told = told if isinstance(told, dict) else {}

    def listed(value):
        if value is None:
            return []
        return value if isinstance(value, list) else [value]

    out = {"via": "powershell", "local": None, "groups": None, "profiles": [], "last_user": {}, "gpos": [], "gp_dn": "", "gp_site": "", "gp_applied": 0}
    if told.get("local") is not None:
        out["local"] = [{"name": str(u.get("Name") or ""), "sid": str(u.get("SID") or ""), "enabled": bool(u.get("Enabled")), "last_logon": _iso_epoch(u.get("LastLogon")),
                         "password_set": _iso_epoch(u.get("PasswordLastSet")), "password_expires": _iso_epoch(u.get("PasswordExpires")),
                         "password_required": bool(u.get("PasswordRequired")), "display": str(u.get("FullName") or ""), "description": str(u.get("Description") or "")[:200]}
                        for u in listed(told.get("local")) if isinstance(u, dict) and u.get("Name")]
    if told.get("groups") is not None:
        names = {sid: name for sid, name, _priv in WINDOWS_GROUPS}
        out["groups"] = []
        for group in listed(told.get("groups")):
            if not isinstance(group, dict) or str(group.get("SID")) not in names:
                continue
            members = []
            for member in listed(group.get("Members")):
                cells = (str(member).split("|") + ["", "", "", ""])[:4]
                members.append({"name": cells[0], "sid": cells[1], "source": cells[2], "class": cells[3]})
            out["groups"].append({"sid": str(group["SID"]), "name": names[str(group["SID"])], "members": members})
    for profile in listed(told.get("profiles")):
        if not isinstance(profile, dict):
            continue
        sid, got = str(profile.get("SID") or ""), profile.get("Values") or {}
        if not sid.upper().startswith("S-1-") or sid in WELL_KNOWN:
            continue
        out["profiles"].append({"sid": sid, "path": str(got.get("ProfileImagePath") or ""), "written": 0, "dn": str(profile.get("DN") or ""), "name": "",
                                "loaded": _dword_time(got.get("LocalProfileLoadTimeHigh"), got.get("LocalProfileLoadTimeLow")),
                                "unloaded": _dword_time(got.get("LocalProfileUnloadTimeHigh"), got.get("LocalProfileUnloadTimeLow"))})
    last = told.get("last_user") or {}
    if isinstance(last, dict) and last:
        out["last_user"] = {"name": str(last.get("LastLoggedOnSAMUser") or last.get("LastLoggedOnUser") or ""), "sid": str(last.get("LastLoggedOnUserSID") or ""),
                            "display": str(last.get("LastLoggedOnDisplayName") or "")}
    state = told.get("gp_state") or {}
    if isinstance(state, dict):
        out["gp_dn"], out["gp_site"] = str(state.get("Distinguished-Name") or ""), str(state.get("Site-Name") or "")
    core = told.get("gp_core") or {}
    if isinstance(core, dict):
        out["gp_applied"] = _dword_time(core.get("EndTimeHi"), core.get("EndTimeLo"))
    for gpo in listed(told.get("gpos")):
        if isinstance(gpo, dict) and gpo.get("GPOName"):
            out["gpos"].append({"guid": str(gpo.get("GPOName")).upper(), "name": str(gpo.get("DisplayName") or ""), "version": str(gpo.get("Version") or ""),
                                "link": str(gpo.get("Link") or ""), "path": str(gpo.get("FileSysPath") or "")})
    return out


# --------------------------------------------------------------------------- #
# Windows: what was read -> its accounts
# --------------------------------------------------------------------------- #
def _moment(epoch) -> datetime | None:
    try:
        value = int(epoch or 0)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(value, dt_timezone.utc) if value > 0 else None


def _leaf(path: str) -> str:
    return re.split(r"[\\/]", (path or "").rstrip("\\/"))[-1] if path else ""


def _rid(sid: str) -> str:
    return (sid or "").rsplit("-", 1)[-1]


def machine_sid(accounts: dict) -> str:
    """The machine's own SID, from its local accounts where they were read (Administrator is <machine SID>-500)."""
    for user in accounts.get("local") or []:
        sid = user.get("sid") or ""
        if sid.startswith("S-1-5-21-") and sid.count("-") >= 7:
            return sid.rsplit("-", 1)[0]
    return ""


def windows_accounts(raw: dict, administrators: list | None = None) -> dict | None:
    """The accounts of a Windows host from what its scan read (HostFacts.security["accounts"]), or None."""
    accounts = (raw or {}).get("accounts")
    if not isinstance(accounts, dict):
        return None
    machine = machine_sid(accounts)
    groups = []
    for group in accounts.get("groups") or []:
        privileged = next((priv for sid, _name, priv in WINDOWS_GROUPS if sid == group.get("sid")), False)
        groups.append({"name": group.get("name", ""), "id": group.get("sid", ""), "members": [m.get("name", "") for m in group.get("members") or []],
                       "member_sids": [m.get("sid", "") for m in group.get("members") or []], "privileged": privileged,
                       "member_kinds": [(m.get("class") or "") for m in group.get("members") or []]})
    if not groups and administrators:
        groups.append({"name": "Administrators", "id": "S-1-5-32-544", "members": list(administrators), "member_sids": [""] * len(administrators), "privileged": True,
                       "member_kinds": [""] * len(administrators)})
    profiles = {}
    for profile in accounts.get("profiles") or []:
        sid = profile.get("sid", "")
        at = _moment(profile.get("loaded")) or _moment(profile.get("written")) or _moment(profile.get("unloaded"))
        profiles[sid] = {"sid": sid, "name": profile.get("name") or _leaf(profile.get("path", "")), "at": at, "dn": profile.get("dn", ""),
                         "local": bool(machine) and sid.startswith(machine + "-")}
    last = accounts.get("last_user") or {}
    users = []
    for user in accounts.get("local") or []:
        sid = user.get("sid", "")
        logon = _moment(user.get("last_logon"))
        profile = profiles.get(sid)
        if profile and profile["at"] and (logon is None or profile["at"] > logon):
            logon = profile["at"]
        member_of = [g["name"] for g in groups if sid and sid in g["member_sids"]] or [g["name"] for g in groups if any(
            m.split("\\")[-1].lower() == user.get("name", "").lower() for m in g["members"])]
        users.append({"name": user.get("name", ""), "id": sid, "kind": "local", "display": user.get("display", ""), "enabled": bool(user.get("enabled")),
                      "locked": None, "password": "set" if user.get("password_required", True) else "not required", "password_set": _moment(user.get("password_set")),
                      "never_expires": not user.get("password_expires"), "max_days": None, "expires": None, "last_logon": logon, "from": "", "groups": member_of,
                      "privileged": [g["name"] for g in groups if g["privileged"] and g["name"] in member_of], "builtin": _rid(sid) in BUILTIN_WINDOWS_RIDS,
                      "login": True, "shell": "", "no_password": not user.get("password_required", True)})
    local_sids = {user["id"] for user in users}
    seen = []
    for sid, profile in sorted(profiles.items()):
        if sid in local_sids or profile["local"]:
            continue
        name = profile["name"]
        if last.get("sid") == sid and last.get("name"):
            name = last["name"].split("\\")[-1]
        seen.append({"name": name, "full": name, "sid": sid, "at": profile["at"], "from": "", "dn": profile["dn"], "domain": True})
    gpos = [{"guid": gpo.get("guid", ""), "name": gpo.get("name", ""), "version": int(gpo["version"]) if str(gpo.get("version", "")).isdigit() else None,
             "link": gpo.get("link", ""), "path": gpo.get("path", "")} for gpo in accounts.get("gpos") or []]
    notes = []
    if accounts.get("local") is None:
        notes.append("local accounts are read with PowerShell (over SSH); this host was read over SMB, which gives its profiles but not its local accounts")
    return {"platform": "windows", "users": users, "groups": groups, "seen": seen, "root": True, "notes": notes, "gpos": gpos,
            "gp_applied": _moment(accounts.get("gp_applied")), "gp_dn": accounts.get("gp_dn", ""), "gp_site": accounts.get("gp_site", ""),
            "last_user": last, "via": accounts.get("via", "")}


def host_accounts(record) -> dict | None:
    """The accounts of one host (a collect.HostFacts), as its last scan read them, or None."""
    raw = record.security or {}
    if record.platform == "windows":
        return windows_accounts(raw, raw.get("administrators"))
    return linux_accounts(raw)
