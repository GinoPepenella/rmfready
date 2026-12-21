"""The accounts, groups and GPOs of one program, from Active Directory and from what the host scans read of its hosts.

    a domain account    one row per account of the directory (by its SID, else its name), with every host of the
                        program it was seen on (a profile on a Windows host, a logon in a Linux host's records, a
                        membership of a host's local Administrators)
    a local account     one row per name, with the hosts it is on: "root" on twelve hosts is one row
    seen on a host      a directory account a host names (a logon, a profile) that the directory read does not hold

Which directory accounts are the program's: those under the program's own OUs (set on the Users page by the ISSO and
above, core.Setting "directory_scope:<id>"), and every account seen on one of its hosts. With no OU given, only those
seen on its hosts; the page offers every account of the domain.

The last logon of an account is the latest of what the directory says (lastLogonTimestamp, which runs up to about 14
days behind) and of what every host says; the host and the source are named. None of this enters the score.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.urls import reverse
from django.utils import timezone

from core.models import Setting

from . import hostscan, ldapread
from .models import DirAccount, DirGroup, Gpo

DEFAULT_DAYS = 30
CHOICES = (30, 45, 60, 90)
PREFERENCE = "directory_days"
SCOPE = "directory_scope:{}"            # core.Setting: {"ous": [dn, ...], "by", "at"} per program (core/undo.py puts it back)
GP_STALE_DAYS = 7                       # a computer applies its policy every 90 minutes or so: one that has not for a week is not reaching a domain controller
SHOWS = (("", "All"), ("inactive", "Inactive"), ("never", "Never logged on"), ("privileged", "Privileged"))
MORE_SHOWS = {"disabledpriv": "Disabled privileged", "noexpire": "No expiry", "localadmin": "Local admins", "nopassword": "No password"}


# --------------------------------------------------------------------------- #
# Settings: the window, and the program's OUs
# --------------------------------------------------------------------------- #
def window(user) -> int:
    """How many days without a logon make an account inactive, for this person (30 until they choose)."""
    value = (getattr(user, "preferences", None) or {}).get(PREFERENCE)
    try:
        value = int(value)
    except (TypeError, ValueError):
        return DEFAULT_DAYS
    return value if 1 <= value <= 3650 else DEFAULT_DAYS


def set_window(user, days: int) -> int:
    days = max(1, min(3650, int(days)))
    preferences = dict(getattr(user, "preferences", None) or {})
    if days == DEFAULT_DAYS:
        preferences.pop(PREFERENCE, None)
    else:
        preferences[PREFERENCE] = days
    user.preferences = preferences
    user.save(update_fields=["preferences"])
    return days


def scope(system) -> list[str]:
    """The OUs of the directory that hold the program's accounts and computers, as given on the Users page."""
    if system is None:
        return []
    found = Setting.get(SCOPE.format(system.pk), {}) or {}
    return [dn for dn in (found.get("ous") or []) if isinstance(dn, str) and dn.strip()] if isinstance(found, dict) else []


def set_scope(system, ous: list[str], by: str) -> list[str]:
    clean = []
    for dn in ous:
        dn = " ".join(dn.split())
        if dn and "=" in dn and dn.lower() not in {item.lower() for item in clean}:
            clean.append(dn[:500])
    Setting.put(SCOPE.format(system.pk), {"ous": clean[:40], "by": by[:150], "at": timezone.now().isoformat()})
    return clean


def _under(dn: str, ous: list[str]) -> bool:
    low = (dn or "").lower()
    return any(low == ou.lower() or low.endswith("," + ou.lower()) for ou in ous)


# --------------------------------------------------------------------------- #
# The hosts
# --------------------------------------------------------------------------- #
def hosts(system) -> list[tuple]:
    """[(HostFacts, its accounts)] for every host of the program whose accounts a scan read."""
    from collect.models import HostFacts

    out = []
    for record in HostFacts.objects.filter(system=system).exclude(security_at=None).select_related("asset").order_by("name", "key"):
        found = hostscan.host_accounts(record)
        if found is not None:
            out.append((record, found))
    return out


# --------------------------------------------------------------------------- #
# One row per account
# --------------------------------------------------------------------------- #
@dataclass
class Person:
    key: str
    name: str
    kind: str                               # domain | local | seen
    display: str = ""
    ad: DirAccount | None = None
    enabled: bool | None = None
    builtin: bool = False
    last_logon: datetime | None = None
    last_host: str = ""
    last_source: str = ""
    last_from: str = ""
    password_set: datetime | None = None
    never_expires: bool | None = None
    no_password: bool = False
    locked: bool | None = None
    created: datetime | None = None
    groups: list = field(default_factory=list)
    privileged: list = field(default_factory=list)
    hosts: list = field(default_factory=list)       # [{"host", "record", "enabled", "last_logon", "from", "groups", "privileged", "how"}]
    sid: str = ""

    def logon(self, at, host: str, source: str, place: str = "") -> None:
        if at is not None and (self.last_logon is None or at > self.last_logon):
            self.last_logon, self.last_host, self.last_source, self.last_from = at, host, source, place

    def days(self, now) -> int | None:
        return ldapread.days_since(self.last_logon, now)

    def inactive(self, now, days: int) -> bool:
        """Enabled, not built in, and no logon in `days` (one that never logged on counts once it is older than that)."""
        if self.enabled is False or self.builtin:
            return False
        if self.last_logon is not None:
            return now - self.last_logon > timedelta(days=days)
        return self.created is not None and now - self.created > timedelta(days=days)      # (of unknown age: under "never logged on" only)

    def never(self) -> bool:
        return self.enabled is not False and not self.builtin and self.last_logon is None

    @property
    def where(self) -> list[str]:
        return [item["host"] for item in self.hosts]

    @property
    def kind_label(self) -> str:
        return {"domain": "Domain", "local": "Local", "seen": "Not in the directory read"}.get(self.kind, self.kind)

    @property
    def is_privileged(self) -> bool:
        return bool(self.privileged)


def _local_privileged_names(found: dict) -> dict[str, list[str]]:
    """Of a Windows host: who its privileged local groups name -> [those groups], by the name after the domain."""
    out: dict[str, list[str]] = {}
    for group in found.get("groups") or []:
        if not group.get("privileged"):
            continue
        for member, sid in zip(group.get("members") or [], group.get("member_sids") or [""] * len(group.get("members") or [])):
            out.setdefault(member.lower(), []).append(group["name"])
            out.setdefault(member.split("\\")[-1].lower(), []).append(group["name"])
            if sid:
                out.setdefault(sid, []).append(group["name"])
    return out


def people(system, *, every: bool = False, now=None) -> dict:
    """Every account of the program: {"rows": [Person], "hosts": n read, "connection", "ous", "groups": {dn: DirGroup}}."""
    from .sync import current

    now = now or timezone.now()
    connection = current(system)
    ous = scope(system)
    read = hosts(system)
    accounts = list(DirAccount.objects.filter(connection=connection)) if connection else []
    by_sid = {a.sid: a for a in accounts if a.sid}
    by_sam = {a.sam.lower(): a for a in accounts}
    domain_sids = {a.sid.rsplit("-", 1)[0] for a in accounts if a.sid.startswith("S-1-5-21-")}
    rows: dict[str, Person] = {}

    def domain_row(account: DirAccount) -> Person:
        key = f"ad:{account.sam.lower()}"
        if key not in rows:
            rows[key] = Person(key=key, name=account.sam, kind="domain", display=account.display, ad=account, enabled=account.enabled,
                               password_set=account.password_set, never_expires=account.never_expires and not account.smartcard, no_password=account.no_password and account.enabled,
                               locked=account.locked, created=account.created, groups=[ldapread.rdn(g) for g in account.groups], privileged=list(account.privileged),
                               sid=account.sid, builtin=account.sid.rsplit("-", 1)[-1] in ("500", "501", "502", "503", "504") if account.sid else account.sam.lower() in ("krbtgt", "guest"))
            rows[key].logon(account.last_logon, "", "the directory (lastLogonTimestamp)")
        return rows[key]

    if connection:
        # the program's accounts: under its OUs, or members of a group that is
        own_groups = {g.dn.lower() for g in DirGroup.objects.filter(connection=connection).only("dn") if ous and _under(g.dn, ous)}
        for account in accounts:
            if every or (ous and (_under(account.dn, ous) or own_groups & {g.lower() for g in account.direct})):
                domain_row(account)
    for record, found in read:
        host = record.shown_name
        admins = _local_privileged_names(found) if found["platform"] == "windows" else {}
        for user in found["users"]:
            key = f"local:{user['name'].lower()}"
            row = rows.get(key)
            if row is None:
                row = rows[key] = Person(key=key, name=user["name"], kind="local", display=user.get("display", ""), enabled=user.get("enabled"),
                                         builtin=bool(user.get("builtin")), no_password=user.get("password") == "empty" or bool(user.get("no_password")))
            else:
                if user.get("enabled"):
                    row.enabled = True
                elif row.enabled is None:
                    row.enabled = user.get("enabled")
                row.no_password = row.no_password or user.get("password") == "empty" or bool(user.get("no_password"))
                row.display = row.display or user.get("display", "")
            if user.get("password_set") and (row.password_set is None or user["password_set"] < row.password_set):
                row.password_set = user["password_set"]       # the oldest of them: what is worth knowing
            if user.get("never_expires") is not None:
                row.never_expires = bool(row.never_expires) or bool(user["never_expires"] and user.get("enabled"))
            elif user.get("max_days") is not None:
                row.never_expires = bool(row.never_expires) or (user["max_days"] >= 99999 and bool(user.get("enabled")) and user.get("password") == "set")
            if user.get("locked") is not None:
                row.locked = user["locked"] if row.locked is None else (row.locked and user["locked"])
            for group in user.get("groups") or []:
                if group not in row.groups:
                    row.groups.append(group)
            privileged = [f"{group} on {host}" for group in user.get("privileged") or []]
            row.privileged += [p for p in privileged if p not in row.privileged]
            row.hosts.append({"host": host, "record": record, "enabled": user.get("enabled"), "last_logon": user.get("last_logon"), "from": user.get("from", ""),
                              "groups": user.get("groups") or [], "privileged": user.get("privileged") or [], "how": "local account", "password": user.get("password", ""),
                              "password_set": user.get("password_set"), "shell": user.get("shell", "")})
            row.logon(user.get("last_logon"), host, "the host's logon record" if found["platform"] == "linux" else "the host", user.get("from", ""))
        for seen in found.get("seen") or []:
            sid = seen.get("sid") or ""
            # by its SID where the host gave one (a profile): a SID the directory does not hold is another account, whatever its name
            account = by_sid.get(sid) if sid else by_sam.get((seen.get("name") or "").lower())
            if account is None and seen.get("directory") is False:
                continue                # a name in a Linux host's records that is neither the host's nor the directory's: a local account since removed
            if account is None and sid.startswith("S-1-5-21-") and domain_sids and sid.rsplit("-", 1)[0] not in domain_sids:
                # a profile of an account of the host's own (read over SMB, where the local accounts are not listed)
                key = f"local:{(seen.get('name') or sid).lower()}"
                row = rows.get(key) or rows.setdefault(key, Person(key=key, name=seen.get("name") or sid, kind="local",
                                                                   builtin=sid.rsplit("-", 1)[-1] in hostscan.BUILTIN_WINDOWS_RIDS))
                row.hosts.append({"host": host, "record": record, "enabled": None, "last_logon": seen.get("at"), "from": "", "groups": [], "privileged": [], "how": "profile"})
                row.logon(seen.get("at"), host, "a profile on the host")
                continue
            if account is not None:
                row = domain_row(account)
            else:
                key = f"seen:{(seen.get('name') or seen.get('sid') or '?').lower()}"
                row = rows.get(key) or rows.setdefault(key, Person(key=key, name=seen.get("name") or seen.get("sid") or "?", kind="seen", sid=seen.get("sid", "")))
            how = "profile" if found["platform"] == "windows" else "logon record"
            groups = admins.get(seen.get("sid") or "", []) or admins.get((seen.get("name") or "").lower(), [])
            row.hosts.append({"host": host, "record": record, "enabled": None, "last_logon": seen.get("at"), "from": seen.get("from", ""), "groups": groups,
                              "privileged": groups, "how": how})
            row.privileged += [f"{group} on {host}" for group in groups if f"{group} on {host}" not in row.privileged]
            row.logon(seen.get("at"), host, f"a {how} on the host", seen.get("from", ""))
        # a domain account or group in a privileged local group, that has no profile here
        own = {(record.name or "").lower(), (record.key or "").lower(), (record.name or "").split(".")[0].lower()}
        for member, groups in admins.items():
            if "\\" not in member or member.split("\\")[0] in own:
                continue                # (an account of the host's own is a local account, listed above)
            name = member.split("\\")[-1]
            account = by_sam.get(name)
            if account is None or any(item["host"] == host for item in rows.get(f"ad:{name}", Person("", "", "")).hosts):
                continue
            row = domain_row(account)
            row.hosts.append({"host": host, "record": record, "enabled": None, "last_logon": None, "from": "", "groups": groups, "privileged": groups, "how": "group member"})
            row.privileged += [f"{group} on {host}" for group in groups if f"{group} on {host}" not in row.privileged]
    ordered = sorted(rows.values(), key=lambda p: ({"domain": 0, "seen": 1, "local": 2}[p.kind], p.name.lower()))
    return {"rows": ordered, "hosts": len(read), "read": read, "connection": connection, "ous": ous, "accounts": len(accounts), "every": every}


def filtered(rows: list[Person], show: str, days: int, now, q: str = "") -> list[Person]:
    out = []
    q = (q or "").lower()
    for row in rows:
        if q and q not in " ".join([row.name, row.display, *row.where, *row.groups]).lower():
            continue
        if show == "inactive" and not row.inactive(now, days):
            continue
        if show == "never" and not row.never():
            continue
        if show == "privileged" and not row.is_privileged:
            continue
        if show == "disabledpriv" and not (row.enabled is False and row.is_privileged and not row.builtin):   # (the built-in Administrator never leaves Administrators)
            continue
        if show == "noexpire" and not (row.never_expires and row.enabled is not False):
            continue
        if show == "localadmin" and not (row.kind == "local" and row.is_privileged and not row.builtin):
            continue
        if show == "nopassword" and not (row.no_password and row.enabled is not False):
            continue
        out.append(row)
    return out


def worth_a_look(rows: list[Person], days: int, now) -> list[dict]:
    """The facts to act on, each with how many, where the list is and what to do. (5.7) Each is named in a word or two
    (the same names as MORE_SHOWS); what it means is in "about", shown beside it on hover."""
    def count(show):
        return len(filtered(rows, show, days, now))

    facts = [
        ("inactive", "Inactive", f"Enabled, not built in, and no logon in over {days} days.", "disable or remove the account, or record why it stays enabled"),
        ("never", "Never logged on", "Enabled, but it has never logged on.", "disable the account until it is needed, or remove it"),
        ("disabledpriv", MORE_SHOWS["disabledpriv"], "Disabled, but still in a privileged group.", "take it out of the group"),
        ("noexpire", MORE_SHOWS["noexpire"], "Enabled, and its password never expires: no maximum password age applies.",
         "set a maximum password age, or require a smart card (domain accounts)"),
        ("nopassword", MORE_SHOWS["nopassword"], "Enabled, and it may log on without a password (PASSWD_NOTREQD in the directory; no password set on Linux).",
         "require a password (domain: clear PASSWD_NOTREQD; Linux: set a password or lock the account)"),
        ("localadmin", MORE_SHOWS["localadmin"], "Local accounts in a privileged group of a host (Administrators, wheel, sudo), built-in ones aside.",
         "use named domain accounts in a managed group; remove local ones that are not needed"),
    ]
    return [{"show": show, "label": label, "about": about, "count": n, "fix": fix} for show, label, about, fix in facts if (n := count(show))]


# --------------------------------------------------------------------------- #
# Groups
# --------------------------------------------------------------------------- #
def groups(system, *, every: bool = False) -> dict:
    """The groups of the program: the directory's (those under its OUs, the privileged ones, and those its accounts are
    in) and the hosts' own (one row per name, with the hosts it is on)."""
    from .sync import current

    connection = current(system)
    ous = scope(system)
    found = people(system, every=every)
    member_dns = set()
    for row in found["rows"]:
        if row.ad is not None:
            member_dns.update(g.lower() for g in row.ad.direct)
    directory = []
    if connection:
        names = {a.dn.lower(): a.sam for a in DirAccount.objects.filter(connection=connection).only("dn", "sam")}
        for group in DirGroup.objects.filter(connection=connection):
            if not (every or group.privileged or group.dn.lower() in member_dns or (ous and _under(group.dn, ous))):
                continue
            members = [names.get(m.lower()) or ldapread.rdn(m) for m in group.members]
            directory.append({"name": group.name, "dn": group.dn, "kind": group.kind, "privileged": group.privileged, "members": members,
                              "description": group.description})
    directory.sort(key=lambda g: (not g["privileged"], -len(g["members"]), g["name"].lower()))
    local: dict[str, dict] = {}
    for record, accounts in found["read"]:
        for group in accounts.get("groups") or []:
            key = f"{accounts['platform']}:{group['name'].lower()}"
            row = local.setdefault(key, {"name": group["name"], "platform": accounts["platform"], "privileged": False, "hosts": [], "members": {}, "grant": group.get("grant", "")})
            row["privileged"] = row["privileged"] or bool(group.get("privileged"))
            row["hosts"].append(record.shown_name)
            own = {(record.name or "").lower(), (record.key or "").lower()}
            for member in group.get("members") or []:
                if "\\" in member and member.split("\\")[0].lower() in own:
                    member = member.split("\\", 1)[1] + " (local)"      # the host's own account: one line for it over every host
                row["members"].setdefault(member, []).append(record.shown_name)
    hosts_side = sorted(local.values(), key=lambda g: (not g["privileged"], g["platform"], g["name"].lower()))
    return {"directory": directory, "hosts": hosts_side, "connection": connection, "ous": ous, "read": found["hosts"], "every": every}


# --------------------------------------------------------------------------- #
# Group policy
# --------------------------------------------------------------------------- #
def _applies(link_dn: str, ous: list[str]) -> bool:
    """A GPO linked at `link_dn` reaches the OUs given: linked at one of them, above one (the domain, a parent OU), or below."""
    low = (link_dn or "").lower()
    for ou in ous:
        o = ou.lower()
        if low == o or o.endswith("," + low) or low.endswith("," + o):
            return True
    return False


def group_policy(system, *, every: bool = False, now=None) -> dict:
    from .sync import current

    now = now or timezone.now()
    connection = current(system)
    ous = scope(system)
    read = [(record, found) for record, found in hosts(system) if found["platform"] == "windows"]
    domain_root = connection.base_dn.lower() if connection else ""
    gpos = {gpo.guid.upper(): gpo for gpo in Gpo.objects.filter(connection=connection)} if connection else {}
    applied: dict[str, list] = {}
    host_rows = []
    for record, found in read:
        listed = found.get("gpos") or []
        older, unknown = [], []
        for item in listed:
            guid = item["guid"].upper()
            applied.setdefault(guid, []).append(record.shown_name)
            gpo = gpos.get(guid)
            if gpo is None:
                if guid != "LOCALGPO" and item["name"] != "Local Group Policy":
                    unknown.append(item["name"] or guid)
            elif item.get("version") is not None and (item["version"] & 0xFFFF) < gpo.computer_version:
                older.append(gpo.name)
        real = [item for item in listed if item["guid"].upper() != "LOCALGPO" and item["name"] != "Local Group Policy"]
        at = found.get("gp_applied")
        host_rows.append({"record": record, "count": len(real), "applied": at, "stale": bool(at and now - at > timedelta(days=GP_STALE_DAYS)),
                          "older": older, "unknown": unknown, "ou": ldapread.parent_dn(found.get("gp_dn", "")), "site": found.get("gp_site", ""),
                          "none": not real, "names": [item["name"] or item["guid"] for item in real], "via": found.get("via", "")})
    rows = []
    for guid, gpo in gpos.items():
        links = gpo.links or []
        mine = every or guid in applied or any((link["dn"].lower() == domain_root) or (ous and _applies(link["dn"], ous)) for link in links)
        if not mine:
            continue
        rows.append({"gpo": gpo, "links": [{**link, "name": ldapread.rdn(link["dn"]) if link["dn"].lower() != domain_root else "the domain"} for link in links],
                     "applied": sorted(applied.get(guid, [])), "older": [h["record"].shown_name for h in host_rows if gpo.name in h["older"]],
                     "unlinked": not [link for link in links if not link.get("disabled")], "off": gpo.flags == 3})
    rows.sort(key=lambda r: (r["gpo"].name.lower(),))
    facts = []
    n = sum(1 for r in rows if r["unlinked"])
    if n:
        facts.append({"key": "unlinked", "label": "Unlinked", "about": "GPOs linked nowhere, or with every link disabled.", "count": n, "fix": "link it where it is meant to apply, or delete it"})
    n = sum(1 for r in rows if r["off"])
    if n:
        facts.append({"key": "off", "label": "Switched off", "about": "GPOs with both their computer and their user settings switched off.", "count": n, "fix": "switch its settings on, or delete it"})
    n = sum(1 for h in host_rows if h["none"])
    if n:
        facts.append({"key": "nogpo", "label": "No GPO", "about": "Windows hosts that apply no GPO.", "count": n, "fix": "join the host to the domain and place it in the program's OU"})
    n = sum(1 for h in host_rows if h["stale"])
    if n:
        facts.append({"key": "stale", "label": "Stale policy", "about": f"Windows hosts that have not applied their policy in over {GP_STALE_DAYS} days.", "count": n, "fix": "check the host reaches a domain controller (gpupdate /force, then gpresult /r)"})
    n = sum(1 for h in host_rows if h["older"])
    if n:
        facts.append({"key": "older", "label": "Older version", "about": "Windows hosts applying an older version of a GPO than the directory holds.", "count": n, "fix": "run gpupdate on the host and check it reaches SYSVOL"})
    return {"rows": rows, "hosts": host_rows, "facts": facts, "connection": connection, "ous": ous, "every": every, "total": len(gpos)}
