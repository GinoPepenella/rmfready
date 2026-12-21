"""Reading Active Directory over LDAP: its user accounts, its groups and its Group Policy Objects.

The connection is opened the way the sign-in opens one (accounts/ldap.py: ldap3, LDAPS or StartTLS, a simple bind,
read_only=True), with the read-only account of the Directory connection (Administration → Connections → Directory). It
searches and reads; it never adds, modifies or deletes. Large results are read a page at a time, and a group with more
members than the server returns at once is read in ranges (ldap3 does that by itself).

    users     (&(objectClass=user)(!(objectClass=computer)))   sAMAccountName, displayName, userPrincipalName, objectSid,
              userAccountControl (disabled, password never expires, smart card required, no password required),
              lastLogonTimestamp (replicated: up to about 14 days behind the true last logon), pwdLastSet,
              accountExpires, lockoutTime, whenCreated, memberOf, primaryGroupID, description
    groups    (objectClass=group)       cn, objectSid, groupType, member, description
    GPOs      under CN=Policies,CN=System: displayName, cn (the GUID), flags, versionNumber, whenChanged, whenCreated,
              gPCFileSysPath, gPCWQLFilter
    links     (gPLink=*)                every container a GPO is linked to (the domain itself and its OUs), in order, with
              each link's enforced and disabled marks
    filters   (objectClass=msWMI-Som)   the names of the WMI filters

A group's privileged standing is told by its well-known SID (Domain Admins, Enterprise Admins, Schema Admins,
Administrators, the Operators groups, ...) or, where the SID was not read, by its name. A member of a group that is a
member of a privileged group is privileged too: membership is followed through every level here.
"""
from __future__ import annotations

import re
import struct
from collections import deque
from datetime import datetime, timedelta, timezone as dt_timezone

USERS = "(&(objectClass=user)(!(objectClass=computer)))"
USER_ATTRIBUTES = ["sAMAccountName", "displayName", "userPrincipalName", "objectSid", "userAccountControl", "lastLogonTimestamp", "pwdLastSet",
                   "accountExpires", "lockoutTime", "whenCreated", "memberOf", "primaryGroupID", "description"]
GROUP_ATTRIBUTES = ["cn", "sAMAccountName", "objectSid", "groupType", "member", "description"]
GPO_ATTRIBUTES = ["displayName", "cn", "flags", "versionNumber", "whenChanged", "whenCreated", "gPCFileSysPath", "gPCWQLFilter"]
PAGE = 500
MOST = 50000                    # of each kind: a directory larger than this is read to this many, and the page says so

DISABLED, PASSWD_NOTREQD, DONT_EXPIRE, SMARTCARD = 0x2, 0x20, 0x10000, 0x40000
# The privileged groups, by the last part of their SID (domain groups) or their whole SID (built-in groups).
PRIVILEGED_RIDS = {512: "Domain Admins", 518: "Schema Admins", 519: "Enterprise Admins", 520: "Group Policy Creator Owners", 526: "Key Admins",
                   527: "Enterprise Key Admins"}
PRIVILEGED_SIDS = {"S-1-5-32-544": "Administrators", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators",
                   "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators"}
PRIVILEGED_NAMES = {name.lower() for name in (*PRIVILEGED_RIDS.values(), *PRIVILEGED_SIDS.values(), "DnsAdmins")}
NEVER = (0, 0x7FFFFFFFFFFFFFFF)


class DirectoryError(Exception):
    """The directory could not be read: it does not answer, the account was refused, or what is set up is incomplete."""


# --------------------------------------------------------------------------- #
# Values as the directory gives them
# --------------------------------------------------------------------------- #
def filetime(value) -> datetime | None:
    """A Windows time (100 ns since 1601) as a moment, None for 0 and "never"."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if number in NEVER or number <= 0:
        return None
    seconds = number / 10_000_000 - 11_644_473_600
    if not 0 < seconds < 32_503_680_000:
        return None
    return datetime.fromtimestamp(seconds, dt_timezone.utc)


def generalized(value) -> datetime | None:
    """'20261201123456.0Z' as a moment."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt_timezone.utc)
    match = re.match(r"^(\d{14})", str(value or ""))
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y%m%d%H%M%S").replace(tzinfo=dt_timezone.utc)
    except ValueError:
        return None


def sid_text(value) -> str:
    """objectSid as text: b'\\x01\\x05...' -> 'S-1-5-21-...'; a SID given as text already is returned as it is."""
    if isinstance(value, str):
        return value if value.upper().startswith("S-") else ""
    if not isinstance(value, (bytes, bytearray)) or len(value) < 8:
        return ""
    revision, count = value[0], value[1]
    if len(value) < 8 + 4 * count:
        return ""
    authority = int.from_bytes(value[2:8], "big")
    subs = [struct.unpack("<I", value[8 + 4 * index:12 + 4 * index])[0] for index in range(count)]
    return "S-" + "-".join(str(part) for part in (revision, authority, *subs))


def rdn(dn: str) -> str:
    """'CN=Domain Admins,CN=Users,DC=x' -> 'Domain Admins' (escaped commas kept)."""
    match = re.match(r"\s*[^=]+=((?:\\.|[^,\\])*)", dn or "")
    return re.sub(r"\\(.)", r"\1", match.group(1)).strip() if match else (dn or "")


def parent_dn(dn: str) -> str:
    """'CN=jdoe,OU=Users,DC=x' -> 'OU=Users,DC=x'."""
    match = re.match(r"\s*[^=]+=(?:\\.|[^,\\])*,(.*)$", dn or "")
    return match.group(1).strip() if match else ""


def privileged_name(name: str, sid: str = "") -> str:
    """The privileged group a group is, by its SID or else its name; '' for one that is not."""
    if sid in PRIVILEGED_SIDS:
        return PRIVILEGED_SIDS[sid]
    if sid.startswith("S-1-5-21-"):
        rid = sid.rsplit("-", 1)[-1]
        if rid.isdigit() and int(rid) in PRIVILEGED_RIDS:
            return PRIVILEGED_RIDS[int(rid)]
        return ""
    return name if (name or "").lower() in PRIVILEGED_NAMES else ""


def group_kind(group_type) -> str:
    try:
        value = int(str(group_type)) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return ""
    scope = "domain local" if value & 0x4 else "universal" if value & 0x8 else "global" if value & 0x2 else "built-in" if value & 0x1 else ""
    return ("Security" if value & 0x80000000 else "Distribution") + (f", {scope}" if scope else "")


def parse_gplink(text: str) -> list[dict]:
    """'[LDAP://cn={GUID},cn=policies,...;0][LDAP://...;2]' -> [{"guid", "enforced", "disabled", "order"}]: order 1 is the
    link that wins (the last one written)."""
    found = re.findall(r"\[LDAP://([^;\]]+);(\d+)\]", text or "", flags=re.I)
    out = []
    for index, (path, options) in enumerate(found):
        guid = re.search(r"\{[0-9A-Fa-f-]{36}\}", path)
        flags = int(options) if options.isdigit() else 0
        out.append({"guid": guid.group(0).upper() if guid else "", "disabled": bool(flags & 1), "enforced": bool(flags & 2), "order": len(found) - index})
    return out


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #
def _value(entry: dict, name: str):
    attributes = entry.get("attributes") or {}
    for key, value in attributes.items():
        if str(key).lower() == name.lower():
            if isinstance(value, (list, tuple)):
                return value[0] if value else None
            return value
    return None


def _values(entry: dict, name: str) -> list:
    attributes = entry.get("attributes") or {}
    for key, value in attributes.items():
        if str(key).lower() == name.lower():
            if value is None:
                return []
            return list(value) if isinstance(value, (list, tuple)) else [value]
    return []


def _raw(entry: dict, name: str):
    attributes = entry.get("raw_attributes") or {}
    for key, value in attributes.items():
        if str(key).lower() == name.lower():
            return value[0] if isinstance(value, (list, tuple)) and value else value
    return None


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return str(value)


def _search(conn, base: str, flt: str, attributes: list[str], notes: list[str], what: str) -> list[dict]:
    """Every entry under `base` that matches, a page at a time where the server pages."""
    from ldap3 import SUBTREE

    entries: list[dict] = []
    try:
        found = conn.extend.standard.paged_search(base, flt, search_scope=SUBTREE, attributes=attributes, paged_size=PAGE, generator=True)
        for entry in found:
            if entry.get("type") == "searchResEntry":
                entries.append(entry)
                if len(entries) >= MOST:
                    notes.append(f"Only the first {MOST:,} {what} were read.")
                    break
    except Exception as exc:  # a server without the paging control, or a base that is not there
        entries = []
        try:
            conn.search(base, flt, search_scope=SUBTREE, attributes=attributes, size_limit=MOST)
            entries = [entry for entry in (conn.response or []) if entry.get("type") == "searchResEntry"]
        except Exception as second:
            notes.append(f"The {what} could not be read: {second or exc}")
    return entries


def config_for(connection, password: str):
    """The connection as accounts/ldap.py takes one."""
    from accounts.ldap import LdapConfig

    return LdapConfig(enabled=True, uris=connection.uris.split(), start_tls=connection.start_tls,
                      ca_cert_file=connection.ca_file, timeout=connection.timeout or 15, bind_dn=connection.bind_dn, bind_password=password,
                      user_base=connection.base_dn)


def problems(connection) -> list[str]:
    out = []
    if not connection.uris.strip():
        out.append("Give at least one domain controller.")
    if not connection.base_dn.strip():
        out.append("Give the domain (DC=example,DC=mil).")
    if not connection.bind_dn.strip():
        out.append("Give the read-only account.")
    if not connection.has_secret:
        out.append("Give the read-only account's password.")
    if any(uri.lower().startswith("ldap://") for uri in connection.uris.split()) and not connection.start_tls:
        out.append("Plain ldap:// sends the password unencrypted: use ldaps:// or StartTLS.")
    return out


def open_connection(connection, password: str):
    from accounts import ldap as signin

    try:
        conn, bound, why = signin._connect(config_for(connection, password), connection.bind_dn, password)
    except signin.LdapError as exc:
        raise DirectoryError(str(exc)) from exc
    if not bound:
        signin._close(conn)
        raise DirectoryError(f"The read-only account was refused: {why}.")
    return conn


def read(connection, password: str, conn=None) -> dict:
    """Read the directory: {"domain", "users", "groups", "gpos", "notes"}. `conn` is an open, bound connection (the
    tests hand in one to ldap3's server in memory); without one, one is opened and closed here."""
    from accounts import ldap as signin

    own = conn is None
    if own:
        conn = open_connection(connection, password)
    try:
        return read_bound(conn, connection.base_dn.strip(), connection.domain)
    finally:
        if own:
            signin._close(conn)


def read_bound(conn, base: str, domain: str = "") -> dict:
    """Read the directory over a connection already bound (also directory/hostread.py: a scan's own account)."""
    notes: list[str] = []
    raw_groups = _search(conn, base, "(objectClass=group)", GROUP_ATTRIBUTES, notes, "groups")
    raw_users = _search(conn, base, USERS, USER_ATTRIBUTES, notes, "user accounts")
    raw_gpos = _search(conn, f"CN=Policies,CN=System,{base}", "(objectClass=groupPolicyContainer)", GPO_ATTRIBUTES, notes, "Group Policy Objects")
    raw_links = _search(conn, base, "(gPLink=*)", ["gPLink", "gPOptions"], notes, "GPO links")
    raw_filters = _search(conn, f"CN=SOM,CN=WMIPolicy,CN=System,{base}", "(objectClass=msWMI-Som)", ["msWMI-ID", "msWMI-Name"], notes, "WMI filters")
    return shape(raw_users, raw_groups, raw_gpos, raw_links, raw_filters, notes, domain)


def shape(raw_users, raw_groups, raw_gpos, raw_links, raw_filters, notes, domain="") -> dict:
    """What the searches returned, in the form it is kept in."""
    groups = []
    member_of: dict[str, set] = {}
    for entry in raw_groups:
        dn = entry.get("dn", "")
        sid = sid_text(_raw(entry, "objectSid") or _value(entry, "objectSid"))
        name = _text(_value(entry, "cn")) or rdn(dn)
        members = [_text(m) for m in _values(entry, "member")]
        group = {"dn": dn, "name": name, "sid": sid, "kind": group_kind(_value(entry, "groupType")), "description": _text(_value(entry, "description"))[:300],
                 "members": members, "privileged": bool(privileged_name(name, sid))}
        groups.append(group)
        for member in members:
            member_of.setdefault(member.lower(), set()).add(dn)
    by_dn = {group["dn"].lower(): group for group in groups}
    privileged_by_rid = {}
    for group in groups:
        if group["sid"].startswith("S-1-5-21-"):
            rid = group["sid"].rsplit("-", 1)[-1]
            if rid.isdigit():
                privileged_by_rid[int(rid)] = group

    def closure(dn: str, direct: list[str]) -> list[str]:
        seen: list[str] = []
        known: set[str] = set()      # what is in `seen`, in lower case (a directory can hold many thousands of groups)
        todo = deque(list(direct) + sorted(member_of.get(dn.lower(), ())))
        while todo:
            current = todo.popleft()
            if current.lower() in known:
                continue
            known.add(current.lower())
            seen.append(current)
            todo.extend(sorted(member_of.get(current.lower(), ())))
        return seen

    users = []
    for entry in raw_users:
        dn = entry.get("dn", "")
        try:
            control = int(str(_value(entry, "userAccountControl") or 0))
        except ValueError:
            control = 0
        direct = [_text(g) for g in _values(entry, "memberOf")]
        primary = str(_value(entry, "primaryGroupID") or "")
        if primary.isdigit() and int(primary) in PRIVILEGED_RIDS and int(primary) in privileged_by_rid:
            direct.append(privileged_by_rid[int(primary)]["dn"])
        every = closure(dn, direct)
        privileged = sorted({by_dn[g.lower()]["name"] for g in every if g.lower() in by_dn and by_dn[g.lower()]["privileged"]}
                            | {rdn(g) for g in every if g.lower() not in by_dn and privileged_name(rdn(g))})
        lockout = filetime(_value(entry, "lockoutTime"))
        users.append({
            "dn": dn, "sam": _text(_value(entry, "sAMAccountName")) or rdn(dn), "upn": _text(_value(entry, "userPrincipalName")),
            "display": _text(_value(entry, "displayName")), "sid": sid_text(_raw(entry, "objectSid") or _value(entry, "objectSid")),
            "enabled": not control & DISABLED, "never_expires": bool(control & DONT_EXPIRE), "smartcard": bool(control & SMARTCARD),
            "no_password": bool(control & PASSWD_NOTREQD), "locked": lockout is not None,
            "last_logon": filetime(_value(entry, "lastLogonTimestamp")), "password_set": filetime(_value(entry, "pwdLastSet")),
            "expires": filetime(_value(entry, "accountExpires")), "created": generalized(_value(entry, "whenCreated")),
            "description": _text(_value(entry, "description"))[:300], "groups": every, "direct": direct, "privileged": privileged,
        })
    filters = {}
    for entry in raw_filters:
        ident = _text(_value(entry, "msWMI-ID")).upper()
        if ident:
            filters[ident] = _text(_value(entry, "msWMI-Name"))
    links: dict[str, list] = {}
    for entry in raw_links:
        for link in parse_gplink(_text(_value(entry, "gPLink"))):
            if link["guid"]:
                links.setdefault(link["guid"], []).append({"dn": entry.get("dn", ""), "enforced": link["enforced"], "disabled": link["disabled"], "order": link["order"]})
    gpos = []
    for entry in raw_gpos:
        guid = (_text(_value(entry, "cn")) or rdn(entry.get("dn", ""))).upper()
        wql = re.search(r"\{[0-9A-Fa-f-]{36}\}", _text(_value(entry, "gPCWQLFilter")))
        try:
            flags = int(str(_value(entry, "flags") or 0))
            version = int(str(_value(entry, "versionNumber") or 0))
        except ValueError:
            flags, version = 0, 0
        gpos.append({"guid": guid, "name": _text(_value(entry, "displayName")) or guid, "dn": entry.get("dn", ""), "flags": flags & 3, "version": max(0, version),
                     "changed": generalized(_value(entry, "whenChanged")), "created": generalized(_value(entry, "whenCreated")),
                     "wmi_filter": filters.get(wql.group(0).upper(), wql.group(0)) if wql else "", "path": _text(_value(entry, "gPCFileSysPath"))[:500],
                     "links": sorted(links.get(guid, []), key=lambda item: item["dn"].lower())})
    return {"domain": domain, "users": users, "groups": groups, "gpos": gpos, "notes": notes}


def check(connection, password: str) -> dict:
    """Bind, and count what there is to read: {"users", "groups", "gpos"} at most one page of each."""
    conn = open_connection(connection, password)
    from accounts import ldap as signin

    try:
        notes: list[str] = []
        base = connection.base_dn.strip()
        conn.search(base, "(objectClass=*)", search_scope="BASE", attributes=["distinguishedName"])
        if not [entry for entry in (conn.response or []) if entry.get("type") == "searchResEntry"]:
            raise DirectoryError(f"The account was accepted, but the domain {base} could not be read: check the domain's name.")
        return {"domain": connection.domain or base, "notes": notes}
    finally:
        signin._close(conn)


def days_since(moment: datetime | None, now: datetime) -> int | None:
    return None if moment is None else max(0, (now - moment) // timedelta(days=1))
