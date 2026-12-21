"""Active Directory / LDAP authentication.

Pure-Python (ldap3), so the image needs no OpenLDAP build chain. Two modes:

  * service-account mode (recommended for AD): bind as RMFREADY_LDAP_BIND_DN,
    search for the user, then bind as the user's DN to verify the password.
  * direct-bind mode: no service account; bind straight away as
    RMFREADY_LDAP_USER_BIND_TEMPLATE (e.g. "{username}@corp.example.com").

Roles come from group membership (nested AD groups resolved server-side with
the LDAP_MATCHING_RULE_IN_CHAIN control). Passwords are only ever sent over
LDAPS or StartTLS, to a server whose certificate was checked (core/outgoing.py).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from django.conf import settings

from core import outgoing

log = logging.getLogger(__name__)

# Overridden by the test-suite to run against ldap3's in-memory mock server.
CLIENT_STRATEGY = None

AD_BIND_ERRORS = {
    "525": "user not found",
    "52e": "invalid credentials",
    "530": "not permitted to log on at this time",
    "531": "not permitted to log on from this workstation",
    "532": "password expired",
    "533": "account disabled",
    "701": "account expired",
    "773": "user must reset password",
    "775": "account locked out",
}
NAMED = re.compile(r"\(([\w-]+)=([^()]*\{username\}[^()]*)\)")       # (sAMAccountName={username}): the attribute, and what it has to be
IN_CHAIN = "1.2.840.113556.1.4.1941"


class LdapError(Exception):
    """The directory is unreachable or misconfigured (as opposed to a bad password)."""


@dataclass
class LdapUser:
    dn: str
    username: str
    display_name: str = ""
    email: str = ""
    groups: list[str] = field(default_factory=list)


@dataclass
class LdapConfig:
    enabled: bool = False
    uris: list[str] = field(default_factory=list)
    start_tls: bool = False
    ca_cert_file: str = ""
    timeout: int = 8
    bind_dn: str = ""
    bind_password: str = ""
    user_bind_template: str = ""
    user_base: str = ""
    user_filter: str = "(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))"
    group_base: str = ""
    nested_groups: bool = True
    admin_groups: list[str] = field(default_factory=list)
    issm_groups: list[str] = field(default_factory=list)
    analyst_groups: list[str] = field(default_factory=list)
    validator_groups: list[str] = field(default_factory=list)
    sca_groups: list[str] = field(default_factory=list)
    viewer_groups: list[str] = field(default_factory=list)
    default_role: str = ""

    @classmethod
    def from_settings(cls) -> "LdapConfig":
        raw = settings.LDAP
        return cls(
            enabled=raw["ENABLED"],
            uris=list(raw["URIS"]),
            start_tls=raw["START_TLS"],
            ca_cert_file=raw["CA_CERT_FILE"],
            timeout=raw["TIMEOUT"],
            bind_dn=raw["BIND_DN"],
            bind_password=raw["BIND_PASSWORD"],
            user_bind_template=raw["USER_BIND_TEMPLATE"],
            user_base=raw["USER_BASE"],
            user_filter=raw["USER_FILTER"],
            group_base=raw["GROUP_BASE"],
            nested_groups=raw["NESTED_GROUPS"],
            admin_groups=list(raw["ADMIN_GROUPS"]),
            issm_groups=list(raw.get("ISSM_GROUPS", ())),
            analyst_groups=list(raw["ANALYST_GROUPS"]),
            validator_groups=list(raw.get("VALIDATOR_GROUPS", ())),
            sca_groups=list(raw.get("SCA_GROUPS", ())),
            viewer_groups=list(raw["VIEWER_GROUPS"]),
            default_role=raw["DEFAULT_ROLE"],
        )

    # ------------------------------------------------------------------ #
    def problems(self) -> list[str]:
        """Human-readable configuration errors (empty list = looks usable)."""
        issues = []
        if not self.uris:
            issues.append("RMFREADY_LDAP_URI is not set.")
        if self.uris and not self.encrypted:
            issues.append("Plain ldap:// sends passwords unencrypted: use ldaps:// in RMFREADY_LDAP_URI, or set RMFREADY_LDAP_START_TLS=true.")
        if not self.user_base:
            issues.append("RMFREADY_LDAP_USER_BASE (search base DN) is not set.")
        if not self.bind_dn and not self.user_bind_template:
            issues.append(
                "Set either RMFREADY_LDAP_BIND_DN (service account) or "
                "RMFREADY_LDAP_USER_BIND_TEMPLATE (direct bind, e.g. {username}@corp.example.com)."
            )
        if self.bind_dn and not self.bind_password:
            issues.append("RMFREADY_LDAP_BIND_DN is set but RMFREADY_LDAP_BIND_PASSWORD is empty.")
        if not NAMED.search(self.user_filter):
            issues.append("RMFREADY_LDAP_USER_FILTER must contain the {username} placeholder, as (sAMAccountName={username}).")
        if self.user_bind_template and "{username}" not in self.user_bind_template:
            issues.append("RMFREADY_LDAP_USER_BIND_TEMPLATE must contain the {username} placeholder.")
        if not (any(groups for _, _, groups in self.role_groups) or self.default_role):
            issues.append("No role mapping: set RMFREADY_LDAP_*_GROUPS and/or RMFREADY_LDAP_DEFAULT_ROLE.")
        if self.default_role and self.default_role not in ("viewer", "analyst"):
            issues.append("RMFREADY_LDAP_DEFAULT_ROLE must be 'viewer', 'analyst' or empty.")
        if self.ca_cert_file:
            import os

            if not os.path.isfile(self.ca_cert_file):
                issues.append(f"RMFREADY_LDAP_CA_CERT_FILE does not exist inside the container: {self.ca_cert_file}")
        return issues

    @property
    def encrypted(self) -> bool:
        return self.start_tls or all(u.lower().startswith("ldaps://") for u in self.uris)

    @property
    def role_groups(self) -> list[tuple[str, str, list[str]]]:
        """(role, its name, the groups that grant it), the furthest-reaching role first."""
        return [
            ("admin", "Administrators", self.admin_groups),
            ("issm", "ISSMs", self.issm_groups),
            ("analyst", "Analysts (ISSO)", self.analyst_groups),
            ("validator", "Validators", self.validator_groups),
            ("sca", "SCAs", self.sca_groups),
            ("viewer", "Viewers", self.viewer_groups),
        ]

    def role_for(self, group_dns: list[str]) -> str | None:
        """Highest role granted by the user's groups (None = not authorised)."""
        dns = {g.strip().lower() for g in group_dns}
        cns = {_first_rdn_value(g).lower() for g in group_dns}

        def member_of(configured: list[str]) -> bool:
            for item in configured:
                key = item.strip().lower()
                if not key:
                    continue
                if ("=" in key and key in dns) or ("=" not in key and key in cns):
                    return True
            return False

        for role, _, groups in self.role_groups:
            if member_of(groups):
                return role
        if self.default_role in ("viewer", "analyst"):
            return self.default_role
        return None


def get_config() -> LdapConfig:
    return LdapConfig.from_settings()


def _first_rdn_value(dn: str) -> str:
    """'CN=RMF Ready Admins,OU=Groups,DC=x' -> 'RMF Ready Admins' (handles escaped commas)."""
    m = re.match(r"\s*[^=]+=((?:\\.|[^,\\])*)", dn or "")
    if not m:
        return dn or ""
    return re.sub(r"\\(.)", r"\1", m.group(1)).strip()


def _describe_bind_failure(result: dict | None) -> str:
    result = result or {}
    message = str(result.get("message") or "")
    m = re.search(r"data\s+([0-9a-fA-F]{3,4})", message)
    if m and m.group(1).lower() in AD_BIND_ERRORS:
        return AD_BIND_ERRORS[m.group(1).lower()]
    return str(result.get("description") or "bind failed")


def _servers(cfg: LdapConfig) -> list:
    from ldap3 import NONE, Server

    tls = outgoing.ldap_tls(cfg.ca_cert_file)
    servers = []
    for uri in cfg.uris:
        parsed = urlparse(uri if "://" in uri else f"ldap://{uri}")
        use_ssl = parsed.scheme.lower() == "ldaps"
        if not parsed.hostname:
            raise LdapError(f"Cannot parse LDAP URI: {uri!r}")
        servers.append(
            Server(
                parsed.hostname,
                port=parsed.port or (636 if use_ssl else 389),
                use_ssl=use_ssl,
                tls=tls,
                connect_timeout=cfg.timeout,
                get_info=NONE,
            )
        )
    return servers


def _connect(cfg: LdapConfig, user: str, password: str):
    """Open a connection to the first reachable server and attempt a simple bind.

    Returns (connection, bound, failure_description). Raises LdapError when no
    server can be reached at all.
    """
    from ldap3 import SIMPLE, SYNC, Connection
    from ldap3.core.exceptions import LDAPException

    last_error: Exception | None = None
    for server in _servers(cfg):
        conn = None
        try:
            conn = Connection(
                server,
                user=user,
                password=password,
                authentication=SIMPLE,
                client_strategy=CLIENT_STRATEGY or SYNC,
                receive_timeout=cfg.timeout,
                auto_referrals=False,
                read_only=True,
                raise_exceptions=False,
            )
            conn.open()
            if cfg.start_tls and not server.ssl:
                if not conn.start_tls():
                    raise LdapError(f"StartTLS was refused by {server.host}")
            bound = bool(conn.bind())
            return conn, bound, ("" if bound else _describe_bind_failure(conn.result))
        except (LDAPException, OSError, LdapError) as exc:
            last_error = exc
            log.warning("LDAP server %s unavailable: %s", getattr(server, "host", "?"), exc)
            _close(conn)
    raise LdapError(f"No directory server could be reached ({last_error})" + (f". {outgoing.WHERE}." if "certificate" in str(last_error).lower() else ""))


def _close(conn) -> None:
    try:
        if conn is not None:
            conn.unbind()
    except Exception:  # pragma: no cover - best effort
        pass


def _find_user(conn, cfg: LdapConfig, username: str) -> dict | None:
    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    flt = cfg.user_filter.replace("{username}", escape_filter_chars(username))
    named = NAMED.findall(cfg.user_filter)
    conn.search(
        cfg.user_base,
        flt,
        search_scope=SUBTREE,
        attributes=sorted({"cn", "displayName", "mail", "memberOf", "sAMAccountName", "userPrincipalName", "uid", *(name for name, _ in named)}),
        size_limit=5,
    )
    entries = [e for e in (conn.response or []) if e.get("type") == "searchResEntry"]
    if len(entries) > 1:
        log.warning("LDAP lookup for %r matched %d entries; refusing ambiguous match", username, len(entries))
        return None
    # A directory compares loosely (it takes an accented letter for the plain one): the entry has to hold the very name that was typed.
    if entries and not any(_attr(entries[0], name).lower() == value.replace("{username}", username).lower() for name, value in named):
        log.warning("LDAP lookup for %r found %s, which has another name; refused", username, entries[0].get("dn"))
        return None
    return entries[0] if entries else None


def _raw_attr(entry: dict, name: str):
    """Attribute lookup that tolerates servers returning different key casing."""
    attributes = entry.get("attributes") or {}
    if name in attributes:
        return attributes[name]
    wanted = name.lower()
    for key, value in attributes.items():
        if str(key).lower() == wanted:
            return value
    return None


def _attr(entry: dict, name: str) -> str:
    value = _raw_attr(entry, name)
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    return str(value or "")


def _groups(conn, cfg: LdapConfig, entry: dict) -> list[str]:
    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    direct = _raw_attr(entry, "memberOf") or []
    if isinstance(direct, str):
        direct = [direct]
    groups = [str(g) for g in direct]
    if cfg.nested_groups:
        try:
            conn.search(
                cfg.group_base or cfg.user_base,
                f"(member:{IN_CHAIN}:={escape_filter_chars(entry['dn'])})",
                search_scope=SUBTREE,
                attributes=["cn"],
            )
            for item in conn.response or []:
                if item.get("type") == "searchResEntry" and item["dn"] not in groups:
                    groups.append(item["dn"])
        except Exception as exc:  # non-AD servers do not implement the rule
            log.debug("nested group lookup skipped: %s", exc)
    return groups


def _to_user(entry: dict, username: str, groups: list[str]) -> LdapUser:
    return LdapUser(
        dn=entry["dn"],
        username=username,
        display_name=_attr(entry, "displayName") or _attr(entry, "cn"),
        email=_attr(entry, "mail") or _attr(entry, "userPrincipalName"),
        groups=groups,
    )


def authenticate(cfg: LdapConfig, username: str, password: str) -> LdapUser | None:
    """Verify credentials against the directory.

    Returns the user (with group DNs) on success, None for wrong credentials,
    and raises LdapError if the directory cannot be consulted.
    """
    # An empty password would be an *anonymous* bind, which servers accept.
    if not username or not password:
        return None
    issues = cfg.problems()
    if issues:
        raise LdapError("LDAP is enabled but misconfigured: " + " ".join(issues))

    if cfg.bind_dn:
        service, ok, why = _connect(cfg, cfg.bind_dn, cfg.bind_password)
        try:
            if not ok:
                raise LdapError(f"Service account bind failed ({why}). Check RMFREADY_LDAP_BIND_DN / _PASSWORD.")
            entry = _find_user(service, cfg, username)
            if entry is None:
                return None
            user_conn, ok, why = _connect(cfg, entry["dn"], password)
            _close(user_conn)
            if not ok:
                log.info("LDAP bind rejected for %s: %s", username, why)
                return None
            return _to_user(entry, username, _groups(service, cfg, entry))
        finally:
            _close(service)

    bind_name = cfg.user_bind_template.replace("{username}", username)
    conn, ok, why = _connect(cfg, bind_name, password)
    try:
        if not ok:
            log.info("LDAP bind rejected for %s: %s", username, why)
            return None
        entry = _find_user(conn, cfg, username)
        if entry is None:
            raise LdapError(
                f"{username} authenticated, but no entry matched RMFREADY_LDAP_USER_FILTER under "
                f"{cfg.user_base}. Check the search base and filter."
            )
        # What was typed may be one person's bind name and another's account name: the password has to be the found person's.
        own, ok, why = _connect(cfg, entry["dn"], password)
        _close(own)
        if not ok:
            log.warning("LDAP bind as %s rejected for %s: %s", entry["dn"], username, why)
            return None
        return _to_user(entry, username, _groups(conn, cfg, entry))
    finally:
        _close(conn)


def diagnose(cfg: LdapConfig, username: str = "", password: str = "") -> list[dict]:
    """Step-by-step connectivity check for the admin page and `manage.py ldap_test`."""
    steps: list[dict] = []

    def add(step: str, ok: bool | None, detail: str = "") -> None:
        steps.append({"step": step, "ok": ok, "detail": detail})

    add("LDAP enabled", cfg.enabled, "" if cfg.enabled else "Set RMFREADY_LDAP_ENABLED=true")
    issues = cfg.problems()
    add("Configuration complete", not issues, " ".join(issues))
    if issues:
        return steps
    add(
        "Transport encryption",
        cfg.encrypted,
        "LDAPS / StartTLS" if cfg.encrypted else "Plain ldap:// - passwords would cross the network unencrypted",
    )

    probe_user = cfg.bind_dn
    probe_pass = cfg.bind_password
    if not probe_user:
        if not (username and password):
            add("Directory bind", None, "Direct-bind mode: supply a test user name and password to go further")
            return steps
        probe_user, probe_pass = cfg.user_bind_template.replace("{username}", username), password
    try:
        conn, ok, why = _connect(cfg, probe_user, probe_pass)
    except LdapError as exc:
        add("Connect to directory", False, str(exc))
        return steps
    add("Connect to directory", True, ", ".join(cfg.uris))
    add("Service account bind" if cfg.bind_dn else "User bind", ok, why or probe_user)
    if not ok:
        _close(conn)
        return steps
    try:
        if not username:
            add("User lookup", None, "Supply a user name to test lookup and role mapping")
            return steps
        entry = _find_user(conn, cfg, username)
        add("User lookup", entry is not None, entry["dn"] if entry else f"No single match for {username!r} under {cfg.user_base}")
        if entry is None:
            return steps
        groups = _groups(conn, cfg, entry)
        add("Group membership", True, f"{len(groups)} group(s): " + "; ".join(_first_rdn_value(g) for g in groups[:12]))
        role = cfg.role_for(groups)
        add("Role mapping", role is not None, role or "User is in none of the mapped groups - sign-in would be denied")
        if password and cfg.bind_dn:
            user_conn, ok, why = _connect(cfg, entry["dn"], password)
            _close(user_conn)
            add("User password", ok, why)
    finally:
        _close(conn)
    return steps
