"""(5.7) Active Directory read by a scan, as the scan's own account, unprivileged.

How (read_dc, the default: no SSH, nothing run on any host)
  A Windows host the scan logs in to (over SMB, or over SSH) names its domain as it logs in: the NTLM challenge of an
  SMB login carries the domain's DNS name (PowerShell gives it over SSH). The domain's controllers are found by that
  name (DNS), or are the ones the scan names (Advanced: Domain controller). The host itself is asked only where DNS
  gives its address for the domain: a host that only says it is a controller is not sent the password. Each is first
  asked, anonymously, its RootDSE (what any client asks to find the domain's base), and then asked, as the scan's own
  account, the questions Get-ADUser -Properties MemberOf,LastLogonDate and Get-ADGroup ask: plain LDAP reads, which any
  account of the domain may make. The account binds over LDAPS (or StartTLS), with the controller's certificate checked
  (core/outgoing.py, and the CA of a Directory connection to the same domain, else the one LDAP sign-in is given). The
  name the certificate has to carry is the one DNS gives for the controller's address. A controller whose certificate
  is not trusted is not sent anything.
  What is read is what the Directory connection reads (directory/ldapread.py: the user accounts with sAMAccountName,
  memberOf, lastLogonTimestamp, which is what LastLogonDate shows, pwdLastSet, userAccountControl...; the groups and
  their members; the GPOs and their links), and it is shaped the same way, so the Users, Groups and Group Policy pages
  read it as they read the directory.

How (read_through, only for a host read over SSH, where no controller answers this server)
  The same questions asked from the host, with PowerShell and .NET's DirectorySearcher (no module to install), as the
  account the scan logged in with: what a host in the enclave can reach, this server may not. A login made with a key,
  not a password, has no credentials to hand on to the controller (Windows does not delegate them), and says so.

It is done once per scan: on the first Windows host in a domain whose controller answers (at most DIRECTORY_TRIES
hosts are tried: collect/engine.py).

Where it is kept
  As a directory of its own (directory.Connection) per domain, marked as read by the scans (info["via"] = "scan"),
  never contacted by the application itself, and replaced each time a scan reads it again. A Directory connection to
  the same domain an administrator has set up is updated instead.
"""
from __future__ import annotations

import base64
import gzip
import json
import io
import re
import socket
from pathlib import Path

from django.utils import timezone

from . import ldapread

MARK = "__RMF_AD__"
MOST = ldapread.MOST
SECONDS = 900
TIMEOUT = 8                 # seconds for a domain controller to answer
CONTROLLERS = 5             # domain controllers asked at most, per host
REFUSED = " (the account was refused)"
MAX_UNPACKED = 512 * 1024 ** 2

_SCRIPT = r"""& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Write-Output '__SWB_LOGIN_OK__'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
$M = '@@MARK@@'
function Say([string]$k, [string]$v) { Write-Output ("$M . $k " + ($v -replace '[\r\n]+', ' ')) }
function Conv([string]$n, $i) {
  if ($i -is [byte[]]) {
    if ($n -eq 'objectSid') { try { return (New-Object System.Security.Principal.SecurityIdentifier($i, 0)).Value } catch { return $null } }
    return $null
  }
  if ($i -is [datetime]) { return $i.ToUniversalTime().ToString('yyyyMMddHHmmss') + '.0Z' }
  if ($i -is [System.__ComObject]) { return $null }
  return $i
}
function Find([string]$b, [string]$f, [string[]]$a) {
  $s = New-Object System.DirectoryServices.DirectorySearcher
  $s.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$b")
  $s.Filter = $f
  $s.PageSize = 500
  $s.SizeLimit = 0
  [void]$s.PropertiesToLoad.Add('distinguishedName')
  foreach ($x in $a) { [void]$s.PropertiesToLoad.Add($x) }
  $out = New-Object System.Collections.ArrayList
  $r = $s.FindAll()
  try {
    foreach ($e in $r) {
      $at = @{}
      foreach ($n in $a) {
        $v = $e.Properties[$n.ToLower()]
        if ($v -and $v.Count) { $at[$n] = @(foreach ($i in $v) { Conv $n $i }) }
      }
      [void]$out.Add(@{ dn = [string]$e.Properties['distinguishedname'][0]; attributes = $at })
      if ($out.Count -ge @@MOST@@) { Say cut $f; break }
    }
  } finally { $r.Dispose() }
  return ,$out
}
try {
  Say who "$env:USERDOMAIN\$env:USERNAME"
  try { [void][System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain() } catch { throw 'no domain answered: the host is not joined to a domain, or no domain controller answered it' }
  $root = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
  $base = ''
  if ($root.Properties -and $root.Properties['defaultNamingContext']) { $base = [string]$root.Properties['defaultNamingContext'].Value }
  if (-not $base) { throw 'no domain answered' }
  Say base $base
  Say dc ([string]$root.Properties['dnsHostName'].Value)
  $doc = @{}
  $doc.users = Find $base '@@USERS@@' @(@@USER_ATTRIBUTES@@)
  $doc.groups = Find $base '(objectClass=group)' @(@@GROUP_ATTRIBUTES@@)
  try { $doc.gpos = Find "CN=Policies,CN=System,$base" '(objectClass=groupPolicyContainer)' @(@@GPO_ATTRIBUTES@@) } catch { Say note "GPOs: $($_.Exception.Message)" }
  try { $doc.links = Find $base '(gPLink=*)' @('gPLink', 'gPOptions') } catch { Say note "GPO links: $($_.Exception.Message)" }
  try { $doc.filters = Find "CN=SOM,CN=WMIPolicy,CN=System,$base" '(objectClass=msWMI-Som)' @('msWMI-ID', 'msWMI-Name') } catch { }
  $json = ConvertTo-Json -InputObject $doc -Depth 6 -Compress
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $mem = New-Object System.IO.MemoryStream
  $gz = New-Object System.IO.Compression.GZipStream($mem, [System.IO.Compression.CompressionMode]::Compress)
  $gz.Write($bytes, 0, $bytes.Length)
  $gz.Close()
  $text = [Convert]::ToBase64String($mem.ToArray())
  for ($p = 0; $p -lt $text.Length; $p += 4000) { Write-Output ("$M = " + $text.Substring($p, [Math]::Min(4000, $text.Length - $p))) }
  Say done 1
} catch {
  Say error "$($_.Exception.Message)"
}
}

exit
"""


def script() -> str:
    """What PowerShell is handed on its input (collect/winssh.REMOTE): plain reads, nothing written."""
    def listed(names) -> str:
        return ", ".join(f"'{name}'" for name in names)

    text = _SCRIPT
    for name, value in (("MARK", MARK), ("MOST", str(MOST)), ("USERS", ldapread.USERS), ("USER_ATTRIBUTES", listed(ldapread.USER_ATTRIBUTES)),
                        ("GROUP_ATTRIBUTES", listed(ldapread.GROUP_ATTRIBUTES)), ("GPO_ATTRIBUTES", listed(ldapread.GPO_ATTRIBUTES))):
        text = text.replace(f"@@{name}@@", value)
    return text.replace("\r\n", "\n")


def domain_of(base: str) -> str:
    """DC=example,DC=mil -> example.mil"""
    return ".".join(part.split("=", 1)[1].strip() for part in base.split(",") if part.strip().lower().startswith("dc=") and "=" in part)


def why(error: str, key_login: bool) -> str:
    """What a failure of the directory's read means, in plain words."""
    low = error.lower()
    if key_login and ("operations error" in low or "000004dc" in low or "logon" in low or "credentials" in low):
        return ("the login was made with a key, and Windows does not hand a key login's credentials on to the domain controller: "
                "give the credential its password")
    if "server is not operational" in low or "no domain answered" in low or "domain does not exist" in low or "specified domain either does not exist" in low:
        return "the host is not joined to a domain, or no domain controller answered it"
    if "operations error" in low or "000004dc" in low:
        return "the domain controller wants a logged-on domain account: the scan's account is a local account of the host"
    return error[:300] or "PowerShell gave no answer"


def parse(text: str) -> dict:
    """What the login printed -> {"facts": {who, base, dc, error, notes, cut, done}, "data": shaped as ldapread.shape gives it, or None}."""
    facts = {"who": "", "base": "", "dc": "", "error": "", "notes": [], "cut": [], "done": False}
    chunks: list[str] = []
    for line in text.replace("\r", "").split("\n"):
        if not line.startswith(MARK + " "):
            continue
        rest = line[len(MARK) + 1:]
        if rest.startswith("= "):
            chunks.append(rest[2:].strip())
            continue
        if not rest.startswith(". "):
            continue
        key, _, value = rest[2:].partition(" ")
        if key in ("who", "base", "dc", "error"):
            facts[key] = value.strip()[:500]
        elif key == "note":
            facts["notes"].append(value.strip()[:300])
        elif key == "cut":
            facts["cut"].append(value.strip()[:200])
        elif key == "done":
            facts["done"] = True
    if not facts["done"] or not chunks:
        return {"facts": facts, "data": None}
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode("".join(chunks)))) as packed:
            text = packed.read(MAX_UNPACKED + 1)            # what a host sends is not unpacked without end
        if len(text) > MAX_UNPACKED:
            raise ValueError("larger than 512 MB unpacked")
        doc = json.loads(text.decode("utf-8"))
    except (ValueError, OSError, EOFError) as exc:
        facts["error"] = f"What the host sent could not be read ({exc.__class__.__name__})."
        return {"facts": facts, "data": None}

    def entries(name: str) -> list[dict]:
        found = doc.get(name) if isinstance(doc, dict) else None
        if isinstance(found, dict):                 # (one entry: PowerShell 5.1 may give it as an object, not a list of one)
            found = [found]
        return [entry for entry in found or [] if isinstance(entry, dict) and isinstance(entry.get("attributes"), dict)]

    notes = list(facts["notes"]) + [f"Only the first {MOST:,} entries of {what} were read." for what in facts["cut"]]
    data = ldapread.shape(entries("users"), entries("groups"), entries("gpos"), entries("links"), entries("filters"), notes, domain_of(facts["base"]))
    return {"facts": facts, "data": data}


def read_through(address: str, account, secret: str, *, port: int = 22, work_dir: Path, connect_timeout: int = 10, accept: bool = True) -> dict:
    """Log in to a Windows host over SSH and read its domain's directory: {"ok", "message", "facts", "data"}. Never raises
    for what a host or a domain does."""
    from collect import linux, winssh

    seen, out, _code, err = linux.session(address, winssh.ssh_name(account.username, account.domain), secret, winssh.REMOTE, key_file=account.key_file,
                                          port=port, work_dir=work_dir, timeout=SECONDS, connect_timeout=connect_timeout, accept=accept,
                                          feed=script().encode("utf-8"))
    if not seen.ok or out is None:
        return {"ok": False, "message": seen.detail or err or "the login did not succeed", "facts": {}, "data": None}
    found = parse(out)
    facts = found["facts"]
    if found["data"] is None:
        error = facts["error"] or ("PowerShell did not finish" if facts["who"] else f"PowerShell did not answer ({(err or '').strip()[:200] or 'nothing was printed'})")
        return {"ok": False, "message": why(error, bool(account.key_file and not secret)), "facts": facts, "data": None}
    return {"ok": True, "message": "", "facts": facts, "data": found["data"]}


def keep(found: dict, *, host: str, scan: str, system=None, now=None) -> tuple:
    """Keep a directory read through a host: in the Directory connection of that domain where an administrator set one
    up (not a stand-in), else in one of its own. Returns (connection, counts)."""
    from . import sync
    from .models import Connection

    now = now or timezone.now()
    facts, data = found["facts"], found["data"]
    base = facts.get("base", "")
    domain = domain_of(base) or "the domain"
    # (what a host's own PowerShell said never replaces what an administrator's connection reads from the controllers itself)
    connection = next((c for c in Connection.objects.filter(stand_in=False) if c.base_dn.strip().lower() == base.strip().lower()
                       and (facts.get("how") or not c.uris)), None)
    name = f"{domain} (read by the scans)"[:120]
    connection = connection or Connection.objects.filter(name=name, stand_in=False).first()
    if connection is None:
        connection = Connection.objects.create(name=name, uris="", base_dn=base[:300], bind_dn="", every_hours=0,
                                               enabled=True, created_by="scan")
    before = list((connection.info or {}).get("programs") or [])          # sync.keep starts info afresh
    counts = sync.keep(connection, data, now)
    info = dict(connection.info or {})
    programs = sorted(set(before) | ({system.pk} if system is not None else set()))
    info.update({"via": "scan" if not connection.uris else info.get("via", ""), "host": host, "scan": scan, "dc": facts.get("dc", ""), "who": facts.get("who", ""),
                 "how": facts.get("how", "PowerShell on the host"), "read_at": now.isoformat(), "programs": programs})
    connection.info = info
    connection.save(update_fields=["info"])
    return connection, counts


def through_host(connection) -> bool:
    """A directory kept by the scans: the application never asks it itself."""
    return bool(connection is not None and (connection.info or {}).get("via") in ("scan", "host") and not connection.uris)


def joined(names: dict | None) -> str:
    """The DNS name of the domain a host is in, from what it said as it logged in; '' for a host in a workgroup (whose
    NTLM challenge names the computer as its domain)."""
    names = names or {}
    dns = (names.get("dns_domain") or "").strip().strip(".")
    if not dns or "." not in dns:
        return ""
    nb_domain, computer = (names.get("domain") or "").strip().lower(), (names.get("computer") or "").strip().lower()
    if nb_domain and computer and nb_domain == computer:
        return ""
    if dns.lower() == (names.get("dns_computer") or "").strip().strip(".").lower():
        return ""
    return dns


def controllers(address: str, domain: str, named: str = "") -> list[str]:
    """Where to ask: the controllers the scan names, and the domain's own name (in DNS a domain's name is its
    controllers). Not the host because it says so: it would be sent the scan account's password."""
    out: list[str] = [part for part in re.split(r"[\s,;]+", named or "") if part]
    if domain:
        try:
            for info in socket.getaddrinfo(domain, 389, type=socket.SOCK_STREAM):
                out.append(info[4][0])
        except (OSError, UnicodeError):
            pass
    seen, unique = set(), []
    for item in out:
        if item.lower() not in seen:
            seen.add(item.lower())
            unique.append(item)
    return unique[:CONTROLLERS + len([p for p in re.split(r"[\s,;]+", named or "") if p])]


def root_dse(address: str, timeout: int = TIMEOUT) -> dict:
    """What a controller says of itself to anyone (no account): {"base", "dns"}; {} for what is not a controller."""
    from ldap3 import ANONYMOUS, BASE, NONE, Connection, Server

    conn = None
    try:
        conn = Connection(Server(address, port=389, get_info=NONE, connect_timeout=timeout), authentication=ANONYMOUS, receive_timeout=timeout,
                          read_only=True, raise_exceptions=False, auto_referrals=False)
        if not conn.bind():
            return {}
        conn.search("", "(objectClass=*)", search_scope=BASE, attributes=["defaultNamingContext", "dnsHostName"])
        entry = next((e for e in conn.response or [] if e.get("type") == "searchResEntry"), None)
        if not entry:
            return {}
        attrs = entry.get("attributes") or {}

        def first(name):
            value = attrs.get(name)
            return str((value[0] if isinstance(value, list) and value else value) or "")

        base = first("defaultNamingContext")
        return {"base": base, "dns": first("dnsHostName")} if base else {}
    except Exception:  # noqa: BLE001 - nothing there, or not a directory
        return {}
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except Exception:  # noqa: BLE001
                pass


def ca_file(base: str) -> str:
    """The CA a controller's certificate is checked against: a Directory connection's to the same domain, else the one
    sign-in by LDAP is given (RMFREADY_LDAP_CA_CERT_FILE), else '' (this server's trusted CAs)."""
    import os

    from django.conf import settings

    from .models import Connection

    for connection in Connection.objects.exclude(ca_file=""):
        if connection.base_dn.strip().lower() == (base or "").strip().lower() and os.path.isfile(connection.ca_file):
            return connection.ca_file
    named = (getattr(settings, "LDAP", {}) or {}).get("CA_CERT_FILE") or ""
    return named if named and os.path.isfile(named) else ""


def _bind_names(account, names: dict, domain: str) -> tuple[str, str]:
    """(simple bind name, NTLM DOMAIN\\user) for the scan's account."""
    from collect.swb import swb_smb

    user, realm = swb_smb.split_account(account.username, account.domain)
    if "@" in user:                                       # a UPN
        short, _at, dns = user.partition("@")
        return user, f"{(names.get('domain') or dns.split('.')[0]).upper()}\\{short}"
    realm = realm or (names.get("domain") or "") or domain
    simple = f"{user}@{realm}" if "." in realm else (f"{realm}\\{user}" if realm else user)
    return simple, f"{realm}\\{user}"


def _refused(result: dict | None) -> str:
    from accounts.ldap import _describe_bind_failure

    result = result or {}
    if result.get("result") == 8:
        return "the domain controller requires LDAP signing, which a plain LDAP bind does not give"
    if "80090346" in str(result.get("message") or ""):
        return "the domain controller requires channel binding, which this way does not give"
    return _describe_bind_failure(result)


def _names_of(address: str, dns: str) -> list[str] | None:
    """The name a controller's certificate may carry besides the address asked: the name it gives, where DNS gives the
    same address for that name (what a controller says of itself, unchecked, is not enough)."""
    try:
        if dns and address in {info[4][0] for info in socket.getaddrinfo(dns, 389, type=socket.SOCK_STREAM)}:
            return [dns]
    except (OSError, UnicodeError):
        pass
    return None


def bind(address: str, dse: dict, account, secret: str, names: dict, domain: str, timeout: int = TIMEOUT):
    """Bind as the scan's account, the safest way the controller takes: (connection or None, how, [why each way failed])."""
    from ldap3 import NONE, SIMPLE, Connection, Server

    from core import outgoing

    simple_name = _bind_names(account, names, domain)[0]
    checked = outgoing.ldap_tls(ca_file(dse.get("base", "")), _names_of(address, dse.get("dns", "")))
    ways = (("LDAPS", 636, True, checked, SIMPLE, simple_name, secret),
            ("LDAP with StartTLS", 389, False, checked, SIMPLE, simple_name, secret))
    failed: list[str] = []
    for how, port, use_ssl, tls, method, name, password in ways:
        conn = None
        if failed and how == "LDAP with StartTLS" and "trusts" in failed[-1]:
            continue                                      # the same certificate: not trusted either
        try:
            conn = Connection(Server(address, port=port, use_ssl=use_ssl, tls=tls, get_info=NONE, connect_timeout=timeout), user=name, password=password,
                              authentication=method, receive_timeout=max(timeout, 30), read_only=True, raise_exceptions=False, auto_referrals=False)
            if how == "LDAP with StartTLS":
                conn.open()
                if not conn.start_tls():                  # the certificate is checked here, before the password is sent
                    failed.append(f"{how}: not offered")
                    conn.unbind()
                    continue
            if conn.bind():
                return conn, how, failed
            code = (conn.result or {}).get("result")
            failed.append(f"{how}: {_refused(conn.result)}" + (REFUSED if code == 49 else ""))
            if code == 49:
                break                                     # the account itself was refused: not tried again another way
        except Exception as exc:  # noqa: BLE001 - not offered, or the certificate is not trusted
            text = str(exc)
            if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text or "hostname" in text.lower():
                text = f"its certificate is not one this server trusts, so the password was not sent. {outgoing.WHERE}"
            failed.append(f"{how}: {text[:200] or exc.__class__.__name__}")
        if conn is not None:
            try:
                conn.unbind()
            except Exception:  # noqa: BLE001
                pass
    return None, "", failed


def read_dc(address: str, account, secret: str, *, names: dict | None = None, named: str = "", timeout: int = TIMEOUT) -> dict:
    """Ask the domain the host is in, from this server, as the scan's account: {"ok", "message", "facts", "data"}.
    Never raises for what a controller does."""
    names = names or {}
    domain = joined(names)
    if not secret:
        return {"ok": False, "message": "the credential holds no password: a domain controller takes the account's password", "facts": {}, "data": None}
    from collect.swb import swb_smb

    realm = swb_smb.split_account(account.username, account.domain)[1].strip().lower()
    if realm and realm in ((names.get("computer") or "").lower(), (names.get("dns_computer") or "").lower(), "."):
        return {"ok": False, "message": "the scan's account is a local account of the host, which the domain does not know", "facts": {}, "data": None}
    tried: list[str] = []
    for where in controllers(address, domain, named):
        dse = root_dse(where, timeout)
        if not dse:
            tried.append(f"{where}: no directory answered")
            continue
        if domain and domain_of(dse["base"]).lower() != domain.lower() and where not in (named or ""):
            tried.append(f"{where}: a controller of {domain_of(dse['base'])}, not {domain}")
            continue
        realm_dns = domain or domain_of(dse["base"])
        conn, how, failed = bind(where, dse, account, secret, names, realm_dns, timeout)
        if conn is None:
            tried.append(f"{dse.get('dns') or where}: " + "; ".join(failed))
            if any(f.endswith(REFUSED) for f in failed):
                # the account is wrong for the domain: no other controller will take it, and each try counts towards its lockout
                return {"ok": False, "refused": True, "message": "; ".join(tried)[:600], "facts": {}, "data": None}
            continue
        try:
            data = ldapread.read_bound(conn, dse["base"], domain_of(dse["base"]))
        finally:
            try:
                conn.unbind()
            except Exception:  # noqa: BLE001
                pass
        who = _bind_names(account, names, realm_dns)[0]
        return {"ok": True, "message": "", "data": data,
                "facts": {"base": dse["base"], "dc": dse.get("dns") or where, "who": who, "how": how, "error": "", "notes": [], "cut": [], "done": True}}
    if not tried:
        return {"ok": False, "message": f"no domain controller to ask: DNS gives no address for {domain or 'the domain'}. Name one in the scan "
                                       "(Advanced: Domain controller)", "facts": {}, "data": None}
    return {"ok": False, "message": "; ".join(tried)[:600], "facts": {}, "data": None}
