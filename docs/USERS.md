# Users and Group Policy

*Users → Accounts*, *To review*, *Groups* and *Group Policy*: the accounts, groups and GPOs of the program chosen in
the top bar. Every role can read them. *Read now*, *Scan AD users* and the program's OUs are for the ISSO, the ISSM and
the administrator; the Directory connection (*Administration → Connections → Directory*) is the administrator's. None
of it is part of the score.

## Where the accounts come from

| Source | What is read |
|---|---|
| Active Directory | accounts (enabled, locked, last logon, password last set, never expires, smart card, not required, created, groups), groups and members, GPOs and their links. Read by a scan (below), or by the Directory connection: LDAPS or StartTLS (plain LDAP is refused), a read-only account, certificate checked unless switched off, every 24 hours by default |
| Linux host scan | `/etc/passwd` (login shell, uid 0 or ≥ `UID_MIN`), `/etc/group`, `lastlog`, `last`; as root, of `/etc/shadow` only E / L / P (empty, locked, set) and its dates (the hash never leaves the host), sudo rules, sssd access settings |
| Windows over SMB | profiles (who logged on, when), the last console user, the Group Policy state (GPOs applied, versions, OU, site), from the registry |
| Windows over SSH | the same, plus `Get-LocalUser` and the members of Administrators, Remote Desktop Users, Backup Operators, Hyper-V Administrators |

Host reading is part of a scan with the security settings ([COLLECT.md](COLLECT.md)).

## Active Directory read by a scan

Every scan reads it unless *Read Active Directory users* is cleared in its *Advanced* settings. **Scan AD users**
opens a scan of that alone (the program's last credentials and up to five of its Windows hosts). Nothing is written.

* **Once per scan**, as the scan's own account: what `Get-ADUser -Properties MemberOf,LastLogonDate` and
  `Get-ADGroup` ask, plus the GPOs and their links.
* **Domain**: the one a Windows host the scan logs in to is in (from the NTLM challenge, or PowerShell). At most
  **three** Windows hosts are tried. **Controller**: the one named in *Advanced*, else the domain's name in DNS, else
  the host itself.
* **Binding**, the first way the controller accepts; an account it refuses is not tried another way:
  1. LDAPS or StartTLS, **certificate checked**, simple bind. Checked against a Directory connection's CA file for the
     same domain, else `certs/ad-ca.pem` (written by `deploy.sh` from the server's trusted authorities and
     `certs/*.crt` / `*.pem`).
  2. LDAPS, certificate not checked, **NTLM** (the password is never sent). Refused where channel binding is enforced.
  3. LDAP on 389 with NTLM: the password is never sent, but the results cross the network **unencrypted** (the result
     says so). Refused where LDAP signing is required.
* **Through the host**: only for a host read over SSH, and only where no controller answers the RMF Ready server, the
  same questions are asked from the host with PowerShell and .NET's DirectorySearcher.
* The scan's result says what was read, from which controller, how and as whom, or why not. What is read is kept as
  *<domain> (read by the scans)*, replaced at each such scan, or updates the Directory connection to that domain.
* **Known limit**: ways 2 and 3 are covered by automated tests only, not yet by a real domain controller.

## How a row is made

* A domain account is matched to a host's records by SID (a Windows profile) or name (a Linux login). A local
  account is one row over every host that has it. A name a host recorded that neither the directory nor the host
  holds is *Not in the directory read* (left out on a Linux host not joined to a directory).
* The last logon is the latest found; the directory's `lastLogonTimestamp` can lag about 14 days.
* **Inactive**: enabled, not built in, no logon in the window (**30 days** by default; each person sets their own).
  One that never logged on counts once it is older than the window.
* **Privileged**: the privileged domain groups by well-known SID (Domain, Enterprise and Schema Admins,
  Administrators, the Operators groups, Group Policy Creator Owners…), nested groups followed; on a host,
  Administrators, Backup Operators, Hyper-V Administrators, root, wheel, sudo, admin, or a sudo rule for every command.

*Accounts* can show **All programs**. *To review* counts what is worth a look (inactive, never logged on, disabled but
privileged, password never expires, no password, local administrators), each with what to do.

## The program's OUs

Given on the Accounts page as distinguished names; audited, and can be undone under *Administration → Changes*. The
accounts under them, and members of groups under them, are the program's; with none given, only accounts seen on its
hosts. A GPO reaches the program when linked at the domain, at or above one of its OUs, or applied by one of its hosts.
