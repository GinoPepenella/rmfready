# Users and Group Policy

ISSO → Users: the accounts, groups and Group Policy Objects of the program chosen in the top bar. Every role reads
it. Reading the directory now and giving the program's OUs is for the ISSO and above. The connection is the
administrator's. None of it is part of the score.

## Where the accounts come from

| Source | What is read | How |
|---|---|---|
| Active Directory, read by a scan (5.7) | the same as below | Every scan, unless *Read Active Directory users* is unticked in its Advanced settings; or a scan of that alone (**Scan AD users** on the Users page). See below. |
| Active Directory | user accounts (enabled, locked, last logon, password last set, never expires, smart card, not required, created, groups), groups and members, GPOs (status, versions, links, WMI filter) | LDAP searches with a read-only account, over LDAPS or StartTLS. Administration → Connections → Directory. Read every 24 hours by default. |
| Linux host scan | `/etc/passwd` (accounts with a login shell, uid 0 or ≥ UID_MIN), `/etc/group`, `lastlog`/`lastlog2`, `last` | Same login as the security settings, read-only. |
| … as root (sudo or root login) | `/etc/shadow`: E (empty), L (locked) or P (set), with its dates; the sudo rules; sssd's access settings | The password hash is never printed. |
| Windows over SMB | ProfileList (who logged on, when), LogonUI (last user), Group Policy State (GPOs applied, versions, last applied, OU and site) | Remote registry, read-only. |
| Windows over SSH (PowerShell) | the same, plus `Get-LocalUser` and the members of Administrators, Remote Desktop Users, Backup Operators, Hyper-V Administrators | Same script as the security settings. |

## Active Directory read by a scan (5.7)

* **Once per scan**, as the scan's own account (any account of the domain may read these attributes; nothing is
  written anywhere). It asks what `Get-ADUser -Properties MemberOf,LastLogonDate` and `Get-ADGroup` ask: the accounts
  (sAMAccountName, memberOf, lastLogonTimestamp, which is what LastLogonDate shows, pwdLastSet, userAccountControl…),
  the groups and their members, and the GPOs with their links: the same as the Directory connection reads.
* **Which domain**: the one the first Windows host the scan logs in to is in. An SMB login names it (the host's NTLM
  challenge carries the domain's DNS name); so does PowerShell over SSH. A host in a workgroup is passed over.
* **Which domain controller**: the one given in the scan's Advanced settings (*Domain controller*), else the domain's
  own name in DNS (which is its controllers), else the host itself. Each is first asked its RootDSE (no account), and
  is passed over when it is a controller of another domain.
* **How the account binds**, the first way the controller takes: (1) LDAPS, or StartTLS on 389, with its certificate
  checked, with the password: against the CA file of a Directory connection to the same domain, else the one LDAP
  sign-in is given (`RMFREADY_LDAP_CA_CERT_FILE`), else this server's trusted CAs; (2) LDAPS without the certificate
  checked, with NTLM, which never sends the password; (3) LDAP on 389 with NTLM, which never sends the password either,
  but what is read crosses the network unencrypted (the scan's result says so). A controller that enforces channel
  binding refuses (2), and the result says so. A controller that requires LDAP signing refuses (3) and the result says
  so; an account the controller refuses is not tried another way.
* **Only for a host read over SSH**, and only where no controller answers this server: the same questions are asked
  from the host with PowerShell and .NET's DirectorySearcher (no module needed), as the account the scan logged in
  with. A login with a key and no password cannot do this (Windows hands no credentials on), and says so.
* At most three Windows hosts are tried in one scan. The scan's result says what was read, from which controller, how
  and as whom, or why it was not.
* **Where it is kept**: a directory of its own per domain, *<domain> (read by the scans)*, never contacted by the
  application itself (its **Read** button is not shown), replaced by each scan that reads it again. A Directory
  connection to the same domain set up by an administrator is updated instead. The Users pages of a program read the
  directory its own scans read, else the first one on file.
* **Known limit**: ways (2) and (3) have been verified with automated tests only, not against a Windows domain controller.

## The pages (5.7)

* **Users**: the accounts, one row each, with the **Program** it belongs to, and a switch for **All programs** (each
  row of another program opens its account there, which selects that program). The CSV starts with the program.
* **To review**: a tab of its own beside the list (it was a card at the top of the list): the accounts worth a look,
  each with how many and its "To fix:", each leading to the list filtered to them.
* **Scan AD users** (ISSO and above) opens the new-scan form with only *Read Active Directory users* ticked, the
  credentials of the program's last scan, and up to five of its Windows hosts (one in the domain is enough). Nothing
  is saved until it is saved or launched.

## How a row is made

* A domain account is matched to what a host recorded by its SID (a Windows profile) or its name (a Linux login
  record).
* A local account is one row over every host that has it, named after it. Its hosts are listed.
* A name in a host's login records that is in neither the directory nor the host's own accounts is shown as "Not in
  the directory read". On a Linux host without sssd, such names are left out: they are local accounts since removed.
* The last logon is the latest one found. The directory's `lastLogonTimestamp` runs up to about 14 days behind; a
  host's own record is exact for that host.
* Inactive means enabled, not built in, and no logon in the window (30 days by default, each person's own choice). An
  account that never logged on counts once it was created over that many days ago.
* Privileged means Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account/Server/Backup/Print
  Operators, Group Policy Creator Owners and the like (by well-known SID, nested groups followed); on a host,
  Administrators, Backup Operators, Hyper-V Administrators, root, wheel, sudo, admin, or a sudo rule for every command.

## The program's OUs

Given on the Users page as distinguished names, one a line, and undone from the history. The accounts under them,
and members of groups under them, are the program's. A GPO reaches the program when it is linked at the domain, at
or above one of its OUs, or applied by one of its hosts.
