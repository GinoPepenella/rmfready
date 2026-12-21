# Scanning the hosts

A **scan** logs in to a program's hosts with a stored credential, reads, and logs off, as a credentialed ACAS scan
does. It reads the **installed software** (RPM or dpkg packages; Windows programs, optionally Store apps and per-user
installs), the **hardware and firmware** (maker, model, serial number, UEFI or BIOS, **Secure Boot**), the **security
settings** (below) and, once per scan, **Active Directory users** ([USERS.md](USERS.md)).

Nothing is installed, copied or written on a host, and no service is started or changed. Over SMB no command runs on a
Windows host. What runs on a host is fixed, read-only text written into the program; nothing typed into a form becomes
part of a command.

| Where | What | Who |
|---|---|---|
| *Scans → Scans*, *Results*, *Host lists*, *Credentials* | scans (targets, credentials, schedule), their runs and logs, named host lists, credentials (**Test** logs in to one host and shows each step; nothing is kept) | ISSO, ISSM, Administrator |
| *Systems → Hardware*, *Protection*, *Software* | what the hosts said | every role |
| *Administration → Settings → General*, card *Scanning* | SSH banners, network timeout, lockout protection, reset host | Administrator |
| *Administration → Connections → Repositories* | package repositories, *Trusted keys* | Administrator |

## A scan

1. **New scan**: a name; optionally a schedule (daily or weekly).
2. **Targets**: *Assets of this ATO* (each by address, else name), *IP addresses / DNS names* (addresses, names,
   `192.0.2.0/24`, `192.0.2.10-40`), *Host lists*, or *Mixed*. A host file may be a plain list, a CSV with a column
   such as *IP address*, *Host name* or *FQDN*, or an Ansible inventory (INI or YAML). At most **4,096 hosts**.
3. **Credentials**: tick stored ones, or make one in place.
4. **Save and launch**, or *Save*.

*Advanced*: network timeout, SSH port, what to read, Store apps, per-user installs, how Windows hosts are read, a
domain controller, hosts to exclude.

**How a host is told apart, before any login.** The SSH port and 445 are tried. An SSH server that is Windows' own
(`OpenSSH_for_Windows`), or SMB without a Linux SSH server, makes a Windows host; another SSH server a Linux host. **No
login is sent** to an SSH server that is a device's own (Cisco, Juniper, Fortinet, NetApp…), to a host whose port 902
greets as VMware's (ESXi), to a name containing `esx`, `vcenter` or `vcsa`, or, in a scan of *Assets of this ATO*, to
an asset on file as a network device or appliance: a refused login there would count against the credential. The
credentials for that kind of host are then tried, the one the host accepted last time first.

A host that answers on neither port is asked (seven other common ports, and a ping where the container may send one)
whether anything is there, and ends as *there, not readable* (with what to open) or *no answer*. A named host whose
address on file is silent is read where DNS points now. A proxy that answers ports 80 and 443 for every address is
detected, and those ports are then ignored.

## What is read, and how

### Windows over SMB (the registry)

SMB 2 (SMB 3 only for a host that refuses 2) on TCP 445, an **NTLMv2** login (the password itself is never sent),
then the **Remote Registry** service through the `winreg` pipe, every key opened `KEY_READ`. Requests are signed, not
encrypted (a host that insists on SMB encryption cannot be read). FIPS mode switches MD4 and MD5 off in the system's
crypto library, so the SMB code carries its own copies, used only for the NTLMv2 response.

Read: the BIOS key (maker, model, BIOS), `ComputerName`, `SecureBoot\State`, `PEFirmwareType` (legacy BIOS shows
Secure Boot as *not possible*), `mssmbios\Data` (serial number, hardware ID), the `Uninstall` keys of the machine and
of each user's hive and, with the security settings, the keys behind the table below, the profile list, the last
logon and the Group Policy state.

The host must allow TCP 445 from the RMF Ready server; the **Remote Registry** service (Windows Server starts it on
demand; Windows 10 and 11 have it disabled until a policy enables it; RMF Ready never starts it); an account in its
**Administrators** group (a local account other than the built-in Administrator only with
`LocalAccountTokenFilterPolicy`); and NTLM (a refusal because NTLM is off is not counted).

### Windows over its own SSH server (PowerShell)

Where a Windows host runs the OpenSSH Server, one login and one fixed PowerShell 5.1 script on its input
(`powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -`) read it. The scan's *Windows hosts
are read* option: *SMB, and SSH only where SMB cannot read the host* (default: 445 silent, or the registry shut),
*SSH wherever the host offers it*, or *SMB only*. A password one way refused is not sent the other way.

It also reads BitLocker per volume (`Get-BitLockerVolume`) and its policy, the TPM, `Confirm-SecureBootUEFI`, serial
number, adapters, disks, Defender, `w32tm /query /status`, firewall profiles, hot fixes, local Administrators and
`Get-LocalUser`, listening ports (`Get-NetTCPConnection`, `Get-NetUDPEndpoint`), and whether the WSUS it is pointed at
answers (a TCP connection and one HEAD of `/selfupdate/wuident.cab`). BitLocker, the TPM and Secure Boot are told
only to an administrator.

### Linux over SSH

The container's OpenSSH client: no agent or X11 forwarding, `StrictHostKeyChecking=accept-new` (or `yes`), one
password prompt per login, the password given through ssh's ask-pass hook from that process's environment (never on a
command line or in a file). A private key may be used instead. One line is handed to the host's `sh`:

| As | Read |
|---|---|
| the scan's account | `/sys/class/dmi/id/*`, `/etc/os-release`, the Secure Boot EFI variable, `ip -o addr / link / route`, `/etc/resolv.conf`, `/proc/meminfo`, `/proc/cpuinfo`; `rpm -qa --qf …` or `dpkg-query -W`; with the security settings: `lsblk -P`, `timedatectl`, time server configuration, `chronyc -n tracking`, SELinux and FIPS state, `systemctl is-active / is-enabled` of named services, TPM and firmware-attribute files, rsyslog targets, Splunk forwarder `inputs.conf` / `outputs.conf`, agent folders, `ss -tuln` (or `netstat`), `/etc/passwd`, `/etc/group`, `lastlog`, `last -F -w`, `rhsm.conf`, `/etc/yum.repos.d`, one `curl` GET of each enabled repository's `repomd.xml` (at most 20, 8 seconds, output discarded), the package history database opened read-only by the host's own Python, the container engines and the names the account may list ([CONTAINERS.md](CONTAINERS.md)) |
| root | GRUB password lines (only a count leaves the host), `dmidecode -t 24`, serial number and UUID, `auditctl -s`, the count of `auditctl -l` rules, audisp plug-ins, `cmdagent -i`, `mfetpcli --version`, `dmsetup table --target crypt` (no key is printed), `/etc/crypttab`, `ss -tulpn`, `/etc/shadow` (only E / L / P and its dates; the hash never leaves the host), sudoers, sssd access settings, RHEL 7's yum history, root's container names and each person's rootless list (read as that person) |

No `yum`, `dnf`, `needs-restarting` or `subscription-manager` command is run (they write as they read).

**How root is reached** (the credential's *Run as root with*): **sudo** (default: `sudo -n true` first; where sudo
wants a password it is given once on the script's input, on a terminal where the host requires one), **sudo su -**,
**su -** (root's password, on a terminal), **su to another account, then sudo**, or **None** (those answers say *needs
root*). A refused sudo or su password counts as a failed login on the host: it is not sent there again until the
credential changes, and after as many refusals in one scan as lockout protection allows, no further host is sent it.
The result says, per host, how root was reached.

### Security settings

On by default (*Read security settings*). *Systems → Protection* shows a tile per answer, a table with *Failing* and
*Not read* filters, and a CSV; a machine's page gives each answer with why and the control it supports. Each answer is
*as it should be*, *not*, *worth a look*, *could not be read* (and why) or *does not apply*.

| Answer (control) | Linux | Windows |
|---|---|---|
| Disk encryption (SC-28) | every mounted volume but `/boot` and EFI on LUKS | BitLocker on the system drive; over SSH every volume |
| BIOS/UEFI password (AC-3, CM-6) | firmware attributes, else `dmidecode` | the firmware tables |
| GRUB password (AC-3) | as root | does not apply |
| Antivirus signatures (SI-3) | Trellix ENS, ClamAV | Trellix, else Defender |
| ePO agent (SI-3, CM-8) | agent folder, service, `cmdagent -i` | registry key, service |
| Time (AU-8) | `timedatectl`, servers, chrony | `W32Time` settings |
| Log forwarding (AU-6, AU-12) | Splunk forwarder inputs; rsyslog | Splunk forwarder; Event Forwarding |
| Firewall (SC-7) | firewalld, nftables or ufw | the three profiles |
| Last update, Reboot needed (SI-2) | newest transaction; a kernel, glibc, systemd… installed after boot | newest update (over SSH); pending-restart keys |
| Update source (SI-2, CM-11) | registration, repositories, reachable | WSUS address; reachable (over SSH) |

Also shown: TPM, SELinux, FIPS mode, auditd. Signatures older than **30 days** are out of date. A firmware password
is asked of workstations only (a virtual machine or a server reads *Not applicable*). Where the program's host
firewall is Trellix's, the firewall answer comes from ePO ([EPO.md](EPO.md)); *Logs in Splunk* comes from Splunk
([MONITORING.md](MONITORING.md)). None of this changes the score.

The same reading gives the listening ports ([PORTS.md](PORTS.md)), the hosts' accounts ([USERS.md](USERS.md)),
container names ([CONTAINERS.md](CONTAINERS.md)), the newest 15 package transactions, and where each host takes its
updates from ([NEW-SYSTEMS.md](NEW-SYSTEMS.md)).

## Credentials and lockout protection

A scan never uses a person's own login. A credential is what it is for (*Windows*, *Linux*, or both), a user name, a
password, and for Linux how it reaches root; *More options* holds a Windows domain and an SSH private key file (a path
the containers can read, such as a file under `/import`). Credentials serve every program's scans.

* A password is typed once and never shown again. It is **sealed with the installation's key** (`RMF_SECRETS_KEY` in
  `.env`): AES-256-CBC by the system's `openssl` under a per-value key, with an HMAC-SHA-256 checked before
  decryption. The database alone gives no password away; the database and `.env` together do, so keep them apart.
* Saving, testing, deleting and re-enabling a credential is audited (who, user name, way to root, whether a password
  changed; never the password).
* Use an account with no more rights than reading needs.

**Lockout protection** (on by default): one login is in flight at a time, with one password per login. A credential
refused **2 times in a row** (settable, 1–50) without any host having accepted it is *stopped* until its password is
entered again (or *Use again* is pressed). Once a host has accepted it in the scan, later refusals stop nothing. A host
that says the account is locked, disabled or expired stops it at once. A refusal that is not about the password is not
counted; anything unclear is. Switched off, every host is tried with every credential.

**Reset host** (off by default): a host sure to accept your credentials. Each scan logs in there first with each
credential; if it refuses, the credential is used nowhere else.

**SSH banners and host keys** (on by default): a consent banner never holds up a login, and a new host's key is
trusted on first contact and kept (`collect/known_hosts` in the data volume). Switched off, only hosts whose key is
already kept are logged in to. A host whose key has **changed** is never logged in to; its result offers *Trust new
key*.

**Network timeout**: 10 seconds by default (3–300); a scan may set its own.

## Scans started from other pages

Each opens the new-scan form filled in; nothing is saved until it is saved or launched.

* *Systems → Health*: the whole program, a subnet (its systems, or every address up to 1,024), or the systems ticked
  ([VALIDATION.md](VALIDATION.md)). A validator launches these from that page directly.
* *New systems → Certifications → a certification → Scan*: its systems.
* *Systems → Compare → Scan these*: machines on the team's list that no scan has seen.
* *Users → Scan AD users*: Active Directory only ([USERS.md](USERS.md)).

## Results and schedules

*Launch* runs in the background; *Stop* ends after the current host. One scan runs at a time. Each host ends as
*scanned*, *partly scanned*, *login refused*, *no answer*, *there, not readable*, *not logged in to*, *no credential*
or *skipped* (its credential was stopped), with the reason, how it was read and the credential accepted. Everything
read of a host is on one page (its name on the result or under *Systems → Hardware*), with every scan that
reached it.

A scheduled scan runs **daily or weekly**. The worker container looks every 15 minutes for one that is due and starts
it (one at a time). The first run is one period after the schedule is set (saving never logs in), and every run puts
the next a full period later. A run missed while the worker was stopped is made once when it is back; a scan that
fails waits for its next period.

## Where the packages came from

An RPM database does not record where a package came from. RMF Ready tells whether your repositories offer that very
build, and if not, what it is signed with. Add repositories under *Administration → Connections → Repositories*:

* an address (the folder holding `repodata/`), read directly, never through a proxy. To check its certificate, put
  the issuing authority's PEM in the `certs/` folder beside `docker-compose.yml` and name it as
  `/etc/rmfready/ca/<file>` (left empty, the public authorities the image carries are used). A server that wants a client certificate
  (Foreman, Satellite) takes a registered host's `/etc/pki/entitlement/*.pem`, put there too; `deploy.sh` copies
  only the certificates out of that folder into the Active Directory CA bundle, never a key;
* a folder or file under **`/import`** (the read-only `import/` folder): a copy with its `repodata`, a `primary.xml`,
  or a plain list of package file names.

Only the package lists are read, checked against the repository's checksums, and kept in the data volume. A scan
reads again any list older than a day; *Sync* (ISSO and above) reads now. Results are under *Systems → Software
→ Package sources*:

| Result | Meaning |
|---|---|
| In the repositories | same name, version, release, architecture and build time as a package offered |
| Likely from outside | same version, another build; or offered by none and unsigned, or signed with a key on no repository package |
| To review | offered by none, but signed with a trusted key (a dropped version, install media) |

A key is trusted when it is on packages that matched, or an administrator lists it under *Trusted keys*. Nothing is
judged until a repository has been read, and an operating system of which under half matched is flagged as missing its
repositories. An identical package copied in by hand cannot be told apart. Windows software has no repository to check
against.

## When something does not work

| The result says | Look at |
|---|---|
| *Nothing answers at this address* | host off, everything dropped, or its address changed: the result says where network evidence saw it since; or run a discovery (*Network → Device files*) |
| *The host is there … but it answers on neither SSH nor SMB* | Windows: File and Printer Sharing (SMB-In) and Remote Registry, or the OpenSSH Server; Linux: `sshd` |
| *Not logged in to* | a network device, ESXi host or filer, by design: import its own output (*Network → Device files*) |
| *the Remote Registry service is not running on this host* | set it to start automatically or on demand (Group Policy) |
| *The login was refused* (Windows) | the password; Administrators membership; `LocalAccountTokenFilterPolicy` for a local account |
| *The login was accepted, but PowerShell did not answer* | the OpenSSH `DefaultShell` on the host does not find `powershell` |
| *The host did not answer within N seconds* | raise the network timeout |
| *The host ended the connection before the login* | the SSH server is penalising recent failed logins: wait a minute |
| *The host's SSH key has changed* | a rebuilt host: *Trust new key*. Otherwise it is not the host you think |
| *The login was refused* (Linux) after the host *accepted this credential* before | the account is locked there (`faillock --user NAME --reset`) or its password changed there |
| a credential is *Stopped* | enter its password again (*Scans → Credentials*) and *Test* it on one host |
| a repository: HTTP 401 or 403 | it needs the client certificate and key |
| a repository: *the server's certificate is not trusted* | name its authority on the repository, as above (a TLS-inspecting network presents its own authority) |
| *only N% of its packages matched* | that operating system's repositories are missing |
