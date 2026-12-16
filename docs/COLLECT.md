# Scanning the hosts

RMF Ready can ask the hosts of an ATO themselves what they are and what is installed on them, and
hold what they answer against the repositories they should have installed it from. It works the
way a credentialed scan in Tenable.sc does: a **scan** has targets and credentials, is launched or
scheduled, and leaves a result.

* **Installed software**: every package of a Linux host (RPM or dpkg), every program of a Windows
  host (and, if wanted, its Store apps and what was installed for one user only). It becomes the
  ATO's *Software baseline*, with what changed on each host since the scan before.
* **Hardware and firmware**: maker, model and name of the machine, its BIOS, whether it starts by
  UEFI, and **whether Secure Boot is on**. Shown under *Hardware*, with a CSV.
* **Where the packages came from**: each RPM is held against your repositories (Foreman or
  Satellite content, a mirror, a folder of packages): is it the very build a repository offers,
  and if not, what is it signed with?

Nothing is installed on a host, no command runs on a Windows host, and nothing is written to any
host.

Scanning is under *ISSO → Scans* (an entry of its own in the left menu since 5.7; a page of
*Evidence* before); what a scan needs and every ATO shares is under *Administration*:

| Where | What |
|---|---|
| *ISSO → Scans → Scans* | the scans of the ATO: targets, credentials, schedule, last run; **New scan**, **Launch** |
| *ISSO → Scans → Results* | every run of every scan; a result lists each host, how it was read, with which credential, and the log |
| *ISSO → Scans → Host lists* | lists of hosts kept under a name, typed in or loaded from a host or inventory file |
| *ISSO → Scans → Credentials* | what scans log in with, and how each runs as root on a Linux host; **Test** logs in to one host and shows every step (under *Administration → Connections* before 5.7) |
| *New System Certification → a deployment → Scan these systems* | a new scan with the deployment's systems as its targets ("Scanning the systems of a deployment", below) |
| *ISSO → Systems → System health → Scan …* | a new scan filled in with what that button scans ("Scanning from System health", below) |
| *Administration → Connections → Package repositories* | the repositories, and the signing keys to trust |
| *ISSO → Systems → Inventory → Software*, then *Package sources* | the packages that are not a repository's own |
| *ISSO → Systems → Inventory → Hardware*, *Security settings*, *Software* | what the hosts said, per ATO |
| *Administration → Settings → General → Scanning* | how every scan behaves: SSH banners, the network timeout, lockout protection, the reset host |
| *ISSM / SCA → All programs → Evidence age* | hardware known, Secure Boot, software to look at, for every ATO |

## A scan in four steps

1. **New scan**: give it a name.
2. **Targets**: choose the target type.

   | Target type | The scan goes to |
   |---|---|
   | Assets of this ATO | every asset on file for the ATO (what its checklists, scans and earlier scans name), by address, else by name |
   | IP addresses / DNS names | what is typed: addresses, names, subnets (`10.1.2.0/24`), ranges (`10.1.2.10-40`) |
   | Host lists | the host lists that are ticked, and a host file added right there |
   | Mixed | all three together, each host once |

3. **Credentials**: tick the credentials the scan logs in with, or make one in place (*New
   credential*: Windows, Linux or both; a user name; a password; how it runs as root on Linux, sudo
   unless you choose otherwise). It is kept under *Scans → Credentials* for other scans, which
   **Manage credentials** beside the list opens.
4. **Save and launch** (or *Save*, and *Launch* from the list; or a schedule: daily or weekly).

Under *Advanced*: the network timeout of this scan, the SSH port, what to read (software, hardware,
Store apps, software installed for one user), and what to exclude.

**Nobody says whether a host is Linux or Windows, or SSH or SMB.** That is worked out during the
scan, for each host, from what answers on it (below), and the credentials for that kind of host are
then tried: the one the host accepted last time first, then the others, until one is accepted.

### Host files

A host list can be typed, or loaded from a file (*Host lists → New host list*, or *Add a host file*
in a scan). What the file is is told from the file:

| File | What is read |
|---|---|
| a plain list (`.txt`) | one host per line, or separated by commas; a `#` starts a note; a line that is not hosts is left out |
| a CSV | the column headed *IP address*, *Address*, *Host name*, *FQDN*, *DNS name*, *Name*, …: a row's address where it gives one, else its name |
| an Ansible inventory, INI | the hosts under each `[group]` (their `ansible_host` where given, runs such as `web[01:12]` written out); `[group:vars]` and `[group:children]` list no hosts |
| an Ansible inventory, YAML | the keys under every `hosts:`, or their `ansible_host` |

## What is read, and how

Windows hosts are read over SMB unless the scan says otherwise (*SMB, and SSH only where SMB cannot read the host*, the
default; *SSH wherever the host offers it*; *SMB only*). (5.7) Every scan also reads Active Directory once, as its own
account, from a domain controller of the domain its Windows hosts are in, unless *Read Active Directory users* is
unticked in its Advanced settings: [USERS.md](USERS.md).

### Windows: over SMB, from the registry

As a credentialed ACAS scan does it: a login over SMB 2 or 3 (TCP 445) with NTLMv2, then the
Remote Registry service through the `winreg` pipe, every key opened read-only.

| What Get-ComputerInfo calls it | Where it is read |
|---|---|
| `CsManufacturer` | `HKLM\HARDWARE\DESCRIPTION\System\BIOS` → `SystemManufacturer` |
| `CsModel` | the same key → `SystemProductName` |
| `CsName` | `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName` → `ComputerName` |
| Secure Boot (`Confirm-SecureBootUEFI`) | `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State` → `UEFISecureBootEnabled` (1: on, 0: off) |
| started by UEFI or a legacy BIOS | `HKLM\SYSTEM\CurrentControlSet\Control` → `PEFirmwareType` (1: BIOS, 2: UEFI) |
| BIOS vendor, version, date | the BIOS key → `BIOSVendor`, `BIOSVersion`, `BIOSReleaseDate` |
| installed software | the `Uninstall` keys of the machine (64 and 32 bit) and of each user's hive, as the tool reads them |

A machine started by a legacy BIOS cannot have Secure Boot: it is shown as *not possible*, which
is not the same as *off*. The serial number is not in the registry (Windows gives it out through
WMI only), so it is not read.

What the host has to allow:

* TCP 445 from the computer RMF Ready runs on.
* The **Remote Registry** service reachable. On Windows Server it starts on demand: Windows
  starts it when its pipe is opened (a few seconds are waited for it) and stops it again when
  idle. On Windows 10 and 11 it is *disabled* until a policy enables it. **RMF Ready does not
  start, enable or change any service**: a host where it is not running is reported as not
  collected, with that reason. If your ACAS policy starts the service only for the length of a
  scan, set it by Group Policy to start automatically or on demand for these hosts.
* The account must be an **administrator on the host**: a domain account in its Administrators
  group, as for a credentialed scan. A *local* account does not work unless it is the built-in
  Administrator: Windows gives other local accounts no administrator rights over the network
  (UAC), unless `LocalAccountTokenFilterPolicy` is set, exactly as for ACAS.
* NTLM must not be switched off for the host. Where it is, the login is refused with a reason that
  is not about the password, and is not counted against the account.

### Windows: over its own SSH server, with PowerShell (4.2)

Windows carries an **OpenSSH Server** (an optional feature; a Windows 11 or Server host may well run it). Where a
Windows host offers it, a scan can read the host over it: one login with the scan's Windows credential, and one
PowerShell script handed over on its input (it reads and changes nothing, the
same script on every host, no word of it from a form). It is used

* **where SMB cannot read the host** (the scan's *Advanced → Windows hosts are read*: *Where SMB cannot read the
  host*, the default): port 445 does not answer, or SMB let the account in and the registry stayed shut, which is how
  Windows 10 and 11 are installed (Remote Registry disabled, and a local administrator filtered over the network);
* **wherever the host offers it**, when the scan says so: it tells more;
* **never**, when the scan says so: Windows hosts are then read over SMB only.

A password one way refused is not sent the other way. What PowerShell tells that the registry does not:

| | |
|---|---|
| **BitLocker, volume by volume** | `Get-BitLockerVolume`: every fixed volume with its state (fully encrypted, encrypting, suspended), the method (XTS-AES 256…), and how it is unlocked (the TPM, a PIN, a recovery password, a start-up key). A data volume in the clear is not passed over because the system drive is encrypted; a volume whose protection is suspended is not called encrypted. The BitLocker policy (`HKLM\SOFTWARE\Policies\Microsoft\FVE`) says whether recovery keys go to the directory |
| **The TPM** | present, ready, owned, its maker and version, its specification |
| **Secure Boot** | `Confirm-SecureBootUEFI`, the firmware's own answer |
| **The machine** | serial number, asset tag, chassis, processor, memory, when Windows was installed and last started, whether it is joined to a domain |
| **Its adapters** | every adapter that is up: its addresses with their prefixes, gateway, DNS servers, MAC address, whether DHCP gave the address and which server. The picture of the enclave takes the machine's subnet, gateway and MAC address from here |
| **Its disks and volumes** | model, serial number, bus and size of each disk; size and free space of each volume |
| **Microsoft Defender** | real-time protection, tamper protection, engine and signature versions, when the signatures were last updated |
| **Time** | `w32tm /query /status`: whether the clock is in step now, and with what |
| **The firewall, hot fixes, administrators** | the three profiles; how many updates and the newest; who is in the local Administrators group |

BitLocker, the TPM and Secure Boot are told only to an **administrator**: with another account the rest is read,
and the reading says once what it was not told. The account is named as Windows' SSH server takes it
(`DOMAIN\user`, or `user@domain`).

### Linux: over SSH

With the `ssh` program of the computer (on Windows: the optional feature *OpenSSH Client*). One
line is handed to the host's `sh`; it reads, and changes nothing:

| What | Where it is read |
|---|---|
| maker, model, version, serial, chassis, BIOS | `/sys/class/dmi/id/` (`sys_vendor`, `product_name`, …) |
| name | `/proc/sys/kernel/hostname` |
| UEFI or BIOS | whether `/sys/firmware/efi` exists |
| Secure Boot | the EFI variable `SecureBoot-8be4df61-…` (its fifth byte: 1 on, 0 off) |
| operating system | `/etc/os-release` |
| installed packages | `rpm -qa` with the tool's own query (name, version, vendor, install and build time, build host, signing key), or `dpkg-query -W` |
| the signing keys the host trusts | its `gpg-pubkey` entries (they are not listed as software) |

The account needs no `sudo`: any account that may log in reads all of this. (The serial number is
readable by root only on most systems; it is then left empty.)

**SSH banners and host keys** (*Settings → Scanning → Accept SSH banners and prompts
automatically*, on unless switched off). A consent banner a host shows before the login (the DoD
notice of a STIG-hardened host) never holds up a login: it is what the host says, not a question.
A host that is new is trusted on first contact and its SSH key remembered (`collect/known_hosts`
in the data folder). Switched off, only a host whose key is remembered already is logged in to. A
host whose key has **changed** is not logged in to either way: its result says so and offers
*Trust its new key* (for a host that was rebuilt).

**The network timeout** (*Settings → Scanning*, 10 seconds unless changed; a scan can set its own
under *Advanced*) is how long a host gets to answer a connection: the look at what answers on it,
the SSH connection, the SMB connection. Where SSH is slow to establish, raise it. A host that did
not answer in time says so, with the timeout it was given.

A user name for SSH is letters, digits and `. _ - @ \ $ +`.

A password is handed to `ssh` through its ask-pass hook, never on a command line, and **once per
login**: a server that takes a password in two ways (as a password, and as the answer to a
question) would otherwise be sent a wrong one twice for one attempt, and count two failures. With
a private key, name the key file on the credential (*More options*); the password box then holds
the key's passphrase.

### Security settings: how each machine is protected

With the hardware (a scan's *Advanced → Read security settings*, on unless cleared) a scan reads
what an ISSO asks of every machine. *Systems → Inventory → Security settings* (a tab of its own beside
*Hardware* since 5.7) shows a tile for each answer (on how many machines it is as it should be, of
those it is asked of), a table of the machines with a filter for those where something is not as
it should be or could not be read, and a CSV; a machine's own page shows each in full, with why,
and the control it is evidence for. The table leaves out the antivirus signatures, which stay on a
machine's own page and in the inspection items that ask for them. An answer is *as it should be*,
*not*, *worth a look*, *could not be read* (and why) or *does not apply*.

| Answer | Linux, over SSH | Windows, from the registry |
|---|---|---|
| **Disk encryption** (SC-28) | `lsblk`: every mounted volume but `/boot` and the EFI partition on a LUKS device, walking up through LVM; the LUKS version; as root, the cipher and key size (`dmsetup table`, never the key) and how each is unlocked (`/etc/crypttab`: a passphrase, the TPM, a FIDO2 token, clevis) | `Control\BitLockerStatus` → `BootStatus`: BitLocker on the system drive. Over SSH (above), every volume with its state, method and protectors |
| **BIOS/UEFI password** (AC-3, CM-6) | `/sys/class/firmware-attributes/*/authentication/*/is_enabled` (Dell, Lenovo, HP), else `dmidecode -t 24` as root | the firmware's own tables (`Services\mssmbios\Data`), the same bits Windows shows as `AdminPasswordStatus` |
| **GRUB password** (AC-3) | as root: whether `user.cfg` or `grub.cfg` holds a password hash. Only the count of such lines leaves the host | does not apply |
| **Antivirus signatures** (SI-3) | Trellix Endpoint Security (its own command, as root), ClamAV (the date of its database) | Trellix (`McAfee\AVSolution\DS\DS`), else Microsoft Defender (`Signature Updates`, real-time protection) |
| **ePO agent** (SI-3, CM-8) | `/opt/McAfee/agent`, its service; version and last contact from `cmdagent -i` as root | the agent's key under `Network Associates\ePolicy Orchestrator`, its service |
| **Time (NTP)** (AU-8) | `timedatectl`, the servers of `chrony.conf` / `ntp.conf` / `timesyncd.conf`, `chronyc tracking` | `W32Time\Parameters` (`Type`, `NtpServer`). Whether it is in step at this moment is not in the registry |
| **Log forwarding** (AU-6, AU-12) | a Splunk forwarder and which of `messages`, `secure`, `audit.log` its inputs name; rsyslog targets | a Splunk forwarder's service; a Windows Event Forwarding subscription |
| **Firewall** (SC-7) | `firewalld`, `nftables` or `ufw` running | the three profiles, with policy over local setting |
| | where the program's host firewall is Trellix Endpoint Security Firewall, it is read from ePO instead ([EPO.md](EPO.md), "Where ePO is the host firewall") | the same |
| with each machine | TPM, SELinux, FIPS mode, auditd and its rules, the day a package was last installed | TPM, FIPS mode |

Signatures older than **30 days** are out of date. **A firmware password is asked of
workstations**, and reads *Not applicable* elsewhere: a **virtual machine** has no firmware of its
own (its firmware is the hypervisor's, and VMware reports "enabled" for every machine), and a
**server** is not asked for one. A machine is taken for a server by its chassis (a rack-mount
server, a blade, …, as `dmidecode` or Windows report it), by the system type its inventory record
declares (*Physical server*, *Hypervisor*), or by an operating system that calls itself a server
(Windows Server); a machine of which none of these is known is asked. *Logs in Splunk*, beside
these, is asked of Splunk, not of the host ([MONITORING.md](MONITORING.md)): its column is there
once Splunk is connected.

**What only root can read.** The GRUB password, `dmidecode`, the audit rules, a forwarder's
inputs, Trellix's own commands and a RHEL 7 package history need root. A credential for Linux
hosts says how it gets there, under *Run as root with* (5.7; it was a tick box, *Use sudo*, off
unless ticked):

| Choice | What the scan does |
|---|---|
| **sudo** (the default for a new credential) | runs `sudo -n true` (which asks for nothing and sends nothing) and, where sudo wants no password, reads as root. Where sudo wants one, the credential's password is given to it **once**, on the script's input, never on a command line. A host whose sudo wants a terminal (`requiretty`) is given one at the next scan, and answered there |
| **sudo su -** | the same, with `su - root` run through sudo, for a host whose sudo allows nothing else |
| **su - (root's password)** | `su - root`, which asks for root's password on a terminal: the login is given one (`ssh -tt`), and the question is answered there, once. Root's password is kept encrypted with the credential and never shown again |
| **su to another account, then sudo** | `su <account>`, answered with that account's password, then sudo as that account (answered with the same password, once, if it asks). What root runs is handed to that account in the environment (`su` without `-` keeps it), so that the scan's line carries it once and fits a Windows command line; where su has `--session-command` (util-linux, RHEL 8 and later) it is used in place of `-c`, which would run sudo in a session without the login's terminal to ask on |
| **None** | neither is touched, and those answers say *needs root* |

A question is answered **once**. su or sudo **refusing the password** is a failed login on the host
and counts towards its lockout; when the question is asked again, the scan answers it with the end
of input (Ctrl-D), not with the password a second time. The refusal is remembered for that host,
that credential and that way to root: the next scans do not hand the password there again until
the password, the su password or the way to root is changed on the credential, and after as many
refusals in one scan as *Settings → Scanning* stops a credential at (two unless changed), no
further host of that scan is handed it (sudo still runs there where it asks for nothing; su always
asks, so it is not run). A successful SSH login comes before every sudo or su, which is what resets
a host's count. What root runs is one fixed line of read-only commands, said once in a variable of the line's own shell and handed to `sh`, `su` or `sudo`
from there.

The result of a scan says, under each Linux host, how root was reached and what came of it (*As
root: sudo: read as root*, *As root: su -: password refused (su: Authentication failure)*, *As
root: sudo: not allowed on this host*). **Test** on a credential tries the way to root as well, with
one read-only command line.

**Package history and pending restarts** (5.7). What `yum history` (or `dnf history`) lists and
what `needs-restarting -r` answers are read **without running either**: both write as they read (a
cache, a lock, a log), and a scan writes nothing. The scan reads instead:

* the history database itself, opened read-only by the host's own Python (`python3`, RHEL 8's
  `platform-python` or RHEL 7's `python2`): `/var/lib/dnf/history.sqlite` (dnf 4, RHEL 8 and 9,
  readable by every account), `/usr/lib/sysimage/libdnf5/transaction_history.sqlite` (dnf 5, RHEL
  10) and `/var/lib/yum/history/history-*.sqlite` (yum 3, RHEL 7: root only, read in the turn for
  root). The newest 15 transactions are kept, with who ran them, the command, what changed and the
  result. The reader is handed over compressed, on the command line;
* whether a restart is needed, worked out as `needs-restarting -r` works it out: a package that is
  only in use after a restart (the kernel, glibc, systemd, the firmware, the microcode, OpenSSL,
  GnuTLS, D-Bus, zlib, and what `/etc/dnf/plugins/needs-restarting.d` adds) was installed (`rpm`'s
  INSTALLTIME) after the machine last started (`btime` in `/proc/stat`); the kernel that runs
  against the newest installed is said beside it. Debian and Ubuntu say it themselves
  (`/var/run/reboot-required`);
* on Windows: the keys Windows Update and Component Based Servicing leave while a restart is pending
  (and the files set to be replaced at the next restart), read with the rest of the registry; the
  updates installed, from `Get-HotFix`, where the host is read over SSH with PowerShell.

*Systems → Inventory → Security settings* has two more columns, **Last update** (the newest
transaction, or the newest installed update on Windows) and **Reboot needed**; a machine's page has
its **Package history** (Windows: *Updates installed*). Neither is part of the score.

Nothing is run on a Windows host and nothing is written to any host. What could not be checked
here: a host with a Trellix agent or a Splunk forwarder, and a physical machine's
firmware password.

### Where a host takes its updates from (5.7)

A scan that reads the security settings also reads where the host takes its updates from, and whether it reaches
them from itself: on Linux the subscription-manager registration, the enabled repositories and one time-limited GET
of each repository's `repodata/repomd.xml` (curl, 8 seconds, at most 20 repositories, all at once, nothing written);
on Windows the WSUS address group policy sets and, over SSH with PowerShell, a connection to WSUS and one HEAD of
`/selfupdate/wuident.cab`. No yum, dnf or subscription-manager action is run. The answer is *Update source* (SI-2,
CM-11); the machine's page shows each repository. New System Certification asks it ([DEPLOYMENT.md](DEPLOYMENT.md),
"Updates: Foreman, repositories, WSUS").

## Credentials, and not locking them out

A scan never uses a person's own login. A **credential** is three things: what it is for
(*Windows*, *Linux*, or *Windows and Linux*), a user name, and a password; for Linux, also how it
runs as root (above). Left unnamed, it is named after its user name. *More options* holds the two
things few need: a Windows domain for a domain account given without one, and an SSH private key
file.

**Who keeps them** (5.7): the credentials are a page of *Scans*, kept by whoever runs the scans:
the ISSO (analyst) and above add, change, test and delete them. A credential serves the scans of
every program. No password is ever shown back, every change is in the audit log (who, the user
name, the way to root, whether a password was changed; never the password), and no settings
password stands in front of the page, as it did when it was under *Administration*.

The password is typed once and never shown again. It is stored sealed with the installation's own key
(`RMF_SECRETS_KEY` in `.env`: AES-256 with an HMAC-SHA-256 seal), so that a copy of the database alone gives it to
nobody; whoever holds both the database and `.env` can read it. Use an account with no more rights than reading needs.

Every scan is logins, and failed logins are what lock an account out: on the directory, and on
each Linux host that counts them itself (`pam_faillock`: three failures lock the account on that
host, for ten minutes or until an administrator resets it). So, with **lockout protection** on
(*Settings → Scanning*; on unless switched off):

* One login is in flight at a time, whichever credential it is made with, and one password is sent
  per login.
* A credential that is refused **two times in a row** (the number is yours to set) without any
  host having accepted it is *stopped*: it is used nowhere else, in this scan or the next, until
  its password is entered again (or *Use again* is pressed, which sends the same password again
  and is rarely what is wanted).
* A credential a host **has accepted** in the scan is proven: a refusal elsewhere then says that
  host does not know the account, not that the password is wrong, and stops nothing.
* A host that says the account is locked out, disabled or expired stops it at once.
* A refusal that is not about the password (the account may not log in to that host; NTLM is off
  there) is not counted, and the next credential is tried. Anything unclear is counted.
* A host that refuses a credential **it accepted before, with the password it still has**, says
  so: the account is then probably locked on that host, or its password was changed there, and
  entering the password again will not help.

The **reset host** (*Settings → Scanning*; off unless switched on) is a host that is sure to
accept your credentials. Switched on, every scan logs in there first with each credential, which
proves the stored password before it goes to the other hosts: if the reset host refuses it, it is
used nowhere else. A reset host that could not be reached is asked again when a credential reaches
the limit. Give one Linux and one Windows host where you scan both: a credential is proven on the
one of its kind. (In 3.0 this was the *known-good host* of each account.)

With lockout protection off nothing stops a credential: every host is tried with it, as a
Tenable scan does.

*Test* (on a credential) logs in to one host and shows every step: what answers, whether the host
is read as Linux or Windows, the login, the machine, the first of its software. Nothing is kept.

## Scanning from System health

*Systems → System health* has **Scan <program>**, **Scan this subnet**, **Scan all addresses** and,
under the table, **Scan selected**. Since 5.7 each opens the new-scan form filled in, for whoever may
keep scans (the ISSO and above): the name (*Health: <program>*, *Health: <subnet>*, *Health:
chosen systems*), the computers it logs in to as *IP addresses / DNS names* (a network device, a
hypervisor or a filer is left out, as before; *Scan all addresses* puts the subnet itself), the
credentials of the program's last scan that logged in to something (else those its scans use),
and software, hardware and security settings all on. **Nothing is saved until you save or
launch.** Launched, it is listed on System health with what it found, as before; aimed again, it is
the same scan, opened with the new targets, not a second one. A validator, who may launch health
scans but not keep scans, still launches them from the page as they are.

## Scans, results and schedules

What kind a host is is told by what answers on it, before any login. SSH is
asked first, and what the SSH server says of itself is read: a host whose SSH server is Windows' own
(`OpenSSH_for_Windows`) is a Windows host, read over SMB where SMB answers and over that SSH server where it does
not (above); a Linux host that also shares files over SMB is still a Linux host. A scan holds at most 4,096 hosts;
a larger network is several scans.

**No password goes to what is not a computer.** A refused login is a failed login, and counts against the
credential, so before one is made:

* a host whose SSH server is **a device's own** (Cisco, Juniper, a filer…) is *not logged in to*;
* a host whose port 902 greets as **VMware's authentication daemon** is an ESXi host. With its SSH server switched
  on it looks like a Linux host, and a login there is only refused: none is made;
* a host whose **name says it is VMware's** (`esx`, `vcenter`, `vcsa` in its name) is not logged in to either. A
  computer that only has such a name is tried when the scan lists it by its address;
* in a scan of *the assets of this ATO*, an asset that is a network device, a hypervisor, a filer or another
  appliance by what is on file of it is not logged in to. What is known of these comes from their own output
  (*Network evidence*), their checklists and their vulnerability scans.

**A host that does not answer** on SSH or SMB is asked whether anything is there at all (a ping where one can be
sent, and nine common ports), and the two cases are told apart, because they call for different things:

* *There, not readable*: it answers a ping or other ports and offers neither SSH nor SMB. The result says what did
  answer and what to open (File and Printer Sharing and Remote Registry, or the OpenSSH Server, on a Windows host;
  `sshd` on a Linux one);
* *No answer*: nothing at that address. The host is off, a firewall drops everything, or **the address is no
  longer its own**: an address handed out by DHCP changes. So a host with a name is asked for by its name, and read
  where the resolver points now (*its address on file, 10.1.20.135, does not answer; the resolver gives
  10.1.20.136, which does. It is read there.*). Where the name does not resolve, the result says where the network
  evidence on file saw the machine since, by its MAC address or name (*It was seen at 10.1.20.136 since (nmap,
  23 Nov 2026)*), and offers a discovery of the subnet. Nothing is asked of another address on a hint.

A network whose proxy answers ports 80 and 443 for every address is noticed, and those ports then say nothing of
whether a host is there.

A machine is kept under the name it gives itself. One that was never named (`localhost`) is kept
under the address it was reached at, so that two of them stay two.

*Launch* works in the background; the page follows it. One scan runs at a time, and the computer
is kept awake while it does. Each host ends as *scanned*, *partly scanned* (it gave the software
but not the hardware, say), *login refused*, *no answer*, *there, not readable*, *not logged in to* (a device,
above), *no credential* (a Windows host in a scan with only Linux credentials) or *skipped* (its credential was
stopped), with the reason, how it was read (SSH, SMB, or Windows over SSH) and the credential it accepted.

**What was read** of a host is one page (*What was read →* on its row of the result, its name under *Hardware*,
*Everything the scan read* on the asset, the *Read* column of System health): the machine (maker, model,
serial number, asset tag, firmware, Secure Boot, processor, memory), its adapters, its disks and every volume with
whether and how it is encrypted, each security setting with why and the checklist items it answers, the software it
lists (with a search and a CSV), every scan that went to it, and the reading itself as it was kept, value by value.

A scan can run **by itself, daily or weekly**, while the program is open (on a server: while it
runs). The first such run is a day (or a week) after the schedule is chosen: saving a form never
logs in to hosts. A run that was missed while the program was closed is made once when it is next
opened. A scan that fails is not tried again until the next day.

## Where the packages came from

An RPM database does not record where a package was installed from. What can be told is whether
your repositories offer that very build, and if not, what the package is signed with.

**Add the repositories** (*Administration → Connections → Package repositories*): what a host's
`.repo` files give as `baseurl`.

* an address: `https://foreman.example.mil/pulp/content/…/os/`, the folder that holds `repodata/`.
  A server that asks for a client certificate (Foreman and Satellite content often does) takes the
  certificate and key a registered host uses (`/etc/pki/entitlement/*.pem`), copied to this
  computer; a server certificate this computer does not trust takes the authority's file;
* a folder on this computer or a share: a copy of the repository with its `repodata`, as carried
  to a network that cannot reach the server;
* a file: a `primary.xml` (compressed or not), or a plain list of package file names, one per
  line (`hammer package list`, `repoquery`, `ls *.rpm`). A plain list has no build times.

Only the package *lists* are read (the repodata), checked against the checksum the repository
states, and kept in the data folder (`collect/repos/`). A repository is read straight from its
server, never through a proxy. *Read again* reads one; a scan reads again any whose list is older
than a day, before it judges.

**How a package is judged**

| Result | Meaning |
|---|---|
| In the repositories | the same name, version, release, architecture **and build time** as a package a repository offers |
| Likely from outside | the same version but another build (rebuilt or altered); or offered by no repository and unsigned, or signed with a key that is on none of the repositories' packages |
| To review | offered by no repository, but signed with a trusted key: often a version the repository has since dropped, or install media |

A key is trusted when it is on packages that did match a repository, or when an administrator
lists it (*Signing keys to trust*, for a vendor's own key or install media).

Nothing is judged until at least one repository has been read: while none could be, the page says
why (a certificate that is not trusted, an address that names no server) and says nothing of any
package. When some were read and others never were, the packages are judged by those that were,
and the page warns that what only the others offer counts as offered by none.

What it cannot show: a package copied in by hand that is identical to one a repository offers is
the same package, and looks the same. An operating system of which less than half matched is most
likely missing its repositories from the list; the page says so, and its answers are not reliable
until they are added. Windows software has no repository and no signing key to hold it against:
this is about the hosts that use RPM.

## On a server

* A folder or file named as a repository is read only from under the folders the server's
  administrator allows importing from (`/import`), as for imports. An address is
  always allowed.
* Scheduled scans are started by the worker, as watched folders are.
* Keep `.env` apart from the database backups: together they give the stored credentials away (see *Credentials*, above).

## When something does not work

| What the page says | What to look at |
|---|---|
| *Nothing answers at this address* | the host is off, a firewall drops everything, or its address changed (DHCP): the result says where it was seen since, where anything on file saw it; else run a discovery of its subnet (*Network evidence*) |
| *The host is there … but it answers on neither SSH nor SMB* | open what the result names: on Windows, File and Printer Sharing (SMB-In) and Remote Registry, or switch on the OpenSSH Server; on Linux, `sshd` |
| *Not logged in to* | a network device, an ESXi host, a filer: by design. Bring in its own output (*Network evidence*) |
| *The login was accepted, but PowerShell did not answer* | the scan runs `powershell` in the shell the host's SSH server starts. Checked with Windows' default (`cmd.exe`); a host whose `DefaultShell` (`HKLM\SOFTWARE\OpenSSH`) is something in which `powershell` is not found answers this |
| *The host did not answer within N seconds* | SSH is slow to establish there: raise the network timeout (*Settings → Scanning*, or the scan's *Advanced*) |
| *The host ended the connection before the login* | an SSH server that has just seen failed logins from this computer turns it away for a short while (OpenSSH's `PerSourcePenalties`): wait a minute and scan again |
| *The login was refused* (Windows) | the password; whether the account is in the host's Administrators group; for a local account, `LocalAccountTokenFilterPolicy` |
| *the Remote Registry service is not running on this host* | it is stopped or disabled there: set it to start automatically or on demand (Group Policy), as for ACAS |
| *The host's SSH key has changed* | the host was rebuilt: *Trust its new key* on its row of the result, then scan again. Or it is not the host you think it is |
| *This host is new and its SSH key is not trusted yet* | *Accept SSH banners and prompts automatically* is switched off (*Settings → Scanning*) |
| *The login was refused* (Linux), and the result adds that *this host accepted this credential* before | the account is locked on that host after failed logins (`faillock --user NAME --reset` there, or wait out its unlock time), or its password was changed on the host |
| *No credential* | the host is of a kind (Windows, Linux) no credential of the scan is for: add one to the scan |
| *the account may not read the RPM database* | rare: the host restricts `/var/lib/rpm`; the hardware is still read |
| a credential is *Stopped* | it was refused as often as lockout protection allows, or a host said it is locked out: enter its password again (*Scans → Credentials*), and *Test* it on one host |
| *As root: su -: password refused* | su did not take the password stored for it on that host: enter it again on the credential (that also lets the next scan try it there) |
| *Reboot needed* says *Not read* | the machine was last read by a scan before 5.7, or with the security settings off: scan it again |
| *Package history* says yum keeps it for root | a RHEL 7 host: say on the credential how it runs as root |
| a repository *could not be read*: HTTP 401 or 403 | it needs the client certificate and key |
| a repository: *the server's certificate is not trusted by this computer* | name the authority that issued it on the repository (*Certificate authority file*, a PEM file), or have it added to the authorities Windows trusts. A network that inspects TLS presents its own authority's certificate for every site |
| *only N% of its packages matched* | the repositories of that operating system are not in the list |

