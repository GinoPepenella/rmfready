"""Reading a Linux host over SSH: one login, which reads the machine's description of itself and lists its packages.

The login is made by the system's own `ssh` (OpenSSH, which Windows 10 and 11 carry too), without a terminal, an agent
or any forwarding. The password is never on a command line or in a file: ssh asks for it through its ask-pass hook, and
the hook's answer comes from the environment of that one ssh process. A host's key is remembered on first contact in a
file of this program's own; a key that has *changed* is refused and reported.

What runs on the host is one line, in `sh`: shell built-ins that read a few files the kernel provides
(/sys/class/dmi/id, /proc, /etc/os-release, the Secure Boot variable), and then one `rpm -qa` (or `dpkg-query`), with
the query the Software Baseline Tool uses. Nothing is written, copied or installed.

Where a scan also reads containers, the line goes on to list the names of the containers on the host
(containers/hostscan.py).
"""
from __future__ import annotations

import itertools
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import smbios
from .swb import swb_rpm

LOGIN_OK = "__SWB_LOGIN_OK__"       # the tool's own marker: the login worked
FACT = "__RMF_HW__"
PACKAGES = "__RMF_PKG__"
SECURITY = "__RMF_SEC__"            # one fact of how the host is protected: "name=value", a name may come more than once
INVENTORY = "__RMF_INV__"           # one fact of what the machine is made of and where it sits: its adapters, routes, memory, processor
ROOT = "__RMF_ROOT__"               # in what root read: the start of one section of it
ASK = "__RMF_ASK__"                 # (5.7) the prompt sudo is told to print where it reads its password from a terminal
SECRET_ENV = "RMFREADY_SSH_SECRET"
ONCE_ENV = "RMFREADY_SSH_ONCE"       # a file the ask-pass helper makes when it has answered: it answers once in a login
SECURE_BOOT_VARIABLE = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
DMI = ("sys_vendor", "product_name", "product_version", "product_serial", "chassis_type", "bios_vendor", "bios_version", "bios_date",
       "board_vendor", "board_name", "product_uuid")
# SMBIOS chassis types, as far as they tell one kind of machine from another.
CHASSIS = {3: "Desktop", 4: "Low-profile desktop", 5: "Pizza box", 6: "Mini tower", 7: "Tower", 8: "Portable", 9: "Laptop", 10: "Notebook",
           11: "Hand-held", 13: "All-in-one", 14: "Sub-notebook", 15: "Space-saving", 16: "Lunch box", 17: "Server chassis", 23: "Rack-mount server",
           25: "Multi-system chassis", 28: "Blade", 29: "Blade enclosure", 30: "Tablet", 31: "Convertible", 32: "Detachable", 35: "Mini PC", 36: "Stick PC"}
# What a virtual machine's firmware says in the place of a maker's own text: not a value worth showing as one.
PLACEHOLDERS = {"", "none", "not specified", "to be filled by o.e.m.", "default string", "system product name", "system manufacturer",
                "system version", "system serial number", "not applicable", "0", "unknown", "o.e.m."}
DPKG_FORMAT = r"\${Package}\t\${Version}\t\${Architecture}\t\${Maintainer}\t\${binary:Summary}\n"


# What only root can read, as one command for `sudo sh -c "..."`: so it holds no quote of either kind and no dollar sign.
# Every line of it reads; none writes. Of a file that holds a secret (the GRUB password's hash) only a count of the
# lines that matter leaves the host.
ROOT_SCRIPT = "; ".join([
    "exec < /dev/null",
    f"echo {ROOT} ok",
    f"echo {ROOT} grub; cat /boot/grub2/user.cfg /boot/efi/EFI/*/user.cfg /boot/grub/user.cfg 2>/dev/null | grep -c ^GRUB2_PASSWORD=grub.pbkdf2",
    f"echo {ROOT} grubcfg; cat /boot/grub2/grub.cfg /boot/efi/EFI/*/grub.cfg /boot/grub/grub.cfg /etc/grub.d/01_users /etc/grub.d/40_custom 2>/dev/null | grep -c -e password_pbkdf2",
    f"echo {ROOT} dmi24; dmidecode -t 24 2>/dev/null",
    # which machine it is: Linux lets only root read a serial number and the UUID of the hardware (collect/smbios.py)
    f"echo {ROOT} machine; grep -s -H . /sys/class/dmi/id/product_serial /sys/class/dmi/id/product_uuid /sys/class/dmi/id/chassis_serial /sys/class/dmi/id/board_serial",
    f"echo {ROOT} chrony; chronyc -n tracking 2>/dev/null",
    f"echo {ROOT} auditctl; auditctl -s 2>/dev/null",
    f"echo {ROOT} auditrules; auditctl -l 2>/dev/null | grep -c -e ^-",
    f"echo {ROOT} audisp; grep -s -e ^active /etc/audit/plugins.d/syslog.conf /etc/audit/plugins.d/au-remote.conf /etc/audisp/plugins.d/syslog.conf /etc/audisp/plugins.d/au-remote.conf",
    f"echo {ROOT} ufinputs; grep -rhsF -e [monitor:// -e [journald:// /opt/splunkforwarder/etc /opt/splunk/etc --include=inputs.conf",
    f"echo {ROOT} ufservers; grep -rhs -e ^server /opt/splunkforwarder/etc /opt/splunk/etc --include=outputs.conf",
    f"echo {ROOT} trellixagent; /opt/McAfee/agent/bin/cmdagent -i 2>/dev/null",
    f"echo {ROOT} trellixtp; /opt/McAfee/ens/tp/bin/mfetpcli --version 2>/dev/null",
    # how the encrypted volumes are encrypted (the cipher; a key is never shown: dmsetup prints zeros or a reference in its place),
    # and how each is unlocked as the machine starts (a passphrase typed in, a key file, the TPM or a server through clevis)
    f"echo {ROOT} dmcrypt; dmsetup table --target crypt 2>/dev/null",
    f"echo {ROOT} crypttab; grep -v -e ^# /etc/crypttab 2>/dev/null",
    f"echo {ROOT} end",
])
assert not set("\"'$`") & set(ROOT_SCRIPT)
# The services whose state says something of how a host is protected (systemd's names).
SERVICES = ("firewalld", "nftables", "ufw", "auditd", "rsyslog", "chronyd", "ntpd", "systemd-timesyncd", "SplunkForwarder", "splunk", "ma", "cma", "mfetpd",
            "mfeespd", "clamav-freshclam", "mdatp", "falcon-sensor", "fapolicyd", "usbguard")
TIME_FILES = ("/etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony.d/*.conf /etc/chrony/conf.d/*.conf /etc/chrony/sources.d/*.sources /etc/ntp.conf "
              "/etc/systemd/timesyncd.conf /etc/systemd/timesyncd.conf.d/*.conf")
AGENT_FOLDERS = "/opt/splunkforwarder /opt/splunk /opt/McAfee/agent /opt/McAfee/ens /opt/microsoft/mdatp /opt/CrowdStrike /var/lib/clamav"


def dq(text: str) -> str:
    """`text` as it has to stand inside a pair of double quotes in `sh` (each pair it goes inside escapes it once more)."""
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")


# (5.7) How a credential reaches root on a Linux host (collect.models.Account.Elevation), and what each says it is
# doing on the line that comes before what root reads. The parse below takes what follows that line, up to what root
# printed, as sudo's or su's own words (a refusal, a lecture, a prompt).
HOW = ("sudo", "sudo_su", "su", "su_sudo")
SAID = ("password", "free", "root", "pty", "su", "su_sudo")
PAGERS = "export PAGER=cat SYSTEMD_PAGER=cat DPKG_PAGER=cat; "     # (with a terminal, some programs would wait in a pager)


def security_part(sudo: str = "", more_root: str = "", how: str = "sudo", su_user: str = "") -> list[str]:
    """How the host is protected, as far as the account can read it: its disks, its clock, its services, the agents on
    it, its package history and whether it needs a restart. `sudo` adds what only root can read, the way `how` says:

        sudo, sudo_su  "free": only where sudo asks the account for no password; "password": sudo may ask for it once
                       (it then comes on the script's input); "pty": sudo asks on a terminal (a host that wants one,
                       requiretty), and is answered there. sudo_su runs `su -` through sudo, for a host whose sudo
                       allows nothing else.
        su             `su -` to root, which asks for root's password on a terminal (answered there, once).
        su_sudo        `su` to the account `su_user`, which asks for that account's password, then sudo as that account.

    `more_root` is more for root to read in that same turn, as it stands inside a pair of double quotes (the containers
    of the host: containers/hostscan.py)."""
    from . import pkghistory

    say = f'echo "{SECURITY} '
    parts = [
        f'if command -v lsblk >/dev/null 2>&1; then lsblk -P -o NAME,KNAME,PKNAME,TYPE,FSTYPE,MOUNTPOINT,SIZE 2>/dev/null | while read -r l; do {say}blk=$l"; done; fi',
        f'if command -v lsblk >/dev/null 2>&1; then lsblk -P -o KNAME,FSVER 2>/dev/null | while read -r l; do {say}blkver=$l"; done; fi',
        f'timedatectl show -p NTP -p NTPSynchronized 2>/dev/null | while read -r l; do {say}time=$l"; done',
        f'timedatectl status 2>/dev/null | while read -r l; do case "$l" in *ynchronized*|*NTP*) {say}time_status=$l";; esac; done',
        f'for f in {TIME_FILES}; do [ -r "$f" ] && while read -r l; do case "$l" in server[[:space:]]*|pool[[:space:]]*|peer[[:space:]]*|NTP=?*|FallbackNTP=?*) '
        f'{say}time_source=$l";; esac; done < "$f"; done',
        f'chronyc -n tracking 2>/dev/null | while read -r l; do case "$l" in Reference*|Stratum*|Leap*) {say}chrony=$l";; esac; done',
        f'v=; {{ read -r v < /sys/fs/selinux/enforce; }} 2>/dev/null; {say}selinux=$v"',
        f'v=; {{ read -r v < /proc/sys/crypto/fips_enabled; }} 2>/dev/null; {say}fips=$v"',
        "for s in " + " ".join(SERVICES) + "; do a=$(systemctl is-active $s 2>/dev/null); e=$(systemctl is-enabled $s 2>/dev/null); "
        + f'[ -n "$e" ] && [ "$e" != not-found ] || [ "$a" = active ] && {say}svc=$s $a $e"; done',
        f'for c in clamscan clamdscan freshclam mdatp auditctl dmidecode; do command -v $c >/dev/null 2>&1 && {say}have=$c"; done',
        f'for d in /sys/class/tpm/tpm*; do [ -d "$d" ] && {{ v=; {{ read -r v < "$d/tpm_version_major"; }} 2>/dev/null; {say}tpm=$v"; }}; done',
        f'for f in /sys/class/firmware-attributes/*/authentication/*/is_enabled; do [ -r "$f" ] && {{ v=; {{ read -r v < "$f"; }} 2>/dev/null; {say}fwauth=$f $v"; }}; done',
        f'for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do [ -r "$f" ] && while read -r l; do case "$l" in [#]*) ;; *@@?*|*[[:space:]]@[0-9A-Za-z]*|*omfwd*|*omrelp*) '
        f'{say}syslog_to=$l";; esac; done < "$f"; done',
        f'for d in {AGENT_FOLDERS}; do [ -d "$d" ] && {say}dir=$d"; done',
        f'for f in /var/lib/clamav/daily.cld /var/lib/clamav/daily.cvd; do [ -e "$f" ] && {say}clamav_db=$(stat -c %Y "$f" 2>/dev/null)"; done',
        f'for d in /opt/splunkforwarder/etc /opt/splunk/etc; do [ -d "$d" ] && {{ grep -rhsF -e "[monitor://" -e "[journald://" "$d" --include=inputs.conf 2>/dev/null | '
        f'while read -r l; do {say}uf_input=$l"; done; grep -rhs -e "^server" "$d" --include=outputs.conf 2>/dev/null | while read -r l; do {say}uf_server=$l"; done; }}; done',
        f'command -v rpm >/dev/null 2>&1 && {say}last_update=$(rpm -qa --qf "%{{INSTALLTIME}}\n" 2>/dev/null | sort -n | tail -1)"',
        # (5.7) the package history (what `yum history` / `dnf history` list) and whether it needs a restart (what
        # `needs-restarting -r` answers), read without running yum, dnf or the plug-in: collect/pkghistory.py
        pkghistory.reader("user"),
        pkghistory.restart_part(),
        f'{say}now=$(date +%s 2>/dev/null)"',
    ]
    if sudo:
        # what root reads: the settings only root may read, the containers, and the package history of a RHEL 7 host (yum keeps it for root)
        parts += root_turn(f'{ROOT_SCRIPT}{more_root}; {dq(pkghistory.reader("root"))}', sudo, how, su_user, say)
    return parts


def root_turn(body: str, sudo: str, how: str = "sudo", su_user: str = "", say: str = "") -> list[str]:
    """(5.7) The parts of a line that run `body` as root, the way `how` and `sudo` say (security_part has what each
    means). `body` is shell text as it stands inside a pair of double quotes. What happens is said on lines of `say`
    (sudo=free, sudo=password, sudo=root...), and what root prints follows. """
    say = say or f'echo "{SECURITY} '
    how = how if how in HOW else "sudo"
    parts = []
    if how in ("su", "su_sudo") or sudo == "pty":
        body = PAGERS + body
    # what root runs is said once, in a variable of the line's own shell, and handed to sh, su or sudo from there
    parts.append(f'RMFB="{body}"')
    as_root = 'sh -c "$RMFB"'
    if how in ("sudo", "sudo_su"):
        run = as_root if how == "sudo" else 'su - root -c "$RMFB"'
        probe = "sudo -n true" if how == "sudo" else "sudo -n su - root -c true"
        if sudo == "password":
            asked = f'else {say}sudo=password"; sudo -S -p "" {run} 2>&1; {say}sudo_end=$?"; '
        elif sudo == "pty":
            asked = f'else {say}sudo=pty"; sudo -p {ASK} {run} 2>&1; {say}sudo_end=$?"; '
        else:
            asked = f'else {say}sudo=needs-password"; '
        parts.append(f'if [ "$(id -u 2>/dev/null)" = 0 ]; then {say}sudo=root"; {as_root} 2>/dev/null; '
                     f'elif ! command -v sudo >/dev/null 2>&1; then {say}sudo=absent"; '
                     f'elif {probe} 2>/dev/null; then {say}sudo=free"; sudo -n {run} 2>/dev/null; '
                     + asked + f'fi; {say}sudo_done=1"')
    else:
        # su reads the password it asks for from the terminal the login was given (_drive answers it there, once)
        if how == "su":
            run = 'su - root -c "$RMFB"'
        else:
            assert re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", su_user or ""), "su_user is a Linux account name"
            # the account su changes to runs sudo with what root runs. What root runs is handed over once, in the
            # environment (su without "-" keeps it), not written into the line a second time: the line stays short
            # enough for a Windows command line (32,767 characters) with every reading on. `su -c` runs its
            # command in a session of its own on util-linux 2.31 and later (RHEL 8 on), where sudo has no terminal
            # to ask on (found on Rocky 10): --session-command keeps the login's terminal; an su without it (shadow's)
            # gets -c. In a subshell from /, so that the other account's shell can stand in the folder it starts in.
            then = dq(f'sudo -p {ASK} sh -c "$RMFB"')
            run = (f'( cd / 2>/dev/null; export RMFB; if su --help 2>&1 | grep -q session-command; then su {su_user} --session-command "{then}"; '
                   f'else su {su_user} -c "{then}"; fi )')
        parts.append(f'if [ "$(id -u 2>/dev/null)" = 0 ]; then {say}sudo=root"; {as_root} 2>/dev/null; '
                     f'elif ! command -v su >/dev/null 2>&1; then {say}sudo=absent"; '
                     f'else {say}sudo={how}"; {run} 2>&1; {say}sudo_end=$?"; fi; {say}sudo_done=1"')
    return parts


def listening_part() -> list[str]:
    """(5.7) The sockets the host listens on, TCP and UDP, as the account may list them (ports/listening.py): every one,
    with the process only where the socket is the account's own. Root lists them again with every process
    (`listening_root_part`), in the turn sudo is asked for anyway."""
    from ports import listening

    return [f'{{ {listening.LIST_COMMAND}; }} | while read -r l; do echo "{SECURITY} listen=$l"; done']


def listening_root_part() -> str:
    """What root lists of the sockets, as it is added to the command sudo runs inside a pair of double quotes."""
    from ports import listening

    return f"; echo {ROOT} listen; {listening.ROOT_COMMAND}"


# (5.7) Where the host takes its packages from, and whether it reaches them: read as the account, with read-only commands.
#
#   upd_rhsm_host=     the server subscription-manager registered it to (/etc/rhsm/rhsm.conf, [server] hostname)
#   upd_rhsm_url=      the content address it was given ([rhsm] baseurl): Foreman/Satellite's, or a capsule's
#   upd_consumer=1     it holds a consumer certificate (/etc/pki/consumer/cert.pem): it is registered
#   upd_pkg=           katello-host-tools, subscription-manager, katello-ca-consumer-<server>: what ties it to Foreman
#   upd_repo=          each enabled repository: id|address|client certificate|its key|CA|sslverify|proxy
#   upd_reach=         id|HTTP status|curl's exit code|1 when the client certificate was used, of one GET of the repository's repodata/repomd.xml, made from the
#                      host itself with the repository's own certificate where the account may read it (a mirror list
#                      is asked for itself); a local folder (file://) is looked at, not fetched. At most 20 repositories,
#                      all at once, eight seconds each. Nothing is written: curl's output goes to /dev/null.
# The statements, each complete on its own (a long one is written over several literals that Python joins): they are
# joined with "; " into one line. None holds a single quote. SAY is the marker of a fact, `echo "__RMF_SEC__ `, and every
# fact closes its own double quote.
UPDATE_SOURCE = [
    r'ba=$(uname -m 2>/dev/null)',
    r'rv=',
    r'for f in /etc/dnf/vars/releasever /etc/yum/vars/releasever; do [ -z "$rv" ] && [ -r "$f" ] && read -r rv < "$f"; done',
    r'[ -n "$rv" ] || rv=$(rpm -q --provides --whatprovides "system-release(releasever)" 2>/dev/null | sed -n "s/^system-release(releasever) = //p" | head -1)',
    r'[ -n "$rv" ] || { while IFS= read -r l; do case "$l" in VERSION_ID=*) rv=$(echo ${l#VERSION_ID=} | tr -d \"); rv=${rv%%.*};; esac; done < /etc/os-release; } 2>/dev/null',
    # the variables a repository's address may hold, as dnf fills them in: $releasever, $basearch, and every file of
    # /etc/dnf/vars (Rocky's $rltype, $contentdir; ${name:+word} as dnf 4.x and 5 read it)
    r'se="-e s/\$releasever/$rv/g -e s/\${releasever}/$rv/g -e s/\$basearch/$ba/g -e s/\${basearch}/$ba/g"',
    r'for f in /etc/dnf/vars/* /etc/yum/vars/*; do [ -f "$f" ] && [ -r "$f" ] || continue; n=${f##*/}; v=; read -r v < "$f"; case "$n$v" in *[!A-Za-z0-9_.-]*) continue;; esac; '
    r'se="$se -e s/\${$n:+\([^}]*\)}/${v:+\1}/g -e s/\${$n:-[^}]*}/$v/g -e s/\${$n}/$v/g -e s/\$$n/$v/g"; done',
    # (a variable no file sets, in the forms that say what it is then: ${name:+word} is nothing, ${name:-word} is the word)
    r'se="$se -e s/\${[A-Za-z0-9_]*:+[^}]*}//g -e s/\${[A-Za-z0-9_]*:-\([^}]*\)}/\1/g"',
    r'p0=',
    r'for f in /etc/dnf/dnf.conf /etc/yum.conf; do [ -r "$f" ] && while IFS= read -r l || [ -n "$l" ]; do l=${l#"${l%%[![:space:]]*}"}; case "$l" in proxy=*|"proxy "*=*) '
    r'w=${l#*=}; p0=${w#"${w%%[![:space:]]*}"};; esac; done < "$f"; done',
    r'if [ -r /etc/rhsm/rhsm.conf ]; then sec=; while IFS= read -r l || [ -n "$l" ]; do l=${l#"${l%%[![:space:]]*}"}; l=${l%"${l##*[![:space:]]}"}; w=${l#*=}; '
    r'w=${w#"${w%%[![:space:]]*}"}; case "$l" in "#"*) ;; "["*) sec=$l;; hostname=*|"hostname "*=*) [ "$sec" = "[server]" ] && SAY upd_rhsm_host=$w";; '
    r'baseurl=*|"baseurl "*=*) [ "$sec" = "[rhsm]" ] && SAY upd_rhsm_url=$w";; esac; done < /etc/rhsm/rhsm.conf; fi',
    r'[ -e /etc/pki/consumer/cert.pem ] && SAY upd_consumer=1"',
    r'command -v rpm >/dev/null 2>&1 && rpm -qa --qf "%{NAME}\n" "katello*" subscription-manager rhc 2>/dev/null | while read -r n; do SAY upd_pkg=$n"; done',
    r'command -v curl >/dev/null 2>&1 || SAY upd_nocurl=1"',
    # each enabled repository: id|address|mirror list|client certificate|its key|CA|sslverify|proxy (a section is said when the next begins, and at the end)
    r'{ for f in /etc/yum.repos.d/*.repo; do [ -r "$f" ] || continue; id=; while IFS= read -r l || [ -n "$l" ]; do l=${l#"${l%%[![:space:]]*}"}; '
    r'l=${l%"${l##*[![:space:]]}"}; case "$l" in "#"*|"") ;; "["*) [ -n "$id" ] && [ "$en" != 0 ] && [ -n "$u$m" ] && echo "$id|$u|$m|$c|$k|$a|$v|$px"; '
    r'id=${l#?}; id=${id%%]*}; en=1; u=; m=; c=; k=; a=; v=1; px=;; *=*) n=${l%%=*}; n=${n%"${n##*[![:space:]]}"}; w=${l#*=}; w=${w#"${w%%[![:space:]]*}"}; '
    r'case "$n" in enabled) en=$w;; baseurl) u=${w%% *}; u=${u%%,*};; mirrorlist|metalink) m=$w;; sslclientcert) c=$w;; sslclientkey) k=$w;; '
    r'sslcacert) a=$w;; sslverify) v=$w;; proxy) px=$w;; esac;; esac; done < "$f"; [ -n "$id" ] && [ "$en" != 0 ] && [ -n "$u$m" ] && echo "$id|$u|$m|$c|$k|$a|$v|$px"; '
    r'done; } 2>/dev/null | head -20 | { while IFS="|" read -r id u m c k a v px; do '
    r'u=$(set -f; echo "$u" | sed $se); m=$(set -f; echo "$m" | sed $se); '
    r'[ -n "$px" ] || px=$p0; if [ -n "$u" ]; then t=${u%/}/repodata/repomd.xml; else t=$m; fi; SAY upd_repo=$id|${u:-$m}|$c|$k|$a|$v|$px"; '
    r'case "$t" in file://*) if [ -r "${t#file://}" ]; then SAY upd_reach=$id|local|0"; else SAY upd_reach=$id|missing|0"; fi;; '
    r'http://*|https://*) if command -v curl >/dev/null 2>&1; then ( o=; cu=0; [ -n "$c" ] && [ -r "$c" ] && o="$o --cert $c" && cu=1; [ -n "$k" ] && [ -r "$k" ] && o="$o --key $k"; '
    r'[ -n "$a" ] && [ -r "$a" ] && o="$o --cacert $a"; case "$v" in 0|False|false|no) o="$o -k";; esac; case "$px" in ""|_none_) ;; *) o="$o -x $px";; esac; '
    r's=$(curl -s -o /dev/null --connect-timeout 5 --max-time 8 -w %{http_code} $o "$t" 2>/dev/null); r=$?; SAY upd_reach=$id|$s|$r|$cu" ) & fi;; esac; done; wait; }',
]



def update_source_part() -> list[str]:
    """(5.7) Where the host takes its updates from and whether it reaches them (see UPDATE_SOURCE): one part of the
    host's one line, as the account. New System Certification asks it of a new system; the machine's page shows it."""
    say = f'echo "{SECURITY} '
    return ["; ".join(UPDATE_SOURCE).replace("SAY ", say)]


def inventory_part() -> list[str]:
    """Where the machine sits on the network and what it is made of, read from what any account may read: its
    adapters with their addresses, its default route, its name servers, its memory and its processor."""
    say = f'echo "{INVENTORY} '
    return [
        f'if command -v ip >/dev/null 2>&1; then ip -o -4 addr show 2>/dev/null | while read -r l; do {say}addr=$l"; done; '
        f'ip -o link show 2>/dev/null | while read -r l; do {say}link=$l"; done; ip -4 route show default 2>/dev/null | while read -r l; do {say}route=$l"; done; fi',
        f'while read -r a b c; do case "$a" in nameserver|search|domain) {say}dns=$a $b $c";; esac; done 2>/dev/null < /etc/resolv.conf',
        f'while read -r a b c; do case "$a" in MemTotal:) {say}mem=$b";; esac; done 2>/dev/null < /proc/meminfo',
        f'n=0; m=; while read -r l; do case "$l" in "model name"*) n=$((n+1)); m=${{l#*: }};; esac; done 2>/dev/null < /proc/cpuinfo; {say}cpu=$n $m"',
        f'{say}kernel=$(uname -r 2>/dev/null)"',
        f'v=; {{ read -r v w < /proc/uptime; }} 2>/dev/null; {say}uptime=$v"',
    ]


def script(software: bool = True, hardware: bool = True, security: bool = False, sudo: str = "", containers: bool = False, how: str = "sudo",
           su_user: str = "") -> str:
    """The one line the host's `sh` runs. It holds no single quote, so that it can be handed over inside a pair of them.
    `sudo`, `how` and `su_user` say whether and how root reads what only root can (security_part)."""
    from containers import hostscan

    as_root = bool(containers and security and sudo)        # root reads the containers in the turn sudo is asked for anyway
    parts = [
        f"echo {LOGIN_OK}",
        # which machine this is, whatever else was asked for: a host is kept under its own name, not under the address it was reached at
        f'v=; {{ read -r v < /proc/sys/kernel/hostname; }} 2>/dev/null; echo "{FACT} hostname=$v"',
        f'v=; {{ read -r v < /etc/machine-id; }} 2>/dev/null; echo "{FACT} machine_id=$v"',
    ]
    if hardware:
        parts += [
            "for f in " + " ".join(DMI) + "; do v=; { read -r v < /sys/class/dmi/id/$f; } 2>/dev/null; "
            + f'[ -n "$v" ] && echo "{FACT} $f=$v"; done',
            f'if [ -d /sys/firmware/efi ]; then echo "{FACT} firmware=uefi"; if [ -r {SECURE_BOOT_VARIABLE} ]; then '
            f'echo "{FACT} secureboot=$(od -An -tu1 -j4 -N1 {SECURE_BOOT_VARIABLE} 2>/dev/null)"; else echo "{FACT} secureboot=unreadable"; fi; '
            f'else echo "{FACT} firmware=bios"; fi',
            f'while read -r line; do case "$line" in PRETTY_NAME=*|NAME=*|VERSION_ID=*) echo "{FACT} os_$line";; esac; done 2>/dev/null < /etc/os-release',
            f'echo "{FACT} arch=$(uname -m 2>/dev/null)"',
        ]
        parts += inventory_part()
    if security:
        from directory import hostscan as accounts      # (5.7) the host's accounts, their last logons and groups (directory/hostscan.py)

        parts += security_part(sudo, listening_root_part() + (hostscan.root_part() if as_root else "") + (accounts.root_part() if sudo else ""), how, su_user)
        parts += listening_part()
        parts += accounts.user_part(with_root=bool(sudo))
        parts += update_source_part()       # (5.7) where it takes its updates from, and whether it reaches them
    if containers:
        parts += hostscan.user_part(with_root=as_root)
    if software:
        parts.append(
            f'if command -v rpm >/dev/null 2>&1; then echo "{PACKAGES} rpm"; LC_ALL=C rpm -qa --qf "{swb_rpm.QUERY_FORMAT}"; '
            f'elif command -v dpkg-query >/dev/null 2>&1; then echo "{PACKAGES} deb"; LC_ALL=C dpkg-query -W -f "{DPKG_FORMAT}"; '
            f'else echo "{PACKAGES} none"; fi')
    line = "; ".join(parts)
    assert "'" not in line
    return line


@dataclass
class Reading:
    """What one login brought back."""

    ok: bool = False                # the login worked
    counted: bool = False           # a failed login that the lockout protection counts
    unreachable: bool = False
    detail: str = ""                # in plain words, when something was not as hoped
    facts: dict = field(default_factory=dict)
    rows: list = field(default_factory=list)        # swb_rpm.Package rows
    package_kind: str = ""          # rpm, deb, none, '' when software was not asked for
    keys: dict = field(default_factory=dict)        # the signing keys the host trusts: short key id -> its owner
    os: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    key_changed: bool = False       # the host's SSH key is not the one remembered for it
    security: dict = field(default_factory=dict)    # how the host is protected, as it was read: {"facts": {name: [values]}, "root": {section: [lines]}, "sudo": ...}
    containers: list = field(default_factory=list)  # the lines it printed of its containers (containers/hostscan.py reads them)
    inventory: dict = field(default_factory=dict)   # its adapters, routes, memory and processor, as printed: {name: [values]}


_turn = itertools.count(1)


_NAME = re.compile(r"^[A-Za-z0-9._@\\$+-]{1,150}$")


def usable_name(username: str) -> bool:
    """Is this a user name ssh can be given? (svc_scan, CORP\\svc_scan, svc_scan@corp.example.mil, machine$)"""
    return bool(_NAME.match(username or "")) and not (username or "").startswith("-")


def ssh_program() -> str | None:
    found = shutil.which("ssh")
    if found:
        return found
    if sys.platform == "win32":
        for root in (os.environ.get("SystemRoot", r"C:\Windows"),):
            candidate = Path(root) / "System32" / "OpenSSH" / "ssh.exe"
            if candidate.is_file():
                return str(candidate)
    return None


def option_path(path) -> str:
    """A path as the value of an ssh option. ssh splits such a value at its spaces (the option takes several files), and
    the data folder of the Windows program is "RMF Ready": so it goes in double quotes, with forward slashes on
    Windows, where ssh would otherwise read a backslash before a quote or a second backslash as an escape."""
    text = str(path)
    if sys.platform == "win32":
        text = text.replace("\\", "/")
    return '"' + text.replace('"', "") + '"'


def askpass(folder: Path) -> Path:
    """The program ssh runs to be told the password: it prints what this process put into that one ssh's environment,
    and nothing else. It holds no secret itself.

    It answers once in a login. A server that takes passwords in two ways (as a password, and as an answer to a
    question it asks) has ssh ask a second time when the first answer was refused: answering again would be a second
    failed login for one attempt, and failed logins are what lock an account. The second question gets no answer."""
    folder.mkdir(parents=True, exist_ok=True)
    code = (f"import os,sys;m=os.environ.get('{ONCE_ENV}','');d=bool(m) and os.path.exists(m);d or not m or open(m,'w').close();"
            f"sys.exit(1) if d else sys.stdout.write(os.environ.get('{SECRET_ENV}',''))")
    if sys.platform == "win32":
        path = folder / "askpass.cmd"
        text = f'@"{sys.executable}" -I -c "{code}"\r\n'
    else:
        path = folder / "askpass.sh"
        text = f'#!/bin/sh\nexec "{sys.executable}" -I -c "{code}"\n'
    if not path.is_file() or path.read_text(encoding="utf-8", errors="replace") != text:
        path.write_text(text, encoding="utf-8", newline="")
        if sys.platform != "win32":
            path.chmod(0o700)
    return path


def password_methods() -> str:
    """The ways a password may be given to a host, in the order they are tried.

    `password`: ssh asks its helper with a question it words itself, from the user name and the host's address, both
    of which are only what a name and an address can be. `keyboard-interactive`: the *host* words the question. On
    Windows the helper is a batch file, which the command interpreter reads, and no text a host sends is handed to
    that: a host that is not what it should be could word a question so that part of it is run. So on Windows only the
    first way is used (it is the one nearly every SSH server that takes passwords offers); elsewhere the helper is
    started without an interpreter in between, and both are."""
    return "password" if sys.platform == "win32" else "password,keyboard-interactive"


def forget_host_key(work_dir: Path, address: str, port: int = 22) -> int:
    """Drop what is remembered of a host's SSH key, so that the key it shows next is taken as its key (a host that was
    rebuilt has a new one). Returns how many remembered keys were dropped."""
    known = work_dir / "known_hosts"
    try:
        lines = known.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    names = {address.lower(), f"[{address.lower()}]:{port}"}
    kept = [line for line in lines if not (set(line.split(" ", 1)[0].lower().split(",")) & names)]
    if len(kept) != len(lines):
        known.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    return len(lines) - len(kept)


_NOT_THE_PASSWORD = re.compile(
    r"(?i)(connection timed out|operation timed out|no route to host|connection refused|network is unreachable|could not resolve hostname|"
    r"name or service not known|host key verification failed|remote host identification has changed|no \S+ host key is known|connection reset by peer|"
    r"connection closed by .* port \d+\s*$|kex_exchange_identification|no matching (host key|key exchange|cipher)|bad configuration option)")


# (5.7) A password prompt as su words it, in whatever language: the end of what the host printed is a line that ends
# with a colon and nothing after it ("Password: ", "Passwort:", "Mot de passe :").
PROMPT = re.compile(r"(?:^|\n)[^\n]{0,120}:[ \t]*\Z")
ROOT_REACHED = re.compile(r"__RMF_ROOT__ ok|__RMF_SEC__ sudo_end=")


@dataclass
class Step:
    """One question to answer on the terminal of a login: once `after` has been printed, the first `prompt` after it
    is answered with `answer`, once. A question asked again after the answer is not answered: that is a refusal, and a
    second answer would be a second failed attempt on the host (failed attempts are what lock an account)."""

    after: str
    prompt: re.Pattern
    answer: bytes


# What a host may print in one scan, and what ssh may complain of: a host that sends more is stopped (a hostile one
# could otherwise fill the worker's memory). A scan prints a few megabytes.
MAX_PRINTED = 128 * 1024 * 1024
MAX_COMPLAINT = 1024 * 1024


class TooMuch(Exception):
    """The host printed more than MAX_PRINTED: the scan of it was stopped."""


def _drive(proc, steps: list[Step], timeout: float) -> tuple[int | None, bytes, bytes]:
    """Run ssh to its end, answering each step's question once on the host's terminal: (exit code or None when it did
    not end in time, what it printed, what it complained of). A question asked again after its answer is met with
    the end of input (Ctrl-D), which su and sudo take as "no password": what they started is not run, and the rest
    of the line goes on. The line it printed then carries `sudo_asked_again=1` for collect/security.sudo_state.
    Raises TooMuch, after stopping ssh, when the host printed more than MAX_PRINTED."""
    import threading
    import time

    out, err = bytearray(), bytearray()
    changed = [time.monotonic()]
    overflow = [False]

    def pump(stream, into, limit):
        try:
            while True:
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    return
                if len(into) + len(chunk) > limit:
                    overflow[0] = True
                    return
                into.extend(chunk)
                changed[0] = time.monotonic()
        except (OSError, ValueError):
            return

    readers = [threading.Thread(target=pump, args=(proc.stdout, out, MAX_PRINTED), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, err, MAX_COMPLAINT), daemon=True)]
    for reader in readers:
        reader.start()
    deadline = time.monotonic() + timeout
    index, start, asked_again, answered_at = 0, 0, False, None
    while proc.poll() is None:
        now = time.monotonic()
        if overflow[0]:
            raise TooMuch()
        if now > deadline:
            return None, bytes(out), bytes(err)
        if index >= len(steps) and (answered_at is None or asked_again):
            time.sleep(0.05)                    # no question is left to answer: only the end is waited for
            continue
        text = out.decode("utf-8", "replace")
        quiet = now - changed[0]
        if index < len(steps):
            step = steps[index]
            found = text.find(step.after, start) if step.after else start
            if found >= 0:
                tail = text[found + len(step.after):] if step.after else text[start:]
                if step.prompt.search(tail) and quiet > 0.3:
                    time.sleep(0.3)             # su and sudo switch the terminal's echo off as they print the question
                    try:
                        proc.stdin.write(step.answer + b"\n")
                        proc.stdin.flush()
                    except (OSError, ValueError):
                        pass
                    start, answered_at, index = len(text), len(text), index + 1
                    continue
        if answered_at is not None and not asked_again and quiet > 1.5:
            # a question asked after the last answer, before root printed anything, and left there for a moment: the
            # answer was refused (su words its question again; sudo prints ASK again)
            after = text[answered_at:]
            if not ROOT_REACHED.search(after) and (PROMPT.search(after) or (index >= len(steps) and ASK in after)):
                asked_again = True
                try:
                    proc.stdin.write(b"\x04")
                    proc.stdin.flush()
                except (OSError, ValueError):
                    pass
        time.sleep(0.05)
    for reader in readers:
        reader.join(timeout=10)
    if overflow[0]:
        raise TooMuch()
    printed = bytes(out)
    if asked_again:
        printed += f"\n{SECURITY} sudo_asked_again=1\n".encode()
    return proc.returncode, printed, bytes(err)


def _run_ssh(args: list[str], env: dict, timeout: float, feed: bytes | None = None, steps: list[Step] | None = None) -> tuple[int | None, bytes, bytes]:
    """Run ssh to its end: (its exit code, what it printed, what it complained of). The code is None when it did not
    end in time; it is then stopped together with whatever it started (the helper it asks for the password), since a
    helper that was left would hold ssh's output open and the wait for it would never end."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    # Elsewhere than on Windows ssh gets a session of its own: it then has no terminal to ask on (an ssh older than
    # 8.4 asks its helper only then), and it can be stopped together with what it started.
    own_session = sys.platform != "win32"
    # `feed` is what the host's script reads on its input: the password sudo asks for, when sudo is used with one. It is
    # not on a command line or in a file, there as little as here.
    # `steps` are questions the host asks on the terminal the login is given (su's), each answered once (_drive).
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL if feed is None and not steps else subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, creationflags=flags, start_new_session=own_session)
    try:
        if feed is not None:                    # (a few bytes: the pipe takes them before anything is read)
            proc.stdin.write(feed)
            proc.stdin.close()
        code, stdout, stderr = _drive(proc, steps or [], timeout)
        if code is None:
            raise subprocess.TimeoutExpired(args, timeout)
        if steps:
            try:
                proc.stdin.close()
            except (OSError, ValueError):
                pass
        return code, stdout, stderr
    except (subprocess.TimeoutExpired, TooMuch) as exc:
        if sys.platform == "win32":
            try:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], stdin=subprocess.DEVNULL, capture_output=True, timeout=20, creationflags=flags, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
        else:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass
        proc.kill()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass                        # it is still held by something: not waited for
        if isinstance(exc, TooMuch):
            raise
        return None, b"", b""


def session(address: str, username: str, secret: str, remote: str, *, key_file: str = "", port: int = 22, work_dir: Path, timeout: int = 180,
            connect_timeout: int = 10, accept: bool = True, feed: bytes | None = None, reading=None, steps: list[Step] | None = None):
    """One login over SSH that runs `remote` on the host: (the reading, what the host printed after the login marker
    or None when the login did not get that far, ssh's exit code, what ssh complained of).

    The reading says what happened where the login did not work (unreachable, refused, a changed key). `remote` has to
    print LOGIN_OK first: that line is what tells a login that worked from one that did not. `feed` is what the remote
    command reads on its input. `steps` (5.7): the login is given a terminal on the host, and the questions asked on it
    (su's) are answered as the steps say (_drive). Shared by the Linux reading here and the Windows one over OpenSSH
    (collect/winssh.py)."""
    reading = reading if reading is not None else Reading()
    program = ssh_program()
    if program is None:
        reading.detail = "This computer has no ssh program (Windows: add the optional feature OpenSSH Client)."
        return reading, None, None, ""
    if not usable_name(username):
        # ssh puts the user name into the question it asks its ask-pass helper, which on Windows is a batch file: a name
        # is therefore only what a name can be, and nothing a command line could read as more than a name
        reading.detail = "This user name cannot be used over SSH: letters, digits and . _ - @ \\ $ + only."
        return reading, None, None, ""
    known_hosts = work_dir / "known_hosts"
    args = [program, "-tt" if steps else "-T", "-a", "-x", "-p", str(port), "-l", username,
            "-o", f"StrictHostKeyChecking={'accept-new' if accept else 'yes'}", "-o", f"UserKnownHostsFile={option_path(known_hosts)}",
            "-o", "GlobalKnownHostsFile=" + os.devnull,
            "-o", "NumberOfPasswordPrompts=1", "-o", f"ConnectTimeout={max(1, int(connect_timeout))}", "-o", "ConnectionAttempts=1", "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=4", "-o", "LogLevel=ERROR", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"]
    if key_file:
        args += ["-i", key_file, "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey"]
    else:
        args += ["-o", "PubkeyAuthentication=no", "-o", f"PreferredAuthentications={password_methods()}"]
    args += [address, remote]
    env = dict(os.environ)
    once = work_dir / f"asked-{os.getpid()}-{next(_turn)}"
    try:
        once.unlink()               # (left by a login that was cut off: this login has not been asked anything yet)
    except OSError:
        pass
    env.update({"SSH_ASKPASS": str(askpass(work_dir)), "SSH_ASKPASS_REQUIRE": "force", SECRET_ENV: secret or "", ONCE_ENV: str(once)})
    env.setdefault("DISPLAY", ":0")             # an ssh older than 8.4 asks through the hook only when this is set
    timeout = max(timeout, int(connect_timeout) + 30)
    try:
        code, stdout, stderr = _run_ssh(args, env, timeout, feed, steps) if steps else _run_ssh(args, env, timeout, feed)
    except OSError as exc:
        reading.detail = f"ssh could not be started: {exc}"
        return reading, None, None, ""
    except TooMuch:
        reading.detail = f"The host printed more than {MAX_PRINTED // (1024 * 1024)} MB, far more than a scan prints, so it was stopped and nothing of it was kept."
        return reading, None, None, ""
    finally:
        try:
            once.unlink()
        except OSError:
            pass
    if code is None:
        reading.detail = f"The host did not finish answering within {timeout} seconds."
        reading.counted = not key_file        # it is not known whether the password was taken: counted, to be safe
        return reading, None, None, ""
    out = stdout.decode("utf-8", "replace")
    err = " ".join(stderr.decode("utf-8", "replace").split())[:300]
    if LOGIN_OK not in out:
        if _NOT_THE_PASSWORD.search(err):
            reading.unreachable = bool(re.search(r"(?i)timed out|no route|refused|unreachable|resolve|not known", err))
            if re.search(r"(?i)identification has changed|host key .*(has changed|differs)|offending", err):
                reading.key_changed = True
                reading.detail = "The host's SSH key has changed since it was first seen, so it was not logged in to. If the host was rebuilt, trust its new key and scan again."
            elif re.search(r"(?i)host key verification failed|no .* host key is known", err):
                reading.detail = ("This host is new and its SSH key is not trusted yet. Switch on “Accept SSH banners and prompts automatically” "
                                  "under Settings, Scanning.")
            elif re.search(r"(?i)timed out", err):
                reading.detail = (f"The host did not answer within {int(connect_timeout)} seconds. A host that is slow to answer needs a longer network "
                                  "timeout (the scan's Advanced options, or Settings).")
            elif re.search(r"(?i)connection (reset|closed)|kex_exchange_identification", err):
                reading.detail = (f"The host ended the connection before the login ({err}). An SSH server that has just seen failed logins from this "
                                  "computer turns it away for a short while: wait a minute and scan again.")
            else:
                reading.detail = f"No SSH login was possible: {err or 'the connection ended'}"
            return reading, None, code, err
        offered = re.search(r"(?i)permission denied \(([^)]*)\)", err)
        if not key_file and offered and "password" not in offered.group(1).lower().split(",") and password_methods() == "password":
            # nothing was sent: the host takes a password only as the answer to a question of its own
            reading.detail = ("This host takes a password only as the answer to a question it words itself (keyboard-interactive), which the Windows "
                              "program does not answer. Use an SSH key for it, or have password authentication switched on in its sshd_config.")
            return reading, None, code, err
        if code != 255 and not re.search(r"(?i)permission denied|authentication|too many", err):
            # ssh itself ended well: the login was taken, and what was to run on the host printed nothing that could be read
            reading.ok = True
            return reading, "", code, err
        reading.counted = True
        reading.detail = ("The login was refused" + (" (the key or its passphrase was not accepted)" if key_file else " (the user name or password was not accepted)")
                          + (f": {err}" if err and "permission denied" not in err.lower() else "."))
        return reading, None, code, err
    reading.ok = True
    return reading, out.split(LOGIN_OK, 1)[1], code, err


def answers(sudo: str, how: str, secret: str, su_user: str = "", su_secret: str = "", tty: bool = False):
    """(5.7) How root is asked, and how its questions are answered: (sudo as root_turn takes it, what goes on the
    command's input, the steps a terminal is answered with). `run` has what each way means."""
    how = how if how in HOW else "sudo"
    sudo = sudo if sudo in ("free", "password") else ""
    feed, steps = None, None
    if how in ("su", "su_sudo"):
        if not sudo or not su_secret or (how == "su_sudo" and not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", su_user or "")):
            sudo = ""                   # su has nothing to be answered with: root is not asked
        else:
            sudo = "password"
            steps = [Step(f"{SECURITY} sudo={how}", PROMPT, su_secret.encode("utf-8"))]
            if how == "su_sudo":
                steps.append(Step("", re.compile(re.escape(ASK) + r"\s*\Z"), su_secret.encode("utf-8")))
    else:
        if sudo == "password" and not secret:
            sudo = "free"               # a login by key has no password to give sudo
        if sudo == "password" and tty:
            sudo = "pty"
            steps = [Step(f"{SECURITY} sudo=pty", re.compile(re.escape(ASK) + r"\s*\Z"), secret.encode("utf-8"))]
        elif sudo == "password":
            feed = (secret + "\n").encode("utf-8")
    return sudo, feed, steps


def run(address: str, username: str, secret: str, *, key_file: str = "", port: int = 22, software: bool = True, hardware: bool = True,
        work_dir: Path, timeout: int = 180, login_only: bool = False, connect_timeout: int = 10, accept: bool = True, security: bool = False,
        sudo: str = "", containers: bool = False, how: str = "sudo", su_user: str = "", su_secret: str = "", tty: bool = False) -> Reading:
    """Log in to one host and read it. Never raises for what a host does: the Reading says what happened.

    `connect_timeout` is how long the host gets to answer the connection (Settings > Scanning: Network timeout).
    `security` also reads how the host is protected (security_part). `sudo` adds what only root can read, the way `how`
    says (collect.models.Account.Elevation):

        sudo, sudo_su   "free" uses sudo only where it asks for no password; "password" lets it ask once, and is answered
                        with `secret` on the script's input. `tty`: this host's sudo wants a terminal (requiretty), so the
                        login is given one and sudo is answered there.
        su              `su -` asks for root's password (`su_secret`) on a terminal: the login is given one, and the
                        question is answered there, once.
        su_sudo         `su` to `su_user` asks for that account's password (`su_secret`), and sudo, as that account,
                        may ask for it again: each question is answered once.

    `accept` is "Accept SSH banners and prompts automatically": a host that is new is trusted on first contact. Without
    it only a host whose key is already remembered is logged in to. A consent banner a host shows before the login
    never stops a login either way: it is what the host says, not a question."""
    how = how if how in HOW else "sudo"
    sudo, feed, steps = answers(sudo if security and not login_only else "", how, secret, su_user, su_secret, tty)
    remote = f"echo {LOGIN_OK}" if login_only else f"exec sh -c '{script(software, hardware, security, sudo, containers, how, su_user)}'"
    reading, out, code, err = session(address, username, secret, remote, key_file=key_file, port=port, work_dir=work_dir, timeout=timeout,
                                      connect_timeout=connect_timeout, accept=accept, feed=feed, steps=steps)
    if not reading.ok or out is None:
        return reading
    if login_only:
        return reading
    if out == "":
        # logged in, and the host's shell printed nothing of what was asked: not a shell that reads `sh` (an appliance's own)
        reading.ok = False
        reading.detail = ("The login was accepted, but the host ran none of what a Linux host is asked: it does not look like a Linux host "
                          f"({err or 'its shell printed nothing'}).")
        return reading
    parse(out, reading)
    if code not in (0,) and not reading.rows and software and reading.package_kind in ("rpm", "deb"):
        reading.notes.append(f"the package list ended with an error ({err or 'exit ' + str(code)})")
    return reading


def parse(text: str, reading: Reading | None = None) -> Reading:
    """What the host's one line printed -> the facts and the package rows."""
    from containers import hostscan

    reading = reading or Reading(ok=True)
    package_lines: list[str] = []
    seen: dict[str, list] = {}
    root: dict[str, list] = {}
    section = None                  # the part of what root read that the lines belong to; "" while sudo itself is speaking
    for line in text.replace("\r", "").split("\n"):
        if reading.package_kind:
            package_lines.append(line)
        elif line.startswith(hostscan.MARK + " "):
            section = None
            reading.containers.append(line[len(hostscan.MARK) + 1:])
        elif line.startswith(FACT + " "):
            section = None
            name, _, value = line[len(FACT) + 1:].partition("=")
            reading.facts[name.strip()] = value.strip().strip('"')
        elif line.startswith(INVENTORY + " "):
            section = None
            name, _, value = line[len(INVENTORY) + 1:].partition("=")
            reading.inventory.setdefault(name.strip(), []).append(value.strip()[:400])
        elif line.startswith(SECURITY + " "):
            name, _, value = line[len(SECURITY) + 1:].partition("=")
            seen.setdefault(name.strip(), []).append(value.strip())
            section = "" if name.strip() == "sudo" and value.strip() in SAID else None
        elif line.startswith(ROOT + " "):
            section = line[len(ROOT) + 1:].strip()
            root.setdefault(section, [])
        elif section is not None and line.strip():
            root.setdefault(section, []).append(line.rstrip()[:400])
        elif line.startswith(PACKAGES + " "):
            reading.package_kind = line[len(PACKAGES) + 1:].strip()
    if seen or root:
        reading.security = {"facts": {name: values[:800 if name == "listen" else 200] for name, values in seen.items()},
                            "root": {name: lines[:800 if name == "listen" else 120] for name, lines in root.items()}}
    if reading.package_kind == "rpm":
        rows, other = swb_rpm.parse_rpm_output("\n".join(package_lines))
        problem = swb_rpm.rpmdb_error("\n".join(other))
        if problem and not rows:
            reading.notes.append("the account may not read the RPM database on this host: no software was listed")
        reading.os = swb_rpm.os_identity(rows) if rows else {}
        reading.rows = [row for row in rows if row.name != "gpg-pubkey"]
        # a signing key the host trusts is in its package list as a "gpg-pubkey" entry: not software, but what names the key
        reading.keys = {row.version.split("-")[0].lower(): swb_rpm.key_owner(row.summary) for row in rows if row.name == "gpg-pubkey" and row.version}
    elif reading.package_kind == "deb":
        for line in package_lines:
            cells = line.split("\t")
            if len(cells) >= 3 and cells[0]:
                cells += [""] * (5 - len(cells))
                reading.rows.append(swb_rpm.Package(cells[0], cells[1], cells[2], cells[3], cells[4], "", "", "", "", ""))
    elif reading.package_kind == "none":
        reading.notes.append("neither rpm nor dpkg-query is on this host: its software was not listed")
    return reading


def _real(value: str) -> str:
    text = " ".join((value or "").split())
    return "" if text.lower() in PLACEHOLDERS else text


def hardware(facts: dict) -> dict:
    """The facts as RMF Ready keeps them (HostFacts)."""
    firmware = facts.get("firmware", "")
    state = (facts.get("secureboot") or "").strip()
    if firmware == "bios":
        secure = "unsupported"
    elif state == "1":
        secure = "on"
    elif state == "0":
        secure = "off"
    else:
        secure = "unknown"
    chassis = facts.get("chassis_type", "")
    return {
        "manufacturer": _real(facts.get("sys_vendor", "")) or _real(facts.get("board_vendor", "")),
        "model": _real(facts.get("product_name", "")) or _real(facts.get("board_name", "")),
        "model_version": _real(facts.get("product_version", "")),
        "serial": smbios.serial(facts.get("product_serial", "")), "hardware_id": smbios.uuid(facts.get("product_uuid", "")),
        "chassis": CHASSIS.get(int(chassis), "") if chassis.isdigit() else "",
        "bios_vendor": _real(facts.get("bios_vendor", "")), "bios_version": _real(facts.get("bios_version", "")), "bios_date": _real(facts.get("bios_date", "")),
        "firmware": firmware if firmware in ("uefi", "bios") else "", "secure_boot": secure,
        "name": (facts.get("hostname") or "").split(".")[0], "fqdn": facts.get("hostname", "") if "." in facts.get("hostname", "") else "",
        "machine_id": facts.get("machine_id", ""), "arch": facts.get("arch", ""),
        "os_name": facts.get("os_PRETTY_NAME", "") or facts.get("os_NAME", ""), "os_version": facts.get("os_VERSION_ID", ""),
    }


IDENTITY = ("name", "fqdn", "machine_id", "arch", "os_name", "os_version", "os_build")     # what says which machine it is, not what it is made of
_LINK = re.compile(r"^\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<([^>]*)>.*?(?:state\s+(\S+))?.*?link/(\S+)\s+([0-9a-fA-F:]{17})?")
_ADDR = re.compile(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)")


def network(inventory: dict) -> list[dict]:
    """The adapters a host listed, as RMF Ready keeps them (HostFacts.network): [{name, mac, addresses, gateways, dns, state}].
    The loopback and adapters without an address and without a cable (a bridge that is down) are left out."""
    adapters: dict[str, dict] = {}
    for line in inventory.get("link", []):
        found = _LINK.match(line)
        if not found or found.group(4) == "loopback":
            continue
        adapters[found.group(1)] = {"name": found.group(1), "mac": (found.group(5) or "").lower(), "addresses": [], "gateways": [], "dns": [],
                                    "state": (found.group(3) or ("UP" if "LOWER_UP" in found.group(2) else "")).lower()}
    for line in inventory.get("addr", []):
        found = _ADDR.match(line)
        if not found or found.group(1) == "lo" or found.group(2).startswith("127."):
            continue
        entry = adapters.setdefault(found.group(1), {"name": found.group(1), "mac": "", "addresses": [], "gateways": [], "dns": [], "state": ""})
        if found.group(2) not in entry["addresses"]:
            entry["addresses"].append(found.group(2))
    for line in inventory.get("route", []):
        via, dev = re.search(r"\bvia\s+(\S+)", line), re.search(r"\bdev\s+(\S+)", line)
        if via and dev and dev.group(1) in adapters and via.group(1) not in adapters[dev.group(1)]["gateways"]:
            adapters[dev.group(1)]["gateways"].append(via.group(1))
    servers = [line.split()[1] for line in inventory.get("dns", []) if line.startswith("nameserver") and len(line.split()) > 1]
    kept = [entry for entry in adapters.values() if entry["addresses"]]
    for entry in kept:
        entry["dns"] = servers[:4] if entry["gateways"] or len(kept) == 1 else []
    return kept[:32]


def details(inventory: dict) -> dict:
    """The rest of what a host listed of itself: its processor, memory, kernel, and how long it has been up."""
    out: dict = {}
    cpu = (inventory.get("cpu") or [""])[-1]
    count, _, model = cpu.partition(" ")
    if count.isdigit() and int(count):
        out["processors"], out["cpu"] = int(count), " ".join(model.split())
    memory = (inventory.get("mem") or [""])[-1]
    if memory.isdigit():
        out["memory"] = int(memory) * 1024
    kernel = (inventory.get("kernel") or [""])[-1]
    if kernel:
        out["kernel"] = kernel
    uptime = (inventory.get("uptime") or [""])[-1].split(".")[0]
    if uptime.isdigit():
        out["uptime"] = int(uptime)
    search = [part for line in inventory.get("dns", []) if line.startswith(("search", "domain")) for part in line.split()[1:]]
    if search:
        out["search"] = search[:6]
    return out
