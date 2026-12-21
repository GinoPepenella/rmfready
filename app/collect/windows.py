"""Reading a Windows host over SMB, as a credentialed ACAS scan does: its installed software and what machine it is.

The conversation is the Software Baseline Tool's (collect/swb/swb_smb.py: SMB 2/3, NTLMv2, the Remote
Registry service), and the software is read by that tool's own code (swb_win.read_host). What is added here is the
machine itself, read from the same registry in the same login, with keys opened read-only:

    HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS
          SystemManufacturer, SystemProductName      what Get-ComputerInfo calls CsManufacturer and CsModel
          SystemVersion, SystemFamily, SystemSKU, BaseBoard*, BIOSVendor, BIOSVersion, BIOSReleaseDate
    HKLM\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName
          ComputerName                               CsName
    HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State
          UEFISecureBootEnabled                      1: Secure Boot is on. 0: off. (What Confirm-SecureBootUEFI answers.)
    HKLM\\SYSTEM\\CurrentControlSet\\Control
          PEFirmwareType                             1: started by a legacy BIOS (no Secure Boot possible). 2: UEFI

    HKLM\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data
          SMBiosData                                 the firmware's own tables: the serial number and the hardware ID

No command runs on the host and nothing is written to it.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from . import smbios
from .swb import swb_rpm, swb_smb, swb_win

BIOS_KEY = "HARDWARE\\DESCRIPTION\\System\\BIOS"
BIOS_VALUES = ("SystemManufacturer", "SystemProductName", "SystemVersion", "SystemFamily", "SystemSKU", "BaseBoardManufacturer", "BaseBoardProduct",
               "BIOSVendor", "BIOSVersion", "BIOSReleaseDate")
NAME_KEYS = ("SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName")
SECURE_BOOT_KEY = "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State"
CONTROL_KEY = "SYSTEM\\CurrentControlSet\\Control"
KEYS_READ = ["HKLM\\" + BIOS_KEY, "HKLM\\" + NAME_KEYS[0], "HKLM\\" + SECURE_BOOT_KEY, "HKLM\\" + CONTROL_KEY + " (PEFirmwareType)"]
PLACEHOLDERS = {"", "none", "not specified", "to be filled by o.e.m.", "default string", "system product name", "system manufacturer",
                "system version", "not applicable", "unknown", "o.e.m."}

# How the machine is protected, as far as the registry says: (what the values are kept under, the key, its values read
# as text, its values that are moments in time). Keys are opened read-only like every other here; a key that is not
# there (no Trellix agent, no Splunk forwarder) is simply not there.
_SERVICES = "SYSTEM\\CurrentControlSet\\Services\\"
_FIREWALL = _SERVICES + "SharedAccess\\Parameters\\FirewallPolicy\\"
_FIREWALL_POLICY = "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\"
_DEFENDER = "SOFTWARE\\Microsoft\\Windows Defender"
_EPO = "Network Associates\\ePolicy Orchestrator\\Application Plugins\\EPOAGENT3000"
SECURITY_KEYS = (
    ("bitlocker", "SYSTEM\\CurrentControlSet\\Control\\BitLockerStatus", ("BootStatus",), ()),
    ("defender", _DEFENDER, ("DisableAntiSpyware", "DisableAntiVirus"), ()),
    ("defender", _DEFENDER + "\\Signature Updates", ("AVSignatureVersion", "EngineVersion"), ("SignaturesLastUpdated", "AVSignatureApplied")),
    ("defender", _DEFENDER + "\\Real-Time Protection", ("DisableRealtimeMonitoring",), ()),
    ("defenderpolicy", "SOFTWARE\\Policies\\Microsoft\\Windows Defender", ("DisableAntiSpyware",), ()),
    ("defenderpolicy", "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", ("DisableRealtimeMonitoring",), ()),
    ("windefend", _SERVICES + "WinDefend", ("Start",), ()),
    ("trellix", "SOFTWARE\\McAfee\\AVSolution\\DS\\DS", ("szContentCreationDate", "dwContentMajorVersion", "dwContentMinorVersion"), ()),
    ("trellix", "SOFTWARE\\WOW6432Node\\McAfee\\AVEngine", ("AVDatDate", "AVDatVersion"), ()),
    ("trellix.agent", "SOFTWARE\\WOW6432Node\\" + _EPO, ("Version", "Product Name"), ()),
    ("trellix.agent", "SOFTWARE\\" + _EPO, ("Version", "Product Name"), ()),
    ("trellix.service", _SERVICES + "masvc", ("Start",), ()),
    ("time", _SERVICES + "W32Time\\Parameters", ("Type", "NtpServer"), ()),
    ("timepolicy", "SOFTWARE\\Policies\\Microsoft\\W32Time\\Parameters", ("Type", "NtpServer"), ()),
    ("timeservice", _SERVICES + "W32Time", ("Start",), ()),
    ("splunk.service", _SERVICES + "SplunkForwarder", ("Start",), ()),
    ("wef", "SOFTWARE\\Policies\\Microsoft\\Windows\\EventLog\\EventForwarding\\SubscriptionManager", ("1", "2", "3"), ()),
    ("firewall.domain", _FIREWALL + "DomainProfile", ("EnableFirewall",), ()),
    ("firewall.private", _FIREWALL + "StandardProfile", ("EnableFirewall",), ()),
    ("firewall.public", _FIREWALL + "PublicProfile", ("EnableFirewall",), ()),
    ("firewallpolicy.domain", _FIREWALL_POLICY + "DomainProfile", ("EnableFirewall",), ()),
    ("firewallpolicy.private", _FIREWALL_POLICY + "PrivateProfile", ("EnableFirewall",), ()),
    ("firewallpolicy.public", _FIREWALL_POLICY + "PublicProfile", ("EnableFirewall",), ()),
    ("fips", "SYSTEM\\CurrentControlSet\\Control\\Lsa\\FipsAlgorithmPolicy", ("Enabled",), ()),
    ("tpm", _SERVICES + "TPM\\Enum", ("0",), ()),             # the device the TPM driver is bound to, when the machine has one
    # (5.7) a restart Windows waits for: these keys are there only while one is pending
    ("reboot.wu", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired", (), ()),
    ("reboot.cbs", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending", (), ()),
    ("reboot.rename", "SYSTEM\\CurrentControlSet\\Control\\Session Manager", ("PendingFileRenameOperations",), ()),
)
# (5.7) Where Windows takes its updates from (New System Certification asks it): the WSUS address group policy sets, and
# whether it is used. Over SMB only these settings are read; whether the host reaches WSUS is asked over SSH with
# PowerShell (collect/winssh.py, _UPDATE_SOURCE), from the host itself.
UPDATE_KEYS = (
    ("wsus", "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate", ("WUServer", "WUStatusServer", "UpdateServiceUrlAlternate", "TargetGroup",
                                                                     "DoNotConnectToWindowsUpdateInternetLocations"), ()),
    ("wsusau", "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", ("UseWUServer", "NoAutoUpdate", "AUOptions"), ()),
    # the last successful search and installation, where this Windows still keeps them (2012 R2 and earlier; later ones
    # are asked through PowerShell)
    ("wuresults.detect", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Detect", ("LastSuccessTime",), ()),
    ("wuresults.install", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install", ("LastSuccessTime",), ()),
)
SECURITY_KEYS = SECURITY_KEYS + UPDATE_KEYS
SMBIOS_KEY = _SERVICES + "mssmbios\\Data"       # SMBiosData: the firmware's own tables, as Windows keeps them
SMBIOS_ROOM = 64 * 1024


def read_hardware(c, with_os: bool = False):
    """Generator, for a logged-in swb_smb.Client whose IPC$ tree is connected: the machine's description of itself."""
    fid = yield from swb_win._registry_pipe(c)
    yield from c.bind(fid, swb_smb.WINREG_UUID, swb_smb.WINREG_VERSION)
    reg = swb_smb.Registry(c, fid)
    hklm = yield from reg.open_hive("HKLM")
    found = {"opened": []}

    def values(path, names, prefix=""):
        key, _error = yield from reg.open_key(hklm, path)
        if not key:
            return False
        found["opened"].append(path)
        for name in names:
            found[prefix + name] = yield from reg.text(key, name)
        yield from reg.close_key(key)
        return True

    yield from values(BIOS_KEY, BIOS_VALUES)
    if not (yield from values(NAME_KEYS[0], ("ComputerName",))):
        yield from values(NAME_KEYS[1], ("ComputerName",))
    yield from values(SECURE_BOOT_KEY, ("UEFISecureBootEnabled",))
    yield from values(CONTROL_KEY, ("PEFirmwareType",))
    key, _error = yield from reg.open_key(hklm, SMBIOS_KEY)
    if key:
        got = yield from reg.value(key, "SMBiosData", SMBIOS_ROOM)
        if got is not None:
            found["smbios"] = smbios.from_registry(got[1])
        yield from reg.close_key(key)
    if with_os:
        yield from values(swb_win.OS_KEY, swb_win.OS_VALUES, "os:")
        yield from values(swb_win.ARCH_KEY, ("PROCESSOR_ARCHITECTURE",))
        yield from values(swb_win.GUID_KEY, ("MachineGuid",))
    yield from reg.close_key(hklm)
    yield from c.close(fid)
    return found


def read_security(c):
    """Generator, for a logged-in swb_smb.Client whose IPC$ tree is connected: how the machine is protected, as the
    registry says it. Returns {"values": {name: text}, "present": [what is installed], "times": {name: epoch},
    "smbios_security": the firmware's password bits or None} (collect/security.py reads it)."""
    from .security import smbios_security

    fid = yield from swb_win._registry_pipe(c)
    yield from c.bind(fid, swb_smb.WINREG_UUID, swb_smb.WINREG_VERSION)
    reg = swb_smb.Registry(c, fid)
    hklm = yield from reg.open_hive("HKLM")
    found = {"values": {}, "present": [], "times": {}, "smbios_security": None}
    for tag, path, texts, moments in SECURITY_KEYS:
        key, _error = yield from reg.open_key(hklm, path)
        if not key:
            continue
        if tag not in found["present"]:
            found["present"].append(tag)
        for name in texts:
            got = yield from reg.value(key, name)
            if got is not None:
                found["values"][f"{tag}.{name}"] = swb_smb.reg_text(*got).strip()[:300]
        for name in moments:
            got = yield from reg.value(key, name)
            if got is not None and len(got[1]) >= 8:
                found["times"][f"{tag}.{name}"] = swb_smb.filetime_epoch(struct.unpack("<Q", got[1][:8])[0])
        yield from reg.close_key(key)
    key, _error = yield from reg.open_key(hklm, SMBIOS_KEY)
    if key:
        got = yield from reg.value(key, "SMBiosData", SMBIOS_ROOM)
        if got is not None and len(got[1]) > 8:
            found["smbios_security"] = smbios_security(got[1][8:])      # (after Windows' own eight bytes of header)
        yield from reg.close_key(key)
    # (5.7) the profiles, the last logon, the computer's GPOs (directory/hostscan.py): from the same key, read-only
    from directory.hostscan import read_windows_registry

    try:
        found["accounts"] = yield from read_windows_registry(reg, hklm)
    except swb_smb.SmbError as exc:
        yield ("log", f"the accounts and group policy were not read: {exc}")
    yield from reg.close_key(hklm)
    yield from c.close(fid)
    return found


def conversation(c, *, software: bool = True, hardware: bool = True, user_installs: bool = True, store: str = "apps", login_only: bool = False,
                 security: bool = False):
    """The whole conversation with one host. Returns (what swb_win.read_host read or None, the hardware values or None,
    how it is protected or None)."""
    yield from c.connect()
    yield ("turn",)
    yield from c.login()
    data = raw = secure = None
    if not login_only:
        if software:
            data = yield from swb_win.read_host(c, user_installs, store)
        if hardware:
            if not software:
                yield from c.tree_connect("IPC$")
            try:
                raw = yield from read_hardware(c, with_os=not software)
            except swb_smb.SmbError as exc:
                if not software:
                    raise
                yield ("log", f"the hardware was not read: {exc}")
        if security:
            if not software and not hardware:
                yield from c.tree_connect("IPC$")
            try:
                secure = yield from read_security(c)
            except swb_smb.SmbError as exc:
                if not software and not hardware:
                    raise
                yield ("log", f"the security settings were not read: {exc}")
    yield from c.logoff()
    return data, raw, secure


@dataclass
class Reading:
    ok: bool = False
    counted: bool = False           # a failed login the lockout protection counts
    fatal: bool = False             # the account itself cannot log in anywhere (locked out, disabled, expired): stop using it
    unreachable: bool = False
    detail: str = ""
    names: dict = field(default_factory=dict)
    data: dict | None = None
    raw: dict | None = None
    security: dict | None = None    # how the machine is protected, as the registry says (read_security)
    notes: list = field(default_factory=list)
    dialect: str = ""
    extra: dict = field(default_factory=dict)       # what only a reading over SSH brings: the adapters, the volumes, the disks (collect/winssh.py)
    key_changed: bool = False       # over SSH: the host's key is not the one remembered for it


def run(address: str, username: str, domain: str, secret: str, *, name: str = "", port: int = swb_smb.SMB_PORT, software: bool = True,
        hardware: bool = True, user_installs: bool = True, store: str = "apps", timeout: float = 20.0, login_only: bool = False,
        security: bool = False) -> Reading:
    """Log in to one host and read it. Never raises for what a host does: the Reading says what happened."""
    reading = Reading()
    user, realm = swb_smb.split_account(username, domain)

    def connect():
        sock = socket.create_connection((address, port), timeout=timeout)
        sock.settimeout(timeout)
        return sock

    try:
        sock = connect()
    except OSError as exc:
        reading.unreachable = True
        reading.detail = f"No answer on port {port}: {exc.strerror or exc}"
        return reading
    spn = name if name and not swb_rpm.is_ipv4(name) else ("" if swb_rpm.is_ipv4(address) else address)
    client = swb_smb.Client(address, user, realm, lambda: secret, spn_host=spn)

    def event(step):
        if step[0] == "log":
            reading.notes.append(step[1])

    try:
        reading.data, reading.raw, reading.security = swb_smb.run_blocking(
            conversation(client, software=software, hardware=hardware, user_installs=user_installs, store=store, login_only=login_only, security=security),
            sock, event, connect)
        reading.ok = True
    except swb_smb.LoginRefused as exc:
        reading.counted = exc.counted
        reading.fatal = exc.outcome in ("locked", "account")
        reading.detail = f"The login was refused: {exc}"
    except swb_smb.SmbError as exc:
        reading.ok = bool(client.key)       # logged in, but the registry could not be read
        reading.detail = str(exc)
    except OSError as exc:
        reading.detail = f"The connection was lost: {exc.strerror or exc}"
        reading.counted = not client.key and client.requests > 2      # cut off around the login: counted, to be safe
    finally:
        try:
            sock.close()
        except OSError:
            pass
    reading.names = dict(client.names)
    reading.dialect = swb_smb.DIALECT_NAMES.get(client.dialect, "")
    return reading


def _real(value) -> str:
    text = " ".join(str(value or "").split())
    return "" if text.lower() in PLACEHOLDERS else text


def hardware(raw: dict | None, data: dict | None = None, names: dict | None = None) -> dict:
    """The registry's values as RMF Ready keeps them (HostFacts)."""
    raw, names = raw or {}, names or {}
    firmware_type = (raw.get("PEFirmwareType") or "").strip()
    state = (raw.get("UEFISecureBootEnabled") or "").strip()
    firmware = {"1": "bios", "2": "uefi"}.get(firmware_type, "")
    if firmware == "bios":
        secure = "unsupported"
    elif state == "1":
        secure = "on"
    elif state == "0":
        secure = "off"
    else:
        secure = "unknown"
    if not firmware and state in ("0", "1"):
        firmware = "uefi"                   # only a UEFI system keeps that value
    os_values = {key[3:]: value for key, value in raw.items() if key.startswith("os:")}
    identity = swb_win.os_identity(data if data else {"os": os_values, "arch": raw.get("PROCESSOR_ARCHITECTURE", ""), "software": []})
    own = swb_win.own_name(data) if data else ""
    name = _real(raw.get("ComputerName")) or (names.get("computer") or "") or own.split(".")[0]
    fqdn = own or (names.get("dns_computer") or "")
    return {
        "manufacturer": _real(raw.get("SystemManufacturer")) or _real(raw.get("BaseBoardManufacturer")),
        "model": _real(raw.get("SystemProductName")) or _real(raw.get("BaseBoardProduct")),
        "model_version": _real(raw.get("SystemVersion")) or _real(raw.get("SystemFamily")),
        "serial": (raw.get("smbios") or {}).get("serial", ""), "hardware_id": (raw.get("smbios") or {}).get("hardware_id", ""), "chassis": "",
        "bios_vendor": _real(raw.get("BIOSVendor")), "bios_version": _real(raw.get("BIOSVersion")), "bios_date": _real(raw.get("BIOSReleaseDate")),
        "firmware": firmware, "secure_boot": secure,
        "name": name.upper() if name else "", "fqdn": fqdn.lower() if "." in fqdn else "",
        "machine_id": (data or {}).get("machine_guid", "") or raw.get("MachineGuid", ""), "arch": identity.get("arch", ""),
        "os_name": identity.get("name", "") if identity.get("known") else "", "os_version": identity.get("version", "") if identity.get("known") else "",
        "os_build": identity.get("build", ""),
    }
