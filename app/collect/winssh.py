"""Reading a Windows host over its own SSH server (OpenSSH for Windows), with PowerShell.

Windows hosts are read over SMB and the Remote Registry service where those answer (collect/windows.py): no command
runs on the host. Many Windows machines do not offer that: a stand-alone machine's firewall closes SMB, Remote Registry
is disabled on Windows 10 and 11 as they are installed, and a local administrator's token is filtered over the network.
Where such a host runs the OpenSSH Server that Windows carries, it is read here instead: one login, one PowerShell
that reads and prints, and nothing is written, copied or installed.

This way of reading also says what the registry cannot: the state of BitLocker on every volume (not only whether the
system drive was protected at boot), the TPM, Secure Boot as the firmware answers it, the serial number, the network
adapters with their addresses and gateways, the disks, and whether the clock is synchronised at this moment.

The script is Windows PowerShell 5.1's language and nothing newer (it is what Windows 10, 11 and Server carry), and it
uses cmdlets rather than .NET calls wherever it can, so that it also runs where PowerShell is held to Constrained
Language Mode. Everything it prints is one line of JSON after the login marker. A part that cannot be read (BitLocker
and the TPM are only told to an administrator) is left out and named under "errors": the rest is still read.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone as dt_timezone
from pathlib import Path

from . import linux, windows
from .swb import swb_win

MARK = "__RMF_WIN__"
REMOTE = "powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -"
SERVICES = ("masvc", "macmnsvc", "mfemms", "mfefire", "mfevtp", "SplunkForwarder", "W32Time", "WinDefend", "Tenable Nessus Agent", "RemoteRegistry", "sshd", "WinRM",
            "MpsSvc", "BDESVC", "TermService", "wuauserv", "EventLog")
FVE_KEY = "SOFTWARE\\Policies\\Microsoft\\FVE"
FVE_VALUES = ("EncryptionMethodWithXtsOs", "EncryptionMethodWithXtsFdv", "EncryptionMethod", "UseAdvancedStartup", "UseTPM", "UseTPMPIN", "UseTPMKey", "UseTPMKeyPIN",
              "MinimumPIN", "OSRecovery", "OSActiveDirectoryBackup", "OSRequireActiveDirectoryBackup", "ActiveDirectoryBackup", "RequireActiveDirectoryBackup",
              "FDVRecovery", "FDVActiveDirectoryBackup", "OSManageDRA", "OSRecoveryPassword", "OSRecoveryKey")


def _quote(text: str) -> str:
    """A PowerShell single-quoted string."""
    return "'" + str(text).replace("'", "''") + "'"


def _list(values) -> str:
    return "@(" + ", ".join(_quote(value) for value in values) + ")"


_HEAD = r"""& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Write-Output '__SWB_LOGIN_OK__'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
$o = @{}
$errors = @{}
function Read-Part([string]$name, [scriptblock]$part) { try { & $part } catch { $errors[$name] = "$($_.Exception.Message)" } }
function Read-Values([string]$path, [string[]]$names) {
  $out = @{}
  if (Test-Path -LiteralPath $path) {
    foreach ($n in $names) {
      # one value at a time: a key that holds a value Windows itself cannot convert (there are such) is still read
      try { $v = (Get-ItemProperty -LiteralPath $path -Name $n -ErrorAction Stop).$n } catch { $v = $null }
      if ($null -ne $v) { $out[$n] = "$v" }
    }
  }
  return $out
}
Read-Part 'identity' {
  $o.arch = "$env:PROCESSOR_ARCHITECTURE"
  $o.user = "$env:USERDOMAIN\$env:USERNAME"
  $groups = (& whoami.exe /groups 2>$null) -join ' '
  $o.elevated = [bool](($groups -match 'S-1-16-12288') -or ($groups -match 'S-1-16-16384'))
  $o.name = Read-Values 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' @('ComputerName')
  $o.tcpip = Read-Values 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' @('Hostname', 'Domain', 'NV Domain')
  $o.guid = Read-Values 'HKLM:\SOFTWARE\Microsoft\Cryptography' @('MachineGuid')
  $o.os = Read-Values 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' @@OS_VALUES@@
}
"""

_HARDWARE = r"""Read-Part 'firmware' {
  $o.bios = Read-Values 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' @@BIOS_VALUES@@
  $o.control = Read-Values 'HKLM:\SYSTEM\CurrentControlSet\Control' @('PEFirmwareType')
  $o.secureboot = Read-Values 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' @('UEFISecureBootEnabled')
}
Read-Part 'secureboot' { $o.secure_boot = [bool](Confirm-SecureBootUEFI) }
Read-Part 'machine' {
  $cs = Get-CimInstance -ClassName Win32_ComputerSystem
  $o.machine = @{ Manufacturer = "$($cs.Manufacturer)"; Model = "$($cs.Model)"; Domain = "$($cs.Domain)"; PartOfDomain = [bool]$cs.PartOfDomain;
    Memory = "$($cs.TotalPhysicalMemory)"; Processors = "$($cs.NumberOfLogicalProcessors)"; Hypervisor = [bool]$cs.HypervisorPresent; DomainRole = "$($cs.DomainRole)" }
  $bi = Get-CimInstance -ClassName Win32_BIOS
  $o.machine.Serial = "$($bi.SerialNumber)"
  $o.machine.Uuid = "$((Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID)"
  $en = Get-CimInstance -ClassName Win32_SystemEnclosure | Select-Object -First 1
  $o.machine.Chassis = "$(@($en.ChassisTypes) -join ',')"
  $o.machine.AssetTag = "$($en.SMBIOSAssetTag)"
  $cpu = Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1
  $o.machine.Cpu = "$($cpu.Name)"
  $os = Get-CimInstance -ClassName Win32_OperatingSystem
  $o.machine.Booted = "$($os.LastBootUpTime.ToUniversalTime().ToString('s'))"
  $o.machine.Installed = "$($os.InstallDate.ToUniversalTime().ToString('s'))"
}
Read-Part 'network' {
  $o.network = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object {
    @{ Name = "$($_.Description)"; MAC = "$($_.MACAddress)"; IP = @($_.IPAddress); Mask = @($_.IPSubnet); Gateway = @($_.DefaultIPGateway); DNS = @($_.DNSServerSearchOrder);
       DHCP = [bool]$_.DHCPEnabled; DHCPServer = "$($_.DHCPServer)"; Suffix = "$($_.DNSDomain)" } })
}
Read-Part 'disks' {
  $o.volumes = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    @{ Id = "$($_.DeviceID)"; FS = "$($_.FileSystem)"; Size = "$($_.Size)"; Free = "$($_.FreeSpace)"; Label = "$($_.VolumeName)" } })
  $o.disks = @(Get-CimInstance -ClassName Win32_DiskDrive | ForEach-Object {
    @{ Model = "$($_.Model)"; Size = "$($_.Size)"; Serial = "$($_.SerialNumber)"; Bus = "$($_.InterfaceType)" } })
}
"""

_SECURITY = r"""Read-Part 'bitlocker' {
  $o.bitlocker = @(Get-BitLockerVolume | ForEach-Object {
    @{ Mount = "$($_.MountPoint)"; Type = "$($_.VolumeType)"; Status = "$($_.VolumeStatus)"; Protection = "$($_.ProtectionStatus)"; Percent = "$($_.EncryptionPercentage)";
       Method = "$($_.EncryptionMethod)"; Lock = "$($_.LockStatus)"; Protectors = @($_.KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" }) } })
}
if ($null -eq $o.bitlocker) {
  Read-Part 'bitlocker_cim' {
    $o.bitlocker_cim = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume | ForEach-Object {
      @{ Mount = "$($_.DriveLetter)"; Protection = "$($_.ProtectionStatus)"; Conversion = "$($_.ConversionStatus)"; Method = "$($_.EncryptionMethod)"; Type = "$($_.VolumeType)" } })
  }
}
Read-Part 'bitlocker_policy' {
  $o.fve = Read-Values @@FVE_KEY@@ @@FVE_VALUES@@
  $o.bootstatus = Read-Values 'HKLM:\SYSTEM\CurrentControlSet\Control\BitLockerStatus' @('BootStatus')
}
Read-Part 'tpm' {
  $t = Get-Tpm
  $o.tpm = @{ Present = [bool]$t.TpmPresent; Ready = [bool]$t.TpmReady; Enabled = [bool]$t.TpmEnabled; Owned = [bool]$t.TpmOwned; Version = "$($t.ManufacturerVersion)"; Maker = "$($t.ManufacturerIdTxt)" }
}
Read-Part 'tpm_spec' {
  $w = Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftTpm' -ClassName Win32_Tpm
  if ($null -ne $w) { $o.tpm_spec = "$($w.SpecVersion)" }
}
Read-Part 'defender' {
  $m = Get-MpComputerStatus
  $o.defender = @{ Service = [bool]$m.AMServiceEnabled; Antivirus = [bool]$m.AntivirusEnabled; RealTime = [bool]$m.RealTimeProtectionEnabled; Signatures = "$($m.AntivirusSignatureVersion)";
    Updated = "$($m.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('s'))"; Engine = "$($m.AMEngineVersion)"; Product = "$($m.AMProductVersion)"; Mode = "$($m.AMRunningMode)";
    Tamper = [bool]$m.IsTamperProtected }
}
Read-Part 'firewall' { $o.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ Name = "$($_.Name)"; Enabled = "$($_.Enabled)" } }) }
Read-Part 'services' {
  $o.services = @(Get-Service -Name @@SERVICES@@ -ErrorAction SilentlyContinue | ForEach-Object { @{ Name = "$($_.Name)"; Status = "$($_.Status)"; Start = "$($_.StartType)" } })
}
Read-Part 'time' { $o.w32tm = @(& w32tm.exe /query /status 2>&1 | ForEach-Object { "$_" }) }
Read-Part 'registry' {
  $values = @{}
  $present = @()
  foreach ($key in @@SECURITY_KEYS@@) {
    $path = 'HKLM:\' + $key[1]
    if (Test-Path -LiteralPath $path) {
      if ($present -notcontains $key[0]) { $present += $key[0] }
      $found = Read-Values $path $key[2]
      foreach ($n in $found.Keys) { $values[$key[0] + '.' + $n] = $found[$n] }
    }
  }
  $o.registry = @{ values = $values; present = $present }
}
Read-Part 'updates' {
  $h = @(Get-HotFix | Where-Object { $null -ne $_.InstalledOn } | Sort-Object -Property InstalledOn)
  if ($h.Count -gt 0) { $o.hotfix = @{ Count = $h.Count; Last = "$($h[-1].InstalledOn.ToString('s'))"; Id = "$($h[-1].HotFixID)";
    List = @($h | Select-Object -Last 15 | ForEach-Object { @{ Id = "$($_.HotFixID)"; On = "$($_.InstalledOn.ToString('s'))"; What = "$($_.Description)"; By = "$($_.InstalledBy)" } }) } }
}
Read-Part 'administrators' { $o.administrators = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { "$($_.Name)" }) }
"""

# (5.7) The ports the host listens on, TCP and UDP, with the name of the process that holds each (ports/listening.py).
# Lists Windows keeps; nothing is connected to.
_LISTENING = r"""Read-Part 'listening' {
  $names = @{}
  foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $names[[int]$p.Id] = "$($p.ProcessName)" }
  $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { @{ P = 'tcp'; A = "$($_.LocalAddress)"; N = [int]$_.LocalPort; S = "$($names[[int]$_.OwningProcess])" } })
  $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { @{ P = 'udp'; A = "$($_.LocalAddress)"; N = [int]$_.LocalPort; S = "$($names[[int]$_.OwningProcess])" } })
  $o.listening = @($tcp + $udp | Select-Object -First 800)
}
"""

# (5.7) Whether the host reaches the WSUS it is pointed at, asked from the host itself: a TCP connection to its port
# (five seconds), then one HEAD of /selfupdate/wuident.cab, the file every WSUS serves to its clients (eight seconds);
# and when Windows Update last searched and installed, as its own agent keeps it. Nothing is downloaded or changed.
_UPDATE_SOURCE = r"""Read-Part 'wsus' {
  $p = Read-Values 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' @('WUServer')
  $u = "$($p.WUServer)".Trim()
  if ($u) {
    $r = @{ Url = $u; Host = ''; Port = 0; Tcp = $false; Code = ''; Error = '' }
    try { $uri = [Uri]$u; $r.Host = "$($uri.Host)"; $r.Port = $uri.Port } catch { $r.Error = "not an address: $u" }
    if ($r.Host) {
      $c = New-Object System.Net.Sockets.TcpClient
      try {
        $a = $c.BeginConnect($r.Host, $r.Port, $null, $null)
        if ($a.AsyncWaitHandle.WaitOne(5000) -and $c.Connected) { $r.Tcp = $true } else { $r.Error = "no answer on port $($r.Port) within 5 seconds" }
      } catch { $r.Error = "$($_.Exception.Message)" } finally { $c.Close() }
      if ($r.Tcp) {
        try { $w = Invoke-WebRequest -Uri ($u.TrimEnd('/') + '/selfupdate/wuident.cab') -Method Head -UseBasicParsing -TimeoutSec 8; $r.Code = "$([int]$w.StatusCode)" }
        catch { if ($_.Exception.Response) { $r.Code = "$([int]$_.Exception.Response.StatusCode)" } else { $r.Error = "$($_.Exception.Message)" } }
      }
    }
    $o.wsus_reach = $r
  }
}
Read-Part 'wuresults' {
  $w = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results
  $o.wu_results = @{ Search = $(if ($w.LastSearchSuccessDate) { $w.LastSearchSuccessDate.ToString('s') } else { '' })
                     Install = $(if ($w.LastInstallationSuccessDate) { $w.LastInstallationSuccessDate.ToString('s') } else { '' }) }
}
"""

_SOFTWARE = r"""Read-Part 'software' {
  $views = @(@('64', 'HKLM:\@@UNINSTALL@@'), @('32', 'HKLM:\@@UNINSTALL_32@@'))
@@USERS@@
  $o.software = @(foreach ($view in $views) {
    if (Test-Path -LiteralPath $view[1]) {
      foreach ($k in @(Get-ChildItem -LiteralPath $view[1] -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if (($null -ne $p) -and ("$($p.DisplayName)" -ne '')) {
          @{ key = "$($k.PSChildName)"; view = $view[0]; DisplayName = "$($p.DisplayName)"; DisplayVersion = "$($p.DisplayVersion)"; Publisher = "$($p.Publisher)";
             InstallDate = "$($p.InstallDate)"; SystemComponent = "$($p.SystemComponent)"; ParentKeyName = "$($p.ParentKeyName)"; ParentDisplayName = "$($p.ParentDisplayName)";
             Comments = "$($p.Comments)"; VersionMajor = "$($p.VersionMajor)"; VersionMinor = "$($p.VersionMinor)" }
        }
      }
    }
  })
  $o.profiles = @($views | Where-Object { $_[0] -eq 'user' }).Count
}
"""

_USERS = r"""  foreach ($u in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    if ($u.PSChildName -match '^S-1-(5-21|12-1)-[0-9-]+$') {
      $views += ,@('user', ('Registry::HKEY_USERS\' + $u.PSChildName + '\@@USER_UNINSTALL@@'))
    }
  }"""

_STORE = r"""Read-Part 'store' {
  $machine = 'HKLM:\@@APPX_MACHINE@@'
  $all = 'HKLM:\@@APPX_STORE@@'
  $o.store = @(
    if (Test-Path -LiteralPath $machine) { foreach ($k in @(Get-ChildItem -LiteralPath $machine -ErrorAction SilentlyContinue)) { @{ n = "$($k.PSChildName)"; w = 'machine' } } }
    if (Test-Path -LiteralPath $all) {
      foreach ($l in @(Get-ChildItem -LiteralPath $all -ErrorAction SilentlyContinue)) {
        $where = ''
        if ($l.PSChildName -eq 'Applications') { $where = 'all' } elseif ($l.PSChildName -eq 'InboxApplications') { $where = 'inbox' } elseif ($l.PSChildName -match '^S-1-(5-21|12-1)-[0-9-]+$') { $where = 'user' }
        if ($where -ne '') { foreach ($k in @(Get-ChildItem -LiteralPath $l.PSPath -ErrorAction SilentlyContinue)) { @{ n = "$($k.PSChildName)"; w = $where } } }
      }
    }
  )
  $o.store_known = $true
}
"""

_TAIL = r"""$o.errors = $errors
Write-Output ('@@MARK@@ ' + (ConvertTo-Json -InputObject $o -Depth 6 -Compress))
}

exit
"""


def script(software: bool = True, hardware: bool = True, security: bool = False, user_installs: bool = True, store: str = "apps") -> str:
    """What PowerShell is handed on its input: one script block, run as a whole."""
    keys = "@(" + ", ".join(f"@({_quote(tag)}, {_quote(path)}, {_list(texts)})" for tag, path, texts, _moments in windows.SECURITY_KEYS) + ")"
    text = _HEAD
    if hardware:
        text += _HARDWARE
    if security:
        from directory.hostscan import POWERSHELL as ACCOUNTS      # (5.7) local accounts, groups, profiles, GPOs (directory/hostscan.py)

        text += _SECURITY + ACCOUNTS
        text += _LISTENING
        text += _UPDATE_SOURCE          # (5.7) whether it reaches its WSUS, and when Windows Update last ran
    if software:
        text += _SOFTWARE.replace("@@USERS@@", _USERS if user_installs else "")
        if store != "no":
            text += _STORE
    text += _TAIL
    for name, value in (("OS_VALUES", _list(swb_win.OS_VALUES)), ("BIOS_VALUES", _list(windows.BIOS_VALUES)), ("FVE_KEY", _quote("HKLM:\\" + FVE_KEY)),
                        ("FVE_VALUES", _list(FVE_VALUES)), ("SERVICES", ", ".join(_quote(name) for name in SERVICES)), ("SECURITY_KEYS", keys),
                        ("UNINSTALL", swb_win.UNINSTALL), ("UNINSTALL_32", swb_win.UNINSTALL_32), ("USER_UNINSTALL", swb_win.USER_UNINSTALL),
                        ("APPX_MACHINE", swb_win.APPX_MACHINE), ("APPX_STORE", swb_win.APPX_STORE), ("MARK", MARK)):
        text = text.replace(f"@@{name}@@", value)
    return text.replace("\r\n", "\n")


def ssh_name(username: str, domain: str = "") -> str:
    """The account as OpenSSH for Windows takes it: DOMAIN\\user for a domain account given without its domain."""
    if domain and "\\" not in username and "@" not in username:
        return f"{domain}\\{username}"
    return username


def _epoch(text: str) -> float:
    """'2026-11-20T08:15:00' (UTC, as the script prints a moment) as seconds since 1970; 0 when it is no moment."""
    try:
        return datetime.fromisoformat((text or "").strip()).replace(tzinfo=dt_timezone.utc).timestamp()
    except ValueError:
        return 0.0


def _texts(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item not in (None, "")]
    return [str(value)] if str(value) else []


def _update_source(told: dict, errors: dict, secure: dict) -> None:
    """(5.7) Whether the host reached its WSUS, and when Windows Update last searched and installed (_UPDATE_SOURCE)."""
    reach = told.get("wsus_reach")
    if isinstance(reach, dict):
        secure["wsus_reach"] = {"url": str(reach.get("Url") or "")[:300], "host": str(reach.get("Host") or "")[:255], "port": reach.get("Port") or 0,
                                "tcp": bool(reach.get("Tcp")), "code": str(reach.get("Code") or "")[:6], "error": str(reach.get("Error") or "")[:300]}
    elif errors.get("wsus"):
        secure["wsus_reach"] = {"tcp": False, "error": str(errors["wsus"])[:300]}
    results = told.get("wu_results")
    if isinstance(results, dict):
        secure["wu_results"] = {"search": str(results.get("Search") or "")[:32], "install": str(results.get("Install") or "")[:32]}


def parse(text: str, reading: windows.Reading | None = None, *, software: bool = True) -> windows.Reading:
    """What the script printed -> a Reading in the shape the registry reading has (collect/windows.py), so that
    everything that keeps and shows a Windows host needs to know of one shape only. What only this way of reading
    brings is in `extra`."""
    reading = reading or windows.Reading(ok=True)
    line = next((row for row in text.replace("\r", "").split("\n") if row.startswith(MARK + " ")), "")
    if not line:
        said = " ".join(text.split())[:200]
        reading.detail = "The login was accepted, but PowerShell did not answer on this host" + (f" ({said})" if said else "") + "."
        return reading
    try:
        told = _clean(json.loads(line[len(MARK) + 1:]))
    except ValueError:
        reading.detail = "The host's answer could not be read (it was cut short)."
        return reading
    if not isinstance(told, dict):
        reading.detail = "The host's answer could not be read."
        return reading
    errors = told.get("errors") if isinstance(told.get("errors"), dict) else {}
    name = (told.get("name") or {}).get("ComputerName", "")
    tcpip = told.get("tcpip") or {}
    domain = tcpip.get("Domain") or tcpip.get("NV Domain") or ""
    machine = told.get("machine") or {}
    if machine.get("PartOfDomain") and machine.get("Domain") and not domain:
        domain = machine["Domain"]
    reading.names = {"computer": name, "dns_computer": ".".join(part for part in (tcpip.get("Hostname") or name, domain) if part) if domain else "", "domain": "", "dns_domain": domain}
    reading.dialect = "SSH"
    # the machine, as windows.hardware reads it
    raw = dict(told.get("bios") or {})
    raw["ComputerName"] = name
    raw["PEFirmwareType"] = (told.get("control") or {}).get("PEFirmwareType", "")
    if "UEFISecureBootEnabled" in (told.get("secureboot") or {}):
        raw["UEFISecureBootEnabled"] = told["secureboot"]["UEFISecureBootEnabled"]
    if isinstance(told.get("secure_boot"), bool):
        # what the firmware itself answers goes before the value Windows kept of it
        raw["UEFISecureBootEnabled"] = "1" if told["secure_boot"] else "0"
        raw["PEFirmwareType"] = raw["PEFirmwareType"] or "2"
    for key, value in (told.get("os") or {}).items():
        raw[f"os:{key}"] = value
    raw["PROCESSOR_ARCHITECTURE"] = told.get("arch", "")
    raw["MachineGuid"] = (told.get("guid") or {}).get("MachineGuid", "")
    if not raw.get("SystemManufacturer") and machine.get("Manufacturer"):
        raw["SystemManufacturer"], raw["SystemProductName"] = machine.get("Manufacturer", ""), machine.get("Model", "")
    reading.raw = raw
    if software and isinstance(told.get("software"), list):
        entries = []
        for entry in told["software"]:
            if not isinstance(entry, dict) or not entry.get("DisplayName"):
                continue
            row = {key: str(entry.get(key) or "") for key in ("key", "view", "DisplayName", "ParentDisplayName") + swb_win.SOFTWARE_VALUES}
            row["written"] = 0
            if not row["DisplayVersion"] and str(entry.get("VersionMajor") or "").isdigit():
                minor = str(entry.get("VersionMinor") or "")
                row["DisplayVersion"] = f"{entry['VersionMajor']}.{minor if minor.isdigit() else '0'}"
            entries.append(row)
        store = [(str(item.get("n") or ""), str(item.get("w") or ""), 0) for item in told.get("store") or [] if isinstance(item, dict) and item.get("n")]
        reading.data = {"names": dict(reading.names), "dialect": 0, "os": dict(told.get("os") or {}), "arch": told.get("arch", ""), "machine_guid": raw["MachineGuid"],
                        "hostname": tcpip.get("Hostname", ""), "domain": domain, "software": entries, "unreadable": 0, "profiles": int(told.get("profiles") or 0),
                        "calls": 0, "store": store, "store_lists": len({where for _name, where, _w in store}), "store_unread": 0, "store_cut": 0, "store_skipped": 0,
                        "store_known": bool(told.get("store_known")) and bool(told.get("elevated"))}
        if "software" in errors:
            reading.notes.append(f"the list of installed software was not read whole: {errors['software']}")
    # how it is protected: the registry's values under the names the registry reading gives them, and what only
    # PowerShell is told beside them (collect/security.py reads both)
    if "registry" in told or "bitlocker" in told or "defender" in told:
        registry = told.get("registry") or {}
        secure = {"values": dict(registry.get("values") or {}), "present": list(_texts(registry.get("present"))), "times": {}, "smbios_security": None, "via": "powershell",
                  "elevated": bool(told.get("elevated"))}
        boot = (told.get("bootstatus") or {}).get("BootStatus")
        if boot not in (None, ""):
            secure["values"]["bitlocker.BootStatus"] = str(boot)
            if "bitlocker" not in secure["present"]:
                secure["present"].append("bitlocker")
        volumes = _volumes(told)
        if volumes is not None:
            secure["volumes"] = volumes
        elif "bitlocker" in errors:
            secure["volumes_error"] = str(errors["bitlocker"])[:200]
        if told.get("fve"):
            secure["fve"] = {key: str(value) for key, value in told["fve"].items()}
        if isinstance(told.get("tpm"), dict):
            secure["tpm"] = {**told["tpm"], "Spec": str(told.get("tpm_spec") or "")}
        elif "tpm" in errors:
            secure["tpm_error"] = str(errors["tpm"])[:200]
        if isinstance(told.get("defender"), dict):
            secure["defender"] = dict(told["defender"])
            updated = _epoch(told["defender"].get("Updated", ""))
            if updated:
                secure["times"]["defender.SignaturesLastUpdated"] = updated
        if isinstance(told.get("firewall"), list):
            secure["firewall"] = [{"name": str(item.get("Name", "")), "on": str(item.get("Enabled", "")).lower() in ("true", "1")} for item in told["firewall"] if isinstance(item, dict)]
        if told.get("w32tm"):
            secure["w32tm"] = [str(row)[:200] for row in _texts(told["w32tm"])][:20]
        if isinstance(told.get("services"), list):
            secure["services"] = {str(item.get("Name", "")): {"status": str(item.get("Status", "")), "start": str(item.get("Start", ""))} for item in told["services"] if isinstance(item, dict)}
        if isinstance(told.get("hotfix"), dict):
            secure["hotfix"] = {"count": told["hotfix"].get("Count"), "last": str(told["hotfix"].get("Last") or ""), "id": str(told["hotfix"].get("Id") or ""),
                                # (5.7) the newest updates, newest first, for the machine's page
                                "list": [{"id": str(item.get("Id") or "")[:40], "on": str(item.get("On") or "")[:30], "what": str(item.get("What") or "")[:80],
                                          "by": str(item.get("By") or "")[:80]} for item in reversed(told["hotfix"].get("List") or []) if isinstance(item, dict)][:15]}
        if told.get("administrators") is not None:
            secure["administrators"] = _texts(told.get("administrators"))[:40]
        if isinstance(told.get("secure_boot"), bool):
            secure["secure_boot"] = told["secure_boot"]
        if isinstance(told.get("listening"), (list, dict)):
            # (5.7) what it listens on (ports/listening.py reads it); a list of one comes as one object
            secure["listening"] = [item for item in (told["listening"] if isinstance(told["listening"], list) else [told["listening"]]) if isinstance(item, dict)][:800]
        if isinstance(told.get("accounts"), dict):
            from directory.hostscan import from_powershell      # (5.7)

            secure["accounts"] = from_powershell(told["accounts"])
        _update_source(told, errors, secure)
        reading.security = secure
    # what only this way of reading brings, for the pages that show a machine in full
    network = []
    for item in told.get("network") or []:
        if not isinstance(item, dict):
            continue
        addresses, masks = _texts(item.get("IP")), _texts(item.get("Mask"))
        network.append({"name": str(item.get("Name") or ""), "mac": str(item.get("MAC") or "").lower().replace("-", ":"),
                        "addresses": [f"{address}/{_prefix(masks[index]) if index < len(masks) else ''}".rstrip("/") for index, address in enumerate(addresses)],
                        "gateways": _texts(item.get("Gateway")), "dns": _texts(item.get("DNS")), "dhcp": bool(item.get("DHCP")),
                        "dhcp_server": str(item.get("DHCPServer") or ""), "suffix": str(item.get("Suffix") or "")})
    reading.extra = {
        "network": network,
        "volumes": [{"id": str(v.get("Id") or ""), "fs": str(v.get("FS") or ""), "size": _number(v.get("Size")), "free": _number(v.get("Free")), "label": str(v.get("Label") or "")}
                    for v in told.get("volumes") or [] if isinstance(v, dict)],
        "disks": [{"model": " ".join(str(d.get("Model") or "").split()), "size": _number(d.get("Size")), "serial": str(d.get("Serial") or "").strip(), "bus": str(d.get("Bus") or "")}
                  for d in told.get("disks") or [] if isinstance(d, dict)],
        "serial": str(machine.get("Serial") or ""), "hardware_id": str(machine.get("Uuid") or ""), "chassis": str(machine.get("Chassis") or ""), "asset_tag": str(machine.get("AssetTag") or ""),
        "cpu": " ".join(str(machine.get("Cpu") or "").split()), "memory": _number(machine.get("Memory")), "processors": _number(machine.get("Processors")),
        "booted": str(machine.get("Booted") or ""), "installed": str(machine.get("Installed") or ""), "domain_joined": bool(machine.get("PartOfDomain")),
        "domain": str(machine.get("Domain") or ""), "account": str(told.get("user") or ""), "elevated": bool(told.get("elevated")),
    }
    for part, why in sorted(errors.items()):
        if part in ("secureboot", "bitlocker", "bitlocker_cim", "tpm", "tpm_spec", "administrators", "store") and not told.get("elevated"):
            continue                    # said once, below, instead of once for each part
        if part in ("secureboot", "bitlocker_cim", "tpm_spec"):
            continue                    # a machine without that (a legacy BIOS, no TPM) is not an error
        reading.notes.append(f"{part.replace('_', ' ')} was not read: {str(why)[:160]}")
    if security_asked(told) and not told.get("elevated"):
        reading.notes.append("the scan account is not an administrator on this host: BitLocker, the TPM and Secure Boot are only told to one")
    return reading


def _clean(value):
    """The answer without what Windows pads some of its strings with (a TPM's version comes with NULs after it)."""
    if isinstance(value, str):
        return value.replace("\x00", "").strip() if "\x00" in value else value
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {key: _clean(item) for key, item in value.items()}
    return value


def security_asked(told: dict) -> bool:
    return "registry" in told or "services" in told or "firewall" in told


def _number(value) -> int:
    try:
        return int(str(value).strip() or 0)
    except ValueError:
        return 0


def _prefix(mask: str) -> str:
    """'255.255.255.0' -> '24'; an IPv6 prefix length is given as it is ('64')."""
    if "." not in mask:
        return mask
    try:
        return str(sum(bin(int(part)).count("1") for part in mask.split(".")))
    except ValueError:
        return ""


# What Windows calls the states of a BitLocker volume, where it gives numbers (Win32_EncryptableVolume) and not words.
_CONVERSION = {"0": "FullyDecrypted", "1": "FullyEncrypted", "2": "EncryptionInProgress", "3": "DecryptionInProgress", "4": "EncryptionPaused", "5": "DecryptionPaused"}
_METHOD = {"0": "None", "1": "Aes128Diffuser", "2": "Aes256Diffuser", "3": "Aes128", "4": "Aes256", "5": "HardwareEncryption", "6": "XtsAes128", "7": "XtsAes256"}
_VOLUME_TYPE = {"0": "OperatingSystem", "1": "Data", "2": "Data"}


def _volumes(told: dict) -> list[dict] | None:
    """The BitLocker state of every volume, in one shape whichever way Windows told it; None when it told nothing."""
    out = []
    if isinstance(told.get("bitlocker"), list):
        for item in told["bitlocker"]:
            if isinstance(item, dict) and item.get("Mount"):
                out.append({"mount": str(item["Mount"]), "type": str(item.get("Type") or ""), "status": str(item.get("Status") or ""),
                            "protection": str(item.get("Protection") or "").lower() in ("on", "1"), "percent": _number(item.get("Percent")), "method": str(item.get("Method") or ""),
                            "locked": str(item.get("Lock") or "").lower() == "locked", "protectors": _texts(item.get("Protectors"))})
        return out
    if isinstance(told.get("bitlocker_cim"), list):
        for item in told["bitlocker_cim"]:
            if isinstance(item, dict) and item.get("Mount"):
                status = _CONVERSION.get(str(item.get("Conversion")), "")
                out.append({"mount": str(item["Mount"]), "type": _VOLUME_TYPE.get(str(item.get("Type")), ""), "status": status,
                            "protection": str(item.get("Protection")) == "1", "percent": 100 if status == "FullyEncrypted" else 0,
                            "method": _METHOD.get(str(item.get("Method")), ""), "locked": False, "protectors": []})
        return out
    return None


def run(address: str, username: str, domain: str, secret: str, *, key_file: str = "", port: int = 22, software: bool = True, hardware: bool = True,
        work_dir: Path, user_installs: bool = True, store: str = "apps", timeout: int = 240, connect_timeout: int = 10, accept: bool = True,
        login_only: bool = False, security: bool = False) -> windows.Reading:
    """Log in to one Windows host over SSH and read it. Never raises for what a host does: the Reading says what
    happened, in the same words and the same fields as the reading over SMB."""
    reading = windows.Reading()
    remote = f"echo {linux.LOGIN_OK}" if login_only else REMOTE
    feed = None if login_only else script(software, hardware, security, user_installs, store).encode("utf-8")
    seen, out, _code, err = linux.session(address, ssh_name(username, domain), secret, remote, key_file=key_file, port=port, work_dir=work_dir, timeout=timeout,
                                          connect_timeout=connect_timeout, accept=accept, feed=feed)
    reading.ok, reading.counted, reading.unreachable, reading.detail = seen.ok, seen.counted, seen.unreachable, seen.detail
    reading.key_changed = seen.key_changed
    if seen.detail.startswith("The login was refused"):
        reading.detail = seen.detail
    if not seen.ok or out is None or login_only:
        return reading
    parse(out, reading, software=software)
    if reading.raw is None and not reading.detail:
        reading.detail = f"PowerShell did not answer on this host ({err or 'nothing was printed'})."
    return reading
