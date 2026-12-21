#!/usr/bin/env python3
"""swb_win.py - what a scan reads from a Windows host, and everything done with it here
on the controller. The Windows counterpart of swb_rpm.py.

A Windows host is not reached over SSH. The scan logs in over SMB (TCP 445) with the
account set for it, as a credentialed ACAS scan does, and asks the host's Remote Registry
service for these keys, all opened read-only (lib/swb_smb.py is the whole conversation):

  HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion
        the edition, release and build of Windows, and when it was installed
  HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment
        PROCESSOR_ARCHITECTURE
  HKLM\\SOFTWARE\\Microsoft\\Cryptography
        MachineGuid, which tells two machines with the same name apart
  HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall
  HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall
        the installed software: what Programs and Features lists, and the components
        it leaves out. The second key holds 32-bit software on 64-bit Windows
  HKU\\<user>\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall
        software installed for one user only, for the users whose part of the registry
        is loaded at that moment (those logged in)
  HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore
  HKLM\\SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages
        the Store apps (Calculator, Sticky Notes, Weather, a program from the Microsoft
        Store). Windows keeps these apart from the list above: an app is a package, and
        these keys hold one subkey per package, named after it. Only those names are
        read, no value of them. The first holds the packages set up for every user, those
        that came with Windows, and those registered for each user (a list per user,
        logged in or not); the second every package there is on the host

Nothing is written, copied or installed on the host, and no command runs there. The tool
starts no service: where Remote Registry is set to start on demand (the default on Windows
Server), Windows itself starts it when its pipe is opened, and stops it again when idle;
where it is stopped or disabled, the host is reported as not collected, with that reason.
Everything else is worked out here, from those values:

  operating system  "Microsoft" and the registry's ProductName, corrected for Windows 11
                    (whose registry still says Windows 10); the release (22H2, 21H2,
                    1809) as the OS version, and the full build (10.0.19045.3803) as the
                    version of the operating system's own row
  host name         the name the host gives for itself when it answers the login
                    (its DNS name), lower case; else as for Linux hosts: the previous
                    scan, the name it is listed by, DNS, the address
  software          one row per name, version and architecture. Publisher is the
                    vendor, InstallDate the install date (the registry key's last
                    change when it has none, as Programs and Features does)
  Store apps        a package's name says what it is: Microsoft.WindowsCalculator_
                    11.2405.2.0_x64__8wekyb3d8bbwe is the package Microsoft.Windows
                    Calculator, version 11.2405.2.0, for x64, of the publisher
                    8wekyb3d8bbwe (Microsoft). The row's name is the package's, as
                    Get-AppxPackage and ACAS give it; what the Start menu calls the
                    well-known ones is in its summary. An app is one user's when a user
                    has it registered and it is not set up for every user; a package set
                    up for no user at all is not listed

The inventory written has the layout of every other inventory (swb_rpm.py), with rows of
type "win" where an RPM-based host has "rpm", so reports, history, comparisons and
combined reports work the same for both. A "win" row has no build time, build host or
signing key; its last column says "user" when the program is installed in one user's
profile and not for everyone.

As a script it reads one host, for trying a host out by hand. It makes one login, outside
the menu's lockout protection:

    python3 swb_win.py --host ws01.example.com --user 'CORP\\svc_scan'

Standard library only, Python 3.6+.
"""

import calendar
import os
import re
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:                # run as a script with python3 -I, which leaves this folder off the path
    sys.path.insert(0, HERE)

import swb_rpm  # noqa: E402
import swb_smb  # noqa: E402

SOURCE = "winreg"                       # the "collector" value of inventories made here
ROW_TYPE = "win"
VENDOR = "Microsoft Corporation"
OS_KEY = u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
OS_VALUES = ("ProductName", "DisplayVersion", "ReleaseId", "CurrentBuildNumber", "CurrentBuild", "UBR",
             "CurrentMajorVersionNumber", "CurrentMinorVersionNumber", "CurrentVersion", "CSDVersion", "InstallDate")
ARCH_KEY = u"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
GUID_KEY = u"SOFTWARE\\Microsoft\\Cryptography"
NAME_KEY = u"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"
UNINSTALL = u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
UNINSTALL_32 = u"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
USER_UNINSTALL = u"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
SOFTWARE_VALUES = ("DisplayVersion", "Publisher", "InstallDate", "SystemComponent", "ParentKeyName", "Comments")
# Store apps (AppX and MSIX packages) are not in the Uninstall keys. Each of these keys has one subkey per package,
# named after it. Under the first: Applications (the packages set up for every user), InboxApplications (those that
# came with Windows) and a list per user, named by the user's SID (the packages registered for that user, logged in
# or not). The second lists every package there is on the machine, registered for someone or not.
APPX_STORE = u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore"
APPX_MACHINE = (u"SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\"
                u"PackageRepository\\Packages")
KEYS_READ = ("HKLM\\" + OS_KEY, "HKLM\\" + ARCH_KEY, "HKLM\\" + GUID_KEY, "HKLM\\" + UNINSTALL, "HKLM\\" + UNINSTALL_32)
USER_KEY_READ = "HKU\\<user>\\" + USER_UNINSTALL                # with "Also software installed for one user"
STORE_KEYS_READ = ("HKLM\\" + APPX_STORE, "HKLM\\" + APPX_MACHINE)   # unless Store apps are "Not listed"
_USER_SID = re.compile(r"^S-1-(5-21|12-1)-[0-9-]+$")           # people's accounts: not services, not *_Classes
MAX_PROFILES = 500
MAX_SOFTWARE = 50000                    # installed programs; and Store app packages, all their lists together
# The Store apps registered for each user are one registry list per user that ever logged in, read in full: on a
# shared host with hundreds of profiles that is thousands of registry calls. With more profiles than this none of
# those lists is read, and no Store app of the host is then known as one user's.
MAX_STORE_PROFILES = 25

# System > Settings > Windows Options > Software listed
SCOPES = (("components", "Programs and their components (as the ACAS software list)",
           "Everything with a name, apart from updates listed under a program"),
          ("programs", "Only what Programs and Features shows", "Leaves out components that Windows hides there"),
          ("all", "Everything, updates too", "Also each update and hotfix that is listed under a program"))
# System > Settings > Windows Options > Store apps
STORE = (("apps", "Apps (Calculator, Sticky Notes, a program from the Store)",
          "Not the runtimes that apps share, nor the apps that are part of Windows itself"),
         ("all", "Apps, their runtimes and the apps that are part of Windows",
          "Every package, as Get-AppxPackage -AllUsers and ACAS plugin 85736 list them"),
         ("no", "Not listed", "Only the registry's list of installed software, as before 3.2"))
ARCHES = {"amd64": "x64", "x86": "x86", "arm64": "arm64", "ia64": "ia64", "arm": "arm"}
PER_USER = "user"                       # last column of a row: installed in one user's profile, not for all users
NOTE_COMPONENT = "Component that Programs and Features does not show"
_CONTROL = re.compile(u"[\x00-\x1f\x7f]+")
_SPACES = re.compile(r"\s+")
_DATE8 = re.compile(r"^(\d{4})(\d{2})(\d{2})$")

# --- Store apps. These three tables are also in files/collect_software.ps1: change both, or a host collected by
# hand and the same host scanned will differ.
APPX_ARCHES = ("x64", "x86", "arm64", "arm", "neutral")
_APPX_VERSION = re.compile(r"^\d+(\.\d+){1,3}$")
_APPX_PUBLISHER = re.compile(r"^[0-9a-z]{13}$")
WINDOWS_PUBLISHER = "cw5n1h2txyewy"     # the publisher of the apps that are part of Windows itself
# A package names its publisher by a digest of the publisher's certificate, not by name. The well-known ones:
STORE_PUBLISHERS = {
    "8wekyb3d8bbwe": VENDOR, "cw5n1h2txyewy": VENDOR, "yxz26nhyzhsrt": VENDOR, "kzf8qxf38zg5c": "Skype",
    "79rhkp1fndgsc": "Canonical Group Limited", "zpdnekdrzrea0": "Spotify AB", "qbz5n2kfra8p0": "Python Software Foundation",
    "8xx8rvfyw5nnt": "Meta Platforms, Inc.", "mcm4njqhnhss8": "Netflix, Inc.",
}
# Packages that are not apps but what apps run on. A name that begins with one of these:
STORE_RUNTIMES = (
    "microsoft.vclibs.", "microsoft.net.native.framework.", "microsoft.net.native.runtime.", "microsoft.net.coreruntime.",
    "microsoft.net.coreframework.", "microsoft.ui.xaml.", "microsoft.windowsappruntime.", "microsoft.winappruntime.ddlm.",
    "microsoftcorporationii.winappruntime.", "microsoft.directxruntime", "microsoft.services.store.engagement",
    "microsoft.advertising.xaml", "microsoft.winjs.", "microsoft.media.playreadyclient", "microsoft.widgetsplatformruntime",
)
# Parts of Windows that Microsoft publishes under its Store publisher id (8wekyb3d8bbwe) rather than Windows' own, and
# that are not listed as having come with Windows: the Start menu of Windows 11, its compatibility fixes. A name that
# begins with one of these:
STORE_SYSTEM = ("microsoft.startexperiencesapp", "microsoft.applicationcompatibilityenhancements")
# What the Start menu calls the well-known packages, for a row's summary. The row's name stays the package's.
STORE_NAMES = {
    "microsoft.windowscalculator": "Calculator", "microsoft.microsoftstickynotes": "Sticky Notes",
    "microsoft.bingweather": "Weather", "microsoft.bingnews": "News", "microsoft.bingsearch": "Bing Search",
    "microsoft.windowsnotepad": "Notepad", "microsoft.paint": "Paint", "microsoft.mspaint": "Paint 3D",
    "microsoft.windows.photos": "Photos", "microsoft.windowscamera": "Camera", "microsoft.windowsalarms": "Clock",
    "microsoft.windowsmaps": "Maps", "microsoft.windowssoundrecorder": "Sound Recorder",
    "microsoft.screensketch": "Snipping Tool", "microsoft.windowsstore": "Microsoft Store",
    "microsoft.storepurchaseapp": "Store Experience Host", "microsoft.desktopappinstaller": "App Installer (winget)",
    "microsoft.windowsterminal": "Terminal", "microsoft.zunemusic": "Media Player", "microsoft.zunevideo": "Movies & TV",
    "microsoft.gethelp": "Get Help", "microsoft.getstarted": "Tips", "microsoft.windowsfeedbackhub": "Feedback Hub",
    "microsoft.yourphone": "Phone Link", "microsoft.people": "People",
    "microsoft.windowscommunicationsapps": "Mail and Calendar", "microsoft.outlookforwindows": "Outlook",
    "microsoft.todos": "Microsoft To Do", "microsoft.powerautomatedesktop": "Power Automate",
    "microsoft.microsoftsolitairecollection": "Solitaire & Casual Games", "microsoft.microsoftofficehub": "Microsoft 365",
    "microsoft.office.onenote": "OneNote", "microsoft.skypeapp": "Skype", "microsoftteams": "Microsoft Teams",
    "msteams": "Microsoft Teams", "microsoft.gamingapp": "Xbox", "microsoft.xboxapp": "Xbox Console Companion",
    "microsoft.xboxgamingoverlay": "Game Bar", "microsoft.xboxgameoverlay": "Game Bar plug-in",
    "microsoft.xboxidentityprovider": "Xbox Identity Provider", "microsoft.xboxspeechtotextoverlay": "Xbox speech window",
    "microsoft.xbox.tcui": "Xbox TCUI", "microsoft.549981c3f5f10": "Cortana", "microsoft.copilot": "Copilot",
    "microsoft.windows.devhome": "Dev Home", "microsoft.sechealthui": "Windows Security",
    "microsoft.microsoft3dviewer": "3D Viewer", "microsoft.mixedreality.portal": "Mixed Reality Portal",
    "microsoft.whiteboard": "Whiteboard", "microsoft.heifimageextension": "HEIF Image Extensions",
    "microsoft.hevcvideoextension": "HEVC Video Extensions", "microsoft.webpimageextension": "WebP Image Extensions",
    "microsoft.webmediaextensions": "Web Media Extensions", "microsoft.vp9videoextensions": "VP9 Video Extensions",
    "microsoft.av1videoextension": "AV1 Video Extension", "microsoft.rawimageextension": "Raw Image Extension",
    "microsoft.mpeg2videoextension": "MPEG-2 Video Extension", "clipchamp.clipchamp": "Clipchamp",
    "microsoftcorporationii.quickassist": "Quick Assist", "microsoftcorporationii.microsoftfamily": "Microsoft Family",
    "microsoftwindows.client.webexperience": "Widgets", "windows.immersivecontrolpanel": "Settings",
    "microsoft.windows.startmenuexperiencehost": "Start menu",
    "microsoft.microsoftedge": "Microsoft Edge (legacy)", "microsoft.microsoftedge.stable": "Microsoft Edge",
    "microsoft.windows.search": "Windows Search", "microsoft.windows.cortana": "Cortana",
    "microsoft.avcencodervideoextension": "AVC Encoder Video Extension", "microsoft.startexperiencesapp": "Windows 11 Start menu",
    "microsoft.applicationcompatibilityenhancements": "Application Compatibility Enhancements",
    "microsoft.widgetsplatformruntime": "Widgets Platform Runtime",
}
STORE_NOTES = {"app": "Microsoft Store app", "runtime": "Runtime that Microsoft Store apps share",
               "system": "App that is part of Windows"}
# What the settings leave out of a host's software, as software_rows counts it: (its key, what the scan log calls it)
LEFT_OUT = (("updates", "updates"), ("components", "hidden components"),
            ("store_other", "runtimes of Store apps and apps that are part of Windows"),
            ("store_user", "Store apps installed for one user"))


def describe_keys(store="apps", user_installs=True):
    """The keys a scan with these settings reads, one per line, for the scan log and the review screens."""
    return list(KEYS_READ) + ([USER_KEY_READ] if user_installs else []) + (list(STORE_KEYS_READ) if store != "no" else [])


# --------------------------------------------------------------------------- reading a host
def _registry_pipe(c):
    """Opens the winreg pipe. A Remote Registry service that starts on demand (the default on servers) needs a
    moment after the first try wakes it."""
    status = fid = None
    for attempt in range(6):
        status, fid = yield from c.pipe_status("winreg")
        if status == swb_smb.STATUS_OK:
            return fid
        starting = status in (swb_smb.STATUS_PIPE_NOT_AVAILABLE, swb_smb.STATUS_PIPE_BUSY)
        if not starting and not (status == swb_smb.STATUS_OBJECT_NAME_NOT_FOUND and attempt < 2):
            break                           # "not found" gets two more tries; a service that is disabled stays so
        if attempt == 0:
            yield ("log", "the Remote Registry service did not answer at once; giving it a moment to start")
        yield ("wait", 1.0)
    if status in (swb_smb.STATUS_PIPE_NOT_AVAILABLE, swb_smb.STATUS_PIPE_BUSY, swb_smb.STATUS_OBJECT_NAME_NOT_FOUND):
        raise swb_smb.SmbError("the Remote Registry service is not running on this host (stopped or disabled). "
                               "ACAS needs the same service", status)
    if status == swb_smb.STATUS_ACCESS_DENIED:
        raise swb_smb.SmbError("the account may not use the Remote Registry service on this host (it must be an "
                               "administrator there, as for ACAS)", status)
    raise swb_smb.SmbError("could not reach the Remote Registry service: %s" % swb_smb.status_text(status), status)


def _software(reg, parent, view, data):
    """Every subkey of an Uninstall key that has a DisplayName."""
    for name, written in (yield from reg.subkeys(parent)):
        key, error = yield from reg.open_key(parent, name)
        if not key:
            if error != swb_smb.ERROR_FILE_NOT_FOUND:      # not found: removed since it was listed
                data["unreadable"] += 1
            continue
        display = yield from reg.text(key, "DisplayName")
        if display:
            entry = {"key": name, "view": view, "written": written, "DisplayName": display}
            for value in SOFTWARE_VALUES:
                entry[value] = yield from reg.text(key, value)
            if not entry["DisplayVersion"]:
                major = yield from reg.text(key, "VersionMajor")
                minor = yield from reg.text(key, "VersionMinor")
                if major.isdigit():
                    entry["DisplayVersion"] = "%s.%s" % (major, minor if minor.isdigit() else "0")
            if entry["ParentKeyName"]:
                entry["ParentDisplayName"] = yield from reg.text(key, "ParentDisplayName")
            data["software"].append(entry)
            if len(data["software"]) > MAX_SOFTWARE:
                raise swb_smb.SmbError("the host lists more than %d installed programs" % MAX_SOFTWARE)
        yield from reg.close_key(key)


def _open_list(reg, parent, path, shown, data):
    """Opens one of the lists of Store app packages: -> (its handle or None, whether all is well). One that is not
    there is passed over in silence (a Windows without Store apps); one the account may not open is counted among
    the keys that could not be opened, and said."""
    key, error = yield from reg.open_key(parent, path)
    if key or error in (swb_smb.ERROR_FILE_NOT_FOUND, swb_smb.ERROR_KEY_DELETED):
        return key, True
    data["unreadable"] += 1
    data["store_unread"] += 1
    yield ("log", "the Store apps under %s were not read: %s" % (shown, swb_smb.werror_text(error)))
    return None, False


def _list_names(reg, key, shown, data):
    """-> (the names an open list holds, with their last-write times; whether it was listed to its end). The host
    may stop a listing short (a key rewritten by a Store update as it is read, a limit of its own): what it listed
    is used, and it is said. The lists hold MAX_SOFTWARE packages between them at most."""
    room = MAX_SOFTWARE - len(data["store"])
    if room <= 0:
        names, error = [], swb_smb.ERROR_TOO_MANY
    else:
        names, error = yield from reg.subkeys_partial(key, room)
    if error:
        data["store_cut"] += 1
        why = ("the host lists more than %d Store app packages in all" % MAX_SOFTWARE) if error == swb_smb.ERROR_TOO_MANY \
            else swb_smb.werror_text(error)
        yield ("log", "the Store apps under %s were not all listed (%s): what was listed is used" % (shown, why))
    return names, not error


def _packages(reg, parent, path, shown, where, data):
    """The Store app packages one list holds, into data["store"] as (full name, which list, when written): one
    subkey each, named after the package, and only the names are read. Reading a list must never cost the host its
    scan. -> whether the list was read whole (a list that is not there was: there is nothing in it to miss)."""
    key, well = yield from _open_list(reg, parent, path, shown, data)
    if not key:
        return well
    data["store_lists"] += 1
    names, whole = yield from _list_names(reg, key, shown, data)
    for name, written in names:
        data["store"].append((name, where, written))
    yield from reg.close_key(key)
    return whole


def read_host(c, user_installs=True, store="apps"):
    """Generator, for a logged-in swb_smb.Client: everything a scan reads from the host. user_installs: also the
    software in each logged-in user's registry; store: the Store apps setting (STORE), whose lists are not read
    when it is "no". Returns a dict with names, dialect, os (value name -> text), arch, machine_guid, hostname,
    domain, software (a list of dicts), unreadable (keys that could not be opened), profiles (user registries read),
    calls, and of the Store app packages: store ((full name, which list, when written) each), store_lists (lists
    read), store_unread (lists the account could not open), store_cut (lists not listed to their end), store_skipped
    (user profiles whose lists were not read: more than MAX_STORE_PROFILES) and store_known (the host's record of
    who has which package was read whole)."""
    yield from c.tree_connect("IPC$")
    fid = yield from _registry_pipe(c)
    yield from c.bind(fid, swb_smb.WINREG_UUID, swb_smb.WINREG_VERSION)
    reg = swb_smb.Registry(c, fid)
    hklm = yield from reg.open_hive("HKLM")
    data = {"names": dict(c.names), "dialect": c.dialect, "os": {}, "arch": "", "machine_guid": "", "hostname": "",
            "domain": "", "software": [], "unreadable": 0, "profiles": 0, "calls": 0, "store": [], "store_lists": 0,
            "store_unread": 0, "store_cut": 0, "store_skipped": 0, "store_known": False}

    def values(path, names, into):
        key, _error = yield from reg.open_key(hklm, path)
        if key:
            for name in names:
                into[name] = yield from reg.text(key, name)
            yield from reg.close_key(key)

    yield from values(OS_KEY, OS_VALUES, data["os"])
    found = {}
    yield from values(ARCH_KEY, ("PROCESSOR_ARCHITECTURE",), found)
    yield from values(GUID_KEY, ("MachineGuid",), found)
    if not (data["names"].get("dns_computer") or data["names"].get("computer")):
        yield from values(NAME_KEY, ("Hostname", "Domain"), found)      # only when the login did not tell
    data.update(arch=found.get("PROCESSOR_ARCHITECTURE", ""), machine_guid=found.get("MachineGuid", ""),
                hostname=found.get("Hostname", ""), domain=found.get("Domain", ""))

    views = 0
    for view, path in (("64", UNINSTALL), ("32", UNINSTALL_32)):
        key, error = yield from reg.open_key(hklm, path)
        if not key:
            if error == swb_smb.ERROR_ACCESS_DENIED:
                raise swb_smb.SmbError("the account may not read the list of installed software on this host: access "
                                       "denied (it must be an administrator there, as for ACAS)",
                                       swb_smb.STATUS_ACCESS_DENIED)
            continue
        views += 1
        yield from _software(reg, key, view, data)
        yield from reg.close_key(key)
    if not views:
        raise swb_smb.SmbError("this host's registry has no list of installed software: it does not look like Windows")
    if store != "no":
        # The lists of Store app packages, one subkey per package. "machine": every package there is on the host.
        # Under AppxAllUserStore: "all", set up for every user; "inbox", came with Windows; "user", registered for
        # one user, a list per user, logged in or not. None of them may cost the host its scan: a list that is not
        # there, that the account may not open or that the host stops short is passed over, counted and said.
        yield from _packages(reg, hklm, APPX_MACHINE, "HKLM\\" + APPX_MACHINE, "machine", data)
        shown = "HKLM\\" + APPX_STORE
        key, whole = yield from _open_list(reg, hklm, APPX_STORE, shown, data)
        if key:
            lists, listed = yield from _list_names(reg, key, shown, data)
            whole = whole and listed
            sids = []
            for name, _written in lists:
                where = {"applications": "all", "inboxapplications": "inbox"}.get(name.lower())
                if where:
                    ok = yield from _packages(reg, key, name, shown + "\\" + name, where, data)
                    whole = whole and ok
                elif _USER_SID.match(name):
                    sids.append(name)
            if len(sids) > MAX_STORE_PROFILES:
                data["store_skipped"] = len(sids)
                whole = False
                yield ("log", "the Store apps registered for each user were not read: %d user profiles, more than %d; "
                              "none of the host's Store apps is then known as one user's" % (len(sids), MAX_STORE_PROFILES))
            else:
                for sid in sids:
                    ok = yield from _packages(reg, key, sid, shown + "\\" + sid, "user", data)
                    whole = whole and ok
            yield from reg.close_key(key)
            data["store_known"] = whole           # who has which package: known only when all of this was read, whole
    yield from reg.close_key(hklm)

    if user_installs:
        try:
            users = yield from reg.open_hive("HKU")
        except swb_smb.SmbError as exc:
            users = None
            yield ("log", "software installed for single users was not read: %s" % exc)
        if users:
            for sid, _written in (yield from reg.subkeys(users, MAX_PROFILES)):
                if not _USER_SID.match(sid):
                    continue
                key, _error = yield from reg.open_key(users, u"%s\\%s" % (sid, USER_UNINSTALL))
                if key:
                    data["profiles"] += 1
                    yield from _software(reg, key, "user", data)
                    yield from reg.close_key(key)
            yield from reg.close_key(users)
    yield from c.close(fid)
    data["calls"] = reg.calls
    return data


def scan(c, purpose="collect", user_installs=True, store="apps"):
    """The whole conversation with one host, for whoever drives it (swb_engine, or run_blocking here).
    purpose "reset": only the login, which is what clears the failed-login count. user_installs and store as for
    read_host: the settings, store by the Store apps setting's own word (STORE)."""
    yield from c.connect()
    yield ("turn",)
    yield from c.login()
    data = None
    if purpose == "collect":
        data = yield from read_host(c, user_installs, store)
    yield from c.logoff()
    return data


# --------------------------------------------------------------------------- what the values mean
def clean(text, most=400):
    """A registry string as one line of plain text: it goes into a tab-separated file and a report. What a program
    says about itself is whatever its installer wrote, and the CSV reports are opened in Excel: a value that starts
    like a formula is kept as text (as the other CSV files do)."""
    text = _SPACES.sub(" ", _CONTROL.sub(" ", u"%s" % (text or ""))).strip()[:most]
    if text[:1] in ("=", "@") or (text[:1] in ("+", "-") and not text[1:2].isdigit()):
        text = "'" + text
    return text


def os_identity(data):
    """name, version (the release), build (the full version), vendor, arch and install time of the host's Windows."""
    v = data.get("os") or {}
    digits = lambda name: v.get(name, "") if (v.get(name, "") or "").isdigit() else ""
    product = clean(v.get("ProductName"))
    build = digits("CurrentBuildNumber") or digits("CurrentBuild")
    if digits("CurrentMajorVersionNumber"):
        base = "%s.%s" % (v["CurrentMajorVersionNumber"], digits("CurrentMinorVersionNumber") or "0")
    else:
        base = clean(v.get("CurrentVersion"))            # 6.3 and earlier
    full = ".".join(x for x in (base, build, digits("UBR")) if x)
    # Windows 11 kept "Windows 10" in this value; the build number is what tells them apart.
    if product.startswith("Windows 10") and build and int(build) >= 22000:
        product = "Windows 11" + product[len("Windows 10"):]
    if not product:
        name = "Microsoft Windows"                      # no ProductName: every Windows has one, so this is unusual
    else:
        name = product if product.lower().startswith("microsoft") else "Microsoft " + product
    release = clean(v.get("DisplayVersion")) or clean(v.get("ReleaseId"))
    if not release:
        release = " ".join(x for x in (base, clean(v.get("CSDVersion"))) if x)
    arch = (data.get("arch") or "").strip().lower()
    if not arch and any(e["view"] == "32" for e in data.get("software", ())):
        arch = "amd64"                                  # it has a 32-bit view, so it is 64-bit
    return {"name": name, "version": release or "Unknown", "build": full, "vendor": VENDOR,
            "arch": ARCHES.get(arch, arch), "install": digits("InstallDate"), "known": bool(product)}


def install_epoch(text, written=0):
    """InstallDate (YYYYMMDD) -> epoch text at noon UTC, so it is that date in every time zone the controller
    could be in. Without one, the registry key's last change, which is what Programs and Features shows."""
    m = _DATE8.match((text or "").strip())
    if m:
        year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if 1980 <= year <= 2200 and 1 <= month <= 12 and 1 <= day <= 31:
            try:
                return str(calendar.timegm((year, month, day, 12, 0, 0, 0, 0, 0)))
            except (ValueError, OverflowError):
                pass
    return str(int(written)) if written else ""


def _is_set(text):
    return (text or "").strip() not in ("", "0")


def package_identity(full):
    """The full name of a Store app package -> (name, version, architecture, resource, publisher id), or None when
    it is not one. Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe: the fourth part is blank for the
    package of an app, "~" for the bundle it came in, and names the language or screen scale of a resource pack."""
    parts = (u"%s" % (full or "")).strip().split("_")
    if len(parts) != 5:
        return None
    name, version, arch, resource, publisher = parts
    arch, publisher = arch.lower(), publisher.lower()
    if not name or not _APPX_VERSION.match(version) or arch not in APPX_ARCHES or not _APPX_PUBLISHER.match(publisher):
        return None
    return name, version, arch, resource, publisher


def store_kind(name, publisher, part_of_windows=False):
    """"system": an app that is part of Windows (listed as having come with it, of Windows' own publisher, or one
    of STORE_SYSTEM); "runtime": what apps run on; "app": everything else."""
    low = name.lower()
    if part_of_windows or publisher == WINDOWS_PUBLISHER or low.startswith(STORE_SYSTEM):
        return "system"
    return "runtime" if low.startswith(STORE_RUNTIMES) else "app"


def store_packages(data):
    """The Store app packages of a host, each name, version and architecture once: a list of dicts with name,
    version, arch, publisher, written, kind ("app", "runtime" or "system"), per_user (an app a user has registered
    that is not set up for every user: someone installed it for themselves) and nobody (set up for no user at all:
    staged on the host, registered for no one). The registry lists a package in several places (every one on the
    machine, those set up for every user, each user's); a resource pack is part of its app, and the bundle an app
    came in is listed only where the app itself is not."""
    lists = {"machine": 0, "all": 1, "inbox": 2, "user": 3}
    everyone, inbox, users, apps, bundles = set(), set(), set(), {}, {}
    for full, where, written in sorted(data.get("store", ()), key=lambda e: lists.get(e[1], 9)):
        identity = package_identity(full)
        if not identity:
            continue
        name, version, arch, resource, publisher = identity
        family = (name.lower(), publisher)
        if where in ("all", "inbox"):
            everyone.add(family)
        if where == "inbox":
            inbox.add(family)
        if where == "user":
            users.add(family)
        if resource.lower().startswith("split."):
            continue
        found = (bundles if resource == "~" else apps).setdefault(family + (version, arch), {
            "name": name, "version": version, "arch": arch, "publisher": publisher, "written": 0})
        if written and not found["written"]:
            found["written"] = written
    have = set(key[:2] for key in apps)
    for key, bundle in bundles.items():
        if key[:2] not in have:
            apps[key] = bundle
    # Who has which package is known when the host's record of it was read whole (read_host), and it said something.
    known = bool(data.get("store_known") and everyone and users)
    out = []
    for key in sorted(apps):
        e, family = apps[key], key[:2]
        e["kind"] = store_kind(e["name"], e["publisher"], family in inbox)
        # One user's: an app someone registered for themselves, not set up for every user. A runtime or a part of
        # Windows is never one user's, whoever it was registered for: Windows put it there.
        e["per_user"] = known and e["kind"] == "app" and family not in everyone and family in users
        e["nobody"] = known and family not in everyone and family not in users
        out.append(e)
    return out


def software_rows(data, os_arch, scope="components", store="apps", user_installs=True):
    """The host's software as swb_rpm.Package rows, each name, version and architecture once, with the settings
    applied: scope and store (SCOPES, STORE) and whether software installed for one user is listed. Returns (rows,
    counts): the Store apps among the rows (store), what the settings left out (the keys of LEFT_OUT) and the Store
    packages set up for no user (store_nobody), which are nobody's software."""
    counts = {"updates": 0, "components": 0, "store_other": 0, "store_user": 0, "store_nobody": 0, "store": 0}
    rows, seen = [], set()
    order = {"64": 0, "32": 1, "user": 2}               # a program installed for everyone comes before one user's copy
    for e in sorted(data.get("software", ()), key=lambda e: order.get(e["view"], 3)):
        name = clean(e.get("DisplayName"), 300)
        if not name:
            continue
        update, component = bool(clean(e.get("ParentKeyName"))), _is_set(e.get("SystemComponent"))
        if update and scope != "all":
            counts["updates"] += 1
            continue
        if component and scope == "programs":
            counts["components"] += 1
            continue
        arch = {"64": os_arch or "x64", "32": "x86"}.get(e["view"], "")
        version = clean(e.get("DisplayVersion"), 120)
        if (name, version, arch) in seen:
            continue
        seen.add((name, version, arch))
        notes = []
        if update:
            notes.append("Update for %s" % (clean(e.get("ParentDisplayName"), 120) or clean(e.get("ParentKeyName"), 120)))
        elif component:
            notes.append(NOTE_COMPONENT)
        summary = clean(e.get("Comments"), 300)
        if notes:
            summary = ("%s (%s)" % (summary, "; ".join(notes))) if summary else "; ".join(notes)
        rows.append(swb_rpm.Package(name, version, arch, clean(e.get("Publisher"), 200), summary, "",
                                    install_epoch(e.get("InstallDate"), e.get("written", 0)), "", "",
                                    PER_USER if e["view"] == "user" else ""))
    for e in store_packages(data) if store != "no" else ():
        if e["nobody"]:
            counts["store_nobody"] += 1
            continue
        if e["per_user"] and not user_installs:
            counts["store_user"] += 1
            continue
        if store != "all" and e["kind"] != "app":
            counts["store_other"] += 1
            continue
        name = clean(e["name"], 300)
        if not name or (name, e["version"], e["arch"]) in seen:
            continue
        seen.add((name, e["version"], e["arch"]))
        called = STORE_NAMES.get(e["name"].lower(), "")
        if not called and e["name"].lower().startswith("microsoft.languageexperiencepack"):
            called = "Language pack"
        note = STORE_NOTES[e["kind"]]
        rows.append(swb_rpm.Package(name, e["version"], e["arch"], STORE_PUBLISHERS.get(e["publisher"], ""),
                                    "%s (%s)" % (called, note) if called else note, "",
                                    str(int(e["written"])) if e["written"] else "", "", "",
                                    PER_USER if e["per_user"] else ""))
        counts["store"] += 1
    return rows, counts


def left_out_text(counts):
    """What the settings left out of a host's software, as software_rows counted it, for the scan log and the
    command line: "3 updates, 2 hidden components", or "" when nothing was."""
    return ", ".join("%d %s" % (counts[key], what) for key, what in LEFT_OUT if counts.get(key))


def store_summary(facts):
    """What the scan log and the command line say about a host's Store apps, from make_inventory's facts: a list
    of clauses, each worth saying only when it is so."""
    said = []
    if facts["store"]:
        said.append("%d of its %d programs are Store apps" % (facts["store"], facts["packages"]))
    elif facts["store_missing"]:
        said.append("its registry has no list of Store apps")
    if facts["store_unread"]:
        said.append("%d of its lists of Store apps could not be opened" % facts["store_unread"])
    if facts["store_cut"]:
        said.append("%d of its lists of Store apps were not listed to their end" % facts["store_cut"])
    if facts["store_skipped"]:
        said.append("the Store apps of its %d user profiles were not read" % facts["store_skipped"])
    if facts["counts"]["store_nobody"]:
        said.append("%d Store packages set up for no user are not listed" % facts["counts"]["store_nobody"])
    return said


def own_name(data):
    """The host's name for itself, lower case: the DNS name from its login reply, else what its registry
    says, else its NetBIOS name. '' when it gave none worth using."""
    names = data.get("names") or {}
    candidates = [names.get("dns_computer", "")]
    if data.get("hostname"):
        candidates.append(".".join(x for x in (data["hostname"], data.get("domain", "")) if x))
    candidates.append(names.get("computer", ""))
    for name in candidates:
        name = swb_rpm.clean_field(name).strip().strip(".").lower()
        if name and name not in swb_rpm.GENERIC_HOSTNAMES and not swb_rpm.is_ipv4(name) and " " not in name:
            return name
    return ""


def make_inventory(data, target, previous=None, listed_names=(), dns_name="", addresses=(), collected=None,
                   scope="components", store="apps", user_installs=True):
    """What read_host() returned for one host -> (inventory text, facts). previous is swb_rpm.read_inventory()
    of the last inventory of the same address: used for the host name only when the host gave none, and only
    when it is the same installation. scope, store and user_installs: the settings, the same the host was read
    with (software_rows)."""
    osid = os_identity(data)
    packages, counts = software_rows(data, osid["arch"], scope, store, user_installs)
    host, source = own_name(data), "windows"
    prev = previous if swb_rpm.same_installation(previous, osid, packages) else None
    if not host:
        host, source = swb_rpm.choose_host_name(prev, listed_names, dns_name, target)
    host = swb_rpm.clean_field(host)
    ips = []
    for a in ([target] if swb_rpm.is_ipv4(target) else []) + list(addresses):
        a = a.strip()
        if swb_rpm.is_ipv4(a) and a not in ips:
            ips.append(a)
    machine_id = re.sub(r"[^0-9A-Za-z-]", "", data.get("machine_guid") or "").lower()
    fp = swb_rpm.fingerprint(packages + [swb_rpm.Package(osid["name"], osid["build"], osid["arch"], "", "", "",
                                                         osid["install"], "", "", "")])
    meta = [("collector", SOURCE), ("collected", str(int(collected or time.time()))), ("fqdn", host),
            ("ips", ",".join(ips)), ("machine_id", machine_id), ("target", target), ("name_source", source),
            ("rpmdb", fp), ("host_ips", ""), ("platform", "windows")]
    os_name, os_ver = clean(osid["name"]), clean(osid["version"])
    out = [swb_rpm.INV_HEADER, "#meta\t" + "\t".join("%s=%s" % (k, swb_rpm.clean_field(v)) for k, v in meta)]
    out.append("\t".join((host, os_name, os_ver, "os", os_name, clean(osid["build"]) or os_ver, osid["arch"],
                          osid["vendor"], "Operating system", "", osid["install"], "", "", "")))
    for p in sorted(packages):
        out.append("\t".join((host, os_name, os_ver, ROW_TYPE) + tuple(swb_rpm.clean_field(x) for x in p)))
    facts = {"host": host, "name_source": source, "ips": ",".join(ips), "machine_id": machine_id, "rpmdb": fp,
             "host_ips": "", "os": ("%s %s" % (os_name, os_ver)).strip(), "packages": len(packages),
             "carried": bool(prev), "counts": counts, "unreadable": data.get("unreadable", 0),
             "profiles": data.get("profiles", 0), "windows": osid["known"], "build": osid["build"],
             "store": counts["store"], "store_unread": data.get("store_unread", 0), "store_cut": data.get("store_cut", 0),
             "store_skipped": data.get("store_skipped", 0),
             "store_missing": bool(store != "no" and not data.get("store_lists") and not data.get("store_unread"))}
    return "\n".join(out) + "\n", facts


# --------------------------------------------------------------------------- command line: one host, by hand
def main(argv):
    import argparse
    import getpass
    ap = argparse.ArgumentParser(description="Read one Windows host's installed software over SMB, as a scan does. "
                                             "One login is made, outside the menu's lockout protection.")
    ap.add_argument("--host", help="host name or address")
    ap.add_argument("--port", type=int, default=swb_smb.SMB_PORT)
    ap.add_argument("--user", help="the account: DOMAIN\\user, user@dns.domain or user")
    ap.add_argument("--domain", default="", help="domain, when --user names none")
    ap.add_argument("--out", help="write the inventory to this file (default: only the summary is shown)")
    ap.add_argument("--scope", default="components", choices=[s[0] for s in SCOPES])
    ap.add_argument("--store-apps", default="apps", choices=[s[0] for s in STORE],
                    help="Store apps: apps (default), all (their runtimes and the apps that are part of Windows too), no")
    ap.add_argument("--no-user-installs", action="store_true", help="do not read software installed for single users")
    ap.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--list-keys", action="store_true", help="show the registry keys a scan reads, and stop")
    a = ap.parse_args(argv)
    if a.list_keys:
        sys.stdout.write("\n".join(describe_keys(a.store_apps, not a.no_user_installs)) + "\n")
        return 0
    if not a.host or not a.user:
        ap.error("--host and --user are needed")
    password = sys.stdin.readline().rstrip("\r\n") if a.password_stdin else getpass.getpass("Password for %s: " % a.user)
    user, domain = swb_smb.split_account(a.user, a.domain)
    say = lambda text: sys.stdout.write(text + "\n")
    def connect():
        sock = socket.create_connection((a.host, a.port), timeout=a.timeout)
        sock.settimeout(a.timeout)
        return sock

    try:
        sock = connect()
    except (OSError, socket.error) as exc:
        say("%s: no answer on port %d: %s" % (a.host, a.port, exc))
        return 1
    client = swb_smb.Client(a.host, user, domain, lambda: password, spn_host="" if swb_rpm.is_ipv4(a.host) else a.host)

    def event(e):
        if e[0] == "log":
            say("  %s" % e[1])
        elif e[0] == "login":
            say("  login accepted for %s%s; the host calls itself %s" % (
                (domain + "\\") if domain else "", user, client.names.get("dns_computer") or client.names.get("computer") or "?"))

    started = time.time()
    try:
        data = swb_smb.run_blocking(scan(client, user_installs=not a.no_user_installs, store=a.store_apps),
                                    sock, event, connect)
    except swb_smb.LoginRefused as exc:
        say("%s: LOGIN REFUSED: %s%s" % (a.host, exc, " (counted as a failed login)" if exc.counted else ""))
        return 2
    except swb_smb.SmbError as exc:
        say("%s: %s" % (a.host, exc))
        return 3
    except (OSError, socket.error) as exc:
        say("%s: connection lost: %s" % (a.host, exc))
        return 3
    finally:
        sock.close()
    text, facts = make_inventory(data, a.host, listed_names=[] if swb_rpm.is_ipv4(a.host) else [a.host], scope=a.scope,
                                 store=a.store_apps, user_installs=not a.no_user_installs)
    say("%s: %s, %s (build %s), %d programs, in %.1f s (%s, %d registry calls)" % (
        a.host, facts["host"], facts["os"], facts["build"] or "?", facts["packages"], time.time() - started,
        swb_smb.DIALECT_NAMES.get(data["dialect"], "?"), data["calls"]))
    if facts["profiles"]:
        say("  %d user profile(s) had software of their own" % facts["profiles"])
    for clause in store_summary(facts):
        say("  " + clause)
    not_listed = left_out_text(facts["counts"])
    if not_listed:
        say("  left out: %s (--scope, --store-apps, --no-user-installs)" % not_listed)
    if facts["unreadable"]:
        say("  %d registry keys could not be opened" % facts["unreadable"])
    if a.out:
        swb_rpm.write_file(a.out, text)
        say("  inventory written to %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
