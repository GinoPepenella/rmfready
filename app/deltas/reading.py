"""Reading a team's list, and guessing which of its columns holds what.

A list is whatever the team keeps: a CSV or a workbook, a title above the header or none, its own names for its
columns. The file is read as text (core/tabular.py, the reader the rest of the application uses), the header is looked
for near the top, and each field RMF Ready knows is matched to a column twice over: by the column's name, and by what
the column holds (host names the program has on file, addresses, serial numbers, software titles). The guess says why
it was made; the person confirms it or changes it, and may say N/A for any field.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from core import tabular

MAX_BYTES = 10 * 1024 * 1024
MAX_ROWS = 20_000
MAX_COLUMNS = 100
MAX_CELL = 500
SAMPLES = 3

HARDWARE, SOFTWARE = "hardware", "software"

# (field, label, names a column of it goes by: compared as tabular.key does, so "Computer Name" is "computername").
# A name ending in "*" matches any column name that starts with it.
FIELDS = {
    HARDWARE: [
        ("hostname", "Host name", ["hostname", "host", "computername", "computer", "devicename", "device", "machinename", "machine", "systemname",
                                    "assetname", "nodename", "servername", "server", "workstation", "fqdn", "dnsname", "netbiosname", "name", "hostnames"]),
        ("ip", "IP address", ["ipaddress", "ip", "ipv4", "ipv4address", "ipaddr", "primaryip", "address", "ipaddresses", "managementip", "ip*"]),
        ("mac", "MAC address", ["macaddress", "mac", "macaddr", "physicaladdress", "hardwareaddress", "ethernetaddress", "macaddresses", "mac*"]),
        ("serial", "Serial number", ["serialnumber", "serial", "sn", "sno", "serialno", "servicetag", "svctag", "serial*"]),
        ("manufacturer", "Manufacturer", ["manufacturer", "make", "vendor", "oem", "brand", "mfr", "mfg", "maker", "hardwarevendor"]),
        ("model", "Model", ["model", "modelname", "modelnumber", "productname", "product", "hardwaremodel", "systemmodel", "model*"]),
        ("os", "Operating system", ["operatingsystem", "os", "osname", "platform", "operatingsystemname"]),
        ("os_version", "OS version", ["osversion", "operatingsystemversion", "version", "osrelease", "release", "osbuild", "build"]),
        ("location", "Location", ["location", "site", "building", "room", "rack", "facility", "physicallocation", "location*"]),
        ("owner", "Owner / custodian", ["owner", "custodian", "assignedto", "assignedowner", "responsible", "poc", "primaryuser", "user", "systemowner", "owner*"]),
        ("asset_tag", "Asset tag", ["assettag", "tag", "propertytag", "propertynumber", "barcode", "inventorynumber", "assetnumber", "ecn", "assetid", "asset"]),
    ],
    SOFTWARE: [
        ("title", "Title", ["softwarename", "software", "title", "softwaretitle", "name", "application", "applicationname", "product", "productname",
                            "package", "packagename", "program", "displayname", "software*"]),
        ("version", "Version", ["version", "softwareversion", "ver", "release", "productversion", "displayversion", "approvedversion", "version*"]),
        ("vendor", "Vendor / publisher", ["vendor", "publisher", "manufacturer", "softwarevendor", "company", "developer", "maker", "vendor*"]),
        ("hostname", "Host name", ["hostname", "host", "computername", "computer", "device", "machine", "installedon", "system", "server", "hostnames"]),
        ("count", "Count / licences", ["count", "licenses", "licences", "licensecount", "licencecount", "quantity", "qty", "seats", "installs",
                                       "installcount", "hostcount", "numberoflicenses", "license*", "licence*"]),
    ],
}
LABELS = {kind: {name: label for name, label, _names in fields} for kind, fields in FIELDS.items()}
# What says a list is of software rather than of machines, and the other way round, by its column names alone.
_SOFTWARE_WORDS = ("software", "application", "package", "publisher", "licen", "displayname", "program")
_HARDWARE_WORDS = ("serial", "mac", "ipaddress", "ipv4", "model", "manufacturer", "make", "assettag", "servicetag", "chassis", "firmware", "bios")

_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_MAC = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$|^([0-9a-f]{4}\.){2}[0-9a-f]{4}$|^[0-9a-f]{12}$", re.I)
_VERSION = re.compile(r"^v?\d+([.\-_]\d+)+[a-z0-9.\-_+~]*$|^\d+$", re.I)
_OS_WORDS = ("windows", "red hat", "rhel", "rocky", "alma", "ubuntu", "debian", "linux", "centos", "suse", "oracle", "esxi", "vmware", "ios", "junos",
             "macos", "solaris", "aix", "server 20", "fortios", "pan-os", "nx-os")
_SPLIT = re.compile(r"[;,\s|]+")


class ListError(ValueError):
    """A file that cannot be taken as a list."""


@dataclass
class Sheet:
    headers: list[str]
    rows: list[list[str]]
    sheet: str = ""
    header_row: int = 1
    notes: list[str] = field(default_factory=list)


def _cell(value) -> str:
    return tabular.clean(value)[:MAX_CELL]


def _header_score(row: list) -> int:
    known = {name.rstrip("*") for fields in FIELDS.values() for _f, _l, names in fields for name in names}
    return sum(1 for cell in row if tabular.key(cell) in known)


def read(data: bytes, filename: str = "") -> Sheet:
    """The header and the rows of a list (CSV, or the worksheet of a workbook that looks most like one)."""
    if not data:
        raise ListError("The file is empty.")
    if len(data) > MAX_BYTES:
        raise ListError(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB: split it, or keep the columns that matter.")
    name = (filename or "").lower()
    if not (name.endswith((".csv", ".txt", ".tsv", ".xlsx", ".xlsm")) or data[:2] == b"PK"):
        raise ListError("A list is read from a CSV file or an .xlsx workbook.")
    try:
        sheets = tabular.read_sheets(data, filename)
    except tabular.SheetError as exc:
        raise ListError(str(exc)) from exc
    best = None
    for title, rows in sheets:
        for index, row in enumerate(rows[:25]):
            filled = [cell for cell in row if _cell(cell)]
            if len(filled) < 2:
                continue
            score = (_header_score(row), -index)
            if best is None or score > best[0]:
                best = (score, title, index, rows)
    if best is None:
        raise ListError("No header row was found: the list needs a row naming its columns, with at least two columns.")
    _score, title, index, rows = best
    raw_header = rows[index]
    notes = []
    width = max((len(row) for row in rows[index:index + MAX_ROWS + 1]), default=0)
    if width > MAX_COLUMNS:
        notes.append(f"Only the first {MAX_COLUMNS} of its {width} columns were read.")
        width = MAX_COLUMNS
    headers = []
    for position in range(width):
        text = _cell(raw_header[position]) if position < len(raw_header) else ""
        headers.append(text or f"Column {position + 1}")
    body = []
    for row in rows[index + 1:]:
        cells = [_cell(row[position]) if position < len(row) else "" for position in range(width)]
        if not any(cells):
            continue
        if len(body) >= MAX_ROWS:
            notes.append(f"Only the first {MAX_ROWS:,} rows were read.")
            break
        body.append(cells)
    if not body:
        raise ListError("The list has a header but no rows under it.")
    if index:
        notes.append(f"The header was found on row {index + 1}; the rows above it were left out.")
    return Sheet(headers=headers, rows=body, sheet=title if title != "csv" else "", header_row=index + 1, notes=notes)


def guess_kind(headers: list[str]) -> str:
    """Hardware or software, from the column names: the kind whose words the header has more of."""
    keys = [tabular.key(header) for header in headers]
    soft = sum(1 for k in keys if any(word in k for word in _SOFTWARE_WORDS))
    hard = sum(1 for k in keys if any(word in k for word in _HARDWARE_WORDS))
    return SOFTWARE if soft > hard else HARDWARE


# --------------------------------------------------------------------------- #
# What the program has on file, to recognize a column by what it holds
# --------------------------------------------------------------------------- #
@dataclass
class Known:
    names: set = field(default_factory=set)         # short host names and FQDNs, lower case
    serials: set = field(default_factory=set)
    makers: set = field(default_factory=set)
    models: set = field(default_factory=set)
    titles: set = field(default_factory=set)         # software title keys


def short(name: str) -> str:
    text = (name or "").strip().lower()
    if not text or _IP.match(text):
        return text
    if "\\" in text:                                 # DOMAIN\HOST
        text = text.rsplit("\\", 1)[-1]
    return text.split(".", 1)[0]


def known_of(system) -> Known:
    from collect.models import HostFacts, HostSoftware
    from core.models import Asset

    from .compare import title_key

    known = Known()
    for name, fqdn in Asset.objects.filter(system=system).values_list("hostname", "fqdn"):
        for value in (name, fqdn):
            if value:
                known.names.update({value.lower(), short(value)})
    for name, key, fqdn, serial, maker, model in HostFacts.objects.filter(system=system).values_list("name", "key", "fqdn", "serial", "manufacturer", "model"):
        for value in (name, key, fqdn):
            if value:
                known.names.update({value.lower(), short(value)})
        if serial:
            known.serials.add(serial.strip().lower())
        if maker:
            known.makers.add(maker.strip().lower())
        if model:
            known.models.add(model.strip().lower())
    for rows in HostSoftware.objects.filter(system=system).values_list("rows", flat=True):
        for row in rows or ():
            if row and row[0]:
                known.titles.add(title_key(str(row[0])))
    if not known.titles:
        from software.models import SoftwareTitle

        known.titles.update(title_key(name) for name in SoftwareTitle.objects.filter(system=system).values_list("name", flat=True)[:20000])
    known.names.discard("")
    known.titles.discard("")
    return known


# --------------------------------------------------------------------------- #
# The guess
# --------------------------------------------------------------------------- #
def _by_name(header: str, names: list[str]) -> float:
    k = tabular.key(header)
    if not k:
        return 0.0
    for position, name in enumerate(names):
        if name.endswith("*"):
            if k.startswith(name[:-1]):
                return 0.75
        elif k == name:
            return 1.0 - min(position, 10) * 0.01     # the first names of a field are the surest
    return 0.0


def _share(values: list[str], test) -> tuple[int, int]:
    looked = [value for value in values if value]
    return sum(1 for value in looked if test(value)), len(looked)


def _is_ip(value: str) -> bool:
    for part in _SPLIT.split(value.strip()):
        if part:
            try:
                ipaddress.ip_address(part)
                return True
            except ValueError:
                return False
    return False


def _content(fieldname: str, values: list[str], known: Known) -> tuple[float, str]:
    """How surely a column holds the field, from what is in it, and why ('' where nothing says so)."""
    tests = {
        "hostname": (lambda v: v.lower() in known.names or short(v) in known.names, "host names on file") if known.names else None,
        "ip": (_is_ip, "IP addresses"),
        "mac": (lambda v: any(_MAC.match(part) for part in _SPLIT.split(v.strip()) if part), "MAC addresses"),
        "serial": (lambda v: v.strip().lower() in known.serials, "serial numbers a scan read") if known.serials else None,
        "manufacturer": (lambda v: any(v.lower() in m or m in v.lower() for m in known.makers if len(m) > 2), "manufacturers a scan read") if known.makers else None,
        "model": (lambda v: v.lower() in known.models, "models a scan read") if known.models else None,
        "os": (lambda v: any(word in v.lower() for word in _OS_WORDS), "operating systems"),
        "title": (lambda v: _title_known(v, known), "software titles on file") if known.titles else None,
        "version": (lambda v: bool(_VERSION.match(v.strip())), "version numbers"),
        "os_version": (lambda v: bool(_VERSION.match(v.strip())), "version numbers"),
    }
    test = tests.get(fieldname)
    if not test:
        return 0.0, ""
    hits, looked = _share(values, test[0])
    if looked < 2 or hits / looked < 0.5:
        return 0.0, ""
    return hits / looked, f"{hits} of {looked} values are {test[1]}"


def _title_known(value: str, known: Known) -> bool:
    from .compare import title_key

    key = title_key(value)
    return bool(key) and (key in known.titles or any(title.startswith(key + " ") for title in known.titles if len(key) > 3))


def guess(kind: str, headers: list[str], rows: list[list[str]], known: Known, before: dict | None = None) -> dict:
    """{field: {"column": index or None, "why": words}} for each field of the kind.

    Each pair of a field and a column is weighed by the column's name and by what it holds (the first 200 rows), and the
    surest pairs are taken first, so that a column is never given to two fields. `before` is the matching used the last
    time a list of this kind was compared ({field: column name}): the same column, where the file has one of that name,
    is taken first.
    """
    sample = rows[:200]
    columns = [[row[i] if i < len(row) else "" for row in sample] for i in range(len(headers))]
    pairs = []
    for fieldname, label, names in FIELDS[kind]:
        for index, header in enumerate(headers):
            if before and before.get(fieldname) and tabular.key(before[fieldname]) == tabular.key(header):
                pairs.append((2.0, fieldname, index, "the same column as last time"))
                continue
            named = _by_name(header, names)
            sure, why = _content(fieldname, columns[index], known)
            # a column holding version numbers is the OS version only where its name says so
            if fieldname == "os_version" and not named:
                sure, why = 0.0, ""
            if fieldname == "version" and not named and kind == SOFTWARE:
                sure = sure * 0.8
            score = max(named, sure) + (0.15 if named and sure else 0.0)
            if score < 0.5:
                continue
            reason = why if sure >= named and why else f"the column is called “{header}”"
            if named and sure and why:
                reason = f"the column is called “{header}”, and {why}"
            pairs.append((score, fieldname, index, reason))
    pairs.sort(key=lambda pair: (-pair[0], pair[2]))
    chosen: dict[str, dict] = {name: {"column": None, "why": ""} for name, _l, _n in FIELDS[kind]}
    taken: set[int] = set()
    for _score, fieldname, index, reason in pairs:
        if chosen[fieldname]["column"] is not None or index in taken:
            continue
        chosen[fieldname] = {"column": index, "why": reason}
        taken.add(index)
    return chosen


def samples(rows: list[list[str]], index: int, many: int = SAMPLES) -> list[str]:
    out = []
    for row in rows:
        value = row[index] if index < len(row) else ""
        if value and value not in out:
            out.append(value)
            if len(out) >= many:
                break
    return out
