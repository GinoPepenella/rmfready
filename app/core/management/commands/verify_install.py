"""`manage.py verify_install`: the checks an installation runs on itself before it is declared ready.

What the setup's verification asks of the running application, from the inside: that the database is at this release,
that the worker is alive, that the checklist is the one bundled, that every parser reads what it is meant to read, that
stored credentials are sealed, and that each ePO server connected answers. Each check prints one line:

    PASS  name  what was found
    FAIL  name  what went wrong, in words
    SKIP  name  why it was not run here

and the command ends with 1 when any check failed. `--json` prints the same as one JSON document. Nothing is changed:
every check reads, or works on something it made and removes.
"""
from __future__ import annotations

import io
import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"


class Command(BaseCommand):
    help = "Check this installation from the inside: database, worker, checklist, parsers, sealed credentials, the ePO client. Exit 1 when a check fails."

    def add_arguments(self, parser):
        parser.add_argument("--json", action="store_true")
        parser.add_argument("--only", default="", help="Comma-separated names of the checks to run")
        parser.add_argument("--no-worker", action="store_true", help="Do not ask for a live worker (a development machine)")

    def handle(self, *args, **options):
        only = {name.strip() for name in options["only"].split(",") if name.strip()}
        results = []
        for name, check in CHECKS:
            if only and name not in only:
                continue
            if name == "worker" and options["no_worker"]:
                results.append({"check": name, "status": SKIP, "detail": "not asked for"})
                continue
            try:
                status, detail = check()
            except Exception as exc:  # noqa: BLE001 - a check that breaks is a check that failed, and says how
                status, detail = FAIL, f"{exc.__class__.__name__}: {exc}"
            results.append({"check": name, "status": status, "detail": detail})
        failed = [row for row in results if row["status"] == FAIL]
        if options["json"]:
            self.stdout.write(json.dumps({"version": settings.VERSION, "passed": sum(1 for row in results if row["status"] == PASS), "failed": len(failed),
                                          "skipped": sum(1 for row in results if row["status"] == SKIP), "checks": results}))
        else:
            for row in results:
                self.stdout.write(f"{row['status']}  {row['check']:<22} {row['detail']}")
        if failed:
            raise SystemExit(1)


# --------------------------------------------------------------------------- #
# The checks
# --------------------------------------------------------------------------- #
def database():
    from core.management.commands.health import health

    info = health()
    if info["database"] != "ok":
        return FAIL, info["database"]
    if info["migrations_pending"]:
        return FAIL, f"{info['migrations_pending']} migrations are waiting: the database is not at release {settings.VERSION}"
    return PASS, f"{info.get('database_engine', 'database')} at release {settings.VERSION}, no migration waiting"


def worker():
    from core.management.commands.health import health

    age = health().get("worker_heartbeat_age")
    if age is None:
        return FAIL, "no worker holds the job queue: imports and schedules are not being worked"
    if age > 90:
        return FAIL, f"the worker last gave a sign of life {age} seconds ago"
    return PASS, f"the worker holds the job queue (sign of life {age} s ago)"


def reference_data():
    from controls.models import Cci, Control
    from stigs.models import Benchmark, Rule

    controls, ccis, benchmarks, rules = Control.objects.count(), Cci.objects.count(), Benchmark.objects.count(), Rule.objects.count()
    if not controls or not ccis:
        return FAIL, "the control catalogs or the CCI list are not loaded (manage.py bootstrap)"
    return PASS, f"{controls:,} controls, {ccis:,} CCIs, {benchmarks} STIGs with {rules:,} rules"


def checklist():
    from readiness import catalog, evaluators, mapping
    from readiness.models import Baseline, Catalog, Item

    current = Catalog.objects.first()
    if current is None:
        return FAIL, "no inspection checklist is on file (manage.py bootstrap loads the bundled one)"
    counts = {kind: Item.objects.filter(kind=kind, retired=False).count() for kind in ("issm", "it", "cpso")}
    unknown = [check for found in mapping.ITEMS.values() for check in found.checks if not evaluators.known(check)]
    if unknown:
        return FAIL, f"the mapping names evaluators that do not exist: {', '.join(sorted(set(unknown)))}"
    if current.bundled:
        bundled = catalog.bundled()
        expected = {sheet["kind"]: len(sheet["items"]) for sheet in bundled["checklists"]}
        if counts != expected:
            return FAIL, f"the checklist on file holds {counts}; the bundled workbook holds {expected}"
        unmapped = [f"{item.kind} {item.number}" for item in Item.objects.filter(retired=False).exclude(kind="cpso") if (item.kind, item.number) not in mapping.ITEMS]
        if unmapped:
            return FAIL, f"items with no mapping: {', '.join(unmapped[:8])}"
    modes = mapping.counts()
    return PASS, (f"{current.filename}: {counts['issm']} ISSM, {counts['it']} IT self-inspection, {counts['cpso']} program-security items; "
                  f"{sum(m['auto'] for m in modes.values())} automated, {sum(m['assisted'] for m in modes.values())} pre-filled; "
                  f"{Baseline.objects.count()} CCB baselines")


def workbook_parser():
    """A workbook made here, laid out as the site's, is read back for what it holds (nothing is loaded)."""
    import tempfile

    from openpyxl import Workbook

    from readiness import workbook

    wb = Workbook()
    ws = wb.active
    ws.title = "Revised Updates"
    for row in (["Site"], ["Inspection Readiness Checklist"], ["Administrative", None, "REFERENCE", "MR", "Yes", "No", "N/A"],
                ["1", "Is the book current?\n   * eMASS is the record", "PL-2"], ["2", "Is there a current ATO?", "CA-6", "Yes"], [None, "Hardening", None],
                ["49", "Are drives encrypted?", "SC-13, SC-28(1)", "Yes"]):
        ws.append(row)
    hidden = wb.create_sheet("CPSO")
    for row in (["2023 Program Security Management Review"], ["Program Security Management Review Checklist"], [None, "A.  AREA", "REFERENCE"], ["1", "Is the area neat?", "SOP 1"]):
        hidden.append(row)
    hidden.sheet_state = "hidden"
    with tempfile.NamedTemporaryFile(suffix=".xlsx", dir=settings.FILE_UPLOAD_TEMP_DIR or None) as handle:
        wb.save(handle.name)
        doc = workbook.read(handle.name)
    lists = {sheet["kind"]: sheet for sheet in doc["checklists"]}
    items = {item["number"]: item for item in lists.get("issm", {}).get("items", [])}
    problems = []
    if sorted(lists) != ["cpso", "issm"]:
        problems.append(f"read {sorted(lists)} instead of the two checklists")
    elif list(items) != ["1", "2", "49"] or not items["2"]["mr"] or items["49"]["controls"] != ["SC-13", "SC-28(1)"] or items["49"]["subsection"] != "Hardening":
        problems.append("the items, the MR column, the controls or the sub-section were not read as written")
    elif not lists["cpso"]["hidden"] or lists["cpso"]["items"][0]["number"] != "A.1":
        problems.append("the hidden tab or its lettered sections were not read as written")
    if workbook.controls_of("AC-2,(9),(10), AU-10(ALL)") != ["AC-2", "AC-2(9)", "AC-2(10)", "AU-10"]:
        problems.append("a reference's controls are not read as written")
    return (FAIL, "; ".join(problems)) if problems else (PASS, "a workbook with a hidden tab, an MR column and sub-sections is read back item for item")


def evidence_parsers():
    """The sample evidence shipped with the program is read by the parsers the import uses (nothing is imported)."""
    folder = Path(settings.REPO_DIR) / "samples"
    if not folder.is_dir():
        return SKIP, "the sample evidence is not part of this installation"
    from stigs.parsers import parse_ckl, parse_cklb
    from vulns.parsers import iter_nessus

    read = []
    for path in sorted(folder.iterdir()):
        if path.suffix in (".ckl", ".cklb"):
            found = (parse_ckl if path.suffix == ".ckl" else parse_cklb)(io.BytesIO(path.read_bytes()))
            results = sum(len(stig.findings) for stig in found.stigs)
            if not found.host_name or not results:
                return FAIL, f"{path.name} was read and holds no host name or no result"
            read.append(f"{path.name}: {results} results for {found.host_name}")
        elif path.suffix == ".nessus":
            hosts = sum(1 for _host in iter_nessus(io.BytesIO(path.read_bytes())))
            if not hosts:
                return FAIL, f"{path.name} was read and holds no host"
            read.append(f"{path.name}: {hosts} hosts")
    if len(read) < 3:
        return FAIL, f"only {len(read)} of the sample checklists and scans could be read"
    return PASS, "; ".join(read)


def device_parser():
    from readiness import netdev, versions

    told = netdev.parse("Cisco IOS XE Software, Version 17.09.04a\nBOOTLDR: System Bootstrap, Version 17.9.1r[FC1], RELEASE SOFTWARE (P)\n"
                        "cisco C9300-48P (X86) processor with 1331809K/6147K bytes of memory.\nModel Number                       : C9300-48P\n")
    if (told.vendor, told.software_version, told.firmware_version, told.family) != ("Cisco", "17.09.04a", "17.9.1r[FC1]", "Cisco 9300"):
        return FAIL, f"a Cisco show version was read as {told.as_dict()}"
    if versions.satisfies("17.09.04a", "17.9.4a") is not True or versions.satisfies("V2R6", "V2R7") is not False or versions.satisfies("10.7.0.6149", "10.7.0.61*") is not True:
        return FAIL, "a version is not held against the board's as written"
    return PASS, "show version gives the software, the firmware and the family; versions are held against the board's"


def stored_credentials():
    from core import secrets

    how = secrets.scheme()
    if how == secrets.PLAIN:
        if settings.DEBUG:
            return SKIP, "no key for stored credentials is configured (a development machine)"
        return FAIL, "no key for stored credentials is configured (RMFREADY_SECRETS_KEY): passwords of scan accounts and connections are only kept out of plain sight"
    sealed = secrets.protect("verify-install round trip")
    if secrets.reveal(sealed) != "verify-install round trip" or "verify-install" in sealed:
        return FAIL, "a credential that was sealed did not read back"
    from collect.models import Account
    from conmon.models import Connection
    from epo.models import Server
    from vulns.models import ScConnection

    stored = [value for model, name in ((Account, "secret"), (Connection, "secret"), (ScConnection, "secret"), (Server, "secret"), (Server, "api_key"))
              for value in model.objects.exclude(**{name: ""}).values_list(name, flat=True)]
    unsealed = sum(1 for value in stored if not secrets.is_sealed(value))
    if unsealed:
        return FAIL, f"{unsealed} of {len(stored)} stored credentials are not sealed (manage.py reseal_secrets)"
    return PASS, f"sealed with the installation's key ({how}); {len(stored)} on file, all sealed"


def epo_client():
    """Each ePO server connected answers (a stand-in connection, with loaded systems, is not contacted)."""
    from epo import sync
    from epo.models import Server

    servers = list(Server.objects.filter(enabled=True, stand_in=False))
    if not servers:
        return SKIP, "no ePO server is connected"
    said = []
    for server in servers:
        found = sync.check(server)
        said.append(f"{server.name} answers ({found.get('version') or 'ePO'})")
    return PASS, "; ".join(said)


# What each vendor's device prints, as small as it can be and still be told apart: with a secret in each, which must not be kept.
NETWORK_SAMPLES = (
    ("cisco-ios", "sw-check01", "Cisco IOS XE Software, Version 17.12.04\nhostname sw-check01\nenable secret 9 $9$verifyVERIFY\ninterface Vlan20\n ip address 10.9.20.2 255.255.255.0\n"
                                "snmp-server community verify-ro RO\nend\n"),
    ("junos", "fw-check01", "set version 23.4R2-S3.9\nset system host-name fw-check01\nset system root-authentication encrypted-password \"$6$verifyVERIFY\"\n"
                            "set interfaces ge-0/0/0 unit 0 family inet address 10.9.255.1/30\nset routing-options static route 0.0.0.0/0 next-hop 10.9.255.2\n"),
    ("panos", "pa-check01", '<?xml version="1.0"?><config version="11.1.0"><mgt-config><users><entry name="admin"><phash>$5$verifyVERIFY</phash></entry></users></mgt-config><devices>'
                            '<entry name="localhost.localdomain"><network><interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="10.9.254.1/30"/></ip></layer3></entry>'
                            "</ethernet></interface></network><deviceconfig><system><hostname>pa-check01</hostname></system></deviceconfig></entry></devices></config>"),
    ("fortios", "fg-check01", '#config-version=FGT200F-7.4.7-FW-build2795-250212:opmode=0:vdom=0:user=admin\nconfig system global\n    set hostname "fg-check01"\nend\n'
                              'config system interface\n    edit "port1"\n        set ip 10.9.253.1 255.255.255.252\n    next\nend\nconfig system admin\n    edit "admin"\n'
                              "        set password ENC verifyVERIFY\n    next\nend\n"),
)
NMAP_SAMPLE = ('<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sn 10.9.20.0/30" start="1795000000"><host><status state="up" reason="syn-ack"/>'
               '<address addr="10.9.20.1" addrtype="ipv4"/><hostnames><hostname name="check-esx01.example.mil" type="PTR"/></hostnames>'
               '<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>')


def network_evidence():
    """A device's own output and a scan of a network are read by whoever's words they are, and no secret in them is kept."""
    from validation import netparse

    read = []
    for platform, name, text in NETWORK_SAMPLES:
        found = netparse.read(text, "sample.txt")
        if found is None or (found.platform, found.device) != (platform, name):
            return FAIL, f"a {platform} sample was read as {(found.platform, found.device) if found is not None else 'nobody’s output'}"
        if not any(port.get("address") for port in found.facts.get("interfaces", [])):
            return FAIL, f"no interface with an address was read from the {platform} sample"
        kept = json.dumps(found.facts) + json.dumps(found.summary)
        if "verifyVERIFY" in kept or "verify-ro" in kept:
            return FAIL, f"a secret of the {platform} sample was kept (a password hash or an SNMP community)"
        read.append(netparse.PLATFORM_LABEL.get(platform, platform))
    scan = netparse.read(NMAP_SAMPLE, "scan.xml")
    host = (scan.facts["hosts"] or [{}])[0] if scan is not None and scan.kind == "nmap" else {}
    if (host.get("address"), host.get("role")) != ("10.9.20.1", "hypervisor"):
        return FAIL, f"an nmap result was read as {host or 'nothing'} (a host named esx is a hypervisor by its name)"
    if netparse.read("Minutes of the change board.\n", "minutes.txt") is not None:
        return FAIL, "a file that is nobody's output was taken for one"
    return PASS, f"{', '.join(read)} and nmap are read; no password hash or community string is kept; a host named esx is taken for a hypervisor"


def discovery_tool():
    """What a discovery of a network is made with here: RMF Ready's own questions (no other program is started)."""
    from collect import probe

    can_ping = probe.ping("127.0.0.1", 1.0)
    ping = "a ping can be sent" if can_ping else "a ping cannot be sent from here (hosts are found by their ports)" if can_ping is None else "this computer does not answer its own ping"
    return PASS, f"RMF Ready's own questions (which addresses answer, on which ports, what the servers say before a login); {ping}"


def host_reading():
    """What a host scan needs on this computer: the ssh client (Linux hosts, and Windows hosts over their OpenSSH Server)."""
    import shutil

    from collect import winssh

    ssh = shutil.which("ssh")
    if not ssh:
        return FAIL, "no ssh client is installed: Linux hosts cannot be read (install openssh-clients)"
    whole = winssh.script(software=True, hardware=True, security=True)
    if "@@" in whole or winssh.MARK not in whole:
        return FAIL, "the script a Windows host is read with over SSH is not whole"
    return PASS, f"ssh client at {ssh}; Windows hosts are read over SMB, or over their own OpenSSH Server with a PowerShell script of {len(whole.splitlines())} lines that changes nothing"


CHECKS = [("database", database), ("worker", worker), ("reference-data", reference_data), ("checklist", checklist), ("workbook-parser", workbook_parser),
          ("evidence-parsers", evidence_parsers), ("device-parser", device_parser), ("network-evidence", network_evidence), ("discovery", discovery_tool),
          ("host-reading", host_reading), ("stored-credentials", stored_credentials), ("epo-client", epo_client)]
