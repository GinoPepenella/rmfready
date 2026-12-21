"""What each item of the checklist is answered from.

The workbook says what is asked. This module says, item by item, where the answer comes from:

    AUTO      the data on file answers it: host scans, STIG checklists, vulnerability scans, Trellix ePO, Splunk
              (readiness/evaluators.py). A person still gives the answer of record, and it is offered to them.
    ASSISTED  the data on file answers part of it, or shows where to look; a person completes it.
    MANUAL    evidence a person holds: a letter, a binder, a walk through the room, a demonstration.

and three more things about an item:

    checks    the evaluators that speak to it (their keys; evaluators.py has the functions)
    topic     what it is about, in a word. Items of *different* checklists with the same topic ask the same thing: the
              IT self-inspection and the ISSM checklist overlap on about a dozen. An answer given to one is carried to
              the others (ALIGNED), so nobody answers the same question twice.
    verify    how a reviewer verifies it by hand, where there is a usual way: a key of VERIFY below. The notes are this
              program's own and name no site, share or person: a program that keeps its own notes keeps them with its
              answers (the note and the "where the evidence is" of every item).
    validate  it decides whether a system is ready to deploy: it is on the System health page (called System validation until 5.6).
    stig      the controls, among those the item cites, whose STIG rules answer what the item asks. A rule is tied to a
              control through the CCIs it cites (readiness/stigties.py), so the results of every checklist on file
              that cites one of them are part of what the data says of the item. Which controls: only those where
              the rules ask the item's own question. An item about a letter, a binder or a demonstration has none,
              whatever it cites; neither has one whose rules ask something else of the same control (SC-28 is cited
              by the item on locked racks; its rules are about disk encryption). `scope` keeps the tie to the network
              devices where the item asks about switches; `worded` names the topic (evaluators.STIG_TOPICS) whose
              wording finds the rules that cite another CCI for the same thing.
              Every control an item cites is still shown beside it with what the STIGs on file say of it; this decides
              only what counts toward the item.

Keyed by (checklist, number) of the 2026 workbook. An item that is not listed is MANUAL with nothing else; an item
of a revised workbook that keeps its number keeps its mapping (and says when its wording changed).
"""
from __future__ import annotations

from dataclasses import dataclass, field

AUTO, ASSISTED, MANUAL = "auto", "assisted", "manual"
MODE_LABEL = {AUTO: "Automated", ASSISTED: "Pre-filled", MANUAL: "Manual"}
MODE_ABOUT = {
    AUTO: "Answered from data on file: host scans, the network's own devices and what answers on it, STIG checklists, vulnerability scans, Trellix ePO, Splunk.",
    ASSISTED: "The data on file answers part of it (the STIG results tied to its controls among it) or shows where to look; a person completes it.",
    MANUAL: "Evidence a person holds: a letter, a binder, a walk-through, a demonstration.",
}


@dataclass(frozen=True)
class Map:
    mode: str = MANUAL
    checks: tuple[str, ...] = ()
    topic: str = ""
    verify: str = ""
    validate: bool = False
    evidence: str = ""              # what a reviewer is shown for it, where the data cannot say


def m(mode=MANUAL, *checks, topic="", verify="", validate=False, evidence="", stig="", scope="", worded="") -> Map:
    if stig:
        checks += ("cci:" + stig.replace(" ", "").replace(",", "+") + (f"@{scope}" if scope else "") + (f"~{worded}" if worded else ""),)
    return Map(mode, tuple(checks), topic, verify, validate, evidence)


# How an item is verified by hand, by subject. Commands a reviewer can run on the system in front of them, and what to
# look for; nothing here is specific to one organization.
VERIFY = {
    "dta": (
        "Validate the system's configuration for data transfer (DTA) operations:\n\n"
        " Sign in as a general user\n"
        " o Access to the CD / DVD drive and to external storage is denied (the drive may not be visible at all)\n"
        " o Where data loss prevention is in use, the attempt is recorded and can be shown in its console\n\n"
        " Sign in as a privileged user\n"
        " o Removable media is read-only by default\n"
        " o Write access needs two-person integrity: an administrator enables it for the transfer"),
    "inactive": (
        "Accounts that have not been used:\n\n"
        " Active Directory (inactive for 13 weeks):\n"
        "   dsquery user -inactive 13\n\n"
        " Local accounts on a Windows host (no logon in 90 days, or never):\n"
        "   Get-LocalUser | Where-Object { $_.LastLogon -lt (Get-Date).AddDays(-90) -or $_.LastLogon -eq $null } |\n"
        "     Select-Object Name, Enabled, LastLogon\n\n"
        " Linux:\n"
        "   sudo lastlog -b 90"),
    "logs": (
        "Every auditable log of every host reaches Splunk (Windows: Security, Application, System; Linux: messages, secure, audit):\n\n"
        "   index=* | stats values(source) as sources by host | table host sources | sort host\n\n"
        "A host that is on the inventory and not in the result is not reporting."),
    "patching": (
        "That patching is done monthly:\n\n"
        " Windows\n"
        "   Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10\n"
        "   and the reports of the patch-management tool in use\n\n"
        " RHEL / Rocky / CentOS\n"
        "   sudo dnf history list | more      (yum history list on release 7)\n\n"
        "The maintenance log shows the same dates."),
    "dar": (
        "That data at rest is encrypted:\n\n"
        " BitLocker (as an administrator)\n"
        "   manage-bde -status\n"
        "   * every fixed volume is Fully Encrypted, with AES-256 (XTS-AES 256)\n\n"
        " LUKS (as root)\n"
        "   sudo blkid\n"
        "   * the partitions show TYPE=\"crypto_LUKS\"\n"
        "   sudo cryptsetup luksDump <device>     for the cipher and the key size"),
    "bios": (
        "BIOS / UEFI security configuration:\n\n"
        " 1. A firmware password is set, as long and complex as the firmware allows\n"
        " 2. The boot order is the internal disk only (CD, USB and network boot disabled)\n"
        " 3. UEFI mode with Secure Boot enabled\n"
        " 4. Unused USB ports disabled, where the firmware can (or physically closed off, where that is accepted instead)\n"
        " 5. Microphone, Bluetooth and wireless disabled\n"
        " 6. The firmware is at the approved version"),
    "ccb": (
        "The releases and versions the Configuration Control Board approved are kept in this program, not in a list beside it:\n"
        "System Inventory, System verification. Enter each STIG's approved release (V2R7), each product's approved version and each\n"
        "device family's approved firmware there; this item is then answered against them."),
}


ITEMS: dict[tuple[str, str], Map] = {
    # ------------------------------------------------------------------ ISSM / ISSO Inspection Readiness
    ("issm", "1"): m(evidence="The SSP binder / eMASS package."),
    ("issm", "2"): m(AUTO, "authorization", validate=True, evidence="The ATO or IATT letter, with its approval and expiration dates."),
    ("issm", "3"): m(ASSISTED, "exceptions", topic="unsupported", evidence="Approval letters (RAL, DD 254, legacy, co-mingling) and their expirations."),
    ("issm", "4"): m(evidence="ISSM and ISSO appointment letters."),
    ("issm", "5"): m(evidence="Certificates of the ISSM, the ISSO and IT, with their expirations."),
    ("issm", "6"): m(evidence="CDSE RMF course certificates (DAAG 3.6, table 1800-2)."),
    ("issm", "7"): m(evidence="The approval for unattended processing."),
    ("issm", "8"): m(ASSISTED, "external_connections", evidence="The ATC, MOU or ISA of every external connection, with its expiration."),
    ("issm", "9"): m(ASSISTED, "poam_health", evidence="The POA&M with its milestones and the record of the quarterly review."),
    ("issm", "10"): m(evidence="The Risk Assessment Report, re-signed within the year."),
    ("issm", "11"): m(ASSISTED, "software_baseline", evidence="The software baseline held against the boundary documentation (10% spot check)."),
    ("issm", "12"): m(ASSISTED, "hardware_baseline", evidence="The hardware baseline: type, make, model, serial number, location, clearing and destruction procedures."),
    ("issm", "13"): m(ASSISTED, "hardware_baseline", evidence="The record of the annual 100% hardware inventory."),
    ("issm", "14"): m(evidence="A 10% spot check of hardware labels."),
    ("issm", "15"): m(evidence="A look at the racks."),
    ("issm", "16"): m(evidence="A look at the encryptor: grounding and the double-shielded cable."),
    ("issm", "17"): m(evidence="A look at the space; the ISSO's vetting of any headset."),
    ("issm", "18"): m(topic="audit-backup", evidence="The weekly audit backups (hosts and switches) and where they are kept."),
    ("issm", "19"): m(ASSISTED, stig="AU-9", worded="auditperm", topic="log-permissions", evidence="The group policy that sets the security-relevant objects, and the permissions on the log folders."),
    ("issm", "20"): m(ASSISTED, stig="AU-4", worded="logarchive", topic="log-archive", evidence="The event log retention setting on a sample of hosts."),
    ("issm", "21"): m(ASSISTED, "audit_retention", stig="AU-11", evidence="Audit records going back one year (collateral) or five (SAP)."),
    ("issm", "22"): m(topic="backup", evidence="The monthly backups of program data."),
    ("issm", "23"): m(topic="backup", evidence="The monthly backup tests in the ConMon responses."),
    # (5.8) Four items ask the ISSO to show a tool to the reviewer (24, 28, 34, 43). The data says that the tool is in use
    # and can never say that it was shown: they are a person's, and are listed with the other manual checks only.
    ("issm", "24"): m(MANUAL, "epo_connected", evidence="A demonstration of ePO, Trellix ENS and Windows Defender by the ISSO."),
    ("issm", "25"): m(AUTO, "versions:trellix", topic="endpoint-security", validate=True),
    ("issm", "26"): m(AUTO, "av_signatures", topic="av-current", validate=True),
    ("issm", "27"): m(ASSISTED, "epo_managed", topic="endpoint-security", validate=True, evidence="The weekly full-scan task in ePO and its exclusions."),
    ("issm", "28"): m(MANUAL, "splunk_connected", evidence="A demonstration of the auditing tools in use (Splunk, Q-Audit / Q-Compliance) by the ISSO."),
    ("issm", "29"): m(AUTO, "versions:splunk", validate=True, evidence="The health check of the Splunk apps."),
    ("issm", "30"): m(AUTO, "splunk_forwarders", validate=True),
    ("issm", "31"): m(AUTO, "splunk_logs", verify="logs"),
    ("issm", "32"): m(ASSISTED, "network_logs", evidence="Switch and firewall logs in Splunk and Qmulos."),
    ("issm", "33"): m(ASSISTED, stig="AU-2", evidence="The SROs in group policy, in the Splunk lookup file and in Q-Audit."),
    ("issm", "34"): m(MANUAL, "scans_on_file", evidence="A demonstration of Nessus / Security Center by the ISSO."),
    ("issm", "35"): m(evidence="The ISSO's walk through the patch management process."),
    ("issm", "36"): m(ASSISTED, "patching", stig="SI-2", scope="hosts", topic="patching", verify="patching", evidence="The maintenance log for the patch cycle."),
    ("issm", "37"): m(AUTO, "versions:nessus", validate=True),
    ("issm", "38"): m(AUTO, "nessus_plugins"),
    ("issm", "39"): m(AUTO, "discovery", evidence="The host discovery scan and the subnets it covers (where one is required)."),
    ("issm", "40"): m(ASSISTED, "scan_coverage"),
    ("issm", "41"): m(AUTO, "scan_currency"),
    ("issm", "42"): m(AUTO, "vuln_backlog", validate=True),
    ("issm", "43"): m(MANUAL, "checklists_on_file", evidence="A demonstration of SCAP, eSTIG and STIG Viewer by the ISSO."),
    ("issm", "44"): m(AUTO, "stig_versions", verify="ccb"),
    ("issm", "45"): m(AUTO, "stig_currency"),
    ("issm", "46"): m(AUTO, "stig_reviewed"),
    ("issm", "47"): m(ASSISTED, "stig_justified"),
    ("issm", "48"): m(ASSISTED, "bios", topic="bios", verify="bios", validate=True, evidence="The standard BIOS checklist for a sample of machines: boot order, unused ports, radios."),
    ("issm", "49"): m(AUTO, "dar", topic="dar", verify="dar", validate=True, evidence="How virtual machines and self-encrypting drives are covered."),
    ("issm", "50"): m(ASSISTED, "recovery:windows", evidence="Where the BitLocker recovery keys are kept (sealed and on the seal log, or stored electronically)."),
    ("issm", "51"): m(ASSISTED, "recovery:linux", evidence="Where the LUKS passphrase is kept (sealed and on the seal log, or stored electronically)."),
    ("issm", "52"): m(ASSISTED, "time_sync", stig="AU-8", validate=True, evidence="The clocks of the domain controllers, switches and firewalls within five minutes of each other."),
    ("issm", "53"): m(ASSISTED, "device_accounts", evidence="The ISSO's own account on the network devices."),
    ("issm", "54"): m(AUTO, "switch_ports", "stig:portsec", topic="switch-ports", evidence="The switch configuration: unused ports shut, port security or 802.1X on the rest."),
    ("issm", "55"): m(AUTO, "switch_firmware", stig="SI-2", scope="network", topic="switch-firmware", verify="ccb", validate=True),
    ("issm", "56"): m(ASSISTED, stig="AC-2(3)", worded="inactive", verify="inactive", evidence="The Active Directory and local-account inactivity queries."),
    ("issm", "57"): m(evidence="Disabled accounts older than a year, in Active Directory."),
    ("issm", "58"): m(evidence="User agreements, eSARFs, briefings and training of a 10% sample of general, privileged and DTA users."),
    ("issm", "59"): m(evidence="The group and service accounts as the SSP documents them."),
    ("issm", "60"): m(topic="service-passwords", evidence="The maintenance log entry of the last service-account password rotation."),
    ("issm", "61"): m(evidence="Where the break-glass, service-account and root passwords are kept."),
    ("issm", "62"): m(ASSISTED, stig="AC-6", worded="leastpriv", evidence="A sign-in as a general user, an auditor and a system administrator."),
    ("issm", "63"): m(evidence="The Media Custodian's training record."),
    ("issm", "64"): m(evidence="A 10% spot check of media against the Media Control Plan."),
    ("issm", "65"): m(evidence="The dormant / seal log and the weekly audit of drives in the safe."),
    ("issm", "66"): m(evidence="DTA training certificates in the Data Transfer book."),
    ("issm", "67"): m(topic="dta", verify="dta", evidence="A sign-in as a general user and as a privileged user, at the removable media."),
    ("issm", "68"): m(ASSISTED, "conmon", evidence="The ConMon responses at each frequency (and the approved ConMon matrix for an extended network)."),
    ("issm", "69"): m(ASSISTED, "conmon_history"),
    ("issm", "70"): m(evidence="The weekly audit log, and an MFR for every audit that was missed."),
    # ------------------------------------------------------------------ IT Self-Inspection
    ("it", "1"): m(ASSISTED, "bios", topic="bios", verify="bios", validate=True),
    ("it", "2"): m(ASSISTED, stig="AC-11", worded="screenlock", evidence="A sign-in on a sample of machines: the lock and the classification banner."),
    ("it", "3"): m(ASSISTED, "patching", stig="SI-2", scope="hosts", topic="patching", verify="patching", evidence="The maintenance log."),
    ("it", "4"): m(AUTO, "av_signatures", topic="av-current", validate=True),
    ("it", "5"): m(topic="dta", verify="dta", evidence="The system administrator's separate DTA account."),
    ("it", "6"): m(evidence="The ISSO's general user account."),
    ("it", "7"): m(ASSISTED, "services_seen", stig="CM-7", worded="services", evidence="The running services held against the PPSM."),
    ("it", "8"): m(evidence="The PPSM and the date of its last update."),
    ("it", "9"): m(AUTO, "switch_ports", "stig:portsec", topic="switch-ports"),
    ("it", "10"): m(AUTO, "switch_firmware", stig="SI-2", scope="network", topic="switch-firmware", verify="ccb", validate=True),
    ("it", "11"): m(ASSISTED, "endpoint_security", topic="endpoint-security", validate=True),
    ("it", "12"): m(ASSISTED, stig="AU-9", worded="auditperm", topic="log-permissions"),
    ("it", "13"): m(ASSISTED, stig="AU-4", worded="logarchive", topic="log-archive"),
    ("it", "14"): m(topic="audit-backup", evidence="The monthly backup of audit data, switches included."),
    ("it", "15"): m(topic="backup", evidence="The monthly backup of program data."),
    ("it", "15a"): m(topic="backup", evidence="The backup method: tapes, NAS, padlock."),
    ("it", "16"): m(AUTO, "dar", topic="dar", verify="dar", validate=True),
    ("it", "17"): m(ASSISTED, "unsupported", stig="SA-22", topic="unsupported", verify="ccb"),
    ("it", "17a"): m(ASSISTED, "unsupported", stig="SA-22", topic="unsupported"),
    ("it", "18"): m(topic="service-passwords", evidence="The maintenance log entry of the last reset."),
    ("it", "19"): m(evidence="The findings of the most recent USG audit."),
}

# Topics whose items ask the *same* question: an answer to one is carried to the others. The rest of the topics tie
# items that are about the same thing and ask something different of it (a backup that is made, a backup that is
# tested): those are shown beside each other and each is answered on its own.
SAME = frozenset({"bios", "patching", "av-current", "switch-ports", "switch-firmware", "log-permissions", "log-archive", "dar", "service-passwords"})
TOPIC_LABEL = {
    "bios": "BIOS / UEFI protection", "patching": "Monthly patching", "av-current": "Antivirus signatures within 30 days",
    "switch-ports": "Switch port security", "switch-firmware": "Switch firmware", "log-permissions": "Event log permissions (SRO)",
    "log-archive": "Event logs archive when full", "dar": "Data-at-rest encryption", "service-passwords": "Service account passwords",
    "backup": "Backups of program data", "audit-backup": "Backups of audit data", "unsupported": "Unsupported hardware and software",
    "endpoint-security": "Endpoint security (Trellix)", "dta": "DTA accounts and functions",
}
LIST_SHORT = {"isso": "ISSO and IT", "issm": "ISSM", "it": "IT self-inspection", "cpso": "CPSO"}

# (5.8) The ISSM / ISSO list and the IT self-inspection are one checklist to the people who answer it. Where both ask the
# same question (SAME) it is asked once, and carries both numbers; an item only the IT list has stands after the ISSM /
# ISSO item it belongs with, named here. No item of either list is dropped: services.merged puts an item it finds
# nowhere at the end.
ONE = "isso"
ONE_OF = ("issm", "it")
AFTER = {"2": "52", "5": "67", "6": "62", "7": "55", "8": "55", "11": "27", "14": "18", "15": "22", "15a": "22", "17": "13", "17a": "13", "19": "10"}


def page_kind(kind: str) -> str:
    """The checklist a person sees an item of `kind` on."""
    return ONE if kind in ONE_OF else kind


def of(kind: str, number: str) -> Map:
    return ITEMS.get((kind, number), Map())


def aligned(kind: str, number: str) -> list[tuple[str, str]]:
    """The items of the *other* checklists that share this item's topic, in order."""
    topic = of(kind, number).topic
    if not topic:
        return []
    return [key for key, value in ITEMS.items() if value.topic == topic and key[0] != kind]


def carries(kind: str, number: str) -> bool:
    """Whether an answer to this item is the answer to the items aligned with it."""
    return of(kind, number).topic in SAME


def counts() -> dict:
    """How many items of each checklist are answered which way (for the documentation and the tests)."""
    out: dict[str, dict[str, int]] = {}
    for (kind, _number), value in ITEMS.items():
        out.setdefault(kind, {AUTO: 0, ASSISTED: 0, MANUAL: 0})[value.mode] += 1
    return out
