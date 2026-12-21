"""The deployment checklists RMF Ready ships with, as data, and how they get into the database.

Since 5.2 a checklist is short, and reads in three parts in the order a person works it:

    evidence      a STIG checklist of the system is on file; a vulnerability scan of it is on file. Nobody ticks
                  these: handing the file in does (deployment/evaluate.py reads what is on file).
    answers       a handful of hardening questions: firmware password, Secure Boot, disk encryption, endpoint
                  protection, default passwords, updates. A host scan or ePO answers the ones it can read; whoever
                  works the checklist answers the rest with yes, no, or not applicable and why.
    ISSM          what is the ISSM's to look at before authorizing: open CAT I findings, critical and high
                  vulnerabilities (fixed, or accepted with a reason), and the answers that say "not applicable".

There are five of them: a server or workstation, a network or security device (and the same for Cisco IOS and NX-OS,
where two of the answers are read out of the running configuration), and anything else. Until 5.2 there were
seventeen, of thirteen to thirty-four requirements each; an administrator who wants a line added adds it
(Administration, Configuration, Checklist templates).

`ensure()` (run by `manage.py bootstrap`, which every installation and every update runs) puts in what is missing:

    a template that is not there      is made, with its first version published
    a shipped template nobody edited  gets a new published version when this file says something else than the version
                                      it has (the version before stays, and so does every system that is held to it)
    a shipped template this file no   is switched off, so that no new system is given it; the systems that are held
    longer has, that nobody edited    to it stay on it
    a template somebody edited        is left alone
    what such a template asked of a   is taken away where nobody did anything on it (`_drop_untouched_own`), and kept
    deployment as a whole             where somebody did

Each line says how it is settled (`method`), and for every method but "manual" what the method is told (`params`:
deployment/evaluate.py says what each takes). Nothing in a template is code.
"""
from __future__ import annotations

import hashlib
import json

from django.db import transaction
from django.utils import timezone

CHECKLIST_KINDS = ["ckl", "cklb", "xccdf", "inspec"]
SCAN_KINDS = ["nessus", "nessuscsv"]
HOSTS = ["physical", "virtual", "workstation", "hypervisor"]
DEVICES = ["network", "security"]


def req(key: str, category: str, title: str, description: str = "", *, method: str = "manual", params: dict | None = None, evidence: str = "", kinds=(),
        severity: str = "medium", mandatory: bool = True, required: bool = True, ref: str = "", types=(), scenario: str = "any", fresh: int | None = None,
        na: bool = True, exception: bool = True) -> dict:
    return {"key": key, "category": category, "title": title, "description": description, "method": method, "params": params or {}, "evidence": evidence,
            "evidence_kinds": list(kinds), "severity": severity, "mandatory": mandatory, "required": required, "baseline_ref": ref, "system_types": list(types),
            "scenario": scenario, "freshness_days": fresh, "allow_na": na, "allow_exception": exception}


# --------------------------------------------------------------------------- #
# The three parts
# --------------------------------------------------------------------------- #
def evidence(credentialed: bool, stig_na: bool = False) -> list[dict]:
    """What handing a file in ticks by itself. Neither is answered yes: the file is the answer. Where no STIG covers a
    kind of system (`stig_na`), the line may be answered not applicable with the reason; and the ISSM may accept a
    system without either file, with a reason that is kept with the approval."""
    return [
        req("stig-assessed", "os", "STIG checklist on file",
            "A checklist of the STIG that applies to this system (.ckl, .cklb, or its SCAP results). Upload the file and this line is completed.",
            method="stig", params={"match": "", "complete": False}, evidence="The system's STIG checklist", kinds=CHECKLIST_KINDS, severity="high",
            ref="The applicable DISA STIG or SRG", fresh=90, na=stig_na),
        req("vuln-scan", "vulnerability", "Vulnerability scan on file",
            "A Nessus / ACAS scan of this system, no more than thirty days old" + (", made with a login to it" if credentialed else "") + ". Upload the scan and this line is completed.",
            method="vuln_scan", params={"credentialed": credentialed}, evidence="The scan's .nessus file", kinds=SCAN_KINDS, severity="high", ref="RA-5", fresh=30, na=False),
    ]


def issm() -> list[dict]:
    """What is the ISSM's to look at before authorizing. Both are settled by the findings themselves: met while nothing
    at that severity is open without a POA&M item or a risk acceptance, and otherwise the ISSM's to accept, with a reason."""
    return [
        req("stig-cat1", "issm", "Open CAT I findings fixed or accepted",
            "No CAT I rule of the system's checklists is open, unless it is on the POA&M, under a risk acceptance, or accepted here by the ISSM.",
            method="stig_findings", params={"match": "", "max_cat": 1}, evidence="The system's checklist", severity="critical", ref="CAT I", na=False),
        req("vuln-critical-high", "issm", "Critical and high vulnerabilities fixed or accepted",
            "The newest scan shows no critical or high finding on this system, unless it is on the POA&M, under a risk acceptance, or accepted here by the ISSM.",
            method="vuln_findings", params={"min_severity": 3}, evidence="The scan", severity="critical", ref="RA-5, SI-2", fresh=30, na=False),
    ]


def host() -> dict:
    return {"key": "host", "name": "Server or workstation", "level": "system", "system_types": HOSTS, "os_patterns": [], "priority": 10,
            "description": "A Windows or Linux server, a workstation or a hypervisor: its STIG checklist and its scan on file, six hardening answers, where it takes "
                           "its updates from, and the ISSM's review.",
            "requirements": evidence(True) + [
                req("hw-firmware-password", "hardware", "BIOS / UEFI password set", "A password protects the firmware's settings.",
                    method="host_fact", params={"check": "bios"}, ref="AC-3, CM-6"),
                req("hw-secure-boot", "hardware", "Secure Boot on", "The machine starts only what is signed. Not applicable to hardware that cannot (legacy BIOS).",
                    method="host_fact", params={"check": "secure_boot"}, ref="SI-7"),
                req("enc-disk", "encryption", "Disk encryption on (BitLocker / LUKS)", "The system's storage is encrypted.",
                    method="host_fact", params={"check": "dar"}, severity="high", ref="SC-28"),
                req("os-endpoint-protection", "os", "Endpoint protection installed and reporting", "The endpoint protection agent is installed and talks to its server.",
                    method="host_fact", params={"check": "agent"}, severity="high", ref="SI-3"),
                req("iam-default-credentials", "identity", "Default passwords changed", "No account still has the password the system shipped or was built with.",
                    severity="high", ref="IA-5", na=False),
                req("os-updates", "os", "Security updates installed", "The system has its current security updates.", method="host_fact", params={"check": "updates"}, ref="SI-2"),
                # (5.7) where it takes its updates from: Foreman for Linux, and that it reaches its repositories or its WSUS
                req("upd-foreman", "os", "Registered with Foreman",
                    "A content host of the organization's Foreman or Satellite, checking in. Read from Foreman itself (Administration, Connections, Foreman). "
                    "Not applicable, by itself, to a Windows host Foreman does not know.", method="host_fact", params={"check": "foreman"}, ref="CM-8, SI-2"),
                req("upd-repos", "os", "Can reach its update repositories",
                    "From the host itself: each enabled repository answers (Linux), or its WSUS does (Windows). Read by a host scan; whether a Windows host reaches "
                    "WSUS is read over SSH with PowerShell.", method="host_fact", params={"check": "repos"}, ref="SI-2, CM-11"),
            ] + issm()}


def device(key: str = "network", name: str = "Network or security device", os_patterns=(), rules: dict | None = None, platform: str = "", priority: int = 10) -> dict:
    """A switch, a router, a firewall. For a platform whose configuration can be read by rule (Cisco IOS, NX-OS), two of
    the answers are read out of the running configuration that was uploaded."""
    def by_rule(groups: tuple) -> dict:
        return {"method": "config", "params": {"platform": platform, "rules": [rule for group in groups for rule in rules[group]]}, "kinds": ["network"], "fresh": 90}

    managed = by_rule(("ssh", "services", "management")) if rules else {}
    logged = by_rule(("logging",)) if rules else {}
    read = " Read out of the device's running configuration." if rules else ""
    return {"key": key, "name": name, "level": "system", "system_types": DEVICES, "os_patterns": list(os_patterns), "priority": priority,
            "description": "A switch, a router, a firewall or another network device: its STIG checklist and its scan on file, its configuration, four answers, and the ISSM's review.",
            "requirements": evidence(False) + [
                req("cfg-collected", "network", "Running configuration on file", "The device's running configuration is in the evidence repository. Upload it and this line is completed.",
                    method="config", params={"platform": platform, "rules": [], "on_file": True}, evidence="show running-config, or a show tech-support", kinds=["network"],
                    ref="CM-2, CM-6", fresh=90),
                req("mgmt-restricted", "network", "Management access restricted", "Managed over SSH from the management network only: no Telnet, no plain HTTP." + read,
                    severity="high", ref="AC-17", **managed),
                req("logging-time", "os", "Logging and time source set", "The device sends its logs to the log server and takes its time from the site's time source." + read,
                    ref="AU-6, AU-8", **logged),
                req("iam-default-credentials", "identity", "Default passwords changed", "No account still has the password the device shipped with.", severity="high", ref="IA-5", na=False),
                req("version-approved", "os", "Approved software version", "The device runs a supported version that was approved for the site.", severity="high", ref="SI-2"),
            ] + issm()}


def other() -> dict:
    return {"key": "other", "name": "Other infrastructure", "level": "system", "system_types": ["other"], "os_patterns": [], "priority": 5,
            "description": "Storage, a management appliance, or anything else that takes no agent: its STIG or vendor baseline and its scan on file, two answers, and the ISSM's review.",
            "requirements": evidence(False, stig_na=True) + [
                req("iam-default-credentials", "identity", "Default passwords changed", "No account still has the password it shipped with.", severity="high", ref="IA-5", na=False),
                req("version-approved", "os", "Approved software version", "It runs a supported version that was approved for the site.", severity="high", ref="SI-2"),
            ] + issm()}


# --------------------------------------------------------------------------- #
# What a Cisco configuration is held to, line by line (deployment/configrules.py reads these)
# --------------------------------------------------------------------------- #
IOS_RULES = {
    "aaa": [
        {"id": "aaa-new-model", "title": "AAA is enabled", "require": [r"^aaa new-model\b"]},
        {"id": "aaa-server", "title": "A TACACS+ or RADIUS server is configured", "require": [r"^(tacacs server \S+|tacacs-server host \S+|radius server \S+|radius-server host \S+|aaa group server (tacacs\+|radius) \S+)"]},
        {"id": "aaa-login", "title": "Logins are authenticated through AAA", "require": [r"^aaa authentication login \S+ .*(group|local)"]},
    ],
    "ssh": [
        {"id": "ssh-v2", "title": "SSH version 2 only", "require": [r"^ip ssh version 2\b"]},
        {"id": "vty-ssh", "title": "The terminal lines take SSH", "require": [r"^transport input ssh\b"]},
        {"id": "no-telnet", "title": "Telnet is not allowed on any line", "forbid": [r"^transport input (telnet|all)\b", r"^transport input .*\btelnet\b"]},
    ],
    "services": [
        {"id": "no-http", "title": "The HTTP server is off", "require": [r"^no ip http server\b"], "forbid": [r"^ip http server\b"]},
        {"id": "no-small-servers", "title": "The small TCP and UDP servers are off", "forbid": [r"^service (tcp|udp)-small-servers\b"]},
        {"id": "no-finger-pad-bootp", "title": "Finger, PAD and the BOOTP server are off", "forbid": [r"^(ip finger|service finger|service pad|ip bootp server)\b"]},
        {"id": "no-source-route", "title": "IP source routing is off", "require": [r"^no ip source-route\b"]},
    ],
    "management": [
        {"id": "vty-acl", "title": "The terminal lines admit management networks only", "require": [r"^access-class \S+ in\b"]},
        {"id": "exec-timeout", "title": "Idle sessions time out", "forbid": [r"^exec-timeout 0 0\b", r"^no exec-timeout\b"]},
        {"id": "enable-secret", "title": "The enable password is a secret, not a password", "require": [r"^enable secret\b"], "forbid": [r"^enable password\b"]},
        {"id": "password-encryption", "title": "Passwords are not shown in clear", "require": [r"^service password-encryption\b"]},
        {"id": "snmp-community", "title": "No default SNMP community", "forbid": [r"^snmp-server community (public|private)\b"]},
        {"id": "banner", "title": "A login banner is shown", "require": [r"^banner (login|motd)\b"]},
    ],
    "logging": [
        {"id": "logging-host", "title": "Logs are sent to a log server", "require": [r"^logging (host )?\d{1,3}(\.\d{1,3}){3}\b|^logging host \S+"]},
        {"id": "ntp-server", "title": "Time is taken from a time server", "require": [r"^ntp server \S+"]},
        {"id": "ntp-authenticate", "title": "The time source is authenticated", "require": [r"^ntp authenticate\b"]},
        {"id": "timestamps", "title": "Log lines carry the time", "require": [r"^service timestamps log datetime\b"]},
    ],
}
NXOS_RULES = {
    "aaa": [
        {"id": "aaa-feature", "title": "TACACS+ (or RADIUS) is enabled", "require": [r"^(feature tacacs\+|radius-server host \S+)"]},
        {"id": "aaa-server", "title": "A TACACS+ or RADIUS server is configured", "require": [r"^(tacacs-server host \S+|radius-server host \S+)"]},
        {"id": "aaa-login", "title": "Logins are authenticated through AAA", "require": [r"^aaa authentication login default group \S+"]},
    ],
    "ssh": [
        {"id": "ssh-on", "title": "SSH is enabled", "forbid": [r"^no feature ssh\b"]},
        {"id": "no-telnet", "title": "Telnet is not enabled", "forbid": [r"^feature telnet\b"]},
    ],
    "services": [
        {"id": "no-http", "title": "The HTTP server is off", "forbid": [r"^feature http-server\b"]},
        {"id": "no-source-route", "title": "IP source routing is off", "require": [r"^no ip source-route\b"]},
    ],
    "management": [
        {"id": "vty-acl", "title": "The terminal lines admit management networks only", "require": [r"^(ip )?access-class \S+ in\b"]},
        {"id": "exec-timeout", "title": "Idle sessions time out", "forbid": [r"^exec-timeout 0\b"]},
        {"id": "snmp-community", "title": "No default SNMP community", "forbid": [r"^snmp-server community (public|private)\b"]},
        {"id": "banner", "title": "A login banner is shown", "require": [r"^banner motd\b"]},
        {"id": "password-strength", "title": "Password strength checking is on", "forbid": [r"^no password strength-check\b"]},
    ],
    "logging": [
        {"id": "logging-host", "title": "Logs are sent to a log server", "require": [r"^logging server \S+"]},
        {"id": "ntp-server", "title": "Time is taken from a time server", "require": [r"^ntp server \S+"]},
        {"id": "ntp-authenticate", "title": "The time source is authenticated", "require": [r"^ntp authenticate\b"]},
    ],
}


def shipped() -> list[dict]:
    return [
        host(),
        device(),
        device("cisco-ios", "Cisco IOS / IOS XE device", [r"cisco\s+ios(\s*-?\s*xe)?\b", r"\bios[\s-]*xe\b", r"catalyst"], IOS_RULES, "cisco-ios", priority=20),
        device("cisco-nxos", "Cisco NX-OS device", [r"nx-?os", r"nexus"], NXOS_RULES, "cisco-nxos", priority=20),
        other(),
    ]


def fingerprint(definition: dict) -> str:
    """What tells one shipped definition of a template from another: a hash of everything it says."""
    return hashlib.sha256(json.dumps(definition, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]


@transaction.atomic
def ensure(by: str = "") -> dict:
    """Bring the shipped templates into the database (see the module's own words). Returns what was done."""
    from .models import Template, TemplateRequirement, TemplateVersion

    made, moved, kept = [], [], []
    for definition in shipped():
        mark = fingerprint(definition)
        template = Template.objects.filter(key=definition["key"]).first()
        if template is None:
            template = Template.objects.create(key=definition["key"], name=definition["name"], description=definition["description"], level=definition["level"],
                                               system_types=definition["system_types"], os_patterns=definition["os_patterns"], scenario=definition.get("scenario", "any"),
                                               priority=definition["priority"], builtin=True, created_by=by or "RMF Ready")
            number, note = 1, "As shipped with RMF Ready."
            made.append(template.name)
        else:
            newest = template.versions.order_by("-number").first()
            # (a version that was not made from this file is somebody's own: the template is theirs from then on)
            if not template.builtin or newest is None or not (newest.changes or {}).get("shipped"):
                kept.append(template.name)
                continue
            if newest.changes.get("shipped") == mark:
                continue
            number, note = newest.number + 1, "A newer shipped version: what RMF Ready ships for this kind of system changed with the program's update."
            template.versions.filter(status=TemplateVersion.Status.PUBLISHED).update(status=TemplateVersion.Status.RETIRED)
            Template.objects.filter(pk=template.pk).update(name=definition["name"], description=definition["description"], system_types=definition["system_types"],
                                                          os_patterns=definition["os_patterns"], priority=definition["priority"])
            moved.append(template.name)
        version = TemplateVersion.objects.create(template=template, number=number, status=TemplateVersion.Status.PUBLISHED, notes=note, changes={"shipped": mark},
                                                 created_by=by or "RMF Ready", published_by=by or "RMF Ready", published_at=timezone.now())
        TemplateRequirement.objects.bulk_create([TemplateRequirement(version=version, order=(index + 1) * 10, **row) for index, row in enumerate(definition["requirements"])])
    # What the program shipped before and ships no more (the seventeen long checklists of 5.0), where nobody made it
    # their own: switched off, so that a new system is given a short one. The systems that are held to it stay on it.
    current = {definition["key"] for definition in shipped()}
    retired = []
    for template in Template.objects.filter(builtin=True, enabled=True).exclude(key__in=current):
        newest = template.versions.order_by("-number").first()
        if newest is not None and (newest.changes or {}).get("shipped"):
            Template.objects.filter(pk=template.pk).update(enabled=False)
            retired.append(template.name)
    return {"made": made, "moved": moved, "kept": kept, "retired": retired, "dropped": _drop_untouched_own()}


def _drop_untouched_own() -> int:
    """Nothing is asked of a deployment as a whole since 5.2. A deployment made under 5.0 or 5.1 has a few such
    requirements (a change request, an impact analysis, a diagram), from a shipped template that is switched off now.
    Where nobody did anything on any of them (no answer, no note, no evidence, no assessment, no request) they are
    taken away, and the deployment's history says so. Where somebody did, where a decision was taken on the deployment,
    or where the requirements are of a template somebody made, they stay: in a card of their own on the deployment's page.
    Returns how many were taken away."""
    from core.models import DataVersion

    from .models import Approval, Deployment, Disposition, Event, Requirement, RequirementEvidence, Template

    off = set(Template.objects.filter(builtin=True, enabled=False, level=Template.Level.DEPLOYMENT).values_list("pk", flat=True))
    if not off:
        return 0
    gone = 0
    for deployment in Deployment.objects.filter(cancelled_at__isnull=True, requirements__member__isnull=True).distinct():
        rows = list(Requirement.objects.filter(deployment=deployment, member__isnull=True).select_related("template_version"))
        ids = [row.pk for row in rows]
        if (not rows or any(row.template_version.template_id not in off for row in rows) or Approval.objects.filter(deployment=deployment).exists()
                or any(row.answer or row.assessed or (row.note or "").strip() or row.submitted_at for row in rows)
                or Disposition.objects.filter(requirement_id__in=ids).exists() or RequirementEvidence.objects.filter(requirement_id__in=ids).exists()):
            continue
        Requirement.objects.filter(pk__in=ids).delete()
        Event.objects.create(deployment=deployment, kind="deployment.checklist",
                             text=(f"Nothing is asked of a deployment as a whole since 5.2: its {len(rows)} requirement{'s' if len(rows) != 1 else ''} of an earlier release, "
                                   "on which nothing had been done, were taken away. Each system has its checklist.")[:600],
                             detail={"removed": [row.key for row in rows]})
        Deployment.objects.filter(pk=deployment.pk).update(evaluated_version=0)
        gone += len(rows)
    if gone:
        DataVersion.bump()
    return gone
