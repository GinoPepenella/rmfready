"""Working out where each requirement of a deployment stands, from the records on file.

Nobody sets a requirement to Satisfied by choosing it from a list. A requirement stands where one of four things puts
it, and it says which:

    the records      for every method but "manual": the system's checklists, its scan, its findings, what was read off
                     the machine, the device's own configuration, the ATO's record. Worked out here, and worked out
                     again whenever the data has changed.
    a reviewer       for a "manual" requirement, and for one the records cannot settle: somebody who may review records
                     what the evidence shows (deployment/services.py `assess`), and names the evidence.
    a disposition    Not Applicable, or an accepted risk: asked for with a justification by one person and approved by
                     another who may decide (`Disposition`).
    nothing yet      not started, or in progress: evidence is missing, stale, unread or waiting for somebody.

What each method is told (`Requirement.params`) and what it answers:

    stig            {"match": pattern over the STIG's title, "" for any}
                    Satisfied when a checklist of such a STIG is on file for the system with no rule left Not Reviewed.
    stig_findings   {"match": ..., "max_cat": 1 | 2 | 3, "only_cat": n}
                    Failed while a rule of that category is open and has no disposition (a risk acceptance, or the
                    POA&M naming its Vuln ID); in progress while rules of that category are not reviewed.
    stig_rules      {"pattern": over the titles of the rules, "exclude": ...}
                    The rules of the system's own checklists that speak of the subject: failed while one is open and
                    undispositioned, in progress while one is not reviewed, satisfied when all of them pass.
    vuln_scan       {"credentialed": bool}
                    Satisfied when the newest scan of the system is on file, logged in where that is asked, and is not
                    older than the requirement's freshness.
    vuln_findings   {"min_severity": 1..4, "max_severity": 1..4}
                    Failed while the newest scan shows a finding in that range without a disposition (a risk
                    acceptance, a whitelist entry, the POA&M naming its plugin).
    config          {"rules": [...], "platform": ...}     deployment/configrules.py
                    The device's newest configuration in the evidence repository, held to the rules.
    host_fact       {"check": agent | dar | antivirus | bios | time | logging | device | firewall | selinux | audit |
                     grub | fips | updates | tpm | secure_boot | repos | foreman, "stig_pattern": ...}
                    What was read off the machine (a host scan, Trellix ePO, its own checklist); where nothing was read
                    and a pattern is given, the rules of its checklist that speak of it.
                    (5.7) "repos": the host reached each enabled repository (Linux) or its WSUS (Windows) from itself.
                    "foreman": a content host of the Foreman (or Satellite) on file, checking in; not applicable, by
                    itself, to a Windows host Foreman does not know (Windows takes its updates from WSUS).
    record          {"is": address_in_subnet | boundary | parent | owners | package}
                    What the ATO's own record, or the system's, says.

Every answer carries a sentence a person can check and the records it rests on (`trace`): the artifacts by their
numbers, the findings by theirs. A failed requirement names what failed it.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import urlencode

from django.core.cache import cache
from django.db import transaction
from django.urls import reverse
from django.utils import timezone

from core.models import DataVersion

from .models import EVIDENCE_METHODS, ConfigResult, Deployment, Disposition, Event, Member, Requirement, RequirementEvidence

SATISFIED, FAILED, IN_PROGRESS, NOT_STARTED = "satisfied", "failed", "in_progress", "not_started"
DEFINITE = (SATISFIED, FAILED)
CAT_LABEL = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
SEVERITY_LABEL = {4: "critical", 3: "high", 2: "medium", 1: "low"}
SHOWN = 25                       # findings named in a trace (the count is always the whole of them)
# The answers a host scan gives that are asked for by their own name (collect/security.py), beside the checks that join
# several sources (readiness/hosts.py).
JOINED = ("agent", "dar", "antivirus", "bios", "time", "logging", "device")
HOST_ONLY = {"firewall": "firewall", "selinux": "selinux", "audit": "audit", "grub": "grub", "fips": "fips", "updates": "updates", "tpm": "tpm",
             "repos": "repos"}      # (5.7) whether it reaches its update repositories (Linux) or its WSUS (Windows), from the host itself
NOT_APPLICABLE = "not_applicable"   # (5.7) the records say the line does not apply to this system (a Windows host Foreman does not know)


@dataclass
class Found:
    """What the records say of one requirement."""

    status: str
    text: str
    facts: dict = field(default_factory=dict)
    artifacts: list = field(default_factory=list)          # artifact ids it rests on
    findings: list = field(default_factory=list)           # what failed it: [{"kind", "id", "label", "severity", "url"}]
    total: int = 0                                         # how many findings there are (the list names the first of them)
    expired: bool = False
    keys: list = field(default_factory=list)               # what tells each finding apart (a Vuln ID, a plugin number): what a disposition covers
    source: str = ""                                       # where the answer came from, in a word or two
    reviewable: bool = False                               # a reviewer's assessment may stand over a failure of this kind (a configuration rule)

    @property
    def definite(self) -> bool:
        return self.status in DEFINITE


def _when(moment) -> str:
    return f"{timezone.localtime(moment):%-d %b %Y}" if moment is not None else "no date"


def _plural(count: int, one: str, many: str = "") -> str:
    return f"{count:,} {one if count == 1 else (many or one + 's')}"


def _age(moment, now) -> int | None:
    return None if moment is None else max(0, (now - moment).days)


# --------------------------------------------------------------------------- #
# The records of a deployment's systems, read once
# --------------------------------------------------------------------------- #
class Records:
    """Everything the methods ask of, for the systems of one deployment: read with a handful of queries, whatever the
    number of systems, so that a deployment of a hundred costs what one of ten does in round trips."""

    def __init__(self, deployment: Deployment, members: list[Member], now=None):
        from artifacts.models import Artifact, Subject
        from posture.facts import PoamIndex
        from stigs.models import Checklist
        from validation.models import Subnet
        from vulns.models import ScanHost

        self.deployment, self.system, self.now = deployment, deployment.system, now or timezone.now()
        self.members = members
        self.ids = [member.asset_id for member in members]
        self.checklists: dict[int, list] = defaultdict(list)
        for row in Checklist.objects.filter(asset_id__in=self.ids).select_related("benchmark").order_by("-imported_at"):
            self.checklists[row.asset_id].append(row)
        self.scan: dict[int, object] = {row.asset_id: row for row in ScanHost.objects.filter(asset_id__in=self.ids, is_latest=True).select_related("scan")}
        self.poam = PoamIndex(self.system)
        own = [self.system] + [ancestor for ancestor in _ancestors(self.system)]
        self.subnets = list(Subnet.objects.filter(system__in=own))
        # the artifacts that stand as evidence of these systems, by what they said of each (artifacts.Subject)
        self.subjects: dict[int, list] = defaultdict(list)
        for row in Subject.objects.filter(asset_id__in=self.ids).select_related("artifact", "artifact__action", "scan_host", "network_evidence"):
            self.subjects[row.asset_id].append(row)
        self.by_sha: dict[str, list] = defaultdict(list)
        for artifact in Artifact.objects.filter(system=self.system, withdrawn_at__isnull=True).select_related("action"):
            self.by_sha[artifact.sha256].append(artifact)
        self._views = None
        self._open = None
        self._vulns = None
        self._rules: dict[tuple, dict] = {}
        # Per system, the files its checklist no longer asks for: {"stig": (the line, in whose words), "vuln_scan": ...}.
        # A line that was answered not applicable or accepted without its file leaves nothing for the line that reads
        # the file's findings to look at (`run` fills this in before it asks anything).
        self.set_aside: dict[int, dict] = defaultdict(dict)

    # ---- lazily, because not every checklist asks for every kind of record ------------------------------------
    @property
    def views(self) -> dict:
        if self._views is None:
            from readiness import hosts

            try:
                self._views = hosts.of(self.system, self.ids)
            except Exception:  # noqa: BLE001 - what was read off the machines is one source among several
                import logging

                logging.getLogger("rmfready.deployment").exception("what was read off the systems of deployment %s could not be put together", self.deployment.pk)
                self._views = {}
        return self._views

    @property
    def open_rules(self) -> dict[int, list]:
        """Per system: its open and its not-reviewed STIG results, [(checklist id, rule id, Vuln ID, STIG ID, title, status, CAT, accepted)]."""
        if self._open is None:
            from stigs.models import Finding

            self._open = defaultdict(list)
            rows = Finding.objects.filter(asset_id__in=self.ids, status__in=["O", "NR"]).values_list(
                "asset_id", "checklist_id", "rule_id", "rule__vuln_num", "rule__rule_ver", "rule__title", "status", "severity", "accepted")
            for asset_id, *rest in rows.iterator(chunk_size=2000):
                self._open[asset_id].append(tuple(rest))
        return self._open

    @property
    def vulns(self) -> dict[int, list]:
        """Per system: its open scan findings, [(plugin number, name, severity, port, accepted, known exploited)]."""
        if self._vulns is None:
            from vulns.models import VulnFinding

            self._vulns = defaultdict(list)
            rows = VulnFinding.objects.filter(asset_id__in=self.ids, state=VulnFinding.State.OPEN).values_list(
                "asset_id", "plugin__plugin_id", "plugin__name", "severity", "port", "accepted", "plugin__known_exploited")
            for asset_id, *rest in rows.iterator(chunk_size=2000):
                self._vulns[asset_id].append(tuple(rest))
        return self._vulns

    def rule_results(self, asset_id: int, pattern: str, exclude: str = "") -> list[tuple]:
        """The results, on one system, of the rules of its checklists whose title matches: [(rule id, Vuln ID, STIG ID,
        title, status, CAT, accepted)]. Which rules match is worked out once for each STIG and kept."""
        from stigs.models import Finding

        lists = self.checklists.get(asset_id, [])
        wanted: set[int] = set()
        for checklist in lists:
            wanted |= set(_matching_rules(checklist.benchmark_id, pattern, exclude))
        if not wanted:
            return []
        key = (asset_id, pattern, exclude)
        if key not in self._rules:
            self._rules[key] = list(Finding.objects.filter(asset_id=asset_id, rule_id__in=wanted).values_list(
                "rule_id", "rule__vuln_num", "rule__rule_ver", "rule__title", "status", "severity", "accepted"))
        return self._rules[key]

    def artifacts_of(self, asset_id: int, what: str, *, checklist_ids=(), scan_host_id=None) -> list:
        """The artifacts a record of a system came out of, where they are in the repository: the ones the importer tied to
        the record, and for a checklist the ones with the very file it was imported from."""
        out = []
        for subject in self.subjects.get(asset_id, []):
            if subject.what != what or not subject.artifact.effective:
                continue
            if what == "checklist" and subject.checklist_id in checklist_ids:
                out.append(subject.artifact)
            elif what == "scan" and scan_host_id is not None and subject.scan_host_id == scan_host_id:
                out.append(subject.artifact)
            elif what == "config":
                out.append(subject.artifact)
        if what == "checklist":
            for checklist in self.checklists.get(asset_id, []):
                if checklist.pk in checklist_ids and checklist.file_sha256:
                    out += [artifact for artifact in self.by_sha.get(checklist.file_sha256, []) if artifact.effective]
        return list({artifact.pk: artifact for artifact in out}.values())


def _ancestors(system) -> list:
    out, seen, current = [], {system.pk}, system.parent_ato
    while current is not None and current.pk not in seen:
        out.append(current)
        seen.add(current.pk)
        current = current.parent_ato
    return out


def _matching_rules(benchmark_id: int, pattern: str, exclude: str = "") -> list[int]:
    """The rules of one STIG whose title matches a pattern. Kept for as long as the STIG has the rules it had."""
    from django.db.models import Count, Max

    from stigs.models import Rule

    rules = Rule.objects.filter(benchmark_id=benchmark_id)
    stamp = rules.aggregate(n=Count("id"), newest=Max("id"))
    key = f"deployment:rules:{benchmark_id}:{hash((pattern, exclude))}:{stamp['n']}:{stamp['newest']}"
    found = cache.get(key)
    if found is None:
        try:
            wanted, unwanted = re.compile(pattern, re.I), re.compile(exclude, re.I) if exclude else None
        except re.error:
            return []
        found = []
        for pk, title in rules.values_list("pk", "title"):
            text = " ".join((title or "").split())
            if wanted.search(text) and not (unwanted is not None and unwanted.search(text)):
                found.append(pk)
        cache.set(key, found, 6 * 3600)
    return found


def _titled(lists: list, match: str) -> list:
    """The checklists of a system whose STIG the requirement is about ('' is any)."""
    if not match:
        return list(lists)
    try:
        wanted = re.compile(match, re.I)
    except re.error:
        return []
    return [row for row in lists if wanted.search(row.benchmark.title or "")]


def _finding_url(kind: str, asset_id: int, ident: str = "") -> str:
    query = urlencode({"asset": asset_id, **({"q": ident} if ident else {})})       # (a rule's id comes from an imported file)
    return reverse("stig_findings" if kind == "stig" else "vuln_findings") + "?" + query


# --------------------------------------------------------------------------- #
# The methods
# --------------------------------------------------------------------------- #
def _stig(requirement: Requirement, records: Records) -> Found:
    asset_id = requirement.member.asset_id
    every = records.checklists.get(asset_id, [])
    lists = _titled(every, requirement.params.get("match", ""))
    if not lists:
        other = f" ({_plural(len(every), 'checklist')} of other STIGs {'is' if len(every) == 1 else 'are'} on file for it: " \
                + ", ".join(sorted({row.benchmark.short_title for row in every})[:4]) + ")" if every else ""
        return Found(NOT_STARTED, "No checklist of the applicable STIG is on file for this system" + other + ".")
    names = "; ".join(f"{row.benchmark.short_title} {row.version_label}".strip() for row in lists[:4])
    unreviewed = sum(row.nr_total for row in lists)
    newest = max(row.evidence_date for row in lists)
    facts = {"checklists": len(lists), "open": sum(row.open_total for row in lists), "cat1_open": sum(row.o1 for row in lists), "not_reviewed": unreviewed,
             "not_a_finding": sum(row.nf_total for row in lists), "not_applicable": sum(row.na_total for row in lists), "evaluated": newest.isoformat()}
    artifacts = [artifact.pk for artifact in records.artifacts_of(asset_id, "checklist", checklist_ids=[row.pk for row in lists])]
    # A checklist that asks for a complete assessment waits for every rule to be reviewed. One that asks for the file
    # (the short checklists, since 5.2) is selected by the file being on file, and says how much of it is not reviewed:
    # a CAT I rule nobody reviewed still holds the system, on the line that reads the findings.
    complete = requirement.params.get("complete", True)
    if unreviewed and complete:
        return Found(IN_PROGRESS, f"{names}: {_plural(unreviewed, 'rule')} {'is' if unreviewed == 1 else 'are'} not reviewed. The assessment is complete when none is.",
                     facts, artifacts, source="STIG checklist")
    age = _age(newest, records.now)
    if requirement.freshness_days and age is not None and age > requirement.freshness_days:
        return Found(IN_PROGRESS, f"{names}, evaluated {_when(newest)}: {age} days old, and an assessment is good for {requirement.freshness_days} days. Assess the system again.",
                     facts, artifacts, expired=True, source="STIG checklist")
    if unreviewed:
        return Found(SATISFIED, f"{names}, evaluated {_when(newest)}: on file ({facts['open']} open, {facts['not_a_finding']} not a finding, "
                                f"{facts['not_applicable']} not applicable, {unreviewed} not reviewed yet).", facts, artifacts, source="STIG checklist")
    return Found(SATISFIED, f"{names}, evaluated {_when(newest)}: every rule reviewed ({facts['open']} open, {facts['not_a_finding']} not a finding, "
                            f"{facts['not_applicable']} not applicable).", facts, artifacts, source="STIG checklist")


def _stig_findings(requirement: Requirement, records: Records) -> Found:
    asset_id = requirement.member.asset_id
    lists = _titled(records.checklists.get(asset_id, []), requirement.params.get("match", ""))
    if not lists:
        aside = records.set_aside.get(asset_id, {}).get("stig")
        if aside:
            return Found(SATISFIED, f"No STIG checklist is asked of this system (“{aside[0]}”: {aside[1]}), so there are no findings of one to look at.", source="Deployment checklist")
        return Found(NOT_STARTED, "No checklist of the applicable STIG is on file for this system: what is open on it is not known.")
    worst = int(requirement.params.get("max_cat") or 1)
    only = requirement.params.get("only_cat")
    wanted = {int(only)} if only else set(range(1, worst + 1))
    label = " and ".join(CAT_LABEL[cat] for cat in sorted(wanted))
    mine = {row.pk for row in lists}
    rows = [row for row in records.open_rules.get(asset_id, []) if row[0] in mine and row[6] in wanted]
    open_rows = [row for row in rows if row[5] == "O"]
    unreviewed = [row for row in rows if row[5] == "NR"]
    # (5.4) an accepted finding whose rule an ongoing POA&M item lists is closed because the POA&M documents it: on the POA&M
    documented = [row for row in open_rows if row[7] and row[2] in records.poam.vulns and row[2] not in records.poam.vulns_accepted]
    accepted = [row for row in open_rows if row[7] and not (row[2] in records.poam.vulns and row[2] not in records.poam.vulns_accepted)]
    planned = [row for row in open_rows if not row[7] and row[2] in records.poam.vulns] + documented
    bare = [row for row in open_rows if not row[7] and row[2] not in records.poam.vulns]
    artifacts = [artifact.pk for artifact in records.artifacts_of(asset_id, "checklist", checklist_ids=list(mine))]
    facts = {"open": len(open_rows), "risk_accepted": len(accepted), "on_poam": len(planned), "without_disposition": len(bare), "not_reviewed": len(unreviewed)}
    if bare:
        findings = [{"kind": "stig", "id": row[2], "label": f"{row[3] or row[2]}: {' '.join((row[4] or '').split())[:140]}", "severity": CAT_LABEL.get(row[6], ""),
                     "url": _finding_url("stig", asset_id, row[2])} for row in sorted(bare, key=lambda row: (row[6], row[2]))[:SHOWN]]
        return Found(FAILED, f"{_plural(len(bare), 'open ' + label + ' finding')} without a disposition"
                             + (f" ({len(accepted)} more accepted, {len(planned)} on the POA&M)" if accepted or planned else "")
                             + ". Fix them, put them on the POA&M by their Vuln ID, or record a risk acceptance.", facts, artifacts, findings, len(bare),
                     keys=sorted({row[2] for row in bare}), source="STIG checklist")
    if unreviewed:
        return Found(IN_PROGRESS, f"{_plural(len(unreviewed), label + ' rule')} {'is' if len(unreviewed) == 1 else 'are'} not reviewed: what they would find is not known.",
                     facts, artifacts, source="STIG checklist")
    return Found(SATISFIED, f"No open {label} finding without a disposition" + (f" ({len(accepted)} risk accepted, {len(planned)} on the POA&M)" if open_rows else "") + ".",
                 facts, artifacts, source="STIG checklist")


def _stig_rules(requirement: Requirement, records: Records, pattern: str | None = None) -> Found:
    asset_id = requirement.member.asset_id
    lists = records.checklists.get(asset_id, [])
    pattern = pattern if pattern is not None else requirement.params.get("pattern", "")
    if not lists:
        return Found(NOT_STARTED, "No STIG checklist is on file for this system: its rules about this have not been checked.")
    if not pattern:
        return Found(NOT_STARTED, "The requirement names no rules to read: a reviewer assesses it.")
    rows = records.rule_results(asset_id, pattern, requirement.params.get("exclude", ""))
    if not rows:
        return Found(NOT_STARTED, "None of the rules of this system's checklists speaks of this: a reviewer assesses it from other evidence.")
    by_status = defaultdict(list)
    for row in rows:
        by_status[row[4]].append(row)
    opened = by_status["O"]
    bare = [row for row in opened if not row[6] and row[1] not in records.poam.vulns]
    artifacts = [artifact.pk for artifact in records.artifacts_of(asset_id, "checklist", checklist_ids=[row.pk for row in lists])]
    facts = {"rules": len(rows), "open": len(opened), "without_disposition": len(bare), "not_reviewed": len(by_status["NR"]), "not_a_finding": len(by_status["NF"]),
             "not_applicable": len(by_status["NA"])}
    if bare:
        findings = [{"kind": "stig", "id": row[1], "label": f"{row[2] or row[1]}: {' '.join((row[3] or '').split())[:140]}", "severity": CAT_LABEL.get(row[5], ""),
                     "url": _finding_url("stig", asset_id, row[1])} for row in sorted(bare, key=lambda row: (row[5], row[1]))[:SHOWN]]
        return Found(FAILED, f"{_plural(len(bare), 'rule')} of its checklist that {'speaks' if len(bare) == 1 else 'speak'} of this {'is' if len(bare) == 1 else 'are'} open "
                             f"without a disposition, of {len(rows)} such rules.", facts, artifacts, findings, len(bare), keys=sorted({row[1] for row in bare}), source="STIG checklist")
    if by_status["NR"]:
        return Found(IN_PROGRESS, f"{_plural(len(by_status['NR']), 'rule')} of its checklist that {'speaks' if len(by_status['NR']) == 1 else 'speak'} of this "
                                  f"{'is' if len(by_status['NR']) == 1 else 'are'} not reviewed, of {len(rows)} such rules.", facts, artifacts, source="STIG checklist")
    return Found(SATISFIED, f"The {_plural(len(rows), 'rule')} of its checklist that {'speaks' if len(rows) == 1 else 'speak'} of this: {len(by_status['NF'])} not a finding, "
                            f"{len(by_status['NA'])} not applicable" + (f", {len(opened)} open and dispositioned" if opened else "") + ".", facts, artifacts, source="STIG checklist")


def _scan_of(requirement: Requirement, records: Records):
    """The newest scan of the system, and whether it is still good: (scan host, artifacts, the reason it is not, expired)."""
    asset_id = requirement.member.asset_id
    host = records.scan.get(asset_id)
    if host is None:
        return None, [], "No vulnerability scan of this system is on file.", False
    artifacts = [artifact.pk for artifact in records.artifacts_of(asset_id, "scan", scan_host_id=host.pk)]
    age = _age(host.ended_at, records.now)
    if requirement.freshness_days and age is not None and age > requirement.freshness_days:
        return host, artifacts, (f"The newest scan of this system ended {_when(host.ended_at)}: {age} days ago, and a scan is good for {requirement.freshness_days} days. "
                                 "Scan it again."), True
    return host, artifacts, "", False


def _vuln_scan(requirement: Requirement, records: Records) -> Found:
    host, artifacts, problem, expired = _scan_of(requirement, records)
    if host is None:
        return Found(NOT_STARTED, problem)
    name = host.scan.name or host.scan.source_filename or f"scan {host.scan_id}"
    facts = {"scan": name, "ended": host.ended_at.isoformat() if host.ended_at else "", "credentialed": host.credentialed, "critical": host.critical, "high": host.high,
             "medium": host.medium, "low": host.low, "plugin_feed": host.plugin_feed}
    if requirement.params.get("credentialed", True):
        if host.credentialed is False:
            return Found(FAILED, f"The newest scan of this system ({name}, {_when(host.ended_at)}) did not log in to it. A credentialed scan is required: one that does not log in "
                                 "sees what answers on the network and none of what is installed.", facts, artifacts, source="Vulnerability scan")
        if host.credentialed is None:
            return Found(IN_PROGRESS, f"The newest scan of this system ({name}, {_when(host.ended_at)}) does not say whether it logged in: a reviewer confirms it, or the "
                                      "system is scanned again with credentials.", facts, artifacts, source="Vulnerability scan")
    if problem:
        return Found(IN_PROGRESS, problem, facts, artifacts, expired=expired, source="Vulnerability scan")
    how = "credentialed" if host.credentialed else "without a login" if host.credentialed is False else "login not stated"
    return Found(SATISFIED, f"{name}, ended {_when(host.ended_at)}, {how}: {host.critical} critical, {host.high} high, {host.medium} medium, {host.low} low.", facts, artifacts,
                 source="Vulnerability scan")


def _vuln_findings(requirement: Requirement, records: Records) -> Found:
    host, artifacts, problem, expired = _scan_of(requirement, records)
    if host is None:
        aside = records.set_aside.get(requirement.member.asset_id, {}).get("vuln_scan")
        if aside:
            return Found(SATISFIED, f"No vulnerability scan is asked of this system (“{aside[0]}”: {aside[1]}), so there are no findings of one to look at.",
                         source="Deployment checklist")
        return Found(NOT_STARTED, problem + " What is open on it is not known.")
    if problem and not records.set_aside.get(requirement.member.asset_id, {}).get("vuln_scan"):
        return Found(IN_PROGRESS, problem + " What it shows is not gone by until then.", artifacts=artifacts, expired=expired, source="Vulnerability scan")
    asset_id = requirement.member.asset_id
    low, high = int(requirement.params.get("min_severity") or 3), int(requirement.params.get("max_severity") or 4)
    label = " or ".join(SEVERITY_LABEL[level] for level in range(high, low - 1, -1))
    rows = [row for row in records.vulns.get(asset_id, []) if low <= row[2] <= high]
    accepted = [row for row in rows if row[4]]
    planned = [row for row in rows if not row[4] and row[0] in records.poam.plugins]
    bare = [row for row in rows if not row[4] and row[0] not in records.poam.plugins]
    facts = {"open": len(rows), "accepted_or_whitelisted": len(accepted), "on_poam": len(planned), "without_disposition": len(bare),
             "known_exploited": sum(1 for row in bare if row[5]), "scan_ended": host.ended_at.isoformat() if host.ended_at else ""}
    if bare:
        findings = [{"kind": "vuln", "id": str(row[0]), "label": f"Plugin {row[0]}: {(row[1] or '')[:140]}" + (f" (port {row[3]})" if row[3] else "")
                     + (" · known exploited" if row[5] else ""), "severity": SEVERITY_LABEL.get(row[2], "").title(), "url": _finding_url("vuln", asset_id, str(row[0]))}
                    for row in sorted(bare, key=lambda row: (-row[2], not row[5], row[0]))[:SHOWN]]
        return Found(FAILED, f"{_plural(len(bare), label + ' finding')} without a disposition in the newest scan ({_when(host.ended_at)})"
                             + (f"; {len(accepted)} more accepted or whitelisted, {len(planned)} on the POA&M" if accepted or planned else "")
                             + ". Remediate and scan again, put them on the POA&M by their plugin, or record a risk acceptance.", facts, artifacts, findings, len(bare),
                     keys=sorted({str(row[0]) for row in bare}), source="Vulnerability scan")
    return Found(SATISFIED, f"The newest scan ({_when(host.ended_at)}) shows no {label} finding without a disposition"
                            + (f" ({len(accepted)} accepted or whitelisted, {len(planned)} on the POA&M)" if rows else "") + ".", facts, artifacts, source="Vulnerability scan")


def _config(requirement: Requirement, records: Records) -> Found:
    from artifacts import store

    from . import configrules

    asset_id = requirement.member.asset_id
    try:
        rules = configrules.check(requirement.params.get("rules"))
    except configrules.RuleProblem as exc:
        return Found(NOT_STARTED, f"The rules of this requirement cannot be read ({exc}): an administrator corrects the template, or a reviewer assesses the configuration.")
    candidates = sorted((subject.artifact for subject in records.subjects.get(asset_id, []) if subject.what == "config" and subject.artifact.effective),
                        key=lambda artifact: (artifact.evidence_at or artifact.uploaded_at, artifact.pk), reverse=True)
    if not candidates:
        return Found(NOT_STARTED, "No configuration of this device is in the evidence repository. Upload its running configuration (show running-config), or a show tech-support.")
    artifact = candidates[0]
    when = artifact.evidence_at or artifact.uploaded_at
    if not rules and requirement.params.get("on_file"):
        # the line asks that the configuration be on file, and it is: handing it in ticks it
        age = _age(when, records.now)
        if requirement.freshness_days and age is not None and age > requirement.freshness_days:
            return Found(IN_PROGRESS, f"{artifact.name} is {age} days old, and a configuration is good for {requirement.freshness_days} days. Upload the device's configuration as it is now.",
                         {"configuration": artifact.name, "as_of": when.isoformat()}, [artifact.pk], expired=True, source="Device configuration")
        return Found(SATISFIED, f"{artifact.name} is on file ({_when(when)}).", {"configuration": artifact.name, "as_of": when.isoformat()}, [artifact.pk], source="Device configuration")
    if not rules:
        return Found(NOT_STARTED, f"{artifact.name} is on file ({_when(when)}); the requirement names no rules to hold it to: a reviewer assesses it.", artifacts=[artifact.pk])
    results = {row.rule: row for row in ConfigResult.objects.filter(artifact=artifact, requirement=requirement)}
    if set(results) != {rule["id"] for rule in rules}:
        try:
            text = store.read(artifact).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001 - a file that is gone or cannot be unsealed is said to be, not guessed at
            return Found(NOT_STARTED, f"{artifact.name} could not be read back from the evidence repository ({exc.__class__.__name__}): hand the configuration in again.",
                         artifacts=[artifact.pk])
        if not configrules.is_configuration(text):
            return Found(NOT_STARTED, f"{artifact.name} holds no configuration to hold to the rules (it has the device's tables, or a scan): upload its running configuration.",
                         artifacts=[artifact.pk])
        ConfigResult.objects.filter(artifact=artifact, requirement=requirement).delete()
        outcomes = configrules.evaluate(text, rules)
        ConfigResult.objects.bulk_create([ConfigResult(artifact=artifact, requirement=requirement, rule=item.rule, title=item.title, passed=item.passed, detail=item.detail[:300],
                                                       lines=item.lines, evaluated_at=records.now) for item in outcomes])
        results = {row.rule: row for row in ConfigResult.objects.filter(artifact=artifact, requirement=requirement)}
    ordered = [results[rule["id"]] for rule in rules if rule["id"] in results]
    failed = [row for row in ordered if not row.passed]
    facts = {"configuration": artifact.name, "as_of": when.isoformat(), "rules": len(ordered), "passed": len(ordered) - len(failed), "failed": len(failed)}
    age = _age(when, records.now)
    if requirement.freshness_days and age is not None and age > requirement.freshness_days:
        return Found(IN_PROGRESS, f"{artifact.name} is {age} days old, and a configuration is good for {requirement.freshness_days} days. Upload the device's configuration as it is now.",
                     facts, [artifact.pk], expired=True, source="Device configuration")
    if failed:
        findings = [{"kind": "config", "id": row.rule, "label": f"{row.title}: {row.detail}", "severity": "", "url": reverse("artifact", args=[artifact.pk])} for row in failed]
        return Found(FAILED, f"{artifact.name} ({_when(when)}): {len(failed)} of {len(ordered)} rules did not pass. A rule that does not pass is a line to look at: a setting that is "
                             "the software's default is not stated in a configuration. A reviewer may record that the device meets the requirement by another means.",
                     facts, [artifact.pk], findings, len(failed), keys=[row.rule for row in failed], source="Device configuration", reviewable=True)
    return Found(SATISFIED, f"{artifact.name} ({_when(when)}): all {len(ordered)} rules pass.", facts, [artifact.pk], source="Device configuration")


# --------------------------------------------------------------------------- #
# (5.7) Registered with Foreman
# --------------------------------------------------------------------------- #
def _foreman_records(records: Records) -> tuple[list, dict]:
    """The Foreman servers on file and the Foreman host of each system of the deployment: read once per run."""
    held = getattr(records, "_foreman", None)
    if held is None:
        from foreman import sync
        from foreman.models import Server

        held = (list(Server.objects.filter(enabled=True)), sync.hosts_of(records.ids))
        records._foreman = held
    return held


def _foreman(requirement: Requirement, records: Records) -> Found:
    from collect import security
    from foreman.client import platform_of

    asset = requirement.member.asset
    view = records.views.get(asset.pk)
    scanned = view.facts if view is not None else None
    platform = (scanned.platform if scanned is not None and scanned.platform else "") or platform_of(f"{asset.os_name} {asset.os_version}")
    told = security.update_source(scanned.security or {}) if scanned is not None and scanned.platform == "linux" else {"read": False}
    servers, hosts = _foreman_records(records)
    host = hosts.get(asset.pk)
    facts = {"check": "foreman", "platform": platform, "servers": [server.name for server in servers]}
    said = ""
    if told["read"]:
        facts.update(rhsm_host=told["rhsm_host"], consumer=told["consumer"], packages=told["packages"][:8])
        if told["consumer"] and told["rhsm_host"]:
            said = f" The host says it is registered to {told['rhsm_host']}" + (" (Red Hat's own service, not a Foreman)" if told["rhsm_host"] in security.RED_HAT_HOSTS else "") + "."
        elif told["read"]:
            said = " The host holds no consumer certificate: it is not registered with subscription-manager."
    connect = "To fix: an administrator adds the Foreman or Satellite under Administration, Connections, Foreman."
    register = ("To fix: register it (in Foreman, Hosts, Register Host: run the command it gives on the host; or subscription-manager register with the organization's "
                "activation key), then read Foreman again.")
    if host is None and platform == "windows":
        return Found(NOT_APPLICABLE, "A Windows host, and no Foreman on file lists it: Windows takes its updates from WSUS (the next line asks that).", facts, source="Foreman")
    if host is None and not platform and (asset.os_name or "").strip():
        return Found(NOT_APPLICABLE, f"{asset.os_name.strip()} is not a Linux host, and no Foreman on file lists it: Foreman serves Linux hosts here.", facts, source="Foreman")
    if not servers:
        if told["read"] and told["consumer"] and told["rhsm_host"] and told["rhsm_host"] not in security.RED_HAT_HOSTS:
            return Found(IN_PROGRESS, f"No Foreman connection is on file to confirm it.{said} {connect}", facts, source="host scan")
        return Found(NOT_STARTED, f"No Foreman connection is on file.{said} {connect}", facts)
    server = host.server if host is not None else servers[0]
    read = max((s.synced_at for s in servers if s.synced_at), default=None)
    if read is None and not any(s.stand_in for s in servers):
        return Found(NOT_STARTED, f"{server.name} has not been read yet. To fix: read it (Read Foreman now, on this page or on its connection).{said}", facts)
    if host is None:
        return Found(FAILED, f"{' and '.join(s.name for s in servers[:3])} do{'es' if len(servers) == 1 else ''} not list {asset.hostname} (read {_when(read)}).{said} "
                     f"{register}", facts, source="Foreman")
    age = host.checkin_age(records.now)
    facts.update(server=server.name, foreman_name=host.name, registered=host.registered, content_view=host.content_view, environment=host.lifecycle_environment,
                 content_source=host.content_source, last_checkin=host.last_checkin.isoformat() if host.last_checkin else "", errata=host.errata,
                 matched_by=host.matched_by)
    where = f"{server.name} lists it as {host.name}"
    if not host.registered:
        return Found(FAILED, f"{where}, and it is not registered for content (no content view or subscription).{said} {register}", facts, source="Foreman")
    content = ", ".join(part for part in (f"content view {host.content_view}" if host.content_view else "",
                                          f"lifecycle environment {host.lifecycle_environment}" if host.lifecycle_environment else "",
                                          f"from {host.content_source}" if host.content_source else "") if part)
    if age is None:
        return Found(IN_PROGRESS, f"{where}, registered ({content or 'no content view named'}), and it has never checked in. To fix: on the host, "
                     "subscription-manager refresh, and see that rhsmcertd runs.", facts, source="Foreman")
    if age > (server.checkin_days or 7):
        return Found(FAILED, f"{where}, registered ({content or 'no content view named'}), and it last checked in {age} days ago (more than {server.checkin_days or 7}). "
                     "To fix: on the host, subscription-manager refresh, and see that rhsmcertd runs and Foreman is reached.", facts, source="Foreman")
    errata = host.errata or {}
    waiting = f" {errata.get('security')} security errata wait to be applied." if errata.get("security") else ""
    when = "today" if age == 0 else f"{age} day{'s' if age != 1 else ''} ago"
    return Found(SATISFIED, f"{where}: a content host ({content or 'no content view named'}), checked in {when}.{waiting}", facts, source="Foreman")


def _host_fact(requirement: Requirement, records: Records) -> Found:
    from collect import security

    asset_id = requirement.member.asset_id
    check = str(requirement.params.get("check") or "")
    if check == "foreman":
        return _foreman(requirement, records)
    view = records.views.get(asset_id)
    state = value = detail = source = ""
    when = None
    if view is not None:
        when = view.facts.collected_at if view.facts is not None else None
        if check in JOINED:
            found = view.checks.get(check)
            if found is not None:
                state, value, detail, source = found.state, found.value, found.detail, found.source
        elif check in HOST_ONLY:
            found = view.answers.get(HOST_ONLY[check])
            if found is not None:
                # (the firewall is read from ePO where that is the program's host firewall: epo/firewall.py. ePO's own
                # days decide whether such a reading still stands, so the requirement's freshness days do not age it.)
                state, value, detail, source = found.state, found.brief, f"{found.value}{'. ' + found.detail if found.detail else ''}", "ePO" if found.source == "epo" else "host scan"
        elif check == "secure_boot" and view.facts is not None:
            from collect.models import HostFacts

            words = view.facts.get_secure_boot_display()
            if view.facts.secure_boot == HostFacts.SecureBoot.ON:
                state, value, detail, source = security.GOOD, "On", f"Secure Boot: {words}.", "host scan"
            elif view.facts.secure_boot == HostFacts.SecureBoot.OFF:
                state, value, detail, source = security.BAD, "Off", f"Secure Boot: {words}.", "host scan"
            elif view.facts.secure_boot != HostFacts.SecureBoot.UNKNOWN:
                state, value, detail, source = security.WARN, words, f"Secure Boot: {words}. Hardware that cannot do it is set Not Applicable, with the reason.", "host scan"
    facts = {"check": check, "state": state or "not read", "value": value, "source": source, "read": when.isoformat() if when and source == "host scan" else ""}
    by = f" (from {source})" if source else ""
    if state == security.GOOD:
        age = _age(when, records.now) if source == "host scan" else None
        if requirement.freshness_days and age is not None and age > requirement.freshness_days:
            return Found(IN_PROGRESS, f"{value}{by}, read {_when(when)}: {age} days ago, and the reading is good for {requirement.freshness_days} days. Scan the machine again.",
                         facts, expired=True, source=source)
        return Found(SATISFIED, f"{value}{by}. {detail}".strip(), facts, source=source)
    if state == security.BAD:
        return Found(FAILED, f"{value}{by}. {detail}".strip(), facts, source=source)
    if state == security.WARN:
        return Found(IN_PROGRESS, f"{value}{by}. {detail} What was read does not settle it: it is answered here.".replace("  ", " ").strip(), facts, source=source)
    pattern = requirement.params.get("stig_pattern")
    if pattern:
        by_rules = _stig_rules(requirement, records, pattern)
        if by_rules.definite or by_rules.status == IN_PROGRESS:
            by_rules.text = "Nothing was read off the machine itself, so its checklist is gone by. " + by_rules.text
            return by_rules
    if state == security.NA:
        return Found(NOT_STARTED, f"{detail or 'This is not asked of this kind of system by what is on file.'} Answer it not applicable, with the reason, where that is so.".strip(),
                     facts)
    return Found(NOT_STARTED, (detail + " " if detail else "") + "Nothing on file has read this off the machine: a host scan does, or it is answered here.", facts)


def _record(requirement: Requirement, records: Records) -> Found:
    what = str(requirement.params.get("is") or "")
    system = records.system
    if what == "address_in_subnet":
        asset = requirement.member.asset
        text = (asset.ip_address or "").split(",")[0].strip()
        if not text:
            return Found(NOT_STARTED, "No address is on file for this system.")
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return Found(IN_PROGRESS, f"“{text}” is on file as its address, and is not one.")
        best = None
        for subnet in records.subnets:
            network = subnet.network
            if network is not None and address in network and (best is None or network.prefixlen > best.network.prefixlen):
                best = subnet
        if best is None:
            return Found(IN_PROGRESS, f"{text} lies in no subnet that is on file for {system.acronym}: put the subnet on file (System inventory, Subnets), or correct the address.",
                         {"address": text})
        return Found(SATISFIED, f"{text} lies in {best.name} ({best.cidr}" + (f", VLAN {best.vlan}" if best.vlan else "") + f"), a subnet on file for {best.system.acronym}.",
                     {"address": text, "subnet": best.cidr, "vlan": best.vlan}, source="Inventory")
    if what == "boundary":
        words = " ".join((system.description or "").split())
        if len(words) >= 40:
            return Found(SATISFIED, f"The record of {system.acronym} describes its boundary: “{words[:160]}{'…' if len(words) > 160 else ''}”", source="ATO record")
        return Found(IN_PROGRESS if words else NOT_STARTED, f"The record of {system.acronym} " + ("says too little of its boundary to be a definition" if words else "has no description")
                     + ": say what is inside it and what is not (ATO management, edit).")
    if what == "parent":
        parent = system.parent_ato
        if parent is not None:
            return Found(SATISFIED, f"{system.acronym} joins {parent.acronym} ({parent.name}).", {"parent": parent.acronym}, source="ATO record")
        return Found(NOT_STARTED, f"The record of {system.acronym} names no parent ATO: name the domain it joins (ATO management, edit).")
    if what == "owners":
        missing = [label for label, value in (("ISSM", system.issm), ("ISSO", system.isso)) if not (value or "").strip()]
        if not missing:
            return Found(SATISFIED, f"ISSM {system.issm}; ISSO {system.isso}.", source="ATO record")
        return Found(NOT_STARTED if len(missing) == 2 else IN_PROGRESS, f"The record of {system.acronym} names no {' and no '.join(missing)}.")
    if what == "package":
        if (system.package_id or "").strip():
            return Found(SATISFIED, f"eMASS identifier {system.package_id}.", source="ATO record")
        return Found(NOT_STARTED, f"The record of {system.acronym} has no eMASS identifier.")
    return Found(NOT_STARTED, "The requirement asks the record something this version does not know how to read: a reviewer assesses it.")


METHODS = {"stig": _stig, "stig_findings": _stig_findings, "stig_rules": _stig_rules, "vuln_scan": _vuln_scan, "vuln_findings": _vuln_findings, "config": _config,
           "host_fact": _host_fact, "record": _record}
SYSTEM_ONLY = ("stig", "stig_findings", "stig_rules", "vuln_scan", "vuln_findings", "config", "host_fact")


def from_records(requirement: Requirement, records: Records) -> Found | None:
    """What the records say of a requirement; None for one only a person can settle."""
    method = METHODS.get(requirement.method)
    if method is None:
        return None
    if requirement.member_id is None and (requirement.method in SYSTEM_ONLY or requirement.params.get("is") == "address_in_subnet"):
        return Found(NOT_STARTED, "This is asked of a system, and stands on the deployment as a whole: a reviewer assesses it.")
    try:
        return method(requirement, records)
    except Exception as exc:  # noqa: BLE001 - one requirement that cannot be worked out is said to be; the others are still worked out
        import logging

        logging.getLogger("rmfready.deployment").exception("requirement %s of deployment %s could not be worked out", requirement.pk, requirement.deployment_id)
        return Found(NOT_STARTED, f"This could not be worked out from the records on file ({exc.__class__.__name__}); the log has the detail. A reviewer assesses it meanwhile.")


# --------------------------------------------------------------------------- #
# Where a requirement stands, all things considered
# --------------------------------------------------------------------------- #
@dataclass
class Standing:
    status: str
    basis: str
    explanation: str
    trace: dict


def _usable_evidence(requirement: Requirement, links: list) -> list:
    """The artifacts tied to a requirement that stand as evidence, of a kind the requirement takes (any kind where it names none)."""
    kinds = set(requirement.evidence_kinds or [])
    return [link.artifact for link in links if link.artifact.usable and (not kinds or link.artifact.kind in kinds)]


def settle(requirement: Requirement, found: Found | None, dispositions: list[Disposition], links: list, now) -> Standing:
    """Put together what the records say, what a reviewer recorded and what was approved, into where the requirement stands."""
    trace: dict = {"method": requirement.method}
    if found is not None:
        trace.update(facts=found.facts, artifacts=found.artifacts, findings=found.findings, findings_total=found.total, expired=found.expired, source=found.source)
    pending = next((item for item in dispositions if item.state == Disposition.State.PENDING), None)
    in_force = next((item for item in dispositions if item.in_force), None)
    lapsed = next((item for item in dispositions if item.state == Disposition.State.APPROVED and item.expired), None)
    if pending is not None:
        trace["awaiting"] = "approval"
        trace["pending"] = {"id": pending.pk, "kind": pending.kind, "by": pending.requested_by}

    # 1. what the records settle in the requirement's favour stands before everything: nothing needs to be excepted
    if found is not None and found.status == SATISFIED:
        return Standing(Requirement.Status.SATISFIED, Requirement.Basis.AUTO, found.text, trace)
    # (5.7) and so does what the records say does not apply to the system at all (a Windows host Foreman does not know)
    if found is not None and found.status == NOT_APPLICABLE:
        return Standing(Requirement.Status.NA, Requirement.Basis.AUTO, found.text, trace)

    # 2. an approved disposition, for as long as it holds and covers what is there
    if in_force is not None:
        uncovered = []
        if found is not None and found.status == FAILED and found.keys and in_force.kind == Disposition.Kind.EXCEPTION:
            covered = set(in_force.covers.get("keys") or [])
            uncovered = [key for key in found.keys if key not in covered]
        if not uncovered:
            words = "Not applicable" if in_force.kind == Disposition.Kind.NA else "Risk accepted"
            trace["disposition"] = {"id": in_force.pk, "kind": in_force.kind, "by": in_force.decided_by, "at": in_force.decided_at.isoformat() if in_force.decided_at else "",
                                    "expires": in_force.expires_on.isoformat() if in_force.expires_on else "", "requested_by": in_force.requested_by}
            text = (f"{words}: approved by {in_force.decided_by} on {_when(in_force.decided_at)}" + (f", good until {in_force.expires_on:%-d %b %Y}" if in_force.expires_on else "")
                    + f". Justification: {' '.join(in_force.justification.split())[:400]}")
            if found is not None and found.status == FAILED:
                text += f" What it covers, as the records have it: {found.text}"
            return Standing(Requirement.Status.NA if in_force.kind == Disposition.Kind.NA else Requirement.Status.EXCEPTION, Requirement.Basis.DISPOSITION, text, trace)
        trace["uncovered"] = uncovered[:SHOWN]
        return Standing(Requirement.Status.FAILED, Requirement.Basis.AUTO,
                        f"{_plural(len(uncovered), 'finding')} came up that the approved exception does not cover ({', '.join(uncovered[:6])}{'…' if len(uncovered) > 6 else ''}). "
                        + found.text, trace)

    # 2b. the plain answer of whoever works the checklist (yes, no, not applicable), where the records do not settle
    #     the line by themselves. What was read off the machine and says no is not answered over.
    answered = requirement.answer in ("yes", "no", "na") and requirement.answered_at is not None
    # ("Not applicable" is not a claim about the machine, so a reading that says no does not stand against it: it is the
    # ISSM who reads the reason. "Yes" is such a claim, and a reading that says no stands against it: that one is fixed,
    # or it is the ISSM's to accept.)
    if answered and (found is None or not found.definite or (found.status == FAILED and requirement.answer == "na")):
        who = f"{requirement.answered_by} on {_when(requirement.answered_at)}"
        said = " ".join((requirement.answer_note or "").split())
        trace["answer"] = {"value": requirement.answer, "by": requirement.answered_by, "at": requirement.answered_at.isoformat(), "note": said[:600]}
        if requirement.answer == "yes":
            return Standing(Requirement.Status.SATISFIED, Requirement.Basis.MANUAL, f"Answered yes by {who}" + (f": {said[:400]}" if said else "."), trace)
        if requirement.answer == "no":
            return Standing(Requirement.Status.FAILED, Requirement.Basis.MANUAL, f"Answered no by {who}" + (f": {said[:400]}" if said else "."), trace)
        return Standing(Requirement.Status.NA, Requirement.Basis.MANUAL,
                        f"Not applicable, says {who}: {said[:400] or 'no reason given'} The ISSM sees this before authorizing.", trace)
    if answered and found is not None and found.status == FAILED:
        words = {"yes": "yes", "no": "no", "na": "not applicable"}[requirement.answer]
        found.text += f" ({requirement.answered_by} answered {words}; what is on file says otherwise, and what is on file stands.)"

    # 3. a reviewer's assessment: of a requirement only a person can settle, of one the records leave open, and of a
    #    configuration rule that did not pass (a rule reads what is stated, and a default is not stated)
    assessed = requirement.assessed in (SATISFIED, FAILED) and requirement.assessed_at is not None
    may_stand = found is None or not found.definite or (found.status == FAILED and found.reviewable)
    if assessed and may_stand:
        age = _age(requirement.assessed_at, now)
        evidence = _usable_evidence(requirement, links)
        trace["assessment"] = {"by": requirement.assessed_by, "at": requirement.assessed_at.isoformat(), "result": requirement.assessed}
        if requirement.assessed == SATISFIED and requirement.evidence_kinds and not evidence:
            return Standing(Requirement.Status.IN_PROGRESS, Requirement.Basis.NONE,
                            f"{requirement.assessed_by} assessed it as satisfied on {_when(requirement.assessed_at)}, and the evidence that rested on is no longer on file "
                            "(withdrawn or rejected since). Hand the evidence in again and have it assessed.", trace)
        if requirement.assessed == SATISFIED and requirement.freshness_days and age is not None and age > requirement.freshness_days:
            trace["expired"] = True
            return Standing(Requirement.Status.IN_PROGRESS, Requirement.Basis.NONE,
                            f"{requirement.assessed_by} assessed it as satisfied on {_when(requirement.assessed_at)}: {age} days ago, and the assessment is good for "
                            f"{requirement.freshness_days} days. It is assessed again.", trace)
        words = f"Assessed as {'satisfied' if requirement.assessed == SATISFIED else 'failed'} by {requirement.assessed_by} on {_when(requirement.assessed_at)}"
        note = " ".join((requirement.assessment_note or "").split())
        text = words + (f": {note[:500]}" if note else ".")
        if found is not None and found.status == FAILED:
            text += f" (The rules alone said: {found.text})"
        return Standing(Requirement.Status.SATISFIED if requirement.assessed == SATISFIED else Requirement.Status.FAILED, Requirement.Basis.MANUAL, text, trace)

    # 4. what the records say where they do not settle it in its favour
    if found is not None and found.status == FAILED:
        return Standing(Requirement.Status.FAILED, Requirement.Basis.AUTO, found.text, trace)
    extra = ""
    if lapsed is not None:
        extra = f" The {lapsed.get_kind_display().lower()} approved by {lapsed.decided_by} ran out on {lapsed.expires_on:%-d %b %Y}."
        trace["expired"] = True
    waiting = requirement.awaiting_review
    if waiting:
        trace["awaiting"] = trace.get("awaiting") or "review"
    if found is not None:
        return Standing(Requirement.Status.IN_PROGRESS if found.status == IN_PROGRESS or waiting or pending or links else Requirement.Status.NOT_STARTED, Requirement.Basis.NONE,
                        found.text + extra, trace)
    # a requirement only a person settles, not assessed yet
    evidence = _usable_evidence(requirement, links)
    started = bool(links or (requirement.note or "").strip() or waiting or pending)
    if waiting:
        text = f"Handed to a reviewer by {requirement.submitted_by} on {_when(requirement.submitted_at)}: awaiting their assessment."
    elif evidence:
        text = f"{_plural(len(evidence), 'artifact')} on file for it: it is not satisfied until somebody who may review has assessed what {'it shows' if len(evidence) == 1 else 'they show'}."
    elif links:
        text = "Evidence was uploaded for it and does not stand yet (still being read, rejected, or of a kind the requirement does not take)."
    elif started:
        text = "In work: no evidence is on file for it yet."
    else:
        text = "Not answered yet." + (f" It takes: {requirement.evidence}." if requirement.evidence else "")
    return Standing(Requirement.Status.IN_PROGRESS if started else Requirement.Status.NOT_STARTED, Requirement.Basis.NONE, text + extra, trace)


@dataclass
class _Tied:
    """An artifact that is about to be tied to a requirement (the row is written at the end of the run)."""

    artifact: object
    automatic: bool = True


# --------------------------------------------------------------------------- #
# A deployment, worked out
# --------------------------------------------------------------------------- #
def run(deployment: Deployment, *, by: str = "", force: bool = False) -> int:
    """Work out every requirement of a deployment again and write down what changed. Returns how many changed.

    It does nothing when the data has not changed since it last ran (`force` runs it regardless: the gate does, at the
    moment of a decision). Every change of standing is a line in the deployment's history, with what it was before."""
    version = DataVersion.current()
    if not force and deployment.evaluated_version == version and deployment.evaluated_at is not None \
            and (timezone.now() - deployment.evaluated_at).total_seconds() < 6 * 3600:
        return 0
    now = timezone.now()
    with transaction.atomic():
        members = list(Member.objects.filter(deployment=deployment).select_related("asset", "template_version"))
        requirements = list(Requirement.objects.filter(deployment=deployment).select_related("member", "member__asset"))
        records = Records(deployment, members, now)
        dispositions: dict[int, list] = defaultdict(list)
        for item in Disposition.objects.filter(requirement__deployment=deployment).order_by("-requested_at", "-id"):
            dispositions[item.requirement_id].append(item)
        links: dict[int, list] = defaultdict(list)
        for link in RequirementEvidence.objects.filter(requirement__deployment=deployment).select_related("artifact", "artifact__action"):
            links[link.requirement_id].append(link)
        changed, events, make_links, drop_links = [], [], [], []
        by_id = {subject.artifact_id: subject.artifact for found_subjects in records.subjects.values() for subject in found_subjects}
        # the files a system's checklist no longer asks for (see Records.set_aside)
        for requirement in requirements:
            if requirement.member_id is None or requirement.method not in EVIDENCE_METHODS:
                continue
            held = next((item for item in dispositions.get(requirement.pk, []) if item.in_force), None)
            if held is not None:
                words = f"{'not applicable' if held.kind == Disposition.Kind.NA else 'accepted without it'}, {held.decided_by}"
            elif requirement.answer == "na" and requirement.answered_at is not None:
                words = f"answered not applicable by {requirement.answered_by}"
            else:
                continue
            records.set_aside[requirement.member.asset_id][requirement.method] = (requirement.title, words)
        for requirement in requirements:
            if requirement.member_id is not None and requirement.member.approved_at is not None:
                continue                                   # a system that was approved stands as it was approved: its record is not rewritten afterwards
            found = from_records(requirement, records)
            standing = settle(requirement, found, dispositions.get(requirement.pk, []), links.get(requirement.pk, []), now)
            # the artifacts the evaluation rests on are tied to the requirement, and untied when it no longer rests on them
            wanted = set(found.artifacts) if found is not None else set()
            if found is None and requirement.member_id is not None and requirement.evidence_kinds:
                # A requirement a person settles that takes a checklist, a scan or a configuration as its evidence: the
                # files of that kind that were read and speak of this very system are its evidence without anybody tying
                # them to it. (A document says nothing of which system it is about: that one a person ties.)
                wanted = {subject.artifact_id for subject in records.subjects.get(requirement.member.asset_id, [])
                          if subject.artifact.effective and subject.artifact.kind in requirement.evidence_kinds}
            have = {link.artifact_id: link for link in links.get(requirement.pk, [])}
            make_links += [RequirementEvidence(requirement=requirement, artifact_id=pk, automatic=True, linked_at=now) for pk in wanted - set(have)]
            drop_links += [link.pk for pk, link in have.items() if link.automatic and pk not in wanted]
            if found is None and wanted - set(have):
                standing = settle(requirement, found, dispositions.get(requirement.pk, []), links.get(requirement.pk, []) + [_Tied(by_id[pk]) for pk in wanted - set(have)], now)
            before = requirement.status
            if (standing.status, standing.basis, standing.explanation, standing.trace) != (requirement.status, requirement.basis, requirement.explanation, requirement.trace):
                requirement.status, requirement.basis, requirement.explanation, requirement.trace = standing.status, standing.basis, standing.explanation[:4000], standing.trace
                requirement.evaluated_at = now
                changed.append(requirement)
                if before != standing.status:
                    label = requirement.member.asset.hostname if requirement.member_id else ""
                    events.append(Event(deployment=deployment, asset_id=requirement.member.asset_id if requirement.member_id else None, system_label=label,
                                        requirement_key=requirement.key, at=now, by=by if standing.basis in (Requirement.Basis.MANUAL, Requirement.Basis.DISPOSITION) else "",
                                        kind="requirement.status",
                                        text=f"{requirement.title}: {Requirement.Status(before).label} → {Requirement.Status(standing.status).label}"[:600],
                                        detail={"from": before, "to": standing.status, "basis": standing.basis, "why": standing.explanation[:600]}))
        if changed:
            Requirement.objects.bulk_update(changed, ["status", "basis", "explanation", "trace", "evaluated_at"], batch_size=200)
        if make_links:
            RequirementEvidence.objects.bulk_create(make_links, ignore_conflicts=True)
        if drop_links:
            RequirementEvidence.objects.filter(pk__in=drop_links).delete()
        if events:
            Event.objects.bulk_create(events)
        Deployment.objects.filter(pk=deployment.pk).update(evaluated_version=version, evaluated_at=now)
        deployment.evaluated_version, deployment.evaluated_at = version, now
    return len(changed)
