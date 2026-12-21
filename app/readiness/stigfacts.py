"""What a machine's STIG checklists say of how it is protected, for where nothing read the machine itself.

A host scan reads a machine, and ePO reports on it. Where neither has, the machine's checklist often still answers:
somebody (or SCAP, or Evaluate-STIG) checked the very rule that asks for it. "Is the drive encrypted" is RHEL-09-231190
on a RHEL 9 host and WN11-00-000030 on a Windows 11 one, and its result is on file.

So every answer System validation shows of a machine is asked of the sources in this order, and says which one spoke:

    the host scan        the machine itself, read by a login (collect/)
    Trellix ePO          what its agent and its products reported
    its STIG checklist   the result of the rule that asks for it, as its checklist records it
    nothing              "not read", and what would read it

A rule is found by what it says, among the rules of operating-system STIGs: the same requirement carries a different
number in every STIG, and new STIGs keep coming. The wording DISA uses for each requirement is steady.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from django.core.cache import cache
from django.db.models import Count, Max

from core.models import DataVersion
from core.util import CACHE_SECONDS

# The STIGs of operating systems: what a rule about "the disk" or "the clock" has to come from to be about the machine.
# (A database's STIG also asks for "information at rest" to be protected, and means its own files.)
OPERATING_SYSTEM = re.compile(r"windows (1\d|server|xp|7|8)|red hat enterprise linux|rocky linux|centos|almalinux|oracle linux|ubuntu|suse linux|amazon linux|macos|mac os|"
                              r"solaris|\baix\b|debian|tri-lab operating system|general purpose operating system|nixos", re.I)


@dataclass(frozen=True)
class Topic:
    key: str
    label: str
    pattern: str                    # what the rule's title says
    exclude: str = ""               # ... and what the title of a rule that is about something else says
    ccis: tuple = ()                # the CCIs such a rule answers, where its title alone would not tell


TOPICS = {
    "dar": Topic("dar", "Data at rest",
                 r"bitlocker to encrypt|must enforce filevault|disk partitions? must implement cryptographic|data[- ]at[- ]rest protections? must employ|"
                 r"cryptographic mechanisms to prevent unauthorized (disclosure|modification)[^.]*(information (on local disk|at rest)|at[- ]rest protection)|"
                 r"protect the confidentiality and integrity of (all )?information at rest|encrypt user data at rest",
                 exclude=r"\bPIN\b|automatic login|removable|audit records|transfer of",
                 ccis=("CCI-001199", "CCI-002475", "CCI-002476")),
    "time": Topic("time", "Time",
                  r"synchroniz(e|ed|ing)? (its |their |the )?(internal )?(system )?clocks?|time (source|server|synchronization)|must (securely )?compare internal information system clocks|"
                  r"\bchrony|\bntp\b|windows time service|authoritative time",
                  exclude=r"time ?stamp|time ?out|session|password|lifetime|real[- ]time|time zone|at the time|one-time|time period|run ?time"),
    "logging": Topic("logging", "Log forwarding",
                     r"off-?load(ed|ing)? (its )?audit|audit records? (must be |are )?(off-?loaded|sent|forwarded|transferred)|(central|remote) (log|audit|syslog) (server|host|repository)|"
                     r"rsyslog[^.]*remote|forward(ed|ing)? (audit|event|log)|centralized (audit|log)",
                     exclude=r"encrypt|authenticat|cron|must not"),
}


@dataclass
class Said:
    """What a checklist says of one thing about one machine."""

    topic: str
    status: str                     # O, NF, NR, NA
    rule_ver: str                   # the STIG ID: WN11-00-000030
    vuln_num: str
    rule_pk: int
    title: str
    stig: str
    when: object
    comment: str = ""

    @property
    def reference(self) -> str:
        return self.rule_ver or self.vuln_num


def matching(system, topic: Topic) -> dict[int, tuple]:
    """The rules of the STIGs an ATO's hosts are checked against that speak of a topic: {rule pk: (STIG ID, Vuln ID, title, STIG)}.

    Matched here and not in the database: what a database takes for a word boundary differs from one to the next."""
    from stigs.models import Benchmark

    key = f"readiness:stigrules:{system.pk}:{topic.key}:{DataVersion.current()}"
    found = cache.get(key)
    if found is not None:
        return found
    found = {}
    # Which rules speak of a topic is a property of the STIG, not of the ATO: it is worked out once for each operating
    # system's STIG (`_of_benchmark`) and kept, where it used to be asked of every rule of every STIG for every ATO
    # each time anything changed.
    for pk, title in Benchmark.objects.filter(checklists__system=system).values_list("pk", "title").distinct():
        if OPERATING_SYSTEM.search(title or ""):
            found.update(_of_benchmark(pk, title, topic))
    cache.set(key, found, CACHE_SECONDS)
    return found


def _of_benchmark(benchmark_id: int, stig: str, topic: Topic) -> dict[int, tuple]:
    """The rules of one STIG that speak of a topic. Kept for as long as the STIG has the rules it had (a newer release
    loaded into the library adds rules, and is read again)."""
    from stigs.models import Rule

    rules = Rule.objects.filter(benchmark_id=benchmark_id)
    stamp = rules.aggregate(n=Count("id"), newest=Max("id"))
    key = f"readiness:stigtopic:{benchmark_id}:{topic.key}:{stamp['n']}:{stamp['newest']}"
    found = cache.get(key)
    if found is not None:
        return found
    wanted, unwanted = re.compile(topic.pattern, re.I), re.compile(topic.exclude, re.I) if topic.exclude else None
    found = {}
    for pk, rule_ver, vuln_num, title in rules.values_list("pk", "rule_ver", "vuln_num", "title"):
        text = " ".join((title or "").split())
        if unwanted is not None and unwanted.search(text):
            continue
        if wanted.search(text):
            found[pk] = (rule_ver, vuln_num, text, stig)
    cache.set(key, found, 6 * 3600)
    return found


def said(system) -> dict[int, dict[str, Said]]:
    """For every asset of an ATO, what its checklists say of each topic: {asset id: {topic: Said}}. Where a machine has
    several results of a topic (an old checklist and a new one, two rules of one STIG), the one to go by is the open one
    of the newest checklist, else its newest result."""
    from stigs.models import Finding

    out: dict[int, dict[str, Said]] = {}
    rank = {"O": 0, "NR": 1, "NF": 2, "NA": 3}
    for topic in TOPICS.values():
        rules = matching(system, topic)
        if not rules:
            continue
        rows = Finding.objects.filter(system=system, rule_id__in=list(rules)).values_list("asset_id", "status", "rule_id", "checklist__evaluated_at", "checklist__imported_at",
                                                                                         "comments", "finding_details")
        best: dict[int, tuple] = {}
        for asset_id, status, rule_id, evidence_date, imported_at, comments, details in rows:
            when = evidence_date or imported_at
            key = (str(when or ""), -rank.get(status, 9))
            if asset_id not in best or key > best[asset_id][0]:
                best[asset_id] = (key, status, rule_id, when, (comments or details or "").strip())
        for asset_id, (_key, status, rule_id, when, comment) in best.items():
            rule_ver, vuln_num, title, stig = rules[rule_id]
            out.setdefault(asset_id, {})[topic.key] = Said(topic.key, status, rule_ver, vuln_num, rule_id, title, stig.replace(" Security Technical Implementation Guide", ""),
                                                           when, " ".join(comment.split())[:240])
    return out


def rule_ids(system, pattern: str) -> list[int]:
    """The rules of an ATO's checklists whose title matches a pattern (every STIG, not only the operating systems')."""
    from stigs.models import Rule

    key = f"readiness:stigpattern:{system.pk}:{hash(pattern)}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        wanted = re.compile(pattern, re.I)
        found = [pk for pk, title in Rule.objects.filter(benchmark__checklists__system=system).values_list("pk", "title").distinct() if wanted.search(" ".join((title or "").split()))]
        cache.set(key, found, CACHE_SECONDS)
    return found
