"""What the data on file says of a checklist item.

`readiness/mapping.py` names, for each item, the evaluators that speak to it. Each one here looks at what is on file for
one ATO and returns a `Result`:

    state     yes       the data on file says the item holds
              no        it says it does not, and names where
              partial   it holds for part of the boundary, or part of the question is answered
              unknown   nothing on file speaks to it yet (and what would)
              info      the data shows where to look and cannot itself say yes or no (a demonstration, a letter)
    summary   one sentence
    facts     the figures behind it
    hosts     the systems it fails on (the first few; the link leads to all of them)
    link      the page that shows the detail
    sources   where it was read from
    as_of     how old the newest reading is
    met, of   how far it holds, where that can be counted: 29 of 30 systems, 1,020 of 1,050 checks. The pages show the
              share as a percentage in place of the state's name, in the colour of the rating that share earns on the
              tailored scale (Scoring: Superior to Unsatisfactory, posture/scale.py). The state is unchanged by it: an item that
              holds on 29 of 30 systems reads 97% and the data still says no, one system fails.

An evaluator never answers the item: the answer of record is a person's. It is what the person is shown beside the
question, what the answer is offered from ("Yes", when the data says yes), and what the assessor later sees the answer
rested on.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta

from django.core.cache import cache
from django.db.models import Count, Max, Min, Q
from django.utils import timezone

from core.models import Asset, DataVersion
from core.util import CACHE_SECONDS

from . import hosts, mapping, versions
from .models import Baseline

YES, NO, PARTIAL, UNKNOWN, INFO = "yes", "no", "partial", "unknown", "info"
STATE_LABEL = {YES: "Data says yes", NO: "Data says no", PARTIAL: "Confirm by hand", UNKNOWN: "No data yet", INFO: "For reference"}
STATE_TONE = {YES: "good", NO: "critical", PARTIAL: "accent", UNKNOWN: "muted", INFO: "accent"}
HOSTS_SHOWN = 8
# The checklist's own deadlines for what a vulnerability scan finds (item 42: critical 7 days, high 21, the rest 45).
FIX_DAYS = {4: 7, 3: 21, 2: 45, 1: 45}
SCAN_DAYS = 35              # "monthly", with a few days of grace
STIG_DAYS = 100             # "quarterly", likewise
FEED_DAYS = 30

# The STIG rules that speak to an item, by what their titles say. A rule is found by its wording because the same
# requirement carries a different number in every STIG (and the checklist names none).
STIG_TOPICS = {
    "auditperm": ("Permissions on audit and event logs",
                  r"(event log|audit (log|record|file|director|tool|configuration)s?|audit information).*(permission|protect|owned|group-owned|mode|access|read|modif|delet)"
                  r"|permissions? (for|on|of) the .*(event|audit) log|(security|application|system) event log.*(access|permission)"),
    "logarchive": ("Event logs: size, and archiving rather than overwriting",
                   r"(event log|audit (log|record|storage)).*(size|retention|overwrit|archiv|full|storage capacity|capacity|must be configured to .* or greater)"
                   r"|(retain|preserv).*(audit|event) (log|record)"),
    "portsec": ("Switch port security",
                r"port[- ]security|802\.1x|unused (ports|interfaces)|(ports|interfaces).*(disabled|shut ?down)|dynamic arp inspection|dhcp snooping|bpdu ?guard|storm control"
                r"|root guard|unknown unicast|native vlan|vlan 1\b|mac address.*(limit|maximum)"),
    "inactive": ("Inactive accounts", r"inactiv|unused accounts|dormant|disable.*accounts?.*(after|within)|accounts?.*(35|90) days"),
    "screenlock": ("Screen lock and the classification / consent banner",
                   r"screen ?saver|session lock|lock.*(inactiv|session|screen)|inactivity (time|limit)|idle.*(time|lock)|legal (notice|banner)|logon banner|consent banner"
                   r"|standard mandatory dod notice|classification banner|banner.*(log ?on|login|displayed)"),
    "services": ("Unnecessary services, ports and protocols",
                 r"unnecessary|nonessential|non-essential|not required|must not (have|be).*(install|running|enabled)|must be (disabled|uninstalled|removed)"
                 r".*(service|server|protocol|daemon)|(service|server|feature) must (not be|be disabled)"),
    "leastpriv": ("Least privilege and privileged functions",
                  r"least privilege|privileged functions|non-privileged users|administrators? group|user rights?|must only be assigned to|elevat|sudo|\broot\b.*(login|access)"),
}


@dataclass
class Fact:
    label: str
    value: str
    tone: str = ""


@dataclass
class HostNote:
    name: str
    why: str
    asset_id: int | None = None


@dataclass
class Result:
    key: str
    state: str
    summary: str
    facts: list[Fact] = field(default_factory=list)
    hosts: list[HostNote] = field(default_factory=list)
    more_hosts: int = 0
    link: str = ""                  # a URL name
    query: str = ""
    link_label: str = ""
    sources: list[str] = field(default_factory=list)
    as_of: object = None
    # Set on the stand-in for a result that is only worked out when somebody asks for it (ON_DEMAND, below).
    deferred: bool = False
    # How far it holds, where that can be counted (`measure`, below): `met` of `of` systems, checks, devices...
    met: int | None = None
    of: int | None = None
    unit: str = ""
    # A few words in place of the state's name, with their own colour, where the state alone would say too little
    # ("Ends in 41 days").
    brief: str = ""
    brief_tone: str = ""
    # It has nothing to say (no STIG on file cites the control): left out where another evaluator speaks to the item.
    quiet: bool = False

    @property
    def measured(self) -> bool:
        return self.of is not None and self.of > 0 and self.met is not None

    @property
    def percent(self) -> int | None:
        """The share that holds, rounded: 29 of 30 is 97. Only all of them is 100, and only none of them is 0."""
        if not self.measured:
            return None
        if self.met >= self.of:
            return 100 if self.state != NO else 99          # (what fails it was not among what was counted)
        if self.met <= 0:
            return 0
        return min(99, max(1, round(100 * self.met / self.of)))

    @property
    def rating(self) -> str:
        """The rating that share earns on the tailored scale ('' where nothing was counted)."""
        return rating_of(self.percent) if self.measured else ""

    @property
    def tone(self) -> str:
        if self.measured:
            return RATING_TONE[self.rating]
        if self.brief and self.brief_tone:
            return self.brief_tone
        return STATE_TONE[self.state]

    @property
    def label(self) -> str:
        if self.measured:
            return f"{self.percent}%"
        return self.brief or STATE_LABEL[self.state]

    @property
    def count(self) -> str:
        """'29 of 30 systems', beside the percentage."""
        return f"{self.met:,} of {self.of:,} {self.unit}".strip() if self.measured else ""

    @property
    def headline(self) -> str:
        """'97% (29 of 30 systems)', or the state's name where nothing was counted: what an export writes."""
        return f"{self.label} ({self.count})" if self.measured else self.label

    @property
    def state_label(self) -> str:
        """What the data says, in the state's own words (the percentage stands in for it on the page)."""
        return STATE_LABEL[self.state]

    @property
    def suggests(self) -> str:
        """The answer the data offers: 'yes', 'no' or '' (only where it speaks plainly)."""
        return {YES: "yes", NO: "no"}.get(self.state, "")


# The colour of a share that was counted: the colour of the band it falls in on the one grading scale
# (posture/scale.py), the same as everywhere else a figure from 0 to 100 is shown.
def _tones() -> dict:
    from posture import scale

    return {band.label: band.tone for band in scale.BANDS} | {"Below Satisfactory": "critical", "": "muted"}


class _RatingTone(dict):
    """`RATING_TONE[rating]`, read from the scale (kept as a mapping for the callers that index it)."""

    def __missing__(self, key):
        return _tones().get(key, "muted")

    def get(self, key, default=None):
        return _tones().get(key, default)


RATING_TONE = _RatingTone()


def rating_of(percent: int | None) -> str:
    """The rating a share earns on the scale the administrator tailored (Scoring, Rating scale)."""
    from posture import scale

    return scale.rating_for(percent) if percent is not None else ""


def measure(result: "Result", met: int, of: int, unit: str = "systems") -> "Result":
    """Record how far an item holds: `met` of `of`. Nothing is recorded where nothing was counted."""
    if of and of > 0:
        result.met, result.of, result.unit = max(0, min(int(met), int(of))), int(of), unit
    return result


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _fail_hosts(result: Result, notes: list[HostNote]) -> Result:
    result.hosts = notes[:HOSTS_SHOWN]
    result.more_hosts = max(0, len(notes) - HOSTS_SHOWN)
    return result


def _age(when, now) -> str:
    if when is None:
        return "never"
    days = max(0, (now - when).days)
    return "today" if days == 0 else f"{_plural(days, 'day')} ago"


class Data:
    """What the evaluators of one ATO share, read once."""

    def __init__(self, system, now=None):
        self.system = system
        self.now = now or timezone.now()
        self.today = timezone.localdate(self.now)
        self._views = None

    @property
    def views(self) -> list[hosts.HostView]:
        if self._views is None:
            self._views = hosts.views(self.system, now=self.now)
        return self._views

    @property
    def endpoints(self) -> list[hosts.HostView]:
        """The computers (everything that is not a network device)."""
        return [view for view in self.views if not view.is_network]

    @property
    def network(self) -> list[hosts.HostView]:
        return [view for view in self.views if view.is_network]

    @property
    def picture(self):
        """What every source says together of the machines and the network (validation/correlate.py)."""
        if getattr(self, "_picture", None) is None:
            from validation import correlate

            self._picture = correlate.for_system(self.system)
        return self._picture

    @property
    def outputs(self) -> dict:
        """The network devices' own output on file: {asset id: validation.Evidence}, the newest reading of each."""
        if getattr(self, "_outputs", None) is None:
            from validation.models import Evidence

            self._outputs = {item.asset_id: item for item in Evidence.objects.filter(system=self.system, kind=Evidence.Kind.DEVICE, superseded=False).exclude(asset=None)}
        return self._outputs

    @property
    def stale_days(self) -> int:
        from validation import correlate

        return correlate.STALE_DAYS

    def fresh(self, item) -> bool:
        """Is a reading of the network recent enough to be gone by?"""
        return (self.now - item.captured_at).days <= self.stale_days


# --------------------------------------------------------------------------- #
# Authorization, POA&M, baselines
# --------------------------------------------------------------------------- #
def authorization(d: Data) -> Result:
    system = d.system
    status = system.get_auth_status_display()
    facts = [Fact("Authorization", status), Fact("Approved", f"{system.ato_date:%-d %b %Y}" if system.ato_date else "not on file"),
             Fact("Expires (ATD)", f"{system.atd_date:%-d %b %Y}" if system.atd_date else "not on file")]
    out = Result("authorization", UNKNOWN, "", facts, link="system_edit", link_label="The ATO's record", sources=["The ATO's record"])
    out.query = str(system.pk)
    days = system.days_to_atd
    if system.auth_status in ("none", "expired", "dato"):
        out.state, out.summary = NO, f"{system.acronym} is recorded as “{status}”."
    elif days is not None and days < 0:
        out.state, out.summary = NO, f"The {status} of {system.acronym} ended on {system.atd_date:%-d %b %Y} ({_plural(-days, 'day')} ago)."
        facts[2].tone = "critical"
    elif days is None:
        out.state, out.summary = PARTIAL, f"{system.acronym} holds an {status}; no expiration date is on file to say that it is current."
        out.brief, out.brief_tone = "No end date on file", "warning"
    elif days < 90:
        out.state, out.summary = PARTIAL, f"{system.acronym} holds an {status} that ends in {_plural(days, 'day')} ({system.atd_date:%-d %b %Y})."
        out.brief, out.brief_tone = f"Ends in {_plural(days, 'day')}", "warning"
        facts[2].tone = "warning"
    else:
        out.state, out.summary = YES, f"{system.acronym} holds an {status}, approved {system.ato_date:%-d %b %Y} and in effect until {system.atd_date:%-d %b %Y}." if system.ato_date \
            else f"{system.acronym} holds an {status} in effect until {system.atd_date:%-d %b %Y}."
    return out


def exceptions(d: Data) -> Result:
    from risk.models import RiskAcceptance

    rows = list(RiskAcceptance.objects.filter(system=d.system, quick=False))
    active = [r for r in rows if r.is_active and (r.expires_on is None or r.expires_on >= d.today)]
    expired = [r for r in rows if r.is_active and r.expires_on is not None and r.expires_on < d.today]
    soon = [r for r in active if r.expires_on is not None and (r.expires_on - d.today).days <= 90]
    undated = [r for r in active if r.expires_on is None]
    legacy = _legacy(d)
    facts = [Fact("Risk acceptances in effect", str(len(active))), Fact("Expired", str(len(expired)), "critical" if expired else ""),
             Fact("Expiring within 90 days", str(len(soon)), "warning" if soon else ""), Fact("Without an expiration date", str(len(undated))),
             Fact("Systems on an end-of-life operating system", str(len(legacy["views"])), "warning" if legacy["views"] else "")]
    out = Result("exceptions", INFO, "", facts, link="risk", link_label="Risk acceptance register", sources=["Risk acceptances", "Assets"])
    if expired:
        out.state = NO
        out.summary = f"{_plural(len(expired), 'risk acceptance')} on file {'has' if len(expired) == 1 else 'have'} expired: {', '.join(r.title for r in expired[:3])}{'…' if len(expired) > 3 else ''}."
    elif not rows and not legacy["views"]:
        out.state, out.summary = UNKNOWN, "No risk acceptance is on file for this ATO and no system runs an end-of-life operating system; the letters themselves are held outside this program."
    else:
        out.state = PARTIAL if soon or (legacy["views"] and not legacy["covered"]) else INFO
        if out.state == PARTIAL:
            out.brief, out.brief_tone = (f"{len(soon)} expiring soon" if soon else "End-of-life system not covered"), "warning"
        out.summary = (f"{_plural(len(active), 'risk acceptance')} in effect"
                       + (f", {len(soon)} expiring within 90 days" if soon else "")
                       + (f"; {_plural(len(legacy['views']), 'system')} on an end-of-life operating system" + (" with no acceptance or POA&M item that names it" if not legacy["covered"] else "") if legacy["views"] else "")
                       + ". The approval letters are checked by hand.")
    return out


def poam_health(d: Data) -> Result:
    from poam.models import PoamItem

    items = list(PoamItem.objects.filter(system=d.system))
    out = Result("poam_health", UNKNOWN, "", link="poam", link_label="POA&M", sources=["eMASS POA&M export"])
    if not items:
        out.summary = "No POA&M has been imported for this ATO."
        return out
    open_ = [item for item in items if item.is_open]
    overdue = [item for item in open_ if item.is_overdue]
    unplanned = [item for item in open_ if not item.milestones]
    undated = [item for item in open_ if item.scheduled_completion is None]
    newest = max(item.imported_at for item in items)
    out.as_of = newest
    out.facts = [Fact("Open items", str(len(open_))), Fact("Past their scheduled completion", str(len(overdue)), "critical" if overdue else "good"),
                 Fact("Without a milestone", str(len(unplanned)), "warning" if unplanned else "good"),
                 Fact("Without a scheduled completion", str(len(undated)), "warning" if undated else ""),
                 Fact("POA&M imported", _age(newest, d.now), "warning" if (d.now - newest).days > 92 else "")]
    measure(out, len(open_) - len({item.pk for item in overdue} | {item.pk for item in unplanned}), len(open_), "open items on schedule, with a milestone")
    if overdue:
        out.state, out.summary = NO, f"{_plural(len(overdue), 'open POA&M item')} {'is' if len(overdue) == 1 else 'are'} past {'its' if len(overdue) == 1 else 'their'} scheduled completion."
        out.query = "?status=overdue"
    elif unplanned or (d.now - newest).days > 92:
        out.state = PARTIAL
        out.summary = (f"No POA&M item is overdue; {_plural(len(unplanned), 'open item')} {'has' if len(unplanned) == 1 else 'have'} no milestone." if unplanned
                       else f"No POA&M item is overdue; the POA&M on file was imported {_age(newest, d.now)}, more than a quarter back.")
    else:
        out.state, out.summary = YES, f"All {_plural(len(open_), 'open POA&M item')} have milestones and none is overdue (POA&M imported {_age(newest, d.now)})."
    return out


def software_baseline(d: Data) -> Result:
    from software.models import SoftwareReport, SoftwareTitle

    report = SoftwareReport.objects.filter(system=d.system).order_by("-imported_at").first()
    out = Result("software_baseline", UNKNOWN, "", link="software", link_label="Software baseline", sources=["Software baseline", "Host scans"])
    if report is None:
        out.summary = "No software baseline is on file: import the baseline tool's report, or scan the hosts."
        return out
    titles = SoftwareTitle.objects.filter(report=report)
    total = titles.count()
    unapproved = titles.filter(Q(approval_status__icontains="unapproved") | Q(approval_status__icontains="not approved") | Q(approval_status__icontains="denied")).count()
    past = titles.filter(end_of_life__lt=d.today).count()
    out.as_of = report.report_date or report.imported_at
    out.facts = [Fact("Titles on the baseline", f"{total:,}"), Fact("Hosts", str(report.hosts or "")), Fact("Not approved", str(unapproved), "critical" if unapproved else "good"),
                 Fact("Past end of life", str(past), "warning" if past else ""), Fact("Baseline of", _age(report.imported_at, d.now))]
    out.state = NO if unapproved else PARTIAL
    measure(out, total - unapproved, total, "titles not marked unapproved")
    out.summary = (f"The software baseline lists {_plural(unapproved, 'title')} that {'is' if unapproved == 1 else 'are'} not approved." if unapproved else
                   f"The software baseline of {_age(report.imported_at, d.now)} lists {total:,} titles, none marked unapproved. The 10% spot check against the boundary documentation is done by hand.")
    return out


def hardware_baseline(d: Data) -> Result:
    views = [view for view in d.endpoints if not view.stale and not view.is_appliance]
    out = Result("hardware_baseline", UNKNOWN, "", link="hardware", link_label="Hardware", sources=["Host scans"])
    read = [view for view in views if view.facts is not None]
    if not read:
        out.summary = "No host has been scanned yet: the hardware list is read from the hosts themselves."
        return out
    missing = [HostNote(view.name, "no " + " or ".join(name for name, value in (("maker", view.facts.manufacturer), ("model", view.facts.model), ("serial number", view.facts.serial)) if not value),
                        view.asset.pk) for view in read if not (view.facts.manufacturer and view.facts.model and view.facts.serial)]
    unread = len(views) - len(read)
    out.as_of = max(view.facts.collected_at for view in read)
    devices = d.network
    told = [view for view in devices if view.device is not None and view.device.model and view.device.serial]
    out.facts = [Fact("Machines read", f"{len(read)} of {len(views)}", "warning" if unread else "good"),
                 Fact("With maker, model and serial number", str(len(read) - len(missing)), "good" if not missing else "warning")]
    if devices:
        out.sources.append("Network evidence")
        out.facts.append(Fact("Network devices with model and serial number", f"{len(told)} of {len(devices)}", "good" if len(told) == len(devices) else "warning"))
        missing += [HostNote(view.name, "no model or serial number on file: its own output gives both (Network evidence)", view.asset.pk) for view in devices if view not in told]
    out.facts.append(Fact("Location, clearing and destruction procedure", "not read from a machine: in the boundary documentation"))
    out.state = PARTIAL
    measure(out, len(views) + len(devices) - len(missing) - unread, len(views) + len(devices), "machines and devices with maker, model and serial number")
    out.summary = (f"Maker, model and serial number were read from {len(read)} of {len(views)} machines" + (f" and {len(told)} of {len(devices)} network devices" if devices else "")
                   + (f"; {len(missing)} lack one of them" if missing else "")
                   + ". Location and the clearing and destruction procedures are held in the boundary documentation.")
    return _fail_hosts(out, missing)


# --------------------------------------------------------------------------- #
# Endpoint protection: the host scan and ePO, through readiness/hosts.py
# --------------------------------------------------------------------------- #
def _column(d: Data, key: str, column: str, what: str, link: str = "validation", sources=("Host scans", "Trellix ePO", "STIG checklists")) -> Result:
    """An item that asks one thing of every computer: yes when all answer well, no when one does not.

    A machine that nothing on file has seen for three months is left out of the count and named beside it: the item
    asks about the machines that are there, and one that may be gone is a question of its own (Network evidence)."""
    past = [view for view in d.endpoints if view.stale]
    views = [view for view in d.endpoints if not view.stale]
    out = Result(key, UNKNOWN, "", link=link, link_label="System health", sources=list(sources))
    if not views:
        out.summary = "No system is on file for this ATO yet." if not past else f"Every system on file was last seen more than {hosts_stale_days()} days ago."
        return out
    states = {hosts.GOOD: [], hosts.BAD: [], hosts.WARN: [], hosts.UNKNOWN: [], hosts.NA: []}
    spoke: dict[str, int] = {}
    for view in views:
        check = view.checks[column]
        states[check.state].append((view, check))
        if check.state not in (hosts.UNKNOWN, hosts.NA) and check.source:
            spoke[check.source] = spoke.get(check.source, 0) + 1
    good, bad, warn, unknown = (len(states[s]) for s in (hosts.GOOD, hosts.BAD, hosts.WARN, hosts.UNKNOWN))
    asked = good + bad + warn + unknown
    out.facts = [Fact("As it should be", f"{good} of {asked}", "good" if good == asked and asked else ""), Fact("Not", str(bad), "critical" if bad else ""),
                 Fact("Worth a look", str(warn), "warning" if warn else ""), Fact("Not read", str(unknown), "muted" if unknown else "")]
    if spoke:
        words = {"host scan": "the machines themselves (host scans)", "ePO": "Trellix ePO", "STIG checklist": "their STIG checklists"}
        out.facts.append(Fact("Answered by", "; ".join(f"{words.get(source, source)}: {count}" for source, count in sorted(spoke.items(), key=lambda item: -item[1]))))
    if past:
        out.facts.append(Fact(f"Not seen in {hosts_stale_days()} days (left out)", f"{len(past)}: " + ", ".join(view.name for view in past[:6]) + ("…" if len(past) > 6 else ""), "warning"))
    stamps = [view.facts.security_at or view.facts.collected_at for view in views if view.facts is not None] + [view.endpoint.seen_at for view in views if view.endpoint is not None]
    out.as_of = max(stamps) if stamps else None
    notes = [HostNote(view.name, check.value, view.asset.pk) for state in (hosts.BAD, hosts.WARN) for view, check in states[state]]
    if not asked or unknown == asked:
        out.summary = f"{what}: not read on any system yet. A host scan reads it; so does a connection to ePO, and a STIG checklist that has the rule for it."
        return out
    measure(out, good, asked, "systems")
    if bad:
        out.state, out.summary = NO, f"{what}: {bad} of {asked} systems fail" + (f", {warn} are worth a look" if warn else "") + (f", {unknown} not read" if unknown else "") + "."
    elif warn or unknown:
        out.state = PARTIAL
        out.summary = f"{what}: {good} of {asked} systems as it should be" + (f"; {warn} worth a look" if warn else "") + (f"; {unknown} not read yet" if unknown else "") + "."
    else:
        out.state, out.summary = YES, f"{what}: all {asked} systems as it should be."
    if spoke.get("STIG checklist") and out.state in (YES, PARTIAL, NO):
        out.summary += f" For {spoke['STIG checklist']} of them the answer is their checklist's, not a reading of the machine."
    return _fail_hosts(out, notes + [HostNote(view.name, "not read", view.asset.pk) for view, _c in states[hosts.UNKNOWN]])


def hosts_stale_days() -> int:
    from validation import correlate

    return correlate.STALE_DAYS


def dar(d: Data) -> Result:
    out = _column(d, "dar", "dar", "Data-at-rest encryption (LUKS, BitLocker)")
    virtual = sum(1 for view in d.endpoints if view.facts is not None and hosts.security.is_virtual(view.facts.manufacturer, view.facts.model))
    if virtual:
        out.facts.append(Fact("Virtual machines among them", str(virtual)))
    return out


def av_signatures(d: Data) -> Result:
    return _column(d, "av_signatures", "antivirus", f"Antivirus signatures within {hosts.SIGNATURE_DAYS} days")


def bios(d: Data) -> Result:
    out = _column(d, "bios", "bios", "BIOS / UEFI password", sources=("Host scans",))
    if out.state == YES:
        out.state = PARTIAL
        out.summary += " Boot order, unused ports and radios are on the standard BIOS checklist, checked at the machine."
    return out


def time_sync(d: Data) -> Result:
    out = _column(d, "time_sync", "time", "Time synchronisation", sources=("Host scans", "STIG checklists", "Network evidence"))
    devices = [(view, d.outputs[view.asset.pk]) for view in d.network if view.asset.pk in d.outputs]
    if devices:
        configured = [view for view, item in devices if (item.facts.get("services") or {}).get("ntp")]
        synced = [view for view, item in devices if (item.facts.get("device") or {}).get("ntp_synced") is True]
        adrift = [view for view, item in devices if (item.facts.get("device") or {}).get("ntp_synced") is False]
        servers = sorted({server for _view, item in devices for server in (item.facts.get("services") or {}).get("ntp", [])})
        out.facts.append(Fact("Network devices with a time server configured", f"{len(configured)} of {len(devices)} whose output is on file"
                              + (f" ({', '.join(servers[:4])})" if servers else ""), "good" if len(configured) == len(devices) else "warning"))
        if synced or adrift:
            out.facts.append(Fact("Network devices that say their clock is synchronised", f"{len(synced)}; {len(adrift)} say it is not", "critical" if adrift else "good"))
        bare = [view for view, _item in devices if view not in configured]
        if out.measured:
            measure(out, out.met + len(devices) - len({view.asset.pk for view in adrift} | {view.asset.pk for view in bare}), out.of + len(devices), "systems and network devices")
        if adrift or bare:
            out.state = NO if adrift else (PARTIAL if out.state in (YES, UNKNOWN) else out.state)
            out.summary += (f" {_plural(len(adrift), 'network device')} {'says its' if len(adrift) == 1 else 'say their'} clock is not synchronised." if adrift else "") + \
                (f" {_plural(len(bare), 'network device')} {'has' if len(bare) == 1 else 'have'} no time server configured." if bare else "")
            out.hosts = ([HostNote(view.name, "its clock is not synchronised", view.asset.pk) for view in adrift]
                         + [HostNote(view.name, "no time server in its configuration", view.asset.pk) for view in bare] + out.hosts)[:HOSTS_SHOWN]
    if out.state == YES:
        out.state = PARTIAL
        out.summary += " That the domain controllers, switches and firewalls agree within five minutes is checked at the devices."
    return out


def epo_managed(d: Data) -> Result:
    out = _column(d, "epo_managed", "agent", "ePO agent installed and communicating", sources=("Trellix ePO", "Host scans"))
    if not hosts.epo_configured():
        out.facts.append(Fact("Trellix ePO", "not connected: the host scan alone is speaking", "warning"))
    if out.state == YES:
        out.state = PARTIAL
        out.summary += " The weekly full-scan task and its exclusions are looked at in ePO."
    return out


def epo_connected(d: Data) -> Result:
    from epo.models import Server

    servers = list(Server.objects.filter(enabled=True))
    out = Result("epo_connected", INFO, "", link="epo", link_label="Trellix ePO", sources=["Trellix ePO"])
    if not servers:
        out.state, out.summary = UNKNOWN, "No ePO server is connected to this program. The demonstration itself is the ISSO's to give."
        return out
    read = [s for s in servers if s.synced_at]
    out.as_of = max((s.synced_at for s in read), default=None)
    out.facts = [Fact(s.name, f"read {_age(s.synced_at, d.now)}, version {(s.info or {}).get('version') or 'not reported'}" if s.synced_at else "never read", "" if s.status == "ok" else "warning") for s in servers]
    out.summary = f"ePO is in use here ({', '.join(s.name for s in servers)}); the demonstration itself is the ISSO's to give."
    return out


def endpoint_security(d: Data) -> Result:
    """The non-tailorable endpoint security control, put together: managed by ePO, signatures current, approved versions."""
    parts = [epo_managed(d), av_signatures(d), software_versions(d, "trellix")]
    worst = NO if any(p.state == NO for p in parts) else UNKNOWN if all(p.state == UNKNOWN for p in parts) else PARTIAL if any(p.state in (PARTIAL, UNKNOWN) for p in parts) else YES
    out = Result("endpoint_security", worst, "", link="validation", link_label="System health", sources=["Trellix ePO", "Host scans"])
    out.facts = [Fact(label, part.label, part.tone) for label, part in zip(("Managed by ePO", "Signatures current", "Approved product versions"), parts)]
    out.summary = " ".join(part.summary for part in parts if part.state in (NO, PARTIAL))[:400] or parts[0].summary
    out.hosts, out.more_hosts = parts[0].hosts or parts[1].hosts, parts[0].more_hosts or parts[1].more_hosts
    out.as_of = max((part.as_of for part in parts if part.as_of), default=None)
    lowest = min((part for part in parts if part.measured), key=lambda part: part.percent, default=None)
    if lowest is not None:
        measure(out, lowest.met, lowest.of, lowest.unit)
    return out


# --------------------------------------------------------------------------- #
# Versions against the board's
# --------------------------------------------------------------------------- #
FAMILY = {
    "trellix": ("Trellix", ("trellix-agent", "trellix-ens", "trellix-dlp", "trellix-epo")),
    "splunk": ("Splunk", ("splunk-forwarder", "splunk-enterprise")),
    "nessus": ("Nessus", ("nessus-agent", "nessus-scanner", "security-center")),
}


def software_versions(d: Data, family: str) -> Result:
    name, keys = FAMILY[family]
    out = Result(f"versions:{family}", UNKNOWN, "", link="verification", link_label="System verification", sources=["Host scans", "Trellix ePO", "CCB-approved versions"])
    baselines = {b.key: b for b in Baseline.objects.filter(key__in=keys)}
    found: dict[str, dict[str, list]] = {key: {} for key in keys}
    for view in d.views:
        for key in keys:
            item = view.software.get(key)
            if item is not None and item.version:
                found[key].setdefault(item.version, []).append(view)
    if family == "nessus":
        # the scanner's own version is in every scan it wrote
        from vulns.models import ScanHost

        for version, count in (ScanHost.objects.filter(scan__system=d.system, is_latest=True).exclude(scanner_version="")
                               .values_list("scanner_version").annotate(n=Count("id")).order_by()):
            found["nessus-scanner"].setdefault(version, []).extend([None] * count)
    wrong, unheld, right, notes = 0, 0, 0, []
    for key in keys:
        baseline = baselines.get(key)
        if not found[key]:
            continue
        for version, where in sorted(found[key].items()):
            ok = versions.satisfies(version, baseline.approved) if baseline is not None else None
            label = baseline.label if baseline is not None else key
            out.facts.append(Fact(f"{label} {version}", f"{_plural(len(where), 'system')}" + (f" · approved: {baseline.approved}" if baseline is not None and baseline.approved else " · no approved version entered"),
                                  "good" if ok else "critical" if ok is False else "muted"))
            if ok:
                right += len(where)
            elif ok is False:
                wrong += len(where)
                notes.extend(HostNote(view.name, f"{label} {version}", view.asset.pk) for view in where if view is not None)
            else:
                unheld += len(where)
    if not out.facts:
        out.summary = f"No {name} software was found on any system on file: a host scan lists what is installed, and ePO lists the Trellix products."
        return out
    if right or wrong:
        measure(out, right, right + wrong + unheld, "installations at an approved version")
    if wrong:
        out.state, out.summary = NO, f"{name}: {_plural(wrong, 'installation')} {'is' if wrong == 1 else 'are'} not at a version the CCB approved."
    elif unheld:
        out.state = PARTIAL if right else UNKNOWN
        out.summary = (f"{name}: the versions in use are listed, and the CCB's approved version has not been entered for "
                       f"{'some of them' if right else 'them'}: enter it under System verification to have this answered.")
    else:
        out.state, out.summary = YES, f"{name}: every installation found ({right}) is at a version the CCB approved."
    return _fail_hosts(out, notes)


def stig_versions(d: Data) -> Result:
    from stigs.models import Checklist

    out = Result("stig_versions", UNKNOWN, "", link="stig_checklists", link_label="Checklists", sources=["STIG checklists", "CCB-approved versions"])
    rows = (Checklist.objects.filter(system=d.system, counted=True).values("benchmark__title", "version", "release")
            .annotate(n=Count("id"), hosts=Count("asset", distinct=True)).order_by("benchmark__title"))
    if not rows:
        out.summary = "No STIG checklist is on file for this ATO."
        return out
    baselines = [(b, re.compile(b.pattern, re.I)) for b in Baseline.objects.filter(category=Baseline.Category.STIG) if b.pattern]
    wrong = held = unheld = 0
    sunset: list[str] = []
    for row in rows:
        title = row["benchmark__title"] or ""
        release = f"V{row['version']}R{row['release']}"
        baseline = next((b for b, pattern in baselines if pattern.search(title)), None)
        short = re.sub(r"\s*Security Technical Implementation Guide\s*$|\s*STIG\s*$", "", title).strip()
        if baseline is None or not baseline.approved:
            unheld += row["n"]
            continue
        ok = versions.satisfies(release, baseline.approved)
        held += row["n"]
        if baseline.sunset and baseline.label not in sunset:
            sunset.append(baseline.label)
        if ok is False:
            wrong += row["n"]
        out.facts.append(Fact(f"{short} {release}", f"{_plural(row['n'], 'checklist')} on {_plural(row['hosts'], 'host')} · CCB: {baseline.approved}" + (" · end of life" if baseline.sunset else ""),
                              "good" if ok else "critical"))
    if unheld:
        out.facts.append(Fact("Other STIGs", f"{_plural(unheld, 'checklist')} of STIGs the CCB's list does not name", "muted"))
    if sunset:
        out.facts.append(Fact("End-of-life operating systems in use", ", ".join(sunset) + ": to be on the POA&M and the RAL", "warning"))
    measure(out, held - wrong, held, "checklists at the approved release")
    if not held:
        out.summary = "Checklists are on file, and none is of a STIG the CCB's list names: System verification holds the list."
    elif wrong:
        out.state, out.summary = NO, f"{_plural(wrong, 'checklist')} {'is' if wrong == 1 else 'are'} not at the STIG release the CCB approved."
        out.query = "?outdated=1"
    else:
        out.state = YES if not unheld else PARTIAL
        out.summary = (f"All {_plural(held, 'checklist')} of the STIGs the CCB lists are at the approved release"
                       + (f"; {unheld} more are of STIGs the list does not name." if unheld else "."))
    return out


def switch_firmware(d: Data) -> Result:
    out = Result("switch_firmware", UNKNOWN, "", link="verification", link_label="System verification", sources=["Network device information", "CCB-approved versions"])
    devices = d.network
    if not devices:
        out.summary = "No network device is among the assets of this ATO: import the switches' and firewalls' STIG checklists or scans, or add them under System verification."
        return out
    good, bad, unknown, notes = 0, 0, 0, []
    stamps = []
    for view in devices:
        check = view.checks.get("device")
        if view.device is not None:
            stamps.append(view.device.updated_at)
        if check is None or check.state == hosts.UNKNOWN:
            unknown += 1
            notes.append(HostNote(view.name, check.value if check else "version not on file", view.asset.pk))
        elif check.state == hosts.BAD:
            bad += 1
            notes.insert(0, HostNote(view.name, check.value, view.asset.pk))
        else:
            good += 1
    out.as_of = max(stamps) if stamps else None
    out.facts = [Fact("Network devices", str(len(devices))), Fact("At an approved version", str(good), "good" if good == len(devices) else ""),
                 Fact("Not at an approved version", str(bad), "critical" if bad else ""), Fact("Version not on file, or nothing approved to hold it against", str(unknown), "muted" if unknown else "")]
    if good or bad:
        measure(out, good, len(devices), "network devices at an approved version")
    if bad:
        out.state, out.summary = NO, f"{_plural(bad, 'network device')} {'runs' if bad == 1 else 'run'} software the CCB has not approved."
    elif unknown:
        out.state = PARTIAL if good else UNKNOWN
        out.summary = (f"{good} of {len(devices)} network devices are at an approved version; " if good else "") + \
            f"for {unknown} the version is not on file, or the CCB's approved version has not been entered (System verification)."
    else:
        out.state, out.summary = YES, f"All {_plural(len(devices), 'network device')} run software the CCB approved."
    return _fail_hosts(out, notes)


# --------------------------------------------------------------------------- #
# Logging and Splunk
# --------------------------------------------------------------------------- #
def splunk_connected(d: Data) -> Result:
    from conmon.models import Connection, Feed

    connections = list(Connection.objects.filter(enabled=True))
    out = Result("splunk_connected", INFO, "", link="conmon", link_label="ConMon", sources=["Splunk"])
    if not connections:
        out.state, out.summary = UNKNOWN, "No Splunk connection is set up in this program. The demonstration itself is the ISSO's to give."
        return out
    feeds = Feed.objects.filter(enabled=True, connection__in=connections)
    newest = feeds.aggregate(last=Max("last_run_at"))["last"]
    out.as_of = newest
    out.facts = [Fact(c.name, f"{'reachable' if c.status == 'ok' else 'not reachable'}; {feeds.filter(connection=c).count()} feeds read", "" if c.status == "ok" else "warning") for c in connections]
    out.summary = f"Splunk is in use here ({', '.join(c.name for c in connections)}), last read {_age(newest, d.now)}; the demonstration itself is the ISSO's to give."
    return out


def splunk_forwarders(d: Data) -> Result:
    from conmon import compare

    out = _column(d, "splunk_forwarders", "logging", "Splunk forwarder (or log forwarding) on every host", link="hardware", sources=("Host scans", "Splunk"))
    out.link_label = "Hardware: security settings"
    coverage = compare.audit_coverage(d.system, now=d.now)
    if coverage["has_readings"]:
        silent, quiet = coverage["silent"], coverage["quiet"]
        out.facts.append(Fact("Sending records to Splunk", f"{coverage['reporting']} of {coverage['assets']}", "good" if not silent and not quiet else "warning"))
        if silent or quiet:
            out.facts.append(Fact("Never seen by Splunk / gone quiet", f"{silent} / {quiet}", "critical" if silent else "warning"))
            if out.state in (YES, UNKNOWN):
                out.state = NO if silent else PARTIAL
                out.summary = f"Splunk receives records from {coverage['reporting']} of {coverage['assets']} assets: {silent} it has never seen, {quiet} have gone quiet."
            if coverage["assets"] and (not out.measured or coverage["reporting"] * out.of < out.met * coverage["assets"]):
                measure(out, coverage["reporting"], coverage["assets"], "assets sending records to Splunk")
            _fail_hosts(out, out.hosts + [HostNote(row["asset"].hostname, "Splunk has no record of it" if row["state"] == "silent" else "gone quiet", row["asset"].pk)
                                          for row in coverage["rows"] if row["state"] != "reporting"])
    else:
        out.facts.append(Fact("Splunk", "not read: whether the records arrive is not known", "muted"))
    return out


def splunk_logs(d: Data) -> Result:
    from conmon import compare

    out = Result("splunk_logs", UNKNOWN, "", link="conmon_splunk", link_label="ConMon: Splunk", sources=["Splunk"])
    coverage = compare.log_coverage(d.system, now=d.now)
    if not coverage.get("has_readings"):
        out.summary = "Which logs each host sends is read from Splunk (index=* | stats values(source) by host): no Splunk connection has been read yet."
        return out
    complete, partial, none = coverage.get("complete", 0), coverage.get("partial", 0), coverage.get("none", 0)
    total = complete + partial + none
    out.as_of = coverage.get("newest")
    out.facts = [Fact("Every expected log arriving", f"{complete} of {total}", "good" if complete == total else ""), Fact("Some logs missing", str(partial), "warning" if partial else ""),
                 Fact("No log arriving", str(none), "critical" if none else "")]
    notes = [HostNote(row["asset"].hostname, ("missing " + ", ".join(row.get("missing") or [])) if row.get("missing") else "nothing arrives", row["asset"].pk)
             for row in coverage.get("rows", []) if row.get("state") != "complete"]
    measure(out, complete, total, "assets with every expected log in Splunk")
    if none or partial:
        out.state = NO
        out.summary = f"Splunk holds every expected log (Windows: Security, Application, System; Linux: messages, secure, audit) for {complete} of {total} assets."
    else:
        out.state, out.summary = YES, f"Splunk holds every expected log for all {total} assets."
    return _fail_hosts(out, notes)


def network_logs(d: Data) -> Result:
    from conmon import compare

    out = Result("network_logs", UNKNOWN, "", link="conmon_splunk", link_label="ConMon: Splunk", sources=["Splunk"])
    devices = d.network
    if not devices:
        out.summary = "No network device is among the assets of this ATO."
        return out
    coverage = compare.audit_coverage(d.system, now=d.now)
    told = [(view, d.outputs[view.asset.pk]) for view in devices if view.asset.pk in d.outputs]
    sending = [view for view, item in told if (item.facts.get("services") or {}).get("syslog")]
    servers = sorted({server for _view, item in told for server in (item.facts.get("services") or {}).get("syslog", [])})
    configured = Fact("Configured to send their logs to a server", f"{len(sending)} of {len(told)} whose configuration is on file" + (f" ({', '.join(servers[:4])})" if servers else ""),
                      "good" if told and len(sending) == len(told) else "warning") if told else None
    if not coverage["has_readings"]:
        out.summary = f"{_plural(len(devices), 'network device')} on file; whether Splunk receives their logs is not known until a Splunk connection is read."
        if told:
            out.sources.append("Network evidence")
            out.facts = [Fact("Network devices", str(len(devices))), configured]
            silent = [view for view, _item in told if view not in sending]
            out.state = NO if silent else PARTIAL
            measure(out, len(sending), len(told), "network devices set to send their logs")
            out.summary = (f"{len(sending)} of {len(told)} switches and firewalls whose configuration is on file are set to send their logs to a server"
                           + (f" ({', '.join(servers[:3])})" if servers else "") + ". Whether Splunk receives them is not known until a Splunk connection is read.")
            return _fail_hosts(out, [HostNote(view.name, "no log server in its configuration", view.asset.pk) for view in silent])
        return out
    by_asset = {row["asset"].pk: row["state"] for row in coverage["rows"]}
    silent = [view for view in devices if by_asset.get(view.asset.pk) != "reporting"]
    out.as_of = coverage["newest"]
    out.facts = [Fact("Network devices", str(len(devices))), Fact("Sending records to Splunk", str(len(devices) - len(silent)), "good" if not silent else "warning")]
    if configured is not None:
        out.sources.append("Network evidence")
        out.facts.append(configured)
    measure(out, len(devices) - len(silent), len(devices), "network devices sending records to Splunk")
    if silent:
        out.state, out.summary = NO, f"Splunk receives records from {len(devices) - len(silent)} of {len(devices)} switches and firewalls."
    else:
        out.state, out.summary = PARTIAL, f"Splunk receives records from all {len(devices)} switches and firewalls; that Qmulos and the Cyber Command apps show them is checked there."
    return _fail_hosts(out, [HostNote(view.name, "Splunk has no recent record of it", view.asset.pk) for view in silent])


def audit_retention(d: Data) -> Result:
    from conmon.models import HostReading

    oldest = HostReading.objects.filter(feed__enabled=True).aggregate(first=Min("observed_at"))["first"]
    out = Result("audit_retention", INFO, "Retention is a property of where the records are kept (Splunk's indexes, the archive of the weekly backups): it is checked there.",
                 link="conmon_splunk", link_label="ConMon: Splunk", sources=["Splunk"])
    if oldest is None:
        out.state = UNKNOWN
    else:
        out.facts = [Fact("This program has read Splunk since", f"{oldest:%-d %b %Y}")]
    return out


# --------------------------------------------------------------------------- #
# Vulnerability scans
# --------------------------------------------------------------------------- #
def scans_on_file(d: Data) -> Result:
    from vulns.models import Scan

    newest = Scan.objects.filter(system=d.system).order_by("-imported_at").first()
    out = Result("scans_on_file", INFO, "", link="vuln_scans", link_label="Scan files", sources=["Vulnerability scans"])
    if newest is None:
        out.state, out.summary = UNKNOWN, "No vulnerability scan is on file. The demonstration itself is the ISSO's to give."
        return out
    out.as_of = newest.ended_at or newest.imported_at
    out.facts = [Fact("Scans on file", str(Scan.objects.filter(system=d.system).count())), Fact("Newest", f"{newest.name or newest.source_filename} ({_age(out.as_of, d.now)})")]
    out.summary = f"Nessus results are on file, the newest {_age(out.as_of, d.now)}; the demonstration itself is the ISSO's to give."
    return out


def nessus_plugins(d: Data) -> Result:
    from vulns.models import ScanHost

    out = Result("nessus_plugins", UNKNOWN, "", link="vuln_scans", link_label="Scan files", sources=["Vulnerability scans"])
    rows = list(ScanHost.objects.filter(scan__system=d.system, is_latest=True).exclude(plugin_feed="").select_related("asset"))
    if not rows:
        out.summary = "No scan on file says which plugin feed it ran with (Nessus Scan Information, plugin 19506)."
        return out
    ages = [(row, row.feed_age_at_scan) for row in rows if row.feed_age_at_scan is not None]
    newest_feed = max((row.plugin_feed_date for row in rows if row.plugin_feed_date), default=None)
    old = [(row, age) for row, age in ages if age > FEED_DAYS]
    out.as_of = max((row.ended_at for row in rows if row.ended_at), default=None)
    out.facts = [Fact("Newest plugin feed in use", f"{newest_feed:%-d %b %Y}" if newest_feed else "not read"),
                 Fact(f"Hosts scanned with a feed older than {FEED_DAYS} days", str(len(old)), "critical" if old else "good"), Fact("Hosts with a feed date", str(len(ages)))]
    measure(out, len(ages) - len(old), len(ages), "hosts scanned with current plugins")
    if not ages:
        out.summary = "The scans on file carry a plugin feed whose date could not be read."
    elif old:
        out.state, out.summary = NO, f"{_plural(len(old), 'host')} {'was' if len(old) == 1 else 'were'} last scanned with plugins more than {FEED_DAYS} days old at the time."
    else:
        out.state, out.summary = YES, f"Every host's latest scan ran with plugins no more than {FEED_DAYS} days old (newest feed {newest_feed:%-d %b %Y})."
    return _fail_hosts(out, [HostNote(row.asset.hostname, f"feed {age} days old at the scan", row.asset_id) for row, age in old])


def scan_coverage(d: Data) -> Result:
    """Is everything that is on the network in a vulnerability scan, and scanned with a login where a login is possible?

    Three things are told apart that a count of "scanned without credentials" would lump together: a computer that
    was scanned without a login (a credential is missing or was refused); a hypervisor, a filer or a network device,
    which a scanner's Windows and SSH credentials do not log in to and which is expected to answer without them; and a
    machine that nothing has seen for three months, which is left out and named."""
    out = Result("scan_coverage", UNKNOWN, "", link="vuln_hosts", link_label="Hosts", sources=["Vulnerability scans", "Assets", "Network evidence"])
    everything = d.views
    if not everything:
        out.summary = "No asset is on file for this ATO yet."
        return out
    past = [view for view in everything if view.stale]
    views = [view for view in everything if not view.stale]
    never = [view for view in views if view.asset.last_scan_at is None]
    blind = [view for view in views if view.asset.last_scan_at is not None and view.asset.last_scan_credentialed is False]
    expected = [view for view in blind if view.is_network or view.is_appliance or view.role in ("hypervisor", "storage", "vmanager", "nac")]
    uncredentialed = [view for view in blind if view not in expected]
    unlisted = [item for item in d.picture.unknown if item.system == d.system.pk]
    out.as_of = max((view.asset.last_scan_at for view in views if view.asset.last_scan_at), default=None)
    out.facts = [Fact("Assets", str(len(views))), Fact("Never scanned", str(len(never)), "critical" if never else "good"),
                 Fact("Computers last scanned without credentials", str(len(uncredentialed)), "warning" if uncredentialed else "good")]
    if expected:
        out.facts.append(Fact("Devices and appliances scanned without a login, as is expected of them", f"{len(expected)}: " + ", ".join(view.name for view in expected[:6])
                              + ("…" if len(expected) > 6 else ""), "muted"))
    if unlisted:
        out.facts.append(Fact("On the network and on no list (so in no scan either)", f"{len(unlisted)}: " + ", ".join(item.label for item in unlisted[:6]) + ("…" if len(unlisted) > 6 else ""),
                              "critical"))
    if past:
        out.facts.append(Fact(f"Not seen in {d.stale_days} days (left out)", f"{len(past)}: " + ", ".join(view.name for view in past[:6]) + ("…" if len(past) > 6 else ""), "warning"))
    notes = [HostNote(view.name, "never scanned", view.asset.pk) for view in never] + [HostNote(view.name, "scanned without credentials", view.asset.pk) for view in uncredentialed] + \
        [HostNote(item.label, f"answers at {item.address} and is no asset", None) for item in unlisted]
    if views and len(never) < len(views):
        measure(out, len(views) - len(never) - len(uncredentialed), len(views) + len(unlisted), "assets scanned, with credentials where a login is possible")
    if not views:
        out.summary = f"Every asset on file was last seen more than {d.stale_days} days ago."
    elif len(never) == len(views):
        out.summary = "No asset of this ATO has been scanned."
    elif never:
        out.state, out.summary = NO, f"{_plural(len(never), 'asset')} of {len(views)} {'has' if len(never) == 1 else 'have'} never been in a vulnerability scan."
    elif unlisted:
        out.state, out.summary = NO, (f"Every asset has been scanned, and {_plural(len(unlisted), 'address', 'addresses')} on the network {'is' if len(unlisted) == 1 else 'are'} "
                                      "on no list and so in no scan (Network evidence).")
    elif uncredentialed:
        out.state, out.summary = PARTIAL, f"Every asset has been scanned; {_plural(len(uncredentialed), 'computer')} last without credentials."
    else:
        out.state, out.summary = YES, (f"All {len(views)} assets are captured by a vulnerability scan, with credentials wherever a login is possible"
                                       + (f" ({len(expected)} devices and appliances answer without one)" if expected else "") + ".")
    if past and out.state != UNKNOWN:
        out.summary += f" {_plural(len(past), 'asset')} not seen in {d.stale_days} days {'is' if len(past) == 1 else 'are'} left out."
    return _fail_hosts(out, notes)


def scan_currency(d: Data) -> Result:
    out = Result("scan_currency", UNKNOWN, "", link="vuln_hosts", link_label="Hosts", sources=["Vulnerability scans"])
    assets = list(Asset.operational.filter(system=d.system))
    scanned = [a for a in assets if a.last_scan_at is not None]
    if not scanned:
        out.summary = "No vulnerability scan is on file for this ATO."
        return out
    cutoff = d.now - timedelta(days=SCAN_DAYS)
    late = [a for a in assets if a.last_scan_at is None or a.last_scan_at < cutoff]
    out.as_of = max(a.last_scan_at for a in scanned)
    out.facts = [Fact(f"Scanned within {SCAN_DAYS} days", f"{len(assets) - len(late)} of {len(assets)}", "good" if not late else "critical"), Fact("Newest scan", _age(out.as_of, d.now))]
    measure(out, len(assets) - len(late), len(assets), f"assets scanned within {SCAN_DAYS} days")
    if late:
        out.state, out.summary = NO, f"{_plural(len(late), 'asset')} of {len(assets)} {'has' if len(late) == 1 else 'have'} no vulnerability scan within the last {SCAN_DAYS} days."
    else:
        out.state, out.summary = YES, f"All {len(assets)} assets were scanned within the last {SCAN_DAYS} days (newest {_age(out.as_of, d.now)})."
    return _fail_hosts(out, [HostNote(a.hostname, "never scanned" if a.last_scan_at is None else f"last scanned {_age(a.last_scan_at, d.now)}", a.pk) for a in late])


def vuln_backlog(d: Data) -> Result:
    from vulns.models import VulnFinding

    out = Result("vuln_backlog", UNKNOWN, "", link="vuln_findings", link_label="Vulnerability findings", sources=["Vulnerability scans", "POA&M", "Risk acceptances"])
    if not VulnFinding.objects.filter(system=d.system).exists():
        out.summary = "No vulnerability finding is on file for this ATO."
        return out
    from posture.facts import PoamIndex

    on_poam = PoamIndex(d.system).plugins
    names = {4: "Critical", 3: "High", 2: "Medium", 1: "Low"}
    late_total = untracked = severe = 0
    for severity in (4, 3, 2, 1):
        findings = VulnFinding.objects.filter(system=d.system, state=VulnFinding.State.OPEN, severity=severity)
        open_ = findings.filter(accepted=False)
        cutoff = d.now - timedelta(days=FIX_DAYS[severity])
        late = open_.filter(first_seen__lt=cutoff)
        late_count = late.count()
        late_untracked = late.exclude(plugin__plugin_id__in=on_poam).count() if on_poam else late_count
        tracked = findings.filter(accepted=True).count() + open_.filter(plugin__plugin_id__in=on_poam).count()
        count = open_.count()
        if severity >= 3:
            late_total += late_count
            untracked += late_untracked
            severe += count
        out.facts.append(Fact(f"{names[severity]} ({FIX_DAYS[severity]} days)", f"{count:,} open" + (f", {late_count:,} past the deadline" if late_count else "")
                              + (f" · {tracked:,} on the POA&M or accepted" if tracked else ""),
                              "critical" if late_untracked and severity >= 3 else "warning" if late_count else "good" if not count else ""))
    out.as_of = VulnFinding.objects.filter(system=d.system).aggregate(last=Max("last_seen"))["last"]
    measure(out, severe - untracked, severe, "critical and high findings within their deadline, or on the POA&M")
    if untracked:
        out.state = NO
        out.summary = (f"{_plural(untracked, 'critical or high finding')} {'is' if untracked == 1 else 'are'} open past the deadline (critical 7 days, high 21) "
                       "with no POA&M item or risk acceptance.")
        out.query = "?severity=4"
    elif late_total:
        out.state = PARTIAL
        out.summary = f"{_plural(late_total, 'critical or high finding')} {'is' if late_total == 1 else 'are'} open past the deadline, all on the POA&M."
    else:
        out.state, out.summary = YES, "No critical or high finding is open past its deadline (critical 7 days, high 21)."
    worst = (VulnFinding.objects.filter(system=d.system, state=VulnFinding.State.OPEN, accepted=False, counted=True, severity__gte=3).values("asset_id", "asset__hostname")
             .annotate(n=Count("id")).order_by("-n")[:HOSTS_SHOWN + 1])
    return _fail_hosts(out, [HostNote(row["asset__hostname"], f"{row['n']} critical or high open", row["asset_id"]) for row in worst])


# --------------------------------------------------------------------------- #
# STIG checklists
# --------------------------------------------------------------------------- #
def checklists_on_file(d: Data) -> Result:
    from stigs.models import Checklist

    rows = Checklist.objects.filter(system=d.system)
    out = Result("checklists_on_file", INFO, "", link="stig_checklists", link_label="Checklists", sources=["STIG checklists"])
    if not rows.exists():
        out.state, out.summary = UNKNOWN, "No STIG checklist is on file. The demonstration itself is the ISSO's to give."
        return out
    tools = [name for name, in rows.exclude(tool="").values_list("tool").distinct()[:6]]
    out.as_of = rows.aggregate(last=Max("imported_at"))["last"]
    out.facts = [Fact("Checklists on file", f"{rows.count():,}"), Fact("Written by", ", ".join(tools) or "not recorded")]
    out.summary = "STIG results are on file" + (f" ({', '.join(tools[:3])})" if tools else "") + "; the demonstration itself is the ISSO's to give."
    return out


def stig_currency(d: Data) -> Result:
    out = Result("stig_currency", UNKNOWN, "", link="stig_checklists", link_label="Checklists", sources=["STIG checklists", "Assets"])
    assets = list(Asset.operational.filter(system=d.system))
    checked = [a for a in assets if a.last_checklist_at is not None]
    if not checked:
        out.summary = "No STIG checklist is on file for this ATO."
        return out
    cutoff = d.now - timedelta(days=STIG_DAYS)
    late = [a for a in assets if a.last_checklist_at is None or a.last_checklist_at < cutoff]
    devices = [a for a in late if a.kind == Asset.Kind.NETWORK]
    out.as_of = max(a.last_checklist_at for a in checked)
    out.facts = [Fact("Checked within the quarter", f"{len(assets) - len(late)} of {len(assets)}", "good" if not late else "critical"),
                 Fact("Without any checklist", str(sum(1 for a in assets if a.last_checklist_at is None)), "critical" if any(a.last_checklist_at is None for a in assets) else "good"),
                 Fact("Network devices among those behind", str(len(devices)), "warning" if devices else "")]
    measure(out, len(assets) - len(late), len(assets), "assets with a STIG checklist from the last quarter")
    if late:
        out.state, out.summary = NO, f"{_plural(len(late), 'asset')} of {len(assets)} {'has' if len(late) == 1 else 'have'} no STIG checklist from the last quarter."
    else:
        out.state, out.summary = YES, f"All {len(assets)} assets (computers, servers, switches, firewalls) have a STIG checklist from the last quarter."
    return _fail_hosts(out, [HostNote(a.hostname, "no checklist" if a.last_checklist_at is None else f"last checked {_age(a.last_checklist_at, d.now)}", a.pk) for a in late])


def stig_reviewed(d: Data) -> Result:
    from stigs.models import Finding

    out = Result("stig_reviewed", UNKNOWN, "", link="stig_findings", link_label="STIG findings", sources=["STIG checklists"])
    findings = Finding.objects.filter(system=d.system, counted=True)
    if not findings.exists():
        out.summary = "No STIG checklist is on file for this ATO."
        return out
    not_reviewed = findings.filter(status=Finding.Status.NOT_REVIEWED)
    blank = Q(comments="") & Q(finding_details="")
    nr, nr_blank = not_reviewed.count(), not_reviewed.filter(blank).count()
    open_ = findings.filter(status=Finding.Status.OPEN)
    open_count, open_blank = open_.count(), open_.filter(blank).count()
    out.facts = [Fact("Not Reviewed", f"{nr:,}" + (f" ({nr_blank:,} with no comment)" if nr else ""), "critical" if nr_blank else "warning" if nr else "good"),
                 Fact("Open", f"{open_count:,}" + (f" ({open_blank:,} with no comment or finding details)" if open_count else ""), "critical" if open_blank else "good")]
    measure(out, nr + open_count - nr_blank - open_blank, nr + open_count, "Open and Not Reviewed results with a comment")
    if nr_blank or open_blank:
        out.state = NO
        out.summary = (f"{nr_blank + open_blank:,} Open or Not Reviewed results carry no comment: {nr_blank:,} Not Reviewed, {open_blank:,} Open.")
        out.query = "?status=NR" if nr_blank else "?status=O"
        worst = (findings.filter(blank, status__in=[Finding.Status.OPEN, Finding.Status.NOT_REVIEWED]).values("asset_id", "asset__hostname")
                 .annotate(n=Count("id")).order_by("-n")[:HOSTS_SHOWN + 1])
        return _fail_hosts(out, [HostNote(row["asset__hostname"], f"{row['n']} results without a comment", row["asset_id"]) for row in worst])
    out.state = YES
    out.summary = f"Every Open ({open_count:,}) and Not Reviewed ({nr:,}) result carries a comment or finding details."
    return out


def stig_justified(d: Data) -> Result:
    from stigs.models import Finding

    out = Result("stig_justified", UNKNOWN, "", link="stig_findings", link_label="STIG findings", sources=["STIG checklists", "POA&M", "Risk acceptances"])
    open_ = Finding.objects.filter(system=d.system, counted=True, status=Finding.Status.OPEN)
    total = open_.count()
    if not Finding.objects.filter(system=d.system).exists():
        out.summary = "No STIG checklist is on file for this ATO."
        return out
    from posture.facts import PoamIndex

    on_poam = PoamIndex(d.system).vulns
    covered = commented = 0
    for vuln_num, accepted, comments, details in open_.values_list("rule__vuln_num", "accepted", "comments", "finding_details"):
        if accepted or vuln_num in on_poam:
            covered += 1
        elif (comments or "").strip() or (details or "").strip():
            commented += 1
    bare = total - covered - commented
    out.facts = [Fact("Open findings", f"{total:,}"), Fact("On the POA&M or under a risk acceptance", f"{covered:,}", "good" if covered else ""),
                 Fact("With a comment or finding details only", f"{commented:,}"), Fact("With neither", f"{bare:,}", "critical" if bare else "good")]
    out.query = "?status=O"
    measure(out, total - bare, total, "open findings with a justification on file")
    if bare:
        out.state, out.summary = NO, f"{bare:,} of {total:,} open findings have no justification on file: no comment, no POA&M item, no risk acceptance."
    else:
        out.state = PARTIAL
        out.summary = (f"All {total:,} open findings are justified on file: {covered:,} on the POA&M or under a risk acceptance, {commented:,} by a comment. "
                       "Whether each justification holds is the 10% spot check.")
    return out


def _stig_spec(argument: str) -> tuple[tuple[str, ...], str, str]:
    """'AU-4+AU-4(1)@network~logarchive' -> (('AU-4', 'AU-4(1)'), 'network', 'logarchive'): the controls a tie goes
    through, the machines it is asked of ('' for all), and the topic whose wording finds more rules ('' for none)."""
    rest, _, topic = argument.partition("~")
    ids, _, scope = rest.partition("@")
    return tuple(one for one in ids.split("+") if one), scope, topic


def _stig_reading(d: Data, out: Result, label: str, rule_ids, scope: str = "", *, tied: int | None = None, worded: int | None = None) -> Result:
    """How the hosts stand on a set of STIG rules, as the result of an item: the share of hosts on which every one of
    them passes (readiness/stigties.py says what is counted)."""
    from . import stigties

    row = stigties.reading(d.system, rule_ids, scope)
    of = f" of the {stigties.SCOPE_LABEL[scope]}" if scope else ""
    if not row["results"]:
        out.summary, out.quiet = f"{label}: no STIG result on file{of} is about it.", True
        return out
    hosts_, met = row["hosts"], row["met"]
    how = ""
    if tied is not None and worded:
        how = f" ({tied:,} tied through their CCIs, {worded:,} more found by what they say)"
    out.facts = [Fact("STIG checks about it", f"{row['rules']:,} rules, {row['results']:,} results on {_plural(hosts_, 'host')}{how}"),
                 Fact("Hosts on which every one passes", f"{met} of {hosts_}", "good" if met == hosts_ else ""),
                 Fact("Open", f"{row['open']:,}", "critical" if row["open"] else "good"), Fact("Not reviewed", f"{row['unreviewed']:,}", "warning" if row["unreviewed"] else "")]
    if row["accepted"]:
        out.facts.append(Fact("Risk accepted or on the POA&M (not counted)", f"{row['accepted']:,}"))
    if scope:
        out.facts.append(Fact("Asked of", stigties.SCOPE_LABEL[scope]))
    out.as_of = row["newest"]
    measure(out, met, hosts_, "hosts pass every STIG check about it")
    behind = len(row["failing"])
    if row["open"]:
        out.state = NO
        out.summary = f"{label}: {met} of {_plural(hosts_, 'host')} pass every STIG check about it; {row['open']:,} result{' is' if row['open'] == 1 else 's are'} open on {_plural(sum(1 for f in row['failing'] if f[2]), 'host')}."
    elif row["unreviewed"]:
        out.state, out.summary = PARTIAL, f"{label}: no STIG check about it is open; {row['unreviewed']:,} on {_plural(behind, 'host')} {'has' if row['unreviewed'] == 1 else 'have'} not been reviewed."
    else:
        out.state = YES
        out.summary = (f"{label}: all {_plural(hosts_, 'host')} pass every STIG check about it ({row['passed']:,} results"
                       + (f", {row['accepted']:,} of them open under a risk acceptance or on the POA&M" if row["accepted"] else "") + ").")
    return _fail_hosts(out, [HostNote(name, ", ".join(([f"{open_} open"] if open_ else []) + ([f"{unreviewed} not reviewed"] if unreviewed else [])), asset_id)
                             for asset_id, name, open_, unreviewed in row["failing"]])


def stig_topic(d: Data, topic: str) -> Result:
    """The STIG rules whose wording speaks to an item, and how the hosts stand on them."""
    from . import stigfacts

    label, pattern = STIG_TOPICS[topic]
    out = Result(f"stig:{topic}", UNKNOWN, "", link="stig_findings", link_label="STIG findings", sources=["STIG checklists"])
    out = _stig_reading(d, out, label, stigfacts.rule_ids(d.system, pattern))
    if out.state == YES:
        # (found by their wording alone, the rules may not be all the item asks)
        out.state = PARTIAL
        out.summary += " What the STIG does not check of it is confirmed by hand."
    return out


def stig_controls(d: Data, argument: str) -> Result:
    """The STIG results tied to an item through the controls it cites: control -> CCI -> rule -> result
    (readiness/stigties.py), with the rules a topic's wording finds added where the mapping names one."""
    from . import stigfacts, stigties

    ids, scope, topic = _stig_spec(argument)
    label = STIG_TOPICS[topic][0] if topic else "STIG checks tied to " + ", ".join(ids)
    out = Result(f"cci:{argument}", UNKNOWN, "", link="stig_findings", query=f"?control={ids[0]}" if ids else "", link_label=f"STIG findings tied to {ids[0]}" if ids else "STIG findings",
                 sources=["STIG checklists", "CCI list"])
    tied = set().union(*stigties.rules_by_control(d.system, ids).values()) if ids else set()
    worded = set(stigfacts.rule_ids(d.system, STIG_TOPICS[topic][1])) - tied if topic else set()
    out = _stig_reading(d, out, label, tied | worded, scope, tied=len(tied), worded=len(worded))
    if out.quiet:
        out.summary = (f"{label}: no STIG result on file{' of the ' + stigties.SCOPE_LABEL[scope] if scope else ''} is tied to {', '.join(ids)}"
                       + (" or speaks of it" if topic else "") + ". A checklist of a STIG that cites the control answers this.")
    elif not topic or tied:
        out.facts.insert(0, Fact("Tied through", ", ".join(ids) + ": the controls this item cites, the CCIs under them, the STIG rules that cite those CCIs"))
    return out


# --------------------------------------------------------------------------- #
# The network itself: what its devices print, and what answers on it (validation/)
# --------------------------------------------------------------------------- #
def _physical(port: dict) -> bool:
    return not re.match(r"^(vlan|lo|loopback|po|port-channel|tunnel|mgmt|management|irb|ae|reth|bond)", port.get("name", ""), re.I)


def switch_ports(d: Data) -> Result:
    """Unused ports shut, and port security or 802.1X on the rest: read from the switches' own configuration."""
    out = Result("switch_ports", UNKNOWN, "", link="network_evidence", link_label="Network evidence", sources=["Network evidence"])
    switches = [view for view in d.network if view.role in ("switch", "network")]
    if not switches:
        out.summary = "No switch is among the assets of this ATO."
        return out
    told = [(view, d.outputs[view.asset.pk]) for view in switches if view.asset.pk in d.outputs]
    if not told:
        out.summary = (f"The configuration of none of the {_plural(len(switches), 'switch', 'switches')} is on file. Bring in each switch's show tech-support or configuration "
                       "(Network evidence), and its ports are read from it.")
        return out
    access = shut = secured = 0
    notes, stamps, unsure, old = [], [], 0, 0
    for view, item in told:
        stamps.append(item.captured_at)
        old += not d.fresh(item)
        ports = [port for port in item.facts.get("interfaces", []) if port.get("mode") == "access" and _physical(port)]
        knows_state = any(port.get("status") for port in ports)
        unsure += bool(ports) and not knows_state
        open_ = [port for port in ports if not port.get("shutdown") and not (port.get("port_security") or port.get("dot1x")) and port.get("status") != "down"]
        unused = [port for port in ports if port.get("status") == "down" and not port.get("shutdown")]
        access += len(ports)
        shut += sum(1 for port in ports if port.get("shutdown"))
        secured += sum(1 for port in ports if not port.get("shutdown") and (port.get("port_security") or port.get("dot1x")))
        if open_ or unused:
            said = ([f"{_plural(len(open_), 'port')} in use with neither port security nor 802.1X"] if open_ else []) + \
                ([f"{_plural(len(unused), 'unused port')} not shut"] if unused else [])
            notes.append((len(open_) + len(unused), HostNote(view.name, "; ".join(said), view.asset.pk)))
    notes.sort(key=lambda pair: -pair[0])
    bad = sum(count for count, _note in notes)
    out.as_of = max(stamps)
    out.facts = [Fact("Switches with their configuration on file", f"{len(told)} of {len(switches)}", "good" if len(told) == len(switches) else "warning"),
                 Fact("Access ports", f"{access:,}"), Fact("Shut", f"{shut:,}"), Fact("In use, with port security or 802.1X", f"{secured:,}", "good" if secured else ""),
                 Fact("Open with neither, or unused and not shut", f"{bad:,}", "critical" if bad else "good")]
    if old:
        out.facts.append(Fact(f"Configurations older than {d.stale_days} days", str(old), "warning"))
    measure(out, access - bad, access, "access ports shut or secured")
    if bad:
        out.state = NO
        out.summary = f"{_plural(bad, 'access port')} on {_plural(len(notes), 'switch', 'switches')} {'is' if bad == 1 else 'are'} open with neither port security nor 802.1X, or unused and not shut."
    elif len(told) < len(switches) or unsure or old:
        out.state = PARTIAL
        out.summary = (f"On the {len(told)} of {len(switches)} switches whose configuration is on file, every access port is shut or has port security or 802.1X"
                       + ("" if len(told) == len(switches) else f"; {len(switches) - len(told)} switches have no configuration on file")
                       + (f"; for {unsure} the file does not say which ports are in use (no “show interfaces status”)" if unsure else "") + ".")
    else:
        out.state, out.summary = YES, f"On all {_plural(len(switches), 'switch', 'switches')}, every one of {access:,} access ports is shut or has port security or 802.1X."
    return _fail_hosts(out, [note for _count, note in notes] + [HostNote(view.name, "no configuration on file", view.asset.pk) for view in switches if view.asset.pk not in d.outputs])


def discovery(d: Data) -> Result:
    """The host discovery scan and the subnets it covers: what was asked, when, and what answered that is on no list."""
    from validation.models import Subnet

    out = Result("discovery", UNKNOWN, "", link="network_evidence", link_label="Network evidence", query="#discover", sources=["Network evidence"])
    subnets = list(Subnet.objects.filter(system=d.system))
    scans = [scan for scan in d.picture.scans if scan["system"] == d.system.pk]
    if not scans:
        out.summary = ("No discovery of this ATO's network is on file. Ask the network what is on it (Network evidence, Discovery), or bring in an nmap "
                       "result made elsewhere: what answers and is on no list is then listed.")
        if subnets:
            out.facts = [Fact("Subnets on file", str(len(subnets))), Fact("Asked", "none", "warning")]
        return out
    import ipaddress

    asked: dict[str, object] = {}
    for scan in scans:
        for network in scan["networks"]:
            if network not in asked or scan["when"] > asked[network]:
                asked[network] = scan["when"]

    def covered(subnet):
        own = subnet.network
        best = None
        for network, when in asked.items():
            try:
                other = ipaddress.ip_network(network)
            except ValueError:
                continue
            if own is not None and own.version == other.version and (own.subnet_of(other) or own == other) and (best is None or when > best):
                best = when
        return best

    state = [(subnet, covered(subnet)) for subnet in subnets]
    fresh = [subnet for subnet, when in state if when is not None and (d.now - when).days <= SCAN_DAYS]
    old = [(subnet, when) for subnet, when in state if when is not None and (d.now - when).days > SCAN_DAYS]
    never = [subnet for subnet, when in state if when is None]
    unlisted = [item for item in d.picture.unknown if item.system == d.system.pk]
    newest = max(scan["when"] for scan in scans)
    out.as_of = newest
    out.facts = [Fact("Discoveries on file", f"{len(scans)}, the newest {_age(newest, d.now)}"),
                 Fact(f"Subnets asked within {SCAN_DAYS} days", f"{len(fresh)} of {len(subnets)}" if subnets else "no subnet is on file to hold it against",
                      "good" if subnets and len(fresh) == len(subnets) else "warning"),
                 Fact("Answered, and on no list", str(len(unlisted)), "critical" if unlisted else "good")]
    if never:
        out.facts.append(Fact("Subnets never asked", ", ".join(f"{subnet.name} {subnet.cidr}" for subnet in never[:6]) + ("…" if len(never) > 6 else ""), "warning"))
    if not unlisted:
        measure(out, len(fresh), len(subnets), f"subnets asked within {SCAN_DAYS} days")
    if unlisted:
        out.state = NO
        out.summary = (f"The discovery covers {len(fresh)} of {len(subnets)} subnets, and {_plural(len(unlisted), 'address', 'addresses')} that answered "
                       f"{'is' if len(unlisted) == 1 else 'are'} on no list: {', '.join(item.label for item in unlisted[:5])}{'…' if len(unlisted) > 5 else ''}.")
    elif not subnets:
        out.state, out.summary = PARTIAL, f"A discovery is on file ({_age(newest, d.now)}); no subnet is on file for this ATO to say whether it covers all of them."
    elif never or old:
        out.state = PARTIAL
        out.summary = (f"{len(fresh)} of {len(subnets)} subnets were asked within {SCAN_DAYS} days" + (f"; {len(never)} never" if never else "")
                       + (f"; {len(old)} longer ago" if old else "") + ". Everything that answered is an asset on file.")
    else:
        out.state, out.summary = YES, f"All {_plural(len(subnets), 'subnet')} were asked within {SCAN_DAYS} days, and everything that answered is an asset on file."
    return _fail_hosts(out, [HostNote(item.label, f"answers at {item.address}" + (f" ({item.os})" if item.os else "") + ": on no list", None) for item in unlisted]
                       + [HostNote(f"{subnet.name} {subnet.cidr}", "never asked", None) for subnet in never])


def device_accounts(d: Data) -> Result:
    """The accounts on the network devices: who has one of their own, as the devices' configurations list them."""
    out = Result("device_accounts", UNKNOWN, "", link="network_evidence", link_label="Network evidence", sources=["Network evidence"])
    devices = d.network
    told = [(view, d.outputs[view.asset.pk]) for view in devices if view.asset.pk in d.outputs]
    if not devices:
        out.summary = "No network device is among the assets of this ATO."
        return out
    if not told:
        out.summary = "No network device's configuration is on file: the local accounts of each are read from it (Network evidence)."
        return out
    names: dict[str, int] = {}
    central, lone = 0, []
    for view, item in told:
        accounts = item.facts.get("accounts") or []
        central += bool((item.facts.get("services") or {}).get("aaa"))
        for name in accounts:
            names[name] = names.get(name, 0) + 1
        if len(accounts) <= 1 and not (item.facts.get("services") or {}).get("aaa"):
            lone.append(HostNote(view.name, f"one local account ({accounts[0]}) and no login server" if accounts else "no local account and no login server in its configuration", view.asset.pk))
    out.as_of = max(item.captured_at for _view, item in told)
    out.facts = [Fact("Devices whose configuration is on file", f"{len(told)} of {len(devices)}"),
                 Fact("Logins checked by a server (TACACS+, RADIUS)", f"{central} of {len(told)}", "good" if central == len(told) else "warning"),
                 Fact("Local accounts", ", ".join(f"{name} ({count})" for name, count in sorted(names.items(), key=lambda item: (-item[1], item[0]))[:10]) or "none listed")]
    out.state = PARTIAL
    out.summary = (f"{central} of {len(told)} devices check logins against a server, where each person has an account of their own; the local accounts are "
                   f"{', '.join(sorted(names)[:6]) or 'none'}. That the ISSO's own account is among them, and is used, is shown at a device."
                   + (f" {_plural(len(lone), 'device')} {'has' if len(lone) == 1 else 'have'} a single shared account and no login server." if lone else ""))
    if lone:
        out.state = NO
    return _fail_hosts(out, lone)


def external_connections(d: Data) -> Result:
    """What leaves the boundary, as the picture of the enclave has it: every connection that needs an agreement."""
    from validation import services as validation, topology

    out = Result("external_connections", UNKNOWN, "", link="topology", link_label="Enclave topology", sources=["Network evidence", "STIG checklists", "System health"])
    graph = topology.build(validation.root_of(d.system))
    mine = f"s{d.system.pk}"
    nodes = {node["id"]: node for node in graph["nodes"]}
    found = []
    for edge in graph["edges"]:
        for near, far in ((edge["a"], edge["b"]), (edge["b"], edge["a"])):
            if far in nodes and nodes[far].get("external") and (near == mine or (near in nodes and nodes[near]["ato"] == mine)):
                found.append((nodes[far]["label"], nodes[near]["label"] if near in nodes else d.system.acronym, topology.BASIS_LABEL.get(edge["basis"], edge["basis"])))
    crossing = sum(1 for edge in graph["edges"] if edge.get("cross") and edge["kind"] in ("uplink", "trunk", "external") and mine in
                   ((nodes.get(edge["a"]) or {}).get("ato", edge["a"]), (nodes.get(edge["b"]) or {}).get("ato", edge["b"])))
    out.facts = [Fact("Connections to something outside every ATO on file", str(len(found)), "warning" if found else ""),
                 Fact("Links into another ATO of the domain", str(crossing))]
    if not found:
        out.summary = ("The picture of the enclave shows no connection out of this ATO to anything outside the ATOs on file" +
                       (f"; {crossing} of its links go into another ATO of the domain." if crossing else ". With no network device's configuration on file, that says little."))
        out.state = PARTIAL if d.outputs else UNKNOWN
        return out
    out.state = PARTIAL
    out.summary = (f"{_plural(len(found), 'connection')} out of the boundary {'is' if len(found) == 1 else 'are'} on file: "
                   + "; ".join(f"{near} to {far}" for far, near, _basis in found[:5]) + ("…" if len(found) > 5 else "")
                   + ". Each needs its ATC, MOU or ISA, with an expiration date: those are shown on paper.")
    return _fail_hosts(out, [HostNote(far, f"reached from {near} ({basis.lower()})", None) for far, near, basis in found])


def services_seen(d: Data) -> Result:
    """The services that answer on the network, as a discovery heard them: what the PPSM is held against. (5.7) Where the
    program's PPSM is on file (Scans → Ports), the ports open on its hosts are held against it instead."""
    from validation.models import Evidence

    held = _ppsm_held(d)
    if held is not None:
        return held
    out = Result("services_seen", UNKNOWN, "", link="network_evidence", link_label="Network evidence", sources=["Network evidence"])
    scans = list(Evidence.objects.filter(system=d.system, superseded=False).exclude(kind=Evidence.Kind.DEVICE).order_by("-captured_at")[:20])
    ports: dict[tuple, set] = {}
    hosts_seen = set()
    for item in scans:
        for host in item.facts.get("hosts", []):
            if host.get("state") != "up":
                continue
            hosts_seen.add(host["address"])
            for port in host.get("ports") or []:
                ports.setdefault((port["port"], port.get("proto") or "tcp", port.get("service") or ""), set()).add(host["address"])
    if not scans or not ports:
        out.summary = ("No discovery that lists open ports is on file. Ask the network (Network evidence) or bring in an nmap result: the services that answer are then "
                       "listed, to be held against the PPSM.")
        return out
    ranked = sorted(ports.items(), key=lambda item: (-len(item[1]), item[0][0]))
    risky = [(key, where) for key, where in ranked if key[0] in (21, 23, 69, 512, 513, 514, 5900) or key[2] in ("telnet", "ftp", "tftp", "rlogin", "vnc")]
    out.as_of = max(item.captured_at for item in scans)
    out.facts = [Fact("Hosts that answered", str(len(hosts_seen))), Fact("Distinct services answering", str(len(ports))),
                 Fact("The most common", ", ".join(f"{port}/{proto} {service} ({len(where)})".replace("  ", " ") for (port, proto, service), where in ranked[:8]))]
    if risky:
        out.facts.append(Fact("Clear-text services answering", ", ".join(f"{port} {service} on {len(where)}" for (port, _proto, service), where in risky[:6]), "critical"))
    out.state = NO if risky else PARTIAL
    out.summary = (f"{len(ports)} distinct services answer on {len(hosts_seen)} hosts" + (f"; {_plural(len(risky), 'clear-text service')} among them (Telnet, FTP, VNC)" if risky else "")
                   + ". Hold the list against the PPSM: every one that answers is on it, or is switched off.")
    return out


def _ppsm_held(d: Data) -> Result | None:
    """(5.7) The open ports of the program's hosts held against its PPSM (ports/compare.py), or None where no PPSM is on
    file. Every port that answers is registered, or is switched off."""
    from ports import compare as ports_compare
    from ports.ppsm import current

    if current(d.system) is None:
        return None
    found = ports_compare.compare(d.system)
    out = Result("services_seen", UNKNOWN, "", link="ports", link_label="PPSM comparison", sources=["PPSM", "Host scans", "Port scans", "Network evidence"])
    out.as_of = found.ppsm.uploaded_at
    out.facts = [Fact("PPSM on file", f"{found.ppsm.filename}, {found.ppsm.uploaded_at:%d %b %Y} ({found.ppsm.entries_count} lines)"),
                 Fact("Hosts with their open ports known", str(found.hosts))]
    if not found.exposed:
        out.summary = "The PPSM is on file; no open port of any host is known yet. Scan the hosts (Scans → Ports) to hold what answers against it."
        return out
    seen_at = max((seen.last_seen for seen in found.exposed if seen.last_seen), default=None)
    out.as_of = max(filter(None, [out.as_of, seen_at]))
    distinct = len({(seen.protocol, seen.port) for seen in found.exposed})
    out.facts.append(Fact("Distinct ports open", str(distinct)))
    out.facts.append(Fact("Not in the PPSM", ", ".join(f"{group['port']}/{group['protocol']} on {len(group['hosts'])}" for group in found.groups[:8]) or "none",
                          "critical" if found.groups else "good"))
    if found.stale:
        out.facts.append(Fact("In the PPSM, not seen on any host", str(len(found.stale))))
    if found.clear_text:
        out.facts.append(Fact("Clear-text services open", ", ".join(sorted({f"{seen.port} {seen.service}" for seen in found.clear_text}))[:200], "critical"))
    measure(out, distinct - len(found.groups), distinct, "ports")
    if found.groups:
        out.state = NO
        out.summary = (f"{_plural(len(found.groups), 'port')} open on {_plural(found.unregistered_hosts, 'host')} {'is' if len(found.groups) == 1 else 'are'} not in the PPSM. "
                       "To fix: register each, or turn the service off.")
        notes = [HostNote(seen.name, f"{seen.port}/{seen.protocol} {seen.process or seen.service}".strip(), seen.asset_id) for seen in found.unregistered]
        return _fail_hosts(out, notes)
    out.state = PARTIAL if found.clear_text else YES
    out.summary = (f"Every one of the {distinct} ports open on {_plural(found.hosts, 'host')} is in the PPSM"
                   + (f"; {_plural(len(found.clear_text), 'clear-text service')} among them." if found.clear_text else "."))
    return out


def recovery_keys(d: Data, platform: str) -> Result:
    """Where the keys that unlock an encrypted drive are kept, as far as a machine says: BitLocker's protectors and its
    policy on a Windows host, how LUKS volumes are unlocked on a Linux one. Where a sealed envelope is, no machine says."""
    out = Result(f"recovery:{platform}", UNKNOWN, "", link="hardware", link_label="Hardware", sources=["Host scans"])
    views = [view for view in d.endpoints if view.facts is not None and view.facts.platform == platform and not view.stale]
    if not views:
        out.summary = f"No {'Windows' if platform == 'windows' else 'Linux'} host has been scanned: how each drive is unlocked is read from the host."
        return out
    notes = []
    if platform == "windows":
        told = [view for view in views if isinstance((view.facts.security or {}).get("volumes"), list)]
        with_recovery = [view for view in told if any("recoverypassword" in [str(p).lower() for p in volume.get("protectors") or []] for volume in view.facts.security["volumes"])]
        escrow = [view for view in views if str(((view.facts.security or {}).get("fve") or {}).get("OSActiveDirectoryBackup", "")) == "1"
                  or str(((view.facts.security or {}).get("fve") or {}).get("ActiveDirectoryBackup", "")) == "1"]
        out.facts = [Fact("Windows hosts scanned", str(len(views))), Fact("That told the state of each volume", f"{len(told)} (read over SSH, as an administrator)"),
                     Fact("With a recovery password on a volume", str(len(with_recovery))),
                     Fact("Whose policy stores recovery keys in the directory", str(len(escrow)), "good" if escrow else "")]
        if not told and not escrow:
            out.summary = ("Whether a recovery key exists is told only to an administrator's PowerShell (a scan over SSH); the registry reading over SMB does not say. "
                           "Where the keys are kept is shown on the seal log or in the directory.")
            return out
        out.state = PARTIAL
        out.summary = (f"{len(with_recovery)} of {len(told)} Windows hosts that told have a recovery password on a volume; the policy of {len(escrow)} stores recovery keys in the "
                       "directory (stored electronically). For the rest, the sealed copies and the seal log are shown.")
        notes = [HostNote(view.name, "BitLocker volume without a recovery password", view.asset.pk) for view in told if view not in with_recovery
                 and any(volume.get("protection") for volume in view.facts.security["volumes"])]
    else:
        from collect import security

        how: dict[str, int] = {}
        encrypted = 0
        for view in views:
            volumes = [volume for volume in security.linux_volumes(view.facts.security or {}) if volume["encrypted"]]
            encrypted += bool(volumes)
            for volume in volumes:
                way = volume["how"].split("unlocked by ", 1)[1] if "unlocked by " in volume["how"] else "not told (read as root: say on the credential how it runs as root)"
                how[way] = how.get(way, 0) + 1
        out.facts = [Fact("Linux hosts scanned", str(len(views))), Fact("With LUKS volumes", str(encrypted)),
                     Fact("How the volumes are unlocked", "; ".join(f"{way}: {count}" for way, count in sorted(how.items(), key=lambda item: -item[1])) or "no LUKS volume")]
        if not encrypted:
            out.summary = "None of the Linux hosts scanned has a LUKS volume."
            return out
        out.state = PARTIAL
        out.summary = (f"{encrypted} of {len(views)} Linux hosts have LUKS volumes; " + "; ".join(f"{count} volume{'s' if count != 1 else ''} unlocked by {way}"
                                                                                               for way, count in sorted(how.items(), key=lambda item: -item[1])[:3])
                       + ". Where a passphrase is kept (sealed and on the seal log, or stored electronically) is shown at the safe.")
    out.as_of = max((view.facts.security_at or view.facts.collected_at) for view in views)
    return _fail_hosts(out, notes)


# --------------------------------------------------------------------------- #
# Patching, unsupported systems, continuous monitoring
# --------------------------------------------------------------------------- #
def patching(d: Data) -> Result:
    from vulns.models import VulnFinding

    out = Result("patching", UNKNOWN, "", link="vuln_findings", link_label="Vulnerability findings", sources=["Host scans", "Vulnerability scans"])
    answers = [(view, view.answers.get("updates")) for view in d.endpoints]
    read = [(view, a) for view, a in answers if a is not None and a.state != hosts.UNKNOWN]
    stale = [(view, a) for view, a in read if a.state != hosts.GOOD]
    cutoff = d.now - timedelta(days=45)
    old = VulnFinding.objects.filter(system=d.system, state=VulnFinding.State.OPEN, accepted=False, counted=True, severity__gte=3, first_seen__lt=cutoff)
    with_patch = old.filter(plugin__patch_published__isnull=False).count()
    scanned = VulnFinding.objects.filter(system=d.system).exists()
    if not read and not scanned:
        out.summary = "Neither a host scan nor a vulnerability scan is on file to show when the systems were last patched."
        return out
    if read:
        out.facts.append(Fact(f"Updated within {hosts.security.UPDATE_DAYS} days (host scan)", f"{len(read) - len(stale)} of {len(read)}", "good" if not stale else "warning"))
    if scanned:
        out.facts.append(Fact("Critical or high findings open more than 45 days, with a patch published", f"{with_patch:,}", "critical" if with_patch else "good"))
    out.as_of = max((view.facts.collected_at for view, _a in read if view.facts is not None), default=None)
    notes = [HostNote(view.name, a.value, view.asset.pk) for view, a in stale]
    if not with_patch:
        measure(out, len(read) - len(stale), len(read), f"hosts updated within {hosts.security.UPDATE_DAYS} days")
    if with_patch or stale:
        out.state = NO if with_patch else PARTIAL
        out.summary = ((f"{with_patch:,} critical or high findings with a patch available have been open for more than 45 days. " if with_patch else "")
                       + (f"{_plural(len(stale), 'host')} installed nothing for more than {hosts.security.UPDATE_DAYS} days." if stale else "")).strip()
    else:
        out.state = PARTIAL
        out.summary = "The systems on file were updated within the month and no patched critical or high finding is left open. The maintenance log is checked by hand."
    return _fail_hosts(out, notes)


def _legacy(d: Data) -> dict:
    """The systems that run an operating system the board lists as end of life, and whether something on file covers them."""
    from poam.models import PoamItem
    from risk.models import RiskAcceptance

    sunset = [(b, re.compile(b.pattern, re.I)) for b in Baseline.objects.filter(category=Baseline.Category.STIG, sunset=True) if b.pattern]
    found = []
    for view in d.views:
        text = f"{view.asset.os_name} {view.asset.os_label}"
        baseline = next((b for b, pattern in sunset if pattern.search(text)), None)
        if baseline is not None:
            found.append((view, baseline))
    labels = {baseline.label.replace(" STIG", "") for _v, baseline in found}
    words = [word for label in labels for word in re.split(r"\s*[\\/]\s*", label)]
    covered = False
    if words:
        pattern = re.compile("|".join(re.escape(word.strip().lower()) for word in words if word.strip()) + r"|end[- ]of[- ]life|unsupported|legacy", re.I)
        covered = any(pattern.search(f"{item.title} {item.description}") for item in PoamItem.objects.filter(system=d.system) if item.is_open) or \
            any(pattern.search(f"{r.title} {' '.join(r.os_terms or [])} {' '.join(r.os_labels or [])}") for r in RiskAcceptance.objects.filter(system=d.system, is_active=True))
    return {"views": found, "labels": sorted(labels), "covered": covered}


def unsupported(d: Data) -> Result:
    from vulns.models import VulnFinding

    out = Result("unsupported", UNKNOWN, "", link="assets", link_label="Assets", sources=["Assets", "Vulnerability scans", "POA&M", "Risk acceptances", "CCB end-of-life list"])
    if not d.views:
        out.summary = "No asset is on file for this ATO yet."
        return out
    legacy = _legacy(d)
    plugins = (VulnFinding.objects.filter(system=d.system, state=VulnFinding.State.OPEN)
               .filter(Q(plugin__name__icontains="unsupported") | Q(plugin__name__icontains="SEoL") | Q(plugin__name__icontains="end of life")))
    flagged, tracked = plugins.count(), plugins.filter(accepted=True).count()
    out.facts = [Fact("Systems on an end-of-life operating system", f"{len(legacy['views'])}" + (f" ({', '.join(legacy['labels'])})" if legacy["labels"] else ""), "warning" if legacy["views"] else "good"),
                 Fact("Scan findings of unsupported software", f"{flagged:,}" + (f" · {tracked:,} on the POA&M or accepted" if flagged else ""), "warning" if flagged else "good"),
                 Fact("A POA&M item or risk acceptance names them", "yes" if legacy["covered"] else "none found" if legacy["views"] else "–", "good" if legacy["covered"] else "critical" if legacy["views"] else "")]
    notes = [HostNote(view.name, baseline.label.replace(" STIG", ""), view.asset.pk) for view, baseline in legacy["views"]]
    if legacy["views"] or flagged <= tracked:
        measure(out, len(d.views) - len(legacy["views"]), len(d.views), "systems on a supported operating system")
    if not legacy["views"] and not flagged:
        out.state, out.summary = YES, "No system on file runs an operating system on the CCB's end-of-life list, and no scan reports unsupported software."
    elif (legacy["views"] and not legacy["covered"]) or flagged > tracked:
        out.state = NO
        out.summary = (f"{_plural(len(legacy['views']), 'system')} run an end-of-life operating system" if legacy["views"] else f"{flagged:,} scan findings report unsupported software") + \
            " with no POA&M item or risk acceptance on file that names it."
    else:
        out.state = PARTIAL
        out.summary = f"Unsupported hardware or software is in use ({', '.join(legacy['labels']) or 'see the scan findings'}) and is on the POA&M or under a risk acceptance. The RAL itself is checked by hand."
    return _fail_hosts(out, notes)


def conmon(d: Data) -> Result:
    from conmon.models import Feed
    from posture.models import Snapshot

    out = Result("conmon", INFO, "", link="conmon", link_label="ConMon", sources=["Posture history", "Splunk"])
    newest_scan = Asset.operational.filter(system=d.system).aggregate(scan=Max("last_scan_at"), checklist=Max("last_checklist_at"))
    feeds = Feed.objects.filter(enabled=True).filter(Q(system=d.system) | Q(system__isnull=True)).exclude(connection=None)
    behind = [feed for feed in feeds if feed.last_run_at is None or feed.last_status != "ok"]
    days = Snapshot.objects.filter(system=d.system, day__gte=d.today - timedelta(days=30)).count()
    out.facts = [Fact("Newest vulnerability scan (monthly)", _age(newest_scan["scan"], d.now), "warning" if newest_scan["scan"] is None or (d.now - newest_scan["scan"]).days > SCAN_DAYS else "good"),
                 Fact("Newest STIG checklist (quarterly)", _age(newest_scan["checklist"], d.now), "warning" if newest_scan["checklist"] is None or (d.now - newest_scan["checklist"]).days > STIG_DAYS else "good"),
                 Fact("Monitoring feeds read", f"{feeds.count() - len(behind)} of {feeds.count()}" if feeds.exists() else "none set up", "warning" if behind else ""),
                 Fact("Days with posture on record, of the last 30", str(days))]
    late = [fact.label.split(" (")[0].lower() for fact in out.facts[:2] if fact.tone == "warning"]
    if late:
        out.brief, out.brief_tone = "Behind its frequency", "warning"
        out.state, out.summary = PARTIAL, f"Behind its frequency: the {' and the '.join(late)}. The ConMon responses themselves are checked by hand."
    else:
        out.summary = "The monthly scans and the quarterly STIG checks are current on file. The ConMon responses at each frequency are checked by hand."
    return out


def conmon_history(d: Data) -> Result:
    from posture.models import Snapshot

    out = Result("conmon_history", UNKNOWN, "", link="issm_trends", link_label="Trends", sources=["Posture history"])
    span = Snapshot.objects.filter(system=d.system).aggregate(first=Min("day"), last=Max("day"), n=Count("id"))
    if not span["n"]:
        out.summary = "This program holds no history for the ATO yet; a year of ConMon is shown from the ConMon records themselves."
        return out
    days = (d.today - span["first"]).days
    out.facts = [Fact("History on file since", f"{span['first']:%-d %b %Y} ({_plural(days, 'day')})"), Fact("Days on record", f"{span['n']:,}")]
    out.state = PARTIAL if days >= 365 else INFO
    out.summary = (f"This program holds {_plural(days, 'day')} of posture history for the ATO" + (", a year or more." if days >= 365 else ", less than a year.")
                   + " The ConMon records themselves are what the inspection reads.")
    return out


# --------------------------------------------------------------------------- #
# The registry
# --------------------------------------------------------------------------- #
SIMPLE = {
    "authorization": authorization, "exceptions": exceptions, "poam_health": poam_health, "software_baseline": software_baseline,
    "hardware_baseline": hardware_baseline, "dar": dar, "av_signatures": av_signatures, "bios": bios, "time_sync": time_sync, "epo_managed": epo_managed,
    "epo_connected": epo_connected, "endpoint_security": endpoint_security, "stig_versions": stig_versions, "switch_firmware": switch_firmware,
    "splunk_connected": splunk_connected, "splunk_forwarders": splunk_forwarders, "splunk_logs": splunk_logs, "network_logs": network_logs,
    "audit_retention": audit_retention, "scans_on_file": scans_on_file, "nessus_plugins": nessus_plugins, "scan_coverage": scan_coverage,
    "scan_currency": scan_currency, "vuln_backlog": vuln_backlog, "checklists_on_file": checklists_on_file, "stig_currency": stig_currency,
    "stig_reviewed": stig_reviewed, "stig_justified": stig_justified, "patching": patching, "unsupported": unsupported, "conmon": conmon,
    "conmon_history": conmon_history, "switch_ports": switch_ports, "discovery": discovery, "device_accounts": device_accounts,
    "external_connections": external_connections, "services_seen": services_seen,
}


def known(check: str) -> bool:
    name, _, argument = check.partition(":")
    if name == "cci":
        ids, scope, topic = _stig_spec(argument)
        return bool(ids) and scope in ("", "network", "hosts") and (not topic or topic in STIG_TOPICS)
    return check in SIMPLE or (name == "versions" and argument in FAMILY) or (name == "stig" and argument in STIG_TOPICS) or (name == "recovery" and argument in ("windows", "linux"))


def run(check: str, data: Data) -> Result:
    """One evaluator, by the key mapping.py names it with. It never raises: an evaluator that fails says so as its result."""
    name, _, argument = check.partition(":")
    try:
        if name == "versions":
            return software_versions(data, argument)
        if name == "stig":
            return stig_topic(data, argument)
        if name == "cci":
            return stig_controls(data, argument)
        if name == "recovery":
            return recovery_keys(data, argument)
        return SIMPLE[check](data)
    except Exception as exc:  # noqa: BLE001 - one broken reading must not take the checklist page down
        import logging

        logging.getLogger("rmfready.readiness").exception("evaluator %s failed for ATO %s", check, data.system.pk)
        return Result(check, UNKNOWN, f"This could not be worked out from the data on file ({exc.__class__.__name__}); the log has the detail.")


# The evaluators that read the picture of the enclave (validation/topology.py): the most expensive thing the application
# works out, for a whole domain at a time. They are not run along with the others, so that opening the checklist, the
# first page of an ATO or System verification never draws that picture. The item that rests on one says so and offers
# to work it out (`demand`); once worked out, the result is kept like any other until the data changes. None of them
# ever answers a plain Yes or No, so leaving one out changes no count of what the data says.
ON_DEMAND = frozenset({"external_connections"})


def _stand_in(check: str) -> Result:
    return Result(check, UNKNOWN, "Not worked out yet. This reads the connections of the whole domain, which is costly, so it is done when asked for and not every "
                                  "time the checklist is opened.", sources=["Network evidence", "STIG checklists", "System health"], deferred=True)


def evaluate(system, checks=None, now=None, *, demand=()) -> dict[str, Result]:
    """Every evaluator the mapping uses (or the ones named), for one ATO: {check key: Result}. Cached until data changes.

    An evaluator in ON_DEMAND is run only when `demand` names it (or it was run before and is still kept); otherwise a
    stand-in says that it has not been worked out."""
    wanted = sorted(set(checks) if checks is not None else {check for item in mapping.ITEMS.values() for check in item.checks})
    key = f"readiness:eval:{system.pk}:{DataVersion.current()}:{timezone.localdate()}"
    found = cache.get(key) if now is None else None
    asked = set(demand) if now is None else set(wanted)        # (a caller that fixes the time is a test of the evaluators themselves)
    missing = [check for check in wanted if (found is None or check not in found) and (check not in ON_DEMAND or check in asked)]
    if found is None or missing:
        data = Data(system, now)
        found = {**(found or {}), **{check: run(check, data) for check in missing}}
        if now is None:
            cache.set(key, found, CACHE_SECONDS)
    return {check: found[check] if check in found else _stand_in(check) for check in wanted}


def combine(results: list[Result]) -> Result | None:
    """What several evaluators say of one item, as one: the worst of them leads, the rest follow as facts."""
    if not results:
        return None
    speaking = [r for r in results if not r.quiet]
    if speaking and len(speaking) < len(results):
        results = speaking                    # (a tie no STIG on file answers says nothing beside one that speaks)
    if len(results) == 1:
        return results[0]
    order = {NO: 0, PARTIAL: 1, UNKNOWN: 2, INFO: 3, YES: 4}
    lead = min(results, key=lambda r: (order[r.state], r.percent if r.measured else 101))
    state = lead.state
    if state == YES and any(r.state != YES for r in results):
        state = PARTIAL
    merged = Result(lead.key, state, lead.summary, list(lead.facts), list(lead.hosts), lead.more_hosts, lead.link, lead.query, lead.link_label,
                    sorted({s for r in results for s in r.sources}), max((r.as_of for r in results if r.as_of), default=None))
    merged.brief, merged.brief_tone, merged.deferred = lead.brief, lead.brief_tone, lead.deferred
    # The item holds as far as the part of it that holds least.
    lowest = min((r for r in results if r.measured), key=lambda r: (r.percent, r is not lead), default=None)
    if lowest is not None:
        merged.met, merged.of, merged.unit = lowest.met, lowest.of, lowest.unit
    for other in results:
        if other is not lead:
            merged.facts.append(Fact("Also", (f"{other.label} · " if other.measured else "") + other.summary, other.tone))
    return merged
