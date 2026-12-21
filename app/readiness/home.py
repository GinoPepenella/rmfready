"""The first page of an ATO: is it ready for an inspection, is it secure, and what to do next.

RMF Ready is two things: a way to be ready for an inspection (the checklist, answered from the data wherever the data
can answer), and a way to keep an environment secure (what is open, what is unprotected, what is on the network and on
no list). This page puts both in front, and under them the one list that matters day to day: what to do next, most
pressing first, each with the one click that does it.

Nothing is worked out here that another page does not work out: the checklist's figures are `services.stats`, the
systems' are `hosts.summary`, the network's are `validation.correlate`. This page only asks them all and orders what
they say.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from django.urls import reverse
from django.utils import timezone

from core.permissions import can, has_role

from . import evaluators, hosts, mapping, services
from .models import Item

CRITICAL, WARNING, INFO = "critical", "warning", "accent"
SCAN_DAYS = evaluators.SCAN_DAYS


@dataclass
class Action:
    """One thing to do: how pressing, how many, what, and where it is done."""

    tone: str
    count: int | None
    text: str
    why: str
    url: str
    label: str
    post: dict | None = None        # a form to send in the place of a link: {"action": url, "fields": {...}}
    rank: int = 50


@dataclass
class Source:
    """One of the places the answers come from: what it has, and how old it is."""

    name: str
    have: str
    when: object
    tone: str                       # good | warning | critical | muted
    url: str
    hint: str = ""

    def days(self, now=None) -> int | None:
        return None if self.when is None else max(0, ((now or timezone.now()) - self.when).days)


def _plural(count: int, one: str, many: str = "") -> str:
    return f"{count:,} {one if count == 1 else (many or one + 's')}"


def _networks(texts) -> list:
    out = []
    for text in texts:
        try:
            out.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return out


def _covered(network, asked: list) -> bool:
    """Was this subnet asked: by a discovery of it, or of a network it lies in?"""
    return network is not None and any(network.version == other.version and (network == other or network.subnet_of(other)) for other in asked)


def sources(system, rows: list, picture, now) -> list[Source]:
    """Where the answers come from, and how fresh each is."""
    from epo.models import Server
    from stigs.models import Checklist

    live = [view for view in rows if not view.stale]
    computers = [view for view in live if not view.is_network and not view.is_appliance]
    read = [view for view in computers if view.facts is not None]
    newest_read = max((view.facts.collected_at for view in read), default=None)
    out = [Source("Host scans", f"{len(read)} of {len(computers)} computers read" if computers else "no computer on file", newest_read,
                  "good" if computers and len(read) == len(computers) else "warning" if read else "critical" if computers else "muted", reverse("collect"),
                  "Each machine read by a login: its hardware, its software, its drives and their encryption, its security settings.")]
    scanned = [view for view in live if view.asset.last_scan_at]
    newest_scan = max((view.asset.last_scan_at for view in scanned), default=None)
    old = newest_scan is not None and (now - newest_scan).days > SCAN_DAYS
    out.append(Source("Vulnerability scans", f"{len(scanned)} of {len(live)} assets scanned" if live else "no asset on file", newest_scan,
                      "critical" if not scanned and live else "warning" if old or len(scanned) < len(live) else "good" if live else "muted", reverse("vuln_scans"),
                      "ACAS / Nessus results, imported or pulled from Tenable.sc."))
    listed = Checklist.objects.filter(system=system)
    assets_listed = listed.values("asset").distinct().count()
    newest_list = listed.order_by("-imported_at").values_list("imported_at", flat=True).first()
    out.append(Source("STIG checklists", f"{assets_listed} of {len(live)} assets with a checklist" if live else "none", newest_list,
                      "critical" if not assets_listed and live else "warning" if assets_listed < len(live) else "good" if live else "muted", reverse("stig_checklists"),
                      "CKL, CKLB and SCAP results: what is open, and what each machine's own checklist says of it."))
    server = Server.objects.filter(enabled=True).order_by("-synced_at").first()
    managed = sum(1 for view in computers if view.endpoint is not None)
    out.append(Source("Trellix ePO", f"{managed} of {len(computers)} computers in ePO" if server is not None and server.synced_at else "not connected",
                      server.synced_at if server is not None else None, "good" if server is not None and server.synced_at and managed else "muted", reverse("epo"),
                      "Whether each agent reports, the products and their content, what an encryption product says."))
    devices = [view for view in live if view.gives_output or view.asset.pk in picture.devices]
    told = [view for view in devices if view.asset.pk in picture.devices]
    newest_output = None
    if told:
        from validation.models import Evidence

        newest_output = Evidence.objects.filter(pk__in=[picture.devices[view.asset.pk] for view in told]).order_by("-captured_at").values_list("captured_at", flat=True).first()
    out.append(Source("Device output", f"{len(told)} of {len(devices)} devices" if devices else "no network device on file", newest_output,
                      "good" if devices and len(told) == len(devices) else "warning" if told else "critical" if devices else "muted", reverse("network_evidence"),
                      "A show tech-support or a configuration of each switch, router and firewall: the picture of the enclave, port security, versions."))
    asked = [scan for scan in picture.scans if scan["system"] == system.pk]
    newest_asked = max((scan["when"] for scan in asked), default=None)
    out.append(Source("Network discovery", f"{len(asked)} on file" if asked else "the network has not been asked", newest_asked,
                      "good" if newest_asked and (now - newest_asked).days <= SCAN_DAYS else "warning" if asked else "muted", reverse("network_evidence") + "#discover",
                      "Discovery, or an nmap result made elsewhere: what answers on the network, and what of it is on no list."))
    return out


def actions(request, system, *, rows: list, summary: dict, lists: dict, picture, found_sources: list[Source], now) -> list[Action]:
    """What to do next, the most pressing first."""
    from collect.models import Account
    from validation import correlate
    from validation.models import Subnet

    user = request.user
    out: list[Action] = []
    may_validate = can(user, "validate")
    checklist, validation, network = reverse("readiness"), reverse("validation"), reverse("network_evidence")

    # ---- the environment: what is open and what is unprotected ----------------------------------------------------------
    if summary["cat1"] or summary["critical"]:
        out.append(Action(CRITICAL, summary["cat1"] + summary["critical"], f"{_plural(summary['cat1'], 'open CAT I finding')} and {_plural(summary['critical'], 'critical vulnerability', 'critical vulnerabilities')}",
                          f"On {summary['with_cat1']} and {summary['with_critical']} systems. Each needs a fix, a POA&M item or an accepted risk.",
                          reverse("cat1"), "Work them", rank=5))
    for key, words, why in (("dar", "without an encrypted drive", "Data at rest: LUKS or BitLocker on every volume."),
                            ("antivirus", "with antivirus signatures older than 30 days", "Signatures are to be no older than 30 days."),
                            ("agent", "whose ePO agent does not report", "An agent that does not reach ePO is not being managed.")):
        bad = summary["columns"][key]["bad"]
        if bad:
            out.append(Action(CRITICAL, bad, f"{_plural(bad, 'system')} {words}", why, validation + "?show=attention#systems", "See them", rank=10))
    unlisted = [item for item in picture.unknown if item.system == system.pk]
    if unlisted:
        out.append(Action(CRITICAL, len(unlisted), f"{_plural(len(unlisted), 'address', 'addresses')} on the network that {'is' if len(unlisted) == 1 else 'are'} on no list",
                          "Something answers, or a switch has it in its tables, and no ATO lists it as an asset: " + ", ".join(item.label for item in unlisted[:4])
                          + ("…" if len(unlisted) > 4 else "") + ".", network + "#unknown", "Review them", rank=12))

    # ---- the checklist ---------------------------------------------------------------------------------------------------
    # (5.7) what the data answers plainly is answered already (services.sync): what is left needs a person
    data_no = sum(stats["data_no"] for stats in lists.values())
    if data_no:
        out.append(Action(CRITICAL, data_no, f"{_plural(data_no, 'checklist item')} the data says No to",
                          "What is on file contradicts a Yes: each names the machines it fails on.", checklist + "?show=data_no", "Open them", rank=15))
    differs = sum(stats["differs"] for stats in lists.values())
    if differs:
        out.append(Action(WARNING, differs, f"{_plural(differs, 'answer')} that differ{'s' if differs == 1 else ''} from what the data says",
                          "Answered one way, measured another.", checklist + "?show=differs", "Look at them", rank=22))
    todo = sum(stats["todo"] for stats in lists.values())
    if todo:
        out.append(Action(WARNING, todo, f"{_plural(todo, 'checklist item')} not answered",
                          "The data does not answer them plainly: a person completes them.", checklist + "?show=todo", "Answer them", rank=40))

    # ---- what would let the data answer more ---------------------------------------------------------------------------------
    by_name = {source.name: source for source in found_sources}
    computers = [view for view in rows if not view.stale and not view.is_network and not view.is_appliance]
    unread = [view for view in computers if view.facts is None]
    if unread:
        ready = [account for account in Account.objects.all() if account.ready and account.usable]
        why = ("A scan reads each machine's drives and their encryption, its antivirus, its agent, its clock, its hardware and its software: what a dozen checklist "
               "items are answered from.")
        listed = validation + "?show=unread#systems"
        if ready and may_validate:
            # (the names of the machines go with the request: a scan of the ones that were not read, not of the whole ATO)
            action = Action(WARNING, len(unread), "", why, listed, "Scan them",
                            post={"action": reverse("validation_scan"), "fields": {"target": "hosts", "next": reverse("home")}, "many": {"host": [view.name for view in unread[:500]]},
                                  "confirm": f"Log in to the {_plural(len(unread), 'computer')} no scan has read, with the scan credentials on file, and read how each is protected? Nothing is changed on them."})
        elif ready:
            action = Action(WARNING, len(unread), "", why, listed, "See them")
        elif has_role(user, "admin"):
            action = Action(WARNING, len(unread), "", why + " No scan credential is on file yet.", reverse("collect_account_new"), "Add a credential")
        else:
            action = Action(WARNING, len(unread), "", why + " No scan credential is on file yet: add one under Scans, Credentials.", listed, "See them")
        action.text, action.rank = f"{_plural(len(unread), 'computer')} not read by a host scan", 30
        out.append(action)
    silent = [view for view in rows if not view.stale and view.gives_output and view.asset.pk not in picture.devices]
    if silent:
        out.append(Action(WARNING, len(silent), f"{_plural(len(silent), 'network device')} without {'its' if len(silent) == 1 else 'their'} own output on file",
                          "A show tech-support or a configuration gives the device's version, its ports and their security, its neighbours: the picture of the enclave and four "
                          "checklist items are read from it.", network + "#bring", "Bring it in", rank=32))
    subnets = list(Subnet.objects.filter(system=system))
    asked = _networks(network_ for scan in picture.scans if scan["system"] == system.pk and (now - scan["when"]).days <= SCAN_DAYS for network_ in scan["networks"])
    never = [subnet for subnet in subnets if not _covered(subnet.network, asked)]
    if subnets and never:
        out.append(Action(INFO, len(never), f"{_plural(len(never), 'subnet')} not asked in {SCAN_DAYS} days",
                          "A discovery says what answers on a subnet, and what of it is on no list. No login is made.", network + "#discover", "Discover", rank=45))
    stale = [view for view in rows if view.stale]
    if stale:
        out.append(Action(WARNING, len(stale), f"{_plural(len(stale), 'asset')} not seen in {correlate.STALE_DAYS} days",
                          "No scan, agent, switch or checklist has seen them since: gone, or out of reach of every source. What is open on them still counts; "
                          "take off the inventory what is gone, scan what is there.",
                          network + "#stale", "Review them", rank=35))
    scans = by_name.get("Vulnerability scans")
    if scans is not None and scans.when is not None and scans.days(now) > SCAN_DAYS:
        out.append(Action(WARNING, None, f"The newest vulnerability scan is {scans.days(now)} days old", "Scans are monthly.",
                          reverse("imports"), "Import", rank=28))
    elif scans is not None and scans.when is None and rows:
        out.append(Action(CRITICAL, None, "No vulnerability scan is on file", "Import an ACAS / Nessus result, or connect Tenable.sc.", reverse("imports"), "Import", rank=18))
    # (what the sources say against each other, as the correlation found it: the network map is not drawn for this page)
    conflicts = correlate.conflicts_of(system)
    if conflicts:
        out.append(Action(INFO, len(conflicts), f"{_plural(len(conflicts), 'thing')} written of the network that the network says otherwise",
                          "The record and the network differ: put the record right, or the network.", network + "#conflicts", "See them", rank=48))
    stopped = Account.objects.exclude(stopped="").count()
    if stopped and has_role(user, "admin"):
        out.append(Action(WARNING, stopped, f"{_plural(stopped, 'scan credential')} stopped after refused logins", "It is used nowhere until its password is entered again.",
                          reverse("collect_accounts"), "Credentials", rank=26))
    return sorted(out, key=lambda action: (action.rank, -(action.count or 0), action.text))


def build(request, system) -> dict:
    from validation import correlate

    now = timezone.now()
    rows = hosts.views(system)
    summary = hosts.summary(rows)
    picture = correlate.for_system(system)
    lists = {}
    section_rows = []
    services.sync(system, request)
    for kind, label in services.CHECKLISTS:
        found = services.rows(system, kind)
        if not found or all(row.item.hidden for row in found):
            continue
        stats = services.stats(found)
        lists[kind] = {**stats, "label": label, "kind": kind}
        for section in services.sections(found):
            members = section["rows"]
            section_rows.append({"kind": kind, "list": mapping.LIST_SHORT.get(kind, label), "title": section["title"], "total": section["total"], "answered": section["answered"],
                                 "percent": round(100 * section["answered"] / section["total"]) if section["total"] else 0,
                                 "data_no": sum(1 for row in members if row.result is not None and row.result.state == evaluators.NO),
                                 "from_data": sum(1 for row in members if row.answered and row.response.from_data),
                                 "auto": sum(1 for row in members if row.map.mode != mapping.MANUAL)})
    found_sources = sources(system, rows, picture, now)
    todo = actions(request, system, rows=rows, summary=summary, lists=lists, picture=picture, found_sources=found_sources, now=now)
    total = sum(stats["total"] for stats in lists.values())
    answered = sum(stats["answered"] for stats in lists.values())
    return {
        "system": system, "summary": summary, "lists": list(lists.values()), "sections": section_rows, "sources": [{"source": source, "days": source.days(now)} for source in found_sources],
        "actions": todo, "pressing": sum(1 for action in todo if action.tone == CRITICAL),
        "checklist": {"total": total, "answered": answered, "percent": round(100 * answered / total) if total else 0,
                      "data_no": sum(stats["data_no"] for stats in lists.values()), "from_data": sum(stats["from_data"] for stats in lists.values()),
                      "auto": sum(stats["auto"] for stats in lists.values()), "assisted": sum(stats["assisted"] for stats in lists.values()),
                      "manual": sum(stats["manual"] for stats in lists.values())},
        "unlisted": sum(1 for item in picture.unknown if item.system == system.pk), "stale_days": correlate.STALE_DAYS,
        "days_to_assessment": system.days_to_assessment, "days_to_atd": system.days_to_atd,
    }
