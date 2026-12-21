"""What ties a control to the inspection checklist and to what the scans read.

A control's status is worked out from the STIG checks that cite its CCIs and from the capabilities applied to the ATO
(controls/engine.py). Three more kinds of record speak to a control, and its page shows them beside that status
without changing it:

    items       the items of the inspection checklist whose reference names the control, each with the answer given
                and with what the data on file says of it (readiness/evaluators.py): host scans, vulnerability scans,
                STIG checklists, Trellix ePO, Splunk, the network's own devices
    facts       what host scans read of how each machine is protected, added up over the ATO's systems. Which control
                a fact is evidence for is collect/security.py's (`CONTROLS`): disk encryption for SC-28, the firewall
                for SC-7, the clock for AU-8...
    scans       the newest vulnerability scan, for the controls that are about scanning and flaw remediation

and the same ties are read the other way: a checklist item names its controls, and a fact on a host's page names the
control it is evidence for and the items it answers. So a reader who starts from a scan result, from a question of
the checklist or from a control reaches the other two.
"""
from __future__ import annotations

import re

from django.core.cache import cache
from django.urls import reverse

from core.models import DataVersion
from core.util import CACHE_SECONDS

_CONTROL = re.compile(r"\b([A-Z]{2})-(\d{1,2})(?:\s*\(\s*(\d{1,2})\s*\))?")
# The controls that are about scanning for vulnerabilities and remediating what is found: their page shows the scans.
SCAN_CONTROLS = ("RA-5", "SI-2")


def base(control_id: str) -> str:
    """AC-6(1) -> AC-6: an enhancement is part of its control."""
    return (control_id or "").split("(", 1)[0].strip().upper()


def control_ids(text: str) -> list[str]:
    """The control numbers a line of text names, in the order it names them ("SC-13, SC-28 (1)" -> SC-13, SC-28(1))."""
    out = []
    for family, number, enhancement in _CONTROL.findall(text or ""):
        found = f"{family}-{int(number)}" + (f"({int(enhancement)})" if enhancement else "")
        if found not in out:
            out.append(found)
    return out


def items_for(system, control_id: str, *, review: bool = False) -> list[dict]:
    """The items of the inspection checklist that cite a control: the question, the answer on file, and what the data
    says. An item that cites the control itself comes before one that cites another part of the same control."""
    from . import evaluators, mapping
    from .models import Item, Response

    wanted = base(control_id)
    cited = [item for item in Item.objects.filter(retired=False).order_by("kind", "order") if any(base(one) == wanted for one in item.controls or [])]
    if not cited:
        return []
    checks = {check for item in cited for check in mapping.of(item.kind, item.number).checks}
    results = evaluators.evaluate(system, checks) if checks else {}
    answers = {r.item_id: r for r in Response.objects.filter(system=system, item__in=cited)}
    page = "readiness"
    out = []
    for item in cited:
        found = mapping.of(item.kind, item.number)
        result = evaluators.combine([results[check] for check in found.checks if check in results])
        out.append({
            "item": item, "exact": control_id in (item.controls or []), "response": answers.get(item.pk), "result": result,
            "mode": mapping.MODE_LABEL[found.mode], "evidence": found.evidence,
            "url": f"{reverse(page)}?list={item.kind}&open={item.number}#item-{item.pk}",
        })
    out.sort(key=lambda row: (not row["exact"], row["item"].kind, row["item"].order))
    return out


def host_facts(system) -> dict[str, dict]:
    """What the host scans read of how the ATO's machines are protected, added up: {fact key: {label, controls, yes,
    no, look, unread, of, failing: [host names]}}. Kept until the data changes."""
    key = f"ties:hostfacts:{system.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is not None:
        return found
    from collect import security
    from collect.models import HostFacts
    from core.models import Asset
    from epo.firewall import Readers

    found, readers = {}, Readers()
    records = HostFacts.objects.filter(system=system).exclude(asset__lifecycle=Asset.Lifecycle.ONBOARDING).exclude(security_at__isnull=True).select_related("asset")
    for record in records:
        for answer in security.answers(record, readers):
            if answer.state == security.NA:
                continue
            row = found.setdefault(answer.key, {"key": answer.key, "label": answer.label, "controls": control_ids(security.CONTROLS.get(answer.key, "")),
                                                "yes": 0, "no": 0, "look": 0, "unread": 0, "of": 0, "failing": []})
            row["of"] += 1
            name = {security.GOOD: "yes", security.BAD: "no", security.WARN: "look"}.get(answer.state, "unread")
            row[name] += 1
            if answer.state == security.BAD and len(row["failing"]) < 8:
                row["failing"].append({"name": record.asset.hostname if record.asset_id else (record.name or record.key), "asset": record.asset_id, "why": answer.brief})
    cache.set(key, found, CACHE_SECONDS)
    return found


def facts_for(system, control_id: str) -> list[dict]:
    """The host-scan facts that are evidence for a control (or for the control an enhancement is part of)."""
    wanted = base(control_id)
    rows = [row for row in host_facts(system).values() if any(base(one) == wanted for one in row["controls"])]
    for row in rows:
        row["tone"] = "critical" if row["no"] else "warning" if row["look"] or row["unread"] else "good"
    return sorted(rows, key=lambda row: row["label"])


def scans_for(system, control_id: str) -> dict | None:
    """The vulnerability scans, for a control that is about them: how fresh, how much of the ATO, what is open."""
    if base(control_id) not in SCAN_CONTROLS:
        return None
    from posture.config import get_config
    from posture.services import scorecard_for

    card = scorecard_for(system, get_config())
    if card.score is None:
        return {"on_file": False}
    vuln, assets = card.facts["vuln"], card.facts["assets"]
    # (the posture score's own count: critical and high findings open longer than the days the tailoring allows them.
    # The inspection checklist asks by its own deadlines, 7 and 21 days, and says so beside its item.)
    return {"on_file": bool(assets.get("scan_base", assets.get("total"))), "critical": vuln["critical"], "high": vuln["high"], "overdue": vuln["cat1"]["overdue"],
            "allowed": get_config()["vuln"]["sla_days"]["cat1"],
            "kev": vuln["kev"], "scanned": assets["scan_current"], "of": assets.get("scan_base", assets["total"])}


def for_control(system, control_id: str, *, review: bool = False) -> dict:
    """Everything on file besides the STIG checks and the capabilities that speaks to a control, for its page."""
    items = items_for(system, control_id, review=review)
    facts = facts_for(system, control_id)
    scans = scans_for(system, control_id)
    return {"items": items, "facts": facts, "scans": scans, "any": bool(items or facts or scans),
            "answered": sum(1 for row in items if row["response"] is not None and row["response"].answer),
            "says_no": sum(1 for row in items if row["result"] is not None and row["result"].state == "no")}
