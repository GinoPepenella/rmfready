"""The remediation checklist: the STIG rules an ATO has put aside to fix.

Open rules are put on an ATO's checklist (from the dashboard, the CAT I list, the Remediate page or a
rule's own page), noted, and exported as the work order for the people who fix them. That is all the
checklist is: a to-do list. It changes no finding, no count and no score.

A finding is closed by the evidence: a newer checklist that reports the rule fixed. Until 5.6 a rule
on this list could also be recorded as remediated on an ISSO's word, which closed its open findings
(`Finding.remediated`) and could complete a POA&M item (`PoamItem.closed_by`) until newer evidence
said otherwise. That is gone: a program must not be able to change its own numbers. The records of it
(`RemediationItem` rows in the state "validated") stay in the database and are read by nothing, and
`reapply` takes off whatever marks they left, so an installation that used the feature reads as its
checklists and its POA&M do from the first start after the update (core/derived.py).

Scan findings were never part of this: a vulnerability is closed by the scan that no longer reports it.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from django.db import transaction
from django.db.models import Count
from django.utils import timezone

from poam.models import PoamItem
from stigs.models import Checklist, Finding, Rule

from .models import RemediationItem

TODO = RemediationItem.State.TODO
CAT_NAME = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
_PREFIX = {Finding.Status.OPEN: "o", Finding.Status.NOT_REVIEWED: "nr", Finding.Status.NOT_A_FINDING: "nf", Finding.Status.NOT_APPLICABLE: "na"}


# --------------------------------------------------------------------------- #
# The derived marks
# --------------------------------------------------------------------------- #
def recount(checklist_ids) -> int:
    """Make the per-category totals of these checklists match their findings (the totals are what the scores sum)."""
    ids = sorted({int(pk) for pk in checklist_ids})
    if not ids:
        return 0
    counts: dict[int, Counter] = defaultdict(Counter)
    for start in range(0, len(ids), 500):
        for checklist_id, status, severity, n in (Finding.objects.filter(checklist_id__in=ids[start:start + 500])
                                                  .values_list("checklist_id", "status", "severity").annotate(n=Count("id")).order_by()):
            counts[checklist_id][f"{_PREFIX.get(status, 'nr')}{severity if severity in (1, 2, 3) else 2}"] += n
    changed = []
    for start in range(0, len(ids), 500):
        for checklist in Checklist.objects.filter(pk__in=ids[start:start + 500]):
            found = counts.get(checklist.pk, Counter())
            if any(getattr(checklist, name) != found.get(name, 0) for name in Checklist.COUNT_FIELDS):
                for name in Checklist.COUNT_FIELDS:
                    setattr(checklist, name, found.get(name, 0))
                changed.append(checklist)
    if changed:
        Checklist.objects.bulk_update(changed, list(Checklist.COUNT_FIELDS), batch_size=200)
    return len(changed)


@transaction.atomic
def reapply(system) -> dict:
    """Take off the marks an earlier version put on the findings and the POA&M of one ATO.

    Before 5.6 a rule could be recorded as remediated on an ISSO's word: its open findings then read Not a
    finding (`Finding.remediated`) and a POA&M item whose checks were all closed that way read Completed
    (`PoamItem.closed_by`). Nothing sets those marks any more. This puts back what the evidence says: a marked
    finding is Open again, as its checklist reported it, the checklist totals are recounted, and a POA&M item
    completed that way is Ongoing again, as eMASS lists it. No record is read as a validation.

    It runs wherever the derived marks are rebuilt (an import, an undo that brought older rows back, the first
    start after an update), and costs two lookups when there is nothing to take off. Returns how many findings
    and POA&M items were put back.
    """
    out = {"findings": 0, "rules": 0, "poam_items": 0}
    marked = Finding.objects.filter(system=system, remediated__isnull=False)
    touched = set(marked.values_list("checklist_id", flat=True))
    if touched:
        out["rules"] = marked.values("rule").distinct().count()
        out["findings"] = marked.update(status=Finding.Status.OPEN, remediated=None)
        recount(touched)
    out["poam_items"] = PoamItem.objects.filter(system=system, closed_by__isnull=False).update(
        status=PoamItem.Status.ONGOING, closed_by=None)
    return out


# --------------------------------------------------------------------------- #
# Reading the checklist
# --------------------------------------------------------------------------- #
def _control_order(control_id: str) -> tuple:
    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", control_id)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0)) if m else (control_id, 0, 0)


def _controls_of(system, rule_ids) -> dict[int, list[str]]:
    from controls import engine as control_engine

    by_cci = control_engine.catalog(system.revision)["cci_controls"]
    found: dict[int, set[str]] = defaultdict(set)
    for rule_id, cci_id in Rule.cci_refs.through.objects.filter(rule_id__in=list(rule_ids)).values_list("rule_id", "cci_id"):
        found[rule_id].update(by_cci.get(cci_id, ()))
    return {rule_id: sorted(ids, key=_control_order) for rule_id, ids in found.items()}


def on_list(system) -> dict[int, int]:
    """The rules that are on the list to fix: {rule id: item id}."""
    return dict(RemediationItem.objects.filter(system=system, state=TODO).values_list("rule_id", "pk"))


def rows(system) -> dict:
    """The checklist of one ATO: the rules to fix, worst first."""
    from .insights import poam_links

    items = list(RemediationItem.objects.filter(system=system, state=TODO).select_related("rule", "rule__benchmark"))
    if not items:
        return {"todo": []}
    rule_ids = sorted({item.rule_id for item in items})
    controls = _controls_of(system, rule_ids)
    links = poam_links(system)["vuln"]
    by_rule: dict[int, list] = defaultdict(list)
    for f in (Finding.objects.filter(system=system, rule_id__in=rule_ids).select_related("asset")
              .only("rule_id", "asset_id", "status", "severity", "accepted", "first_seen", "finding_details", "asset__hostname")):
        by_rule[f.rule_id].append(f)

    todo = []
    for item in items:
        rule = item.rule
        found = by_rule.get(item.rule_id, [])
        open_now = [f for f in found if f.status == Finding.Status.OPEN]
        since = min((f.first_seen for f in open_now if f.first_seen), default=None)
        todo.append({
            "item": item, "rule": rule, "benchmark": rule.benchmark, "controls": controls.get(item.rule_id, []),
            "cat": min([f.severity for f in open_now if f.severity in (1, 2, 3)] + [rule.severity]) if open_now else rule.severity,
            "poam": links.get(rule.vuln_num),
            "open": len(open_now), "nr": sum(1 for f in found if f.status == Finding.Status.NOT_REVIEWED),
            "hosts": sorted({f.asset.hostname for f in open_now}), "since": since,
            "details": next((f.finding_details for f in open_now if f.finding_details), ""),
            "accepted": sum(1 for f in open_now if f.accepted),
        })
    todo.sort(key=lambda r: (r["cat"], -len(r["hosts"]), r["benchmark"].short_title.lower(), r["rule"].ref))
    return {"todo": todo}


def summary(system) -> dict:
    """The one number other pages show about the checklist: how many rules are on it."""
    return {"todo": RemediationItem.objects.filter(system=system, state=TODO).count()}


# --------------------------------------------------------------------------- #
# Changing the checklist
# --------------------------------------------------------------------------- #
def add(system, rule_ids, username: str = "") -> tuple[int, list[int]]:
    """Put STIG rules on the list to fix (those already on it are left alone).

    Returns how many were added, and the item ids of every rule asked for that is on the list afterwards.
    """
    wanted = {int(pk) for pk in rule_ids if str(pk).isdigit()}
    if not wanted:
        return 0, []
    # only rules this ATO has a result for can be worked
    known = set(Finding.objects.filter(system=system, rule_id__in=wanted).values_list("rule_id", flat=True).distinct())
    have = on_list(system)
    now = timezone.now()
    new = [RemediationItem(system=system, rule_id=pk, state=TODO, added_by=username[:150], added_at=now) for pk in sorted(known - set(have))]
    RemediationItem.objects.bulk_create(new)
    after = on_list(system)
    return len(new), [after[pk] for pk in sorted(known) if pk in after]


def save_notes(system, notes: dict[int, str], remove) -> tuple[int, int]:
    """Save the notes written beside the rules to fix, and take the selected ones off the list. Returns (notes changed, taken off)."""
    remove = {int(pk) for pk in remove}
    changed = 0
    for item in RemediationItem.objects.filter(system=system, state=TODO, pk__in=list(notes)):
        text = (notes.get(item.pk) or "").strip()[:4000]
        if item.pk not in remove and text != item.note:
            item.note = text
            item.save(update_fields=["note"])
            changed += 1
    removed, _ = RemediationItem.objects.filter(system=system, state=TODO, pk__in=remove).delete()
    return changed, removed


# --------------------------------------------------------------------------- #
# Export: the work order
# --------------------------------------------------------------------------- #
RULE_COLUMNS = ["System", "eMASS ID", "CAT", "STIG", "Release", "Vuln ID", "Rule ID (SV)", "STIG ID", "Requirement", "Hosts to fix",
                "Host names", "Open findings", "Open since", "Controls", "On POA&M", "Note for whoever fixes it",
                "Finding details (from the checklist)", "Fix the STIG asks for", "How it is checked", "Put on the list by", "On",
                "Fixed by", "Fixed on"]
HOST_COLUMNS = ["System", "Host", "IP address", "Operating system", "CAT", "STIG", "Vuln ID", "Rule ID (SV)", "STIG ID", "Requirement",
                "Open since", "Finding details (from the checklist)", "Note for whoever fixes it", "Fixed (date, initials)"]


def _flat(text: str, limit: int = 1500) -> str:
    return " ".join((text or "").split())[:limit]


def export_rules(system, todo: list[dict]) -> list[list]:
    """The rules to fix as a work order: one line per rule, worst first, with the columns whoever fixes it fills in."""
    out = []
    for r in todo:
        rule, bench, item = r["rule"], r["benchmark"], r["item"]
        out.append([
            system.acronym, system.package_id, CAT_NAME.get(r["cat"], ""), bench.short_title, bench.latest_label, rule.vuln_num, rule.sv_id,
            rule.rule_ver, _flat(rule.title), len(r["hosts"]), ", ".join(r["hosts"]), r["open"], r["since"].date() if r["since"] else "",
            ", ".join(r["controls"]), "yes" if r["poam"] else "", _flat(item.note), _flat(r["details"]), _flat(rule.fix_text),
            _flat(rule.check_text), item.added_by, item.added_at.date(), "", "",
        ])
    return out


def export_hosts(system, todo: list[dict]) -> list[list]:
    """The same work seen from the machines: one line per host and rule, host by host, worst first."""
    from core.oslabel import display

    by_rule = {r["rule"].pk: r for r in todo}
    if not by_rule:
        return []
    findings = (Finding.objects.filter(system=system, rule_id__in=list(by_rule), status=Finding.Status.OPEN)
                .select_related("asset").order_by("asset__hostname", "severity", "rule__vuln_num", "pk"))
    out = []
    for f in findings.iterator(chunk_size=2000):
        r = by_rule[f.rule_id]
        rule = r["rule"]
        out.append([
            system.acronym, f.asset.hostname, f.asset.ip_address, display(f.asset.os_label), CAT_NAME.get(f.severity, ""),
            r["benchmark"].short_title, rule.vuln_num, rule.sv_id, rule.rule_ver, _flat(rule.title),
            f.first_seen.date() if f.first_seen else "", _flat(f.finding_details), _flat(r["item"].note), "",
        ])
    return out
