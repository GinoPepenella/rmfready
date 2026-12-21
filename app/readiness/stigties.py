"""The STIG results on file that speak to a checklist item, found through the mapping every STIG carries.

A checklist item cites the controls it is asked under ("AU-9", "AC-2 (3)"). A STIG rule cites the CCIs it implements,
and DISA's CCI list places each CCI under a control. So a STIG result on file is tied to a checklist item whenever the
rule's CCIs sit under a control the item cites:

    item  ->  the controls it cites  ->  their CCIs  ->  the rules that cite them  ->  their results, host by host

Two things are told apart here, because a tie alone does not make a result an answer:

    tied         every control an item cites, with what the STIGs on file say of it. Shown beside the item, under the
                 control's own name, for whoever answers it (`for_item`). Nothing is claimed of the item.
    applicable   the items whose question the tied rules do answer: `mapping.py` names the controls for each
                 (`stig=`). Their results are part of what the data says of the item (`evaluators.stig_controls`),
                 and so of its percentage and of the answer that is offered.

What counts, in both:

    a control an item cites stands for its enhancements too (AU-4 for AU-4 (1)), as everywhere in this program; an
        enhancement that is cited stands for itself
    a control NIST withdrew is followed to where it went (AU-8 (1) of Revision 4 is SC-45 (1) of Revision 5)
    a result that says Not Applicable is left out: the rule does not apply to that machine
    a checklist the ATO has taken out of its metrics is left out, like everywhere else
    CM-6 is never followed: it is the control a rule cites when no other fits, so every STIG is "tied" to it
    an open result under a risk acceptance or on the POA&M is set aside: it counts neither for nor against, and is
        shown. A host all of whose tied results are set aside is left out of the hosts counted

A host holds when none of its tied results is open or unreviewed; the share of hosts that hold is the item's figure.
"""
from __future__ import annotations

from django.core.cache import cache

from core.models import Asset, DataVersion
from core.util import CACHE_SECONDS

# Cited by every rule that has no control of its own ("configuration settings"): a tie through it says nothing.
CATCH_ALL = frozenset({"CM-6"})
NETWORK, HOSTS = "network", "hosts"
SCOPE_LABEL = {NETWORK: "network devices", HOSTS: "computers"}


def _base(control_id: str) -> str:
    return (control_id or "").split("(", 1)[0].strip().upper()


def expand(revision: str, control_id: str, controls: dict | None = None) -> list[str]:
    """The control ids a cited control stands for in one revision of the catalog: itself, its enhancements where the
    control itself is cited, and where NIST withdrew one of them, the control it went to. (`controls`: the catalog's,
    where the caller has it already and asks for many.)"""
    if controls is None:
        from controls import engine

        controls = engine.catalog(revision)["controls"]
    wanted = (control_id or "").strip().upper()
    if _base(wanted) in CATCH_ALL:
        return []
    found = [cid for cid, row in controls.items() if cid == wanted or (wanted == _base(wanted) and row.parent == wanted)]
    out: list[str] = []
    for cid in found:
        row = controls[cid]
        targets = [cid] if not row.withdrawn else [str(s).strip().upper() for s in (row.successors or [])]
        for target in targets:
            if target in controls and _base(target) not in CATCH_ALL and target not in out:
                out.append(target)
    return out


def _cci_pks(revision: str, control_ids) -> set[int]:
    from controls import engine

    catalog = engine.catalog(revision)
    out: set[int] = set()
    for control_id in control_ids:
        for cid in expand(revision, control_id, catalog["controls"]):
            out.update(cci for cci, _item, _native in catalog["refs"].get(catalog["controls"][cid].pk, ()))
    return out


def rules_by_control(system, control_ids) -> dict[str, set[int]]:
    """{cited control: the rules of the ATO's checklists tied to it}. One reading for all of them."""
    from controls import engine
    from stigs.models import Checklist, Rule

    catalog = engine.catalog(system.revision)
    ccis: dict[int, set[str]] = {}
    for control_id in control_ids:
        for cid in expand(system.revision, control_id, catalog["controls"]):
            for cci, _item, _native in catalog["refs"].get(catalog["controls"][cid].pk, ()):
                ccis.setdefault(cci, set()).add(control_id)
    out: dict[str, set[int]] = {control_id: set() for control_id in control_ids}
    if not ccis:
        return out
    # (the STIGs the ATO has checklists of, asked first: joining every rule to every checklist of its STIG is slow)
    benchmarks = set(Checklist.objects.filter(system=system).order_by().values_list("benchmark_id", flat=True).distinct())
    pairs = Rule.cci_refs.through.objects.filter(cci_id__in=list(ccis), rule__benchmark_id__in=benchmarks).values_list("rule_id", "cci_id")
    for rule_id, cci_id in pairs:
        for control_id in ccis[cci_id]:
            out[control_id].add(rule_id)
    return out


def _share(met: int, of: int) -> int:
    return 100 if met >= of else max(1, min(99, round(100 * met / of))) if met > 0 else 0


def _tally() -> dict:
    return {"rules": set(), "results": 0, "passed": 0, "open": 0, "accepted": 0, "unreviewed": 0, "per_host": {}, "checklists": set()}


def _count(tally: dict, asset_id: int, rule_id: int, status: str, accepted: bool, checklist_id: int | None = None) -> None:
    host = tally["per_host"].setdefault(asset_id, [0, 0, 0])          # open, unreviewed, results that count
    tally["rules"].add(rule_id)
    tally["results"] += 1
    if checklist_id is not None:
        tally["checklists"].add(checklist_id)
    if status == "O" and accepted:
        tally["accepted"] += 1          # set aside (risk accepted, or on the POA&M): neither for nor against
        return
    host[2] += 1
    if status == "O":
        tally["open"] += 1
        host[0] += 1
    elif status == "NR":
        tally["unreviewed"] += 1
        host[1] += 1
    else:
        tally["passed"] += 1


def _figures(tally: dict) -> dict:
    per_host = {asset: counts for asset, counts in tally["per_host"].items() if counts[2]}      # with a result that counts
    met = sum(1 for open_, unreviewed, _counted in per_host.values() if not open_ and not unreviewed)
    return {"rules": len(tally["rules"]), "results": tally["results"], "passed": tally["passed"], "open": tally["open"], "accepted": tally["accepted"],
            "unreviewed": tally["unreviewed"], "hosts": len(per_host), "met": met, "percent": _share(met, len(per_host)) if per_host else 0}


def reading(system, rule_ids, scope: str = "") -> dict:
    """How the hosts stand on a set of rules: every figure the pages quote of them.

    {rules, results, passed, open, accepted, unreviewed, hosts, met, percent, failing: [(asset id, name, open,
    unreviewed)], newest}. Results that say Not Applicable are not among them."""
    from django.db.models import Max

    from stigs.models import Checklist, Finding

    ids = list(rule_ids)
    tally = _tally()
    if ids:
        only = None
        if scope:
            network = set(Asset.objects.filter(system=system, kind=Asset.Kind.NETWORK).values_list("pk", flat=True))
            only = (lambda asset_id: asset_id in network) if scope == NETWORK else (lambda asset_id: asset_id not in network)
        for start in range(0, len(ids), 5000):
            rows = (Finding.objects.filter(system=system, counted=True, rule_id__in=ids[start:start + 5000]).exclude(status=Finding.Status.NOT_APPLICABLE)
                    .values_list("asset_id", "rule_id", "status", "accepted", "checklist_id"))
            for asset_id, rule_id, status, accepted, checklist_id in rows.iterator():
                if only is None or only(asset_id):
                    _count(tally, asset_id, rule_id, status, accepted, checklist_id)
    out = _figures(tally)
    behind = sorted(((asset_id, open_, unreviewed) for asset_id, (open_, unreviewed, _counted) in tally["per_host"].items() if open_ or unreviewed), key=lambda row: (-row[1], -row[2], row[0]))
    names = dict(Asset.objects.filter(pk__in=[asset_id for asset_id, _o, _u in behind[:40]]).values_list("pk", "hostname"))
    out["failing"] = [(asset_id, names.get(asset_id, ""), open_, unreviewed) for asset_id, open_, unreviewed in behind]
    out["newest"] = Checklist.objects.filter(pk__in=list(tally["checklists"])[:5000]).aggregate(last=Max("imported_at"))["last"] if tally["checklists"] else None
    return out


def cited(system) -> dict[str, dict]:
    """What the STIGs on file say of every control any checklist item cites: {control id: figures + title}. Kept until
    the data changes; a control no result on file is tied to is not in it. One reading of the findings for all of them."""
    from controls import engine
    from stigs.models import Finding

    from .models import Item

    key = f"readiness:stigties:{system.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is not None:
        return found
    wanted = sorted({control for controls in Item.objects.filter(retired=False).values_list("controls", flat=True) for control in controls or []})
    controls = engine.catalog(system.revision)["controls"]
    of_rule: dict[int, set[str]] = {}
    for control_id, rule_ids in rules_by_control(system, wanted).items():
        for rule_id in rule_ids:
            of_rule.setdefault(rule_id, set()).add(control_id)
    tallies: dict[str, dict] = {}
    if of_rule:
        ids = sorted(of_rule)
        for start in range(0, len(ids), 5000):          # (in parts: a database takes only so many numbers in one question)
            rows = (Finding.objects.filter(system=system, counted=True, rule_id__in=ids[start:start + 5000]).exclude(status=Finding.Status.NOT_APPLICABLE)
                    .values_list("asset_id", "rule_id", "status", "accepted"))
            for asset_id, rule_id, status, accepted in rows.iterator():
                for control_id in of_rule[rule_id]:
                    _count(tallies.setdefault(control_id, _tally()), asset_id, rule_id, status, accepted)
    found = {}
    for control_id, tally in tallies.items():
        row = _figures(tally)
        row["id"], row["title"] = control_id, controls[control_id].title if control_id in controls else ""
        found[control_id] = row
    cache.set(key, found, CACHE_SECONDS)
    return found


def for_item(system, item, found: dict | None = None) -> list[dict]:
    """The controls an item cites that a STIG on file is tied to, each with what the results say."""
    from . import evaluators

    found = cited(system) if found is None else found
    return [dict(found[control], tone=evaluators.RATING_TONE[evaluators.rating_of(found[control]["percent"])]) for control in item.controls or [] if control in found]
