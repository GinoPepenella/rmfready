"""Loading the bundled reference data: the control catalogs, the CCI list and the capability catalog.

Everything here is idempotent and cheap when nothing changed: each file is identified by its
SHA-256, and a table is rebuilt only when its file is not the one already loaded.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

from django.conf import settings
from django.db import transaction

from core.models import DataVersion, Setting

from .models import Capability, CapabilityComponent, CapabilityMapping, Cci, CciRef, Control

REFDATA_DIR = Path(settings.BASE_DIR) / "refdata"
STATE_KEY = "refdata"
REVISIONS = ("4", "5")
_ITEM = re.compile(r"^\s*([A-Za-z]{2})\s*-\s*0*(\d+)\s*(?:\(\s*0*(\d+)\s*\))?\s*(.*)$")


# --------------------------------------------------------------------------- #
# Control items ("SC-7 (5)", "CM-7 b") and the patterns that select them
# --------------------------------------------------------------------------- #
def parse_item(text) -> tuple[str, list[str]] | None:
    """'IA-5 (1) (h)' -> ('IA-5(1)', ['h']);  'AC-8 c 2' -> ('AC-8', ['c', '2']);  'ac-02(01)' -> ('AC-2(1)', [])."""
    m = _ITEM.match(str(text or ""))
    if not m:
        return None
    fam, num, enh, rest = m.group(1).upper(), int(m.group(2)), m.group(3), m.group(4)
    control = f"{fam}-{num}" + (f"({int(enh)})" if enh else "")
    return control, [t.strip("()").lower() for t in rest.replace(",", " ").split() if t.strip("()")]


def normalize_control_id(text) -> str | None:
    """Any way people write a control ('ac-02(01)', 'AC-2 (1)', 'AC-2(1)(a)') -> 'AC-2(1)'.

    eMASS writes assessment procedures as 'AC-2.1': there the '.1' is a procedure number, so the
    control is AC-2, and 'AC-2(1).3' is AC-2(1).
    """
    parsed = parse_item(text)
    return parsed[0] if parsed else None


def control_ids_in(text) -> list[str]:
    """Every control id named in free text such as an eMASS 'Controls / APs' cell, in order, once each."""
    out: list[str] = []
    for fam, num, enh in re.findall(r"\b([A-Za-z]{2})\s*-\s*0*(\d{1,3})(?:\s*\(\s*0*(\d{1,3})\s*\))?", str(text or "")):
        cid = f"{fam.upper()}-{int(num)}" + (f"({int(enh)})" if enh else "")
        if cid not in out:
            out.append(cid)
    return out


def parse_spec(spec: str) -> tuple[str, list[str], bool] | None:
    """A pattern as (control id, lettered-item tokens, whether enhancements are included)."""
    text = (spec or "").strip()
    star = text.endswith("*")
    parsed = parse_item(text.rstrip("*"))
    return (parsed[0], parsed[1], star) if parsed else None


def _matches(want: tuple[str, list[str], bool], have: tuple[str, list[str]]) -> bool:
    control, tokens, star = want
    if star:
        return have[0] == control or have[0].startswith(control + "(")
    return have[0] == control and have[1][: len(tokens)] == tokens


def spec_matches(spec: str, item: str) -> bool:
    """Does the control item `item` fall under the pattern `spec`?

    'SC-7*'   the control and every enhancement of it
    'SC-7'    the base control only (all of its lettered items)
    'SC-7(5)' one enhancement
    'CM-7 b'  one lettered item of a control
    """
    want = parse_spec(spec)
    have = parse_item(item)
    return bool(want and have) and _matches(want, have)


def sort_key(control_id: str) -> str:
    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", control_id)
    if not m:
        return control_id
    return f"{m.group(1)}-{int(m.group(2)):03d}.{int(m.group(3) or 0):03d}"


# --------------------------------------------------------------------------- #
# Files
# --------------------------------------------------------------------------- #
def _digest(name: str) -> str:
    return hashlib.sha256((REFDATA_DIR / name).read_bytes()).hexdigest()


def _read_gz(name: str) -> dict:
    with gzip.open(REFDATA_DIR / name, "rt", encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def dcsa_overlay() -> dict:
    """The DAAPM's M-L-L control table with its SUSA / MUSA / ISOL columns (Revision 4 control numbers)."""
    return json.loads((REFDATA_DIR / "dcsa_overlay.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def cnssi_1253() -> dict:
    """CNSSI No. 1253 (2022), Appendix D: for each Revision 5 control, the levels of confidentiality, integrity and
    availability at which it is in the baseline (tools/build_cnssi1253.py)."""
    return json.loads((REFDATA_DIR / "cnssi1253.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def baseline_sets() -> dict:
    """The baselines other bodies publish (FedRAMP, CMS, NIST's privacy baseline): tools/build_baselines.py wrote them
    from the publishers' OSCAL profiles. Keyed by (key, revision)."""
    data = json.loads((REFDATA_DIR / "baselines.json").read_text(encoding="utf-8"))
    return {"issuers": data["issuers"], "built": data["built"], "sets": {(row["key"], row["revision"]): row for row in data["sets"]}}


def baseline_set(key: str, revision: str) -> dict | None:
    """A published baseline under one revision of the catalog, or None when it was not published for that revision."""
    return baseline_sets()["sets"].get((key, str(revision)))


def published_keys() -> set[str]:
    return {key for key, _revision in baseline_sets()["sets"]}


def cnssi_baseline(confidentiality: str, integrity: str, availability: str) -> set[str]:
    """The Revision 5 controls of a categorisation: cnssi_baseline('m', 'l', 'l') is Moderate-Low-Low."""
    data = cnssi_1253()
    columns = data["columns"]
    wanted = [columns.index(f"c_{confidentiality}"), columns.index(f"i_{integrity}"), columns.index(f"a_{availability}")]
    return {cid for cid, marks in data["controls"].items() if any(marks[i] != "." for i in wanted)}


@lru_cache(maxsize=1)
def catalog_functions() -> dict:
    """Technology notes from the capability catalog: label, statement and system-scope patterns per function."""
    payload = _read_gz("capabilities.json.gz")
    return {"functions": payload["functions"], "catch_all": payload.get("catch_all", []), "built": payload.get("built", ""),
            "archives": payload.get("archives", []), "categories": payload.get("categories", [])}


# --------------------------------------------------------------------------- #
# Controls and CCIs
# --------------------------------------------------------------------------- #
def _store_controls(payload: dict) -> int:
    existing = {(c.revision, c.control_id): c for c in Control.objects.all()}
    fields = ["family", "family_name", "title", "text", "parent", "withdrawn", "successors", "sort_key",
              "baseline_low", "baseline_moderate", "baseline_high"]
    create, update, seen = [], [], set()
    for revision, catalog in payload["revisions"].items():
        families = {f["id"]: f["title"] for f in catalog["families"]}
        for item in catalog["controls"]:
            values = {
                "family": item["family"],
                "family_name": families.get(item["family"], item["family"])[:120],
                "title": item["title"][:300],
                "text": item.get("text", ""),
                "parent": item.get("parent") or "",
                "withdrawn": bool(item.get("withdrawn")),
                "successors": item.get("successors", []),
                "sort_key": item["sort"],
                "baseline_low": bool(item.get("low")),
                "baseline_moderate": bool(item.get("moderate")),
                "baseline_high": bool(item.get("high")),
            }
            key = (revision, item["id"])
            seen.add(key)
            row = existing.get(key)
            if row is None:
                create.append(Control(revision=revision, control_id=item["id"], **values))
            elif any(getattr(row, f) != values[f] for f in fields):
                for name, value in values.items():
                    setattr(row, name, value)
                update.append(row)
    Control.objects.bulk_create(create, batch_size=500)
    if update:
        Control.objects.bulk_update(update, fields, batch_size=200)
    stale = [row.pk for key, row in existing.items() if key not in seen]
    if stale:
        Control.objects.filter(pk__in=stale).delete()
    return len(create) + len(update)


def _successors(catalog: dict[str, Control], control_id: str, depth: int = 0) -> list[Control]:
    """The active controls a (possibly withdrawn) control number stands for in a catalog."""
    row = catalog.get(control_id)
    if row is None:
        return []
    if not row.withdrawn:
        return [row]
    if depth >= 3:
        return []
    out: list[Control] = []
    for successor in row.successors or []:
        for found in _successors(catalog, successor, depth + 1):
            if found not in out:
                out.append(found)
    return out


def _store_ccis(items: list[dict]) -> int:
    existing = {c.cci_id: c for c in Cci.objects.all()}
    create, update = [], []
    for item in items:
        values = {"definition": item.get("definition", ""), "cci_type": item.get("type", "")[:20],
                  "deprecated": item.get("status", "") == "deprecated"}
        row = existing.get(item["id"])
        if row is None:
            create.append(Cci(cci_id=item["id"], **values))
        elif any(getattr(row, name) != value for name, value in values.items()):
            for name, value in values.items():
                setattr(row, name, value)
            update.append(row)
    Cci.objects.bulk_create(create, batch_size=1000)
    if update:
        Cci.objects.bulk_update(update, ["definition", "cci_type", "deprecated"], batch_size=500)

    cci_pk = dict(Cci.objects.values_list("cci_id", "pk"))
    catalogs = {rev: {c.control_id: c for c in Control.objects.filter(revision=rev)} for rev in REVISIONS}
    refs: dict[tuple[int, int], CciRef] = {}
    # Revision 5 renumbered some controls ("CM-5 (3): moved to CM-14", "AU-8 (1): moved to SC-45 (1)"). Read backwards,
    # NIST's own statement says where a requirement that DISA places only at the new number sits in Revision 4.
    moved_from: dict[str, list[Control]] = {}
    for control_id, row in catalogs["5"].items():
        old = catalogs["4"].get(control_id)
        if row.withdrawn and old is not None and not old.withdrawn:
            for successor in row.successors or []:
                moved_from.setdefault(successor, []).append(old)

    def add(cci_id: str, control: Control, index: str, native: bool) -> None:
        key = (cci_pk[cci_id], control.pk)
        row = refs.get(key)
        if row is None:
            refs[key] = CciRef(cci_id=key[0], control_id=key[1], item=index[:40], native=native)
        elif index not in row.item.split("; ") and len(row.item) + len(index) < 38:
            row.item = f"{row.item}; {index}"

    for item in items:
        if item["id"] not in cci_pk:
            continue
        native = {rev: item.get(f"r{rev}", []) for rev in REVISIONS}
        for rev in REVISIONS:
            other = "5" if rev == "4" else "4"
            landed = False
            for index in native[rev]:
                parsed = parse_item(index)
                row = catalogs[rev].get(parsed[0]) if parsed else None
                if row is None:
                    continue
                add(item["id"], row, index, True)
                landed = True
                if row.withdrawn:  # the list still cites a number NIST has since folded into another control
                    for successor in _successors(catalogs[rev], row.control_id):
                        add(item["id"], successor, index, False)
            if landed:
                continue
            # Not placed in this revision by the CCI list: carry the other revision's reference over by control number.
            for index in native[other]:
                parsed = parse_item(index)
                if not parsed:
                    continue
                rows = _successors(catalogs[rev], parsed[0])
                if not rows and rev == "4":
                    rows = moved_from.get(parsed[0], [])  # the number is new in Revision 5: where NIST moved it from
                for row in rows:
                    add(item["id"], row, index, False)
        if not native["4"] and not native["5"]:
            # The list places this CCI in neither revision: it still names Revision 3 only. STIG rules cite a few of
            # these, so the reference is carried to both catalogs by control number rather than leaving the rule unmapped.
            for index in item.get("r3", []):
                parsed = parse_item(index)
                if not parsed:
                    continue
                for rev in REVISIONS:
                    for row in _successors(catalogs[rev], parsed[0]):
                        add(item["id"], row, index, False)

    CciRef.objects.all().delete()
    CciRef.objects.bulk_create(list(refs.values()), batch_size=2000)
    return len(items)


# --------------------------------------------------------------------------- #
# Capability catalog
# --------------------------------------------------------------------------- #
# A CCI that only sets a parameter of its control ("Defines the frequency ...", "The organization defines ..."): it is
# answered in the security plan, never by a mechanism.
_PARAMETER = re.compile(r"^\s*(?:the (?:organization|information system) )?defines?\b", re.I)
_REVISION_PREFIX = re.compile(r"^\s*r([45])\s*:\s*", re.I)


def is_parameter(definition: str) -> bool:
    """Does this CCI only define an organization-defined parameter of its control?"""
    return bool(_PARAMETER.match(definition or ""))


class ItemIndex:
    """Every CCI with the control items DISA derives it from, for resolving patterns to CCIs."""

    def __init__(self):
        self.pk = dict(Cci.objects.values_list("cci_id", "pk"))
        self.parameters = {pk for pk, definition in Cci.objects.values_list("pk", "definition") if is_parameter(definition)}
        by_rev: dict[int, dict[str, list[str]]] = {}
        for cci_id, revision, item in CciRef.objects.filter(native=True).values_list("cci_id", "control__revision", "item"):
            by_rev.setdefault(cci_id, {}).setdefault(revision, []).extend(item.split("; "))
        # Parsed once. Revision 5 wording first: the catalog's patterns are written against it.
        self.items: dict[int, list[tuple[str, list[str]]]] = {}
        # ... and per revision, for a pattern that names one ("r5:AC-2(3) d"): the lettered parts of a control are not the
        # same parts in both revisions.
        self.items_in: dict[str, dict[int, list[tuple[str, list[str]]]]] = {rev: {} for rev in REVISIONS}
        for cci_id, revs in by_rev.items():
            texts = revs.get("5", []) + [i for i in revs.get("4", []) if i not in revs.get("5", [])]
            self.items[cci_id] = [parsed for parsed in map(parse_item, texts) if parsed]
            for rev in REVISIONS:
                parsed_items = [parsed for parsed in map(parse_item, revs.get(rev, [])) if parsed]
                if parsed_items:
                    self.items_in[rev][cci_id] = parsed_items
        self._resolved: dict[tuple, list[int]] = {}
        self._scopes: dict[tuple, str] = {}

    def resolve(self, spec: str, *, mechanism: bool = False) -> list[int]:
        """Primary keys of the CCIs whose control item falls under `spec`.

        `spec` is a control item ("SC-7(5)", "CM-7 b", "SC-7*"), optionally for one revision's wording ("r5:AC-2(3) d"),
        or a CCI number, which is that one CCI. `mechanism` leaves out the CCIs that only define a parameter of the
        control: what a mechanism answers is the requirement, not the organization's choice of a value for it. (A CCI
        named by its number is always taken: naming it is the choice.)
        """
        key = (spec, mechanism)
        found = self._resolved.get(key)
        if found is not None:
            return found
        cci = re.match(r"^\s*CCI-?0*(\d{1,6})\s*$", spec or "", flags=re.I)
        if cci:
            pk = self.pk.get(f"CCI-{int(cci.group(1)):06d}")
            found = [pk] if pk else []
        else:
            prefix = _REVISION_PREFIX.match(spec or "")
            items = self.items_in[prefix.group(1)] if prefix else self.items
            want = parse_spec(spec[prefix.end():] if prefix else spec)
            found = [pk for pk, have in items.items() if any(_matches(want, item) for item in have)] if want else []
            if mechanism:
                found = [pk for pk in found if pk not in self.parameters]
        self._resolved[key] = found
        return found

    def scope(self, cci: int, system_specs: list[str], catch_all: list[str]) -> str:
        key = (cci, tuple(system_specs))
        found = self._scopes.get(key)
        if found is None:
            items = self.items.get(cci, [])
            broad = [parse_item(text) for text in catch_all]
            wanted = [w for w in map(parse_spec, system_specs) if w]
            if any(item in broad for item in items):
                found = CapabilityMapping.Scope.DEVICE
            elif any(_matches(want, item) for want in wanted for item in items):
                found = CapabilityMapping.Scope.SYSTEM
            else:
                found = CapabilityMapping.Scope.DEVICE
            self._scopes[key] = found
        return found


def build_mappings(component: CapabilityComponent, *, stig_ccis: dict | None, items: list[dict], system_specs: list[str],
                   catch_all: list[str], index: ItemIndex, origin_for_items: str, mechanism: bool = False) -> list[CapabilityMapping]:
    """The mapping rows of one component: the CCIs of its DISA source plus its curated / entered control items.

    `mechanism` resolves the items as what a mechanism answers (see ItemIndex.resolve): the catalog's technologies are
    read that way, a program (physical security, training) and what a person enters locally answer the whole item.
    """
    rows: dict[int, CapabilityMapping] = {}
    for cci_id, requirements in (stig_ccis or {}).items():
        pk = index.pk.get(cci_id)
        if pk is None:
            continue
        rows[pk] = CapabilityMapping(component=component, cci_id=pk, origin=CapabilityMapping.Origin.STIG,
                                     scope=index.scope(pk, system_specs, catch_all), requirements=requirements)
    for entry in items or []:
        why = entry.get("why", "")
        forced = entry.get("scope", "")
        requirements = entry.get("requirements") or []
        for pk in index.resolve(entry["item"], mechanism=mechanism):
            scope = forced or index.scope(pk, system_specs, catch_all)
            row = rows.get(pk)
            if row is None:
                rows[pk] = CapabilityMapping(
                    component=component, cci_id=pk, scope=scope, why=why, requirements=requirements,
                    origin=CapabilityMapping.Origin.STIG if requirements else origin_for_items,
                )
            else:
                if not row.why:
                    row.why = why
                if scope == CapabilityMapping.Scope.SYSTEM:
                    row.scope = scope
    return list(rows.values())


def _store_capabilities(payload: dict) -> int:
    functions = payload["functions"]
    catch_all = payload.get("catch_all", [])
    index = ItemIndex()
    existing = {c.key: c for c in Capability.objects.filter(builtin=True)}
    seen: set[str] = set()
    mappings: list[CapabilityMapping] = []
    for entry in payload["capabilities"]:
        seen.add(entry["key"])
        values = {"name": entry["name"][:160], "vendor": entry["vendor"][:120], "category": entry["category"][:80],
                  "aliases": entry.get("aliases", "")[:300], "summary": entry.get("summary", ""), "builtin": True}
        capability = existing.get(entry["key"])
        if capability is None:
            capability = Capability.objects.create(key=entry["key"], **values)
        else:
            if any(getattr(capability, n) != v for n, v in values.items()):
                for name, value in values.items():
                    setattr(capability, name, value)
                capability.save()
            capability.components.all().delete()
        for order, comp in enumerate(entry["components"]):
            function = functions[comp["function"]]
            component = CapabilityComponent.objects.create(
                capability=capability, key=comp["key"], label=comp["label"][:160], function=comp["function"],
                function_label=function["label"][:120], statement=function["statement"], default=bool(comp["default"]),
                basis=comp["basis"], source=comp["source"][:400], items=function["provides"], order=order,
                benchmarks=list(comp.get("refs") or []),
            )
            mappings.extend(build_mappings(
                component, stig_ccis=comp.get("ccis"), items=function["provides"], system_specs=function["system"],
                catch_all=catch_all, index=index, origin_for_items=CapabilityMapping.Origin.CURATED, mechanism=not function.get("program"),
            ))
    CapabilityMapping.objects.bulk_create(mappings, batch_size=2000)
    # A built-in entry dropped from the catalog stays while an ATO still uses it.
    for key, capability in existing.items():
        if key not in seen and not capability.applications.exists():
            capability.delete()
    return len(payload["capabilities"])


# --------------------------------------------------------------------------- #
# The catalog against the STIG library: kept in step, and proven
# --------------------------------------------------------------------------- #
MAX_REQUIREMENTS = 3
MAX_TITLE = 260


def _short(title: str) -> str:
    title = re.sub(r"\s*Security Technical Implementation Guide\s*$", " STIG", title or "")
    title = re.sub(r"\s*-?\s*STIG Readiness Guide\s*$", " STIG Readiness Guide", title)
    return re.sub(r"\s*Security Requirements Guide\s*$", " SRG", title).strip()


def library_requirements(stig_ids: list[str]) -> tuple[dict[str, list], str] | None:
    """What the STIG library holds for the benchmarks a component is mapped from: ({CCI: [[STIG ID, title, CAT], ...]},
    the releases as text). The rules of the newest release only. None when one of the benchmarks is not in the library."""
    from stigs.models import Benchmark, Rule

    rows = {b.stig_id: b for b in Benchmark.objects.filter(stig_id__in=list(stig_ids))}
    if not stig_ids or any(stig_id not in rows for stig_id in stig_ids):
        return None
    found: dict[str, list] = {}
    labels = []
    for stig_id in stig_ids:
        bench = rows[stig_id]
        prefix = f"{_short(bench.title)}: " if len(stig_ids) > 1 else ""
        date = re.search(r"Benchmark Date:\s*(.+)$", bench.latest_release_info or "")
        labels.append(f"{'DISA' if bench.is_disa else (bench.origin_label if bench.origin_label != 'Vendor or other' else 'Vendor')} "
                      f"{_short(bench.title)} {bench.latest_label}" + (f", {date.group(1).strip()}" if date else ""))
        for rule_ver, vuln_num, title, severity, ccis in (Rule.objects.filter(benchmark=bench, retired=False).order_by("rule_ver", "vuln_num", "pk")
                                                          .values_list("rule_ver", "vuln_num", "title", "severity", "ccis")):
            for cci in ccis or []:
                reqs = found.setdefault(cci, [])
                if len(reqs) < MAX_REQUIREMENTS:
                    title = " ".join((title or "").split())
                    reqs.append([rule_ver or vuln_num, prefix + (title if len(title) <= MAX_TITLE else title[: MAX_TITLE - 1].rstrip() + "…"), severity])
    return dict(sorted(found.items())), "; ".join(labels)


@transaction.atomic
def sync_capabilities() -> dict:
    """Bring the built-in capability mappings in line with the STIG library on file.

    A built-in component is mapped from named benchmarks: the CCIs their rules cite. The catalog file carries that
    mapping as it was when the release was built; when a newer release of a benchmark is loaded afterwards (DISA's next
    quarterly library), the mapping is derived again from it, so that a capability always answers what the STIG on
    file says it does. Returns how many components were checked and how many were rebuilt.
    """
    payload = catalog_functions()
    functions, catch_all = payload["functions"], payload["catch_all"]
    index = None
    checked = changed = 0
    for component in CapabilityComponent.objects.filter(capability__builtin=True).exclude(benchmarks=[]).select_related("capability"):
        derived = library_requirements(component.benchmarks)
        if derived is None:
            continue   # the library does not hold the benchmark (it was removed, or never loaded): the catalog's mapping stands
        checked += 1
        requirements, source = derived
        index = index or ItemIndex()
        wanted = {index.pk[cci] for cci in requirements if cci in index.pk}
        have = set(component.mappings.filter(origin=CapabilityMapping.Origin.STIG).values_list("cci_id", flat=True))
        if wanted == have:
            continue
        function = functions.get(component.function) or {"provides": [], "system": []}
        component.mappings.all().delete()
        CapabilityMapping.objects.bulk_create(build_mappings(
            component, stig_ccis=requirements, items=function["provides"], system_specs=function["system"], catch_all=catch_all,
            index=index, origin_for_items=CapabilityMapping.Origin.CURATED, mechanism=not function.get("program")), batch_size=2000)
        component.source = source[:400]
        component.save(update_fields=["source"])
        changed += 1
    if changed:
        DataVersion.bump()
    return {"checked": checked, "components": changed}


def bundled_library_ccis() -> dict[str, set[str]]:
    """Per benchmark of the bundled libraries (DISA's and the vendor's): the CCIs its rules cite, read from the files."""
    from stigs.parsers import benchmark_key

    out: dict[str, set[str]] = {}
    for name in ("stig_library.json.gz", "vendor_library.json.gz"):
        try:
            payload = _read_gz(name)
        except (OSError, ValueError):
            continue
        for bench in payload.get("benchmarks", []):
            # under the identifier the application stores the benchmark by (a generic one such as "VPN" gives way to the title)
            out[benchmark_key(bench["id"], bench["title"])] = {f"CCI-{int(n):06d}" for rule in bench["rules"] for n in rule[6]}
    return out


def verify_capabilities(limit: int = 40) -> dict:
    """Prove the capability catalog, mapping by mapping.

      * Every component mapped from a STIG, an SRG or a vendor's guide names the benchmarks it is mapped from, and its
        mapping in the catalog file is exactly the CCIs the rules of those benchmarks cite in the bundled libraries:
        nothing added, nothing left out.
      * What is loaded in the database for it is that same set (less CCIs that DISA's CCI list does not have), or, where
        a newer release of a benchmark has been loaded since, the set that release cites.
      * Every curated control item resolves to at least one CCI, and what is loaded for it is what it resolves to.
      * A mapping marked system-wide is on a control item its technology is listed as enforcing for the whole boundary,
        and never on one of the catch-all items.

    Returns the figures and the differences found (at most `limit` are listed).
    """
    payload = _read_gz("capabilities.json.gz")
    library = bundled_library_ccis()
    functions, catch_all = payload["functions"], payload.get("catch_all", [])
    index = ItemIndex()
    names = {pk: cci_id for cci_id, pk in index.pk.items()}
    problems: list[str] = []
    figures = {"capabilities": len(payload["capabilities"]), "components": 0, "from_benchmarks": 0, "curated_only": 0, "benchmarks": set(),
               "mappings": 0, "from_rules": 0, "curated": 0, "system_wide": 0, "newer_in_library": 0, "not_in_cci_list": 0, "unresolved_items": 0}
    loaded = {(c.capability.key, c.key): c for c in CapabilityComponent.objects.filter(capability__builtin=True).select_related("capability")}
    rows: dict[int, dict[int, tuple[str, str]]] = {}
    for component_id, cci_id, origin, scope in CapabilityMapping.objects.filter(component__capability__builtin=True).values_list(
            "component_id", "cci_id", "origin", "scope"):
        rows.setdefault(component_id, {})[cci_id] = (origin, scope)
    for name, function in functions.items():
        for entry in function["provides"]:
            if not index.resolve(entry["item"], mechanism=not function.get("program")):
                figures["unresolved_items"] += 1
                problems.append(f"The curated item {entry['item']} of {name} resolves to no CCI of DISA's list.")
    for entry in payload["capabilities"]:
        for comp in entry["components"]:
            where = f"{entry['key']} / {comp['key']}"
            figures["components"] += 1
            function = functions.get(comp["function"])
            if function is None:
                problems.append(f"{where}: unknown technology {comp['function']!r}.")
                continue
            refs = comp.get("refs") or []
            cited = set(comp.get("ccis") or {})
            if comp["basis"] in ("stig", "srg", "family", "vendor"):
                figures["from_benchmarks"] += 1
                figures["benchmarks"].update(refs)
                if not refs:
                    problems.append(f"{where}: it does not say which benchmark it is mapped from.")
                missing = [ref for ref in refs if ref not in library]
                if missing:
                    problems.append(f"{where}: the bundled STIG library does not hold {', '.join(missing)}.")
                else:
                    expected = set().union(*(library[ref] for ref in refs)) if refs else set()
                    for cci in sorted(cited - expected)[:5]:
                        problems.append(f"{where}: {cci} is in the catalog but no rule of {', '.join(refs)} cites it.")
                    for cci in sorted(expected - cited)[:5]:
                        problems.append(f"{where}: {cci} is cited by a rule of {', '.join(refs)} but is not in the catalog.")
            else:
                figures["curated_only"] += 1
                if cited:
                    problems.append(f"{where}: a curated component carries rule mappings.")
            component = loaded.get((entry["key"], comp["key"]))
            if component is None:
                problems.append(f"{where}: in the catalog but not loaded in the database (run bootstrap).")
                continue
            have = rows.get(component.pk, {})
            figures["mappings"] += len(have)
            from_rules = {cci for cci, (origin, _scope) in have.items() if origin == CapabilityMapping.Origin.STIG}
            figures["from_rules"] += len(from_rules)
            figures["curated"] += len(have) - len(from_rules)
            figures["system_wide"] += sum(1 for _origin, scope in have.values() if scope == CapabilityMapping.Scope.SYSTEM)
            unknown = sorted(cci for cci in cited if cci not in index.pk)
            figures["not_in_cci_list"] += len(unknown)
            wanted = {index.pk[cci] for cci in cited if cci in index.pk}
            if from_rules != wanted:
                current = library_requirements(refs) if refs else None
                newer = current is not None and {index.pk[c] for c in current[0] if c in index.pk} == from_rules
                if newer:
                    figures["newer_in_library"] += 1   # a newer release of the benchmark is on file, and the mapping follows it
                else:
                    for pk in sorted(from_rules - wanted)[:5]:
                        problems.append(f"{where}: {names.get(pk, pk)} is loaded but the benchmark does not cite it.")
                    for pk in sorted(wanted - from_rules)[:5]:
                        problems.append(f"{where}: {names.get(pk, pk)} is cited by the benchmark but is not loaded.")
            curated = set()
            for item in function["provides"]:
                curated.update(index.resolve(item["item"], mechanism=not function.get("program")))
            extra = {cci for cci in have if cci not in from_rules} - curated
            for pk in sorted(extra)[:5]:
                problems.append(f"{where}: {names.get(pk, pk)} is loaded as curated but no curated item of {comp['function']} resolves to it.")
            for pk in sorted(curated - set(have))[:5]:
                problems.append(f"{where}: the curated item behind {names.get(pk, pk)} is not loaded.")
            for cci, (_origin, scope) in have.items():
                expected_scope = index.scope(cci, function["system"], catch_all)
                if scope != expected_scope:
                    problems.append(f"{where}: {names.get(cci, cci)} is loaded as {scope} but its technology makes it {expected_scope}.")
    for key, component in loaded.items():
        if not any(entry["key"] == key[0] and any(c["key"] == key[1] for c in entry["components"]) for entry in payload["capabilities"]):
            if not component.capability.applications.exists():
                problems.append(f"{key[0]} / {key[1]}: loaded as built in but no longer in the catalog.")
    figures["benchmarks"] = len(figures["benchmarks"])
    return {"ok": not problems, "problems": problems[:limit], "problem_count": len(problems), "built": payload.get("built", ""),
            "archives": payload.get("archives", []), **figures}


def rebuild_custom_mappings() -> None:
    """Re-resolve the control items of locally entered capabilities (after the CCI list changed)."""
    index = ItemIndex()
    for component in CapabilityComponent.objects.filter(capability__builtin=False):
        component.mappings.all().delete()
        CapabilityMapping.objects.bulk_create(build_mappings(
            component, stig_ccis=None, items=component.items, system_specs=[], catch_all=[], index=index,
            origin_for_items=CapabilityMapping.Origin.CUSTOM,
        ))


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
@transaction.atomic
def load_reference_data(force: bool = False) -> dict:
    """Load whatever reference file is not already in the database. Returns what was done, per file."""
    state = Setting.get(STATE_KEY, {}) or {}
    result = {}
    controls_sha = _digest("controls.json.gz")
    cci_sha = _digest("cci.json.gz")
    caps_sha = _digest("capabilities.json.gz")

    controls_changed = force or state.get("controls") != controls_sha or not Control.objects.exists()
    if controls_changed:
        payload = _read_gz("controls.json.gz")
        _store_controls(payload)
        state["controls"] = controls_sha
        state["controls_versions"] = {rev: cat.get("version", "") for rev, cat in payload["revisions"].items()}
        result["controls"] = f"loaded {Control.objects.count()} controls (Rev 4 and Rev 5)"
    else:
        result["controls"] = "current"

    cci_changed = controls_changed or state.get("cci") != cci_sha or not Cci.objects.exists()
    if cci_changed:
        payload = _read_gz("cci.json.gz")
        _store_ccis(payload["items"])
        state["cci"] = cci_sha
        state["cci_version"] = payload.get("version", "")
        result["cci"] = f"loaded {len(payload['items'])} CCIs ({payload.get('version', '')})"
        from stigs.services import relink_rules

        relink_rules()
    else:
        result["cci"] = "current"

    if cci_changed or state.get("capabilities") != caps_sha or not Capability.objects.filter(builtin=True).exists():
        payload = _read_gz("capabilities.json.gz")
        count = _store_capabilities(payload)
        rebuild_custom_mappings()
        state["capabilities"] = caps_sha
        state["capabilities_built"] = payload.get("built", "")
        result["capabilities"] = f"loaded {count} capabilities"
    else:
        result["capabilities"] = "current"

    Setting.put(STATE_KEY, state)
    if any(value != "current" for value in result.values()):
        DataVersion.bump()
    return result


# --------------------------------------------------------------------------- #
# Checking the loaded CCI mapping against its source
# --------------------------------------------------------------------------- #
_INDEX = re.compile(r"^([A-Z]{2})-(\d+)(?: ?\((\d+)\))?")


def _control_of(index: str) -> str | None:
    """'AC-2 (1) (a)' -> 'AC-2(1)'. Written apart from parse_item on purpose: the check must not share the loader's reading."""
    m = _INDEX.match(" ".join(str(index or "").split()).upper())
    if not m:
        return None
    return f"{m.group(1)}-{int(m.group(2))}" + (f"({int(m.group(3))})" if m.group(3) else "")


def read_cci_xml(data: bytes) -> dict:
    """DISA's U_CCI_List.xml (or the .zip it is published in) -> {'version', 'items': [{'id', 'status', 'r4': [...], 'r5': [...]}]}.

    An item the list places in neither revision carries 'r3', its Revision 3 reference, as the bundled list does.
    """
    import io
    import zipfile

    from defusedxml import ElementTree as SafeET

    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            name = next((n for n in archive.namelist() if n.lower().endswith(".xml")), None)
            if name is None:
                raise ValueError("the archive holds no .xml file")
            data = archive.read(name)
    root = SafeET.fromstring(data.lstrip(b"\xef\xbb\xbf"))
    local = lambda tag: tag.rsplit("}", 1)[-1]  # noqa: E731
    version = ""
    items = []
    for node in root.iter():
        name = local(node.tag)
        if name == "version" and not version:
            version = (node.text or "").strip()
        if name != "cci_item":
            continue
        entry = {"id": node.get("id"), "status": "", "r4": [], "r5": []}
        older: list[str] = []
        for child in node.iter():
            kind = local(child.tag)
            if kind == "status":
                entry["status"] = (child.text or "").strip()
            elif kind == "reference" and "800-53A" not in (child.get("title") or "") and child.get("version") in (*REVISIONS, "3"):
                index = " ".join((child.get("index") or "").split())
                slot = older if child.get("version") == "3" else entry[f"r{child.get('version')}"]
                if index and index not in slot:
                    slot.append(index)
        if older and not entry["r4"] and not entry["r5"]:
            entry["r3"] = older
        items.append(entry)
    if not items:
        raise ValueError("no cci_item elements: not DISA's CCI list")
    return {"version": version, "items": items}


def verify_cci(source: dict | None = None, limit: int = 40) -> dict:
    """Compare the CCI-to-control references in the database with a CCI list, reference by reference.

    `source` is a list as read_cci_xml returns it (DISA's own file); without one, the bundled
    app/refdata/cci.json.gz is the reference. For each revision the check requires that

      * every reference the list gives to a control of NIST's catalog is loaded, as a native reference;
      * nothing is loaded as native that the list does not give;
      * a reference carried over by control number exists only where the list places the CCI in the
        other revision alone, names a control NIST has since withdrawn, or places the CCI in neither
        revision and gives its Revision 3 reference.

    Returns the figures and the differences found (at most `limit` are listed).
    """
    source = source or _read_gz("cci.json.gz")
    catalogs = {rev: {c.control_id: c.withdrawn for c in Control.objects.filter(revision=rev)} for rev in REVISIONS}
    loaded: dict[str, dict[bool, dict[str, set[str]]]] = {rev: {True: {}, False: {}} for rev in REVISIONS}
    for cci_id, control_id, revision, native in CciRef.objects.values_list("cci__cci_id", "control__control_id", "control__revision", "native"):
        loaded[revision][native].setdefault(cci_id, set()).add(control_id)
    known = dict(Cci.objects.values_list("cci_id", "deprecated"))
    problems: list[str] = []
    figures = {"version": source.get("version", ""), "ccis": len(source["items"]), "loaded": len(known), "native": 0, "carried": 0,
               "outside_catalog": {rev: 0 for rev in REVISIONS}, "unplaced": 0, "legacy": 0, "revisions": {}}
    expected: dict[str, dict[str, set[str]]] = {rev: {} for rev in REVISIONS}
    rev3_only = {item["id"] for item in source["items"] if item.get("r3") and not item.get("r4") and not item.get("r5")}
    carried_any = {cci_id for rev in REVISIONS for cci_id in loaded[rev][False]}
    for item in source["items"]:
        cci_id = item["id"]
        if cci_id not in known:
            problems.append(f"{cci_id} is in the CCI list but not in the database.")
            continue
        if known[cci_id] != (item.get("status") == "deprecated"):
            problems.append(f"{cci_id}: the deprecated mark differs from the list.")
        placed = False
        for rev in REVISIONS:
            for index in item.get(f"r{rev}", []):
                control = _control_of(index)
                if control is None:
                    problems.append(f"{cci_id}: cannot read the Revision {rev} reference '{index}'.")
                elif control not in catalogs[rev]:
                    figures["outside_catalog"][rev] += 1  # the Revision 4 privacy controls of Appendix J are not in NIST's catalog
                else:
                    expected[rev].setdefault(cci_id, set()).add(control)
                    placed = True
        if not placed and cci_id in rev3_only and cci_id in carried_any:
            figures["legacy"] += 1  # read by the control number of its Revision 3 reference
        elif not placed:
            figures["unplaced"] += 1
    for extra in sorted(set(known) - {item["id"] for item in source["items"]}):
        problems.append(f"{extra} is in the database but not in the CCI list.")
    for rev in REVISIONS:
        other = "5" if rev == "4" else "4"
        native, carried = loaded[rev][True], loaded[rev][False]
        for cci_id, controls in expected[rev].items():
            for control in sorted(controls - native.get(cci_id, set())):
                problems.append(f"Revision {rev}: {cci_id} -> {control} is in the list but not loaded.")
        for cci_id, controls in native.items():
            for control in sorted(controls - expected[rev].get(cci_id, set())):
                problems.append(f"Revision {rev}: {cci_id} -> {control} is loaded but not in the list.")
        for cci_id, controls in carried.items():
            here = expected[rev].get(cci_id, set())
            if here and not any(catalogs[rev].get(control) for control in here):
                problems.append(f"Revision {rev}: {cci_id} is carried over to {', '.join(sorted(controls))} although the list places it at {', '.join(sorted(here))}.")
            elif not here and not expected[other].get(cci_id) and cci_id not in rev3_only:
                problems.append(f"Revision {rev}: {cci_id} is carried over to {', '.join(sorted(controls))} without a reference in any revision.")
        figures["revisions"][rev] = {"references": sum(len(v) for v in expected[rev].values()), "ccis": len(expected[rev]),
                                     "carried": sum(len(v) for v in carried.values()), "carried_ccis": len(carried)}
        figures["native"] += sum(len(v) for v in native.values())
        figures["carried"] += sum(len(v) for v in carried.values())
    return {"ok": not problems, "problems": problems[:limit], "problem_count": len(problems), **figures}
