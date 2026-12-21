"""The checklist in the database: loading a workbook, and the rows the CCB's list of approved versions starts with.

A workbook is loaded *over* what is there. An item is known by its checklist and number: one that is already on file
is updated in place (so the answers given to it stay with it; when its wording changed, every answer given before is
marked as given to the earlier wording), one that is new is added, and one the workbook no longer has is retired
(kept, with its answers, and left off the pages). Nothing a person entered is ever removed by a load.

`ensure()` is what the start of the program calls: it loads the bundled workbook's contents once, and again when a
release bundles a different one, unless a site has loaded a workbook of its own since.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from django.db import transaction
from django.utils import timezone

from . import workbook
from .models import Baseline, Catalog, Item, Response

BUNDLED = Path(__file__).resolve().parent / "data" / "checklist.json"
# The security software System verification asks about, and how each is recognised among the software a host lists
# (collect/) or the products ePO lists. The approved versions are the CCB's to enter.
SOFTWARE_BASELINES = [
    ("trellix-agent", "Trellix Agent", r"(trellix|mcafee) agent|^mfe(cma|ma)\b|^maprovision|^trellixagent"),
    ("trellix-ens", "Trellix Endpoint Security", r"(trellix|mcafee) endpoint security|endpoint security( for linux)? (platform|threat prevention)|^(mcafee|trellix)(esp|tp)\b|^mfe(esp|tp)"),
    ("trellix-dlp", "Trellix Data Loss Prevention", r"data loss prevention|dlp endpoint|^mfedlp"),
    ("trellix-epo", "Trellix ePO server", r"epolicy orchestrator|^epo server"),
    ("splunk-forwarder", "Splunk Universal Forwarder", r"universal ?forwarder|^splunkforwarder"),
    ("splunk-enterprise", "Splunk Enterprise", r"^splunk( enterprise)?$"),
    ("nessus-agent", "Nessus Agent", r"nessus ?agent"),
    ("nessus-scanner", "Nessus / Nessus Manager", r"^(tenable )?nessus( manager| scanner| \(x64\))?$"),
    ("security-center", "Tenable Security Center", r"security ?center|tenable\.sc"),
]


# The STIGs whose approved release a Configuration Control Board usually keeps: the row is there to be filled in. No
# release is shipped: which one is approved is each program's own board's to say.
STIG_BASELINES = [
    ("Windows 11", False), ("Windows Server 2019", False), ("Windows Server 2022", False), ("Windows Server 2025", False),
    ("RHEL 8 \\ Rocky 8", False), ("RHEL 9 \\ Rocky 9", False),
    ("Windows 10", True), ("Windows Server 2016", True), ("RHEL 7 \\ CentOS 7", True),
]
NOTE_ENTER = "Enter the release your CCB approved."
NOTE_SUNSET = "End of life: document on the POA&M and the RAL."
OLD_SOURCE = "cheat sheet"        # what a row made by a release before 5.0 said of where it came from


def build(path) -> dict:
    """A workbook as the bundled catalog file holds it."""
    doc = workbook.read(path)
    years = [c["year"] for c in doc["checklists"] if c["year"] and not c["hidden"]]
    named = re.search(r"\b(20\d\d)\b", doc["filename"])
    doc["year"] = int(named.group(1)) if named else (max(years) if years else None)
    return doc


def bundled() -> dict | None:
    if not BUNDLED.is_file():
        return None
    return json.loads(BUNDLED.read_text(encoding="utf-8"))


def _pattern(name: str) -> str:
    """How a STIG as a board's list names it ('RHEL 8 \\ Rocky 8', 'Windows Server 2019') is recognised by a benchmark's title."""
    alternatives = []
    for part in re.split(r"\s*[\\/]\s*", name.strip()):
        words = part.strip()
        found = re.match(r"^(RHEL|Rocky|CentOS|Red Hat Enterprise Linux)\s+(\d+)$", words, re.I)
        if found:
            product = {"rhel": r"red hat enterprise linux", "rocky": r"rocky(?: linux)?", "centos": r"centos(?: linux)?"}.get(found.group(1).lower(), r"red hat enterprise linux")
            alternatives.append(rf"{product} {found.group(2)}\b")
        else:
            alternatives.append(re.escape(words.lower()).replace(r"\ ", r"\s+") + r"\b")
    return "|".join(alternatives)


def starting_baselines() -> list[dict]:
    """The rows the CCB's list starts with: the usual operating-system STIGs and the security software System
    verification asks about, each with no version in it."""
    rows = [{"key": "stig-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"), "category": "stig", "label": name + " STIG", "pattern": _pattern(name), "approved": "",
             "sunset": sunset, "note": NOTE_SUNSET if sunset else NOTE_ENTER} for name, sunset in STIG_BASELINES]
    rows += [{"key": key, "category": "software", "label": label, "pattern": pattern, "approved": "", "sunset": False, "note": "Enter the version the CCB approved."}
             for key, label, pattern in SOFTWARE_BASELINES]
    return rows


def seed_baselines() -> int:
    """The baselines a fresh installation starts with. One that is on file already is left exactly as it is: what the
    board's versions are is the program's to say, and a load never overwrites it."""
    made = 0
    for row in starting_baselines():
        _obj, created = Baseline.objects.get_or_create(key=row["key"][:80], defaults={
            "category": row["category"], "label": row["label"][:160], "pattern": row["pattern"][:300], "approved": row["approved"], "sunset": row["sunset"],
            "note": row["note"][:300], "builtin": True})
        made += created
    return made


def neutral_notes() -> int:
    """Rows that a release before 5.0 made from one site's reference sheet said so in their note. The versions in them
    are the installation's own data and stay; the note no longer names where they came from."""
    changed = 0
    for row in Baseline.objects.filter(note__icontains=OLD_SOURCE):
        row.note = NOTE_SUNSET if row.sunset else ("Per the CCB." if row.approved else "Enter the version the CCB approved.")
        row.save(update_fields=["note"])
        changed += 1
    return changed


@transaction.atomic
def load(doc: dict, *, by: str = "", is_bundled: bool = False) -> Catalog:
    """Put a workbook (as `build` or `workbook.read` returns it) in place of the one in use."""
    now = timezone.now()
    same = {(kind, str(number)[:12]) for kind, number in doc.get("same_meaning", [])}
    known = {(item.kind, item.number): item for item in Item.objects.all()}
    seen: set[tuple[str, str]] = set()
    added = changed = 0
    sheets = []
    for sheet in doc["checklists"]:
        kind = sheet["kind"]
        if kind not in Item.Kind.values:
            sheets.append({"sheet": sheet["sheet"], "kind": "", "items": len(sheet["items"]), "hidden": sheet["hidden"], "skipped": "not a checklist this program knows"})
            continue
        sheets.append({"sheet": sheet["sheet"], "kind": kind, "items": len(sheet["items"]), "hidden": sheet["hidden"], "year": sheet.get("year")})
        for order, entry in enumerate(sheet["items"], start=1):
            key = (kind, entry["number"][:12])
            seen.add(key)
            fields = {"order": order, "sheet": sheet["sheet"][:80], "hidden": sheet["hidden"], "section": entry["section"][:200], "subsection": entry["subsection"][:200],
                      "text": entry["text"], "detail": entry["detail"], "reference": entry["reference"][:300], "controls": entry["controls"], "mr": entry["mr"],
                      "retired": False}
            item = known.get(key)
            if item is None:
                Item.objects.create(kind=kind, number=key[1], **fields)
                added += 1
                continue
            # (a wording that says the same thing without naming one site's files and people is not a new question: an
            # answer given to the earlier wording stands)
            reworded = " ".join(item.text.split()) != " ".join(entry["text"].split()) and key not in same
            for name, value in fields.items():
                setattr(item, name, value)
            if reworded:
                item.changed_at = now
                changed += 1
                Response.objects.filter(item=item).exclude(answer="").update(stale=True)
            item.save()
    retired = 0
    for key, item in known.items():
        if key not in seen and not item.retired:
            item.retired = True
            item.save(update_fields=["retired"])
            retired += 1
    seed_baselines()
    return Catalog.objects.create(filename=doc["filename"][:255], sha256=doc["sha256"], year=doc.get("year"), bundled=is_bundled, loaded_by=by[:150],
                                  summary={"sheets": sheets, "added": added, "changed": changed, "retired": retired, "skipped": doc.get("skipped", []),
                                           "reference": doc.get("reference", [])})


def ensure() -> dict:
    """Load the bundled checklist where none is on file, or where the release brings a newer one than the bundled one
    that is in use. A workbook a site loaded itself is never replaced by the bundled one."""
    doc = bundled()
    current = Catalog.objects.first()
    if doc is None:
        return {"status": "missing"}
    neutral_notes()
    if current is not None and (not current.bundled or current.sha256 == doc["sha256"]):
        seed_baselines()
        return {"status": "current", "items": Item.objects.filter(retired=False).count(), "catalog": current}
    catalog = load(doc, by="", is_bundled=True)
    return {"status": "loaded", "items": Item.objects.filter(retired=False).count(), "catalog": catalog}
