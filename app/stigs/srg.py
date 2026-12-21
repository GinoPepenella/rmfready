"""CCIs for a rule whose benchmark cites none.

A STIG rule normally cites its CCIs, and that is what is used. Some vendor and community guides
name only the DISA SRG requirement the rule implements, or only an SP 800-53 control. Those can
still be read against the controls:

  * through the SRG requirement: DISA's SRGs say which CCIs each requirement implements
    (app/refdata/srg.json.gz, built by tools/build_srg_table.py);
  * through the control: the CCIs DISA derives from the control item the rule names.

Either way the rule records that its CCIs were derived (`Rule.cci_source`), and the pages say so.
"""
from __future__ import annotations

import gzip
import json
from functools import lru_cache
from pathlib import Path

from django.conf import settings

from .parsers import SRG_ID, ParsedFinding

SRG_FILE = Path(settings.BASE_DIR) / "refdata" / "srg.json.gz"
MAX_FROM_CONTROL = 40  # a bare family-level reference would claim too much to be evidence


@lru_cache(maxsize=1)
def srg_table() -> dict[str, list[str]]:
    try:
        with gzip.open(SRG_FILE, "rt", encoding="utf-8") as fh:
            return json.load(fh).get("items", {})
    except (OSError, ValueError):
        return {}


def srg_info() -> dict:
    try:
        with gzip.open(SRG_FILE, "rt", encoding="utf-8") as fh:
            payload = json.load(fh)
        return {"library": payload.get("library", ""), "srgs": payload.get("srgs", 0), "requirements": len(payload.get("items", {}))}
    except (OSError, ValueError):
        return {}


def from_srg(pf: ParsedFinding) -> list[str]:
    table = srg_table()
    candidates = list(pf.srg_ids) + SRG_ID.findall(pf.group_title or "")
    found: list[str] = []
    for srg_id in candidates:
        ccis = table.get(srg_id)
        if ccis is None and srg_id.count("-") > 2:  # an extension this table does not have: fall back to the generic requirement
            ccis = table.get("-".join(srg_id.split("-")[:3]))
        for cci in ccis or []:
            if cci not in found:
                found.append(cci)
    return sorted(found)


@lru_cache(maxsize=2)
def _item_index(stamp: str):
    from controls.refdata import ItemIndex

    index = ItemIndex()
    names = {pk: cci_id for cci_id, pk in index.pk.items()}
    return index, names


def from_controls(pf: ParsedFinding) -> list[str]:
    if not pf.nist:
        return []
    from controls.engine import _refdata_stamp

    index, names = _item_index(_refdata_stamp())
    found: set[str] = set()
    for item in pf.nist:
        found.update(names[pk] for pk in index.resolve(item) if pk in names)
    return sorted(found) if len(found) <= MAX_FROM_CONTROL else []


def derive(pf: ParsedFinding) -> tuple[list[str], str]:
    """(CCIs, where they came from) for a rule that cites no CCI: ('srg' | 'control'), or ([], '')."""
    ccis = from_srg(pf)
    if ccis:
        return ccis, "srg"
    ccis = from_controls(pf)
    if ccis:
        return ccis, "control"
    return [], ""
