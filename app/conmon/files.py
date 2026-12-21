"""What the monitoring platform said, when it arrives as a file.

A workstation that cannot reach Splunk (another enclave, an air gap) is still handed its exports: the results of a
search saved as .csv or .json, a Q-Compliance report, a dump of a KV store collection. They are imported like any other
evidence (dropped on the Import page, or lying in a watched folder) and end up where a live feed's rows would.

A file is taken for a monitoring export when

  * its name matches the pattern of a feed that is fed by files (*Continuous monitoring > Feeds*), or
  * it is plainly Splunk's own output (the export stream; a table with Splunk's time and server columns), or
  * its name says so (qmulos, q-compliance, q-audit, q-ba2, splunk), or
  * it is a table of control numbers with a status beside each, which is what a compliance report is, whatever it is called.

Which feed takes it: the one whose pattern matches; otherwise one made for the ATO and for what the table turns out to
be (conmon/mapping.py guesses; the feed's page shows the guess and lets an administrator correct it).
"""
from __future__ import annotations

import fnmatch
import json
import re

from core.tabular import clean, decode_text, key

from . import mapping as m
from .models import Feed

NAME_HINT = re.compile(r"qmulos|q[-_ ]?compliance|q[-_ ]?audit|q[-_ ]?ba2?(?![a-z])|q[-_ ]?core|splunk", re.I)
MAX_ROWS = 200_000
SPLUNK_COLUMNS = {"_time", "splunk_server", "sourcetype", "_raw", "_indextime"}


def _feed_by_pattern(name: str, system=None) -> Feed | None:
    lower = name.lower()
    for feed in Feed.objects.filter(kind=Feed.Kind.FILE, enabled=True).exclude(file_pattern=""):
        if (feed.system_id is None or system is None or feed.system_id == system.pk) and fnmatch.fnmatch(lower, feed.file_pattern.lower()):
            return feed
    return None


# --------------------------------------------------------------------------- #
# Recognising
# --------------------------------------------------------------------------- #
def looks_like_export(text: bytes, name: str) -> bool:
    """A JSON file's first bytes: is this something a monitoring platform exported?"""
    head = text[:8192]
    if b'"result"' in head and (b'"preview"' in head or b'"offset"' in head):
        return True                                     # Splunk's export stream
    if b'"results"' in head and b'"fields"' in head:
        return True                                     # Splunk's results as one document
    if NAME_HINT.search(name) or _feed_by_pattern(name) is not None:
        return head.lstrip()[:1] in (b"{", b"[")
    if b'"_key"' in head and b'"_user"' in head:
        return True                                     # records of a KV store collection
    return False


def rows_from_sheets(sheets) -> list[dict]:
    """The first table of a workbook or a delimited file as rows: its first row with at least two names is the header."""
    for _title, rows in sheets:
        for index, row in enumerate(rows[:30]):
            names = [clean(cell) for cell in row]
            if sum(1 for n in names if n) < 2 or any(len(n) > 80 for n in names):
                continue
            out = []
            for cells in rows[index + 1: index + 1 + MAX_ROWS]:
                record = {names[i]: clean(cell) for i, cell in enumerate(cells) if i < len(names) and names[i] and clean(cell) != ""}
                if record:
                    out.append(record)
            if out:
                return out
            break
    return []


def looks_like_table(sheets, name: str) -> bool:
    """A spreadsheet or a delimited file that is none of the other kinds of evidence: is it a monitoring export?"""
    rows = rows_from_sheets(sheets)
    if not rows:
        return False
    if NAME_HINT.search(name) or _feed_by_pattern(name) is not None:
        return True
    columns = set(m.columns_of(rows))
    if len(columns & SPLUNK_COLUMNS) >= 2:
        return True
    found = m.guess(rows[:200], hint=name)
    return found["role"] == Feed.Role.CONTROLS and found["confidence"] >= 0.7 and "status" in found["mapping"]


def rows_from_json(data: bytes) -> list[dict]:
    text = decode_text(data).strip()
    rows: list[dict] = []
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
        for line in text.splitlines():                  # one object per line: the export stream
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                result = item.get("result") if isinstance(item.get("result"), dict) else (None if "preview" in item else item)
                if result and not item.get("preview"):
                    rows.append(result)
            if len(rows) >= MAX_ROWS:
                break
        return rows
    if isinstance(doc, dict):
        if isinstance(doc.get("results"), list):
            doc = doc["results"]
        elif isinstance(doc.get("rows"), list) and isinstance(doc.get("fields"), list):
            names = [f.get("name") if isinstance(f, dict) else str(f) for f in doc["fields"]]
            doc = [dict(zip(names, row)) for row in doc["rows"] if isinstance(row, list)]
        elif isinstance(doc.get("result"), dict):
            doc = [doc["result"]]
        else:
            doc = [doc]
    if isinstance(doc, list):
        rows = [row for row in doc[:MAX_ROWS] if isinstance(row, dict)]
    return rows


# --------------------------------------------------------------------------- #
# Importing
# --------------------------------------------------------------------------- #
def _feed_for(name: str, system, rows: list[dict]) -> tuple[Feed, bool]:
    feed = _feed_by_pattern(name, system)
    if feed is not None:
        return feed, False
    found = m.guess(rows[:300], hint=name)
    role = found["role"]
    label = f"Exported files: {Feed.Role(role).label.lower()} ({system.acronym})"
    feed = Feed.objects.filter(kind=Feed.Kind.FILE, system=system, role=role, file_pattern="").first()
    if feed is not None:
        if not feed.mapping and found["mapping"]:
            feed.mapping = found["mapping"]
            feed.save(update_fields=["mapping"])
        return feed, False
    product = next((p for p, pattern in (("Q-Compliance", r"q[-_ ]?compliance"), ("Q-Audit", r"q[-_ ]?audit"), ("Q-BA2", r"q[-_ ]?ba2?")) if re.search(pattern, name, re.I)), "")
    return Feed.objects.create(connection=None, name=label[:160], kind=Feed.Kind.FILE, product=product, role=role, mapping=found["mapping"], system=system), True


def import_export(data: bytes, name: str, *, system, sha256: str = "") -> dict:
    """Read one exported file into the feed that takes it. Returns the import's summary of the file."""
    from core.tabular import read_sheets

    from . import sync

    if data.lstrip()[:1] in (b"{", b"[") or name.lower().endswith(".json"):
        rows = rows_from_json(data)
    else:
        rows = rows_from_sheets(read_sheets(data, name))
    if not rows:
        raise sync.FeedProblem("The export holds no rows.")
    feed, created = _feed_for(name, system, rows)
    outcome = sync.apply(feed, rows, truncated=len(rows) >= MAX_ROWS, origin=name)
    from django.utils import timezone

    Feed.objects.filter(pk=feed.pk).update(last_run_at=timezone.now(), last_status="ok", last_message=sync.describe(outcome)[:2000], last_rows=len(rows))
    if not outcome.get("new", True):
        return {"type": "dataset", "skipped": "this export has already been imported", "name": feed.name, "rows": len(rows)}
    warnings = []
    if created:
        warnings.append(f"A feed was made for exports like this one: “{feed.name}”. Its page (Continuous monitoring > Feeds) shows how its "
                        "columns were read, and lets you correct it.")
    if feed.role == Feed.Role.CONTROLS and outcome.get("no_control"):
        warnings.append(f"{outcome['no_control']} row(s) of {name} name no control this application knows.")
    if outcome.get("no_system"):
        warnings.append(f"{outcome['no_system']} row(s) of {name} belong to a system that is linked to no ATO"
                        + (f": {', '.join(outcome['unlinked'][:5])}" if outcome.get("unlinked") else "") + ". Link it under Continuous monitoring > Systems.")
    return {"type": "dataset", "name": feed.name, "feed": feed.pk, "rows": len(rows), "role": feed.role, "role_label": feed.get_role_display(),
            "matched": outcome.get("read", 0), "warnings": warnings}
