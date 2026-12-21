"""Finding out what a connection holds, instead of assuming it.

Qmulos does not publish the names of its KV store collections or searches, and they are not the same from one version
to the next. So a new connection is *looked at*: which Qmulos apps are installed, which collections each defines and
what their records look like, which searches are saved and which of them alert. From that, feeds are proposed, each
with the reading of its columns that conmon/mapping.py makes of a sample of its rows. An administrator ticks the ones
to keep; nothing is read regularly until they do.

Two feeds are proposed on every Splunk, with or without Qmulos, because every Splunk can answer them: the hosts that
send it records (for audit coverage) and the alerts that fired.

A part of the platform the account may not read is noted and passed over: discovery reports what it could see.
"""
from __future__ import annotations

import re

from django.utils import timezone

from . import mapping as m
from .models import Connection, Feed
from .splunk import SplunkError
from .sync import HOSTS_SEARCH, FeedProblem, client_for

SAMPLE_ROWS = 100
MAX_SAVED = 60
PRODUCTS = [
    ("Q-Compliance", re.compile(r"q[-_ ]?compliance|enterprise compliance|\bq-?c\b", re.I)),
    ("Q-Audit", re.compile(r"q[-_ ]?audit|enterprise audit", re.I)),
    ("Q-BA2", re.compile(r"q[-_ ]?ba2?\b|behavior analytics", re.I)),
    ("Q-Core", re.compile(r"q[-_ ]?core|compliance core", re.I)),
]
QMULOS = re.compile(r"qmulos|q[-_ ]?compliance|q[-_ ]?audit|q[-_ ]?ba2?\b|q[-_ ]?core|\bqcc\b|q[-_ ]?cim", re.I)


def product_of(app: dict) -> str:
    """Which Qmulos product a Splunk app is ('' when it is not one of theirs)."""
    described = " ".join(str(app.get(part, "")) for part in ("name", "label", "author"))
    if not QMULOS.search(described):
        return ""
    for product, pattern in PRODUCTS:
        if pattern.search(described):
            return product
    return "Qmulos"


def proposal_key(kind: str, app: str, source: str) -> str:
    return f"{kind}|{app}|{source}"[:400]


def _sample(rows: list[dict]) -> list[dict]:
    return [{k: m.text(v)[:80] for k, v in row.items() if k in m.usable_columns(row)} for row in rows[:3]]


def discover(connection: Connection, transport=None) -> dict:
    """Look at what the connection holds and record it on the connection. Returns the same."""
    result = {"checked_at": timezone.now().isoformat(timespec="seconds"), "apps": [], "proposals": [], "problems": [], "other_apps": 0}
    try:
        client = client_for(connection, transport)
        result["server"] = {**client.server_info(), **client.whoami()}
        apps = client.apps()
    except (SplunkError, FeedProblem) as exc:
        result["error"] = str(exc)
        Connection.objects.filter(pk=connection.pk).update(discovered=result, checked_at=timezone.now(), status="failed", message=str(exc)[:2000])
        return result

    proposals = []
    for app in apps:
        product = product_of(app)
        if not product or app.get("disabled"):
            result["other_apps"] += 0 if product else 1
            continue
        entry = {"name": app["name"], "label": app["label"] or app["name"], "version": app["version"], "product": product,
                 "collections": [], "saved": 0, "alerts": 0, "datamodels": []}
        try:
            collections = client.collections(app["name"])
        except SplunkError as exc:
            collections = []
            result["problems"].append(f"{entry['label']}: its KV store collections could not be listed ({exc})")
        for collection in collections:
            try:
                rows, _more = client.collection_rows(app["name"], collection["name"], SAMPLE_ROWS)
            except SplunkError as exc:
                result["problems"].append(f"{entry['label']}: the collection {collection['name']} could not be read ({exc})")
                continue
            columns = m.usable_columns(m.columns_of(rows) or collection["fields"])
            found = m.guess(rows, columns, hint=collection["name"])
            entry["collections"].append({"name": collection["name"], "columns": columns[:40], "sampled": len(rows), "role": found["role"]})
            if not rows and found["role"] == Feed.Role.DATASET:
                continue        # an empty collection that looks like nothing in particular: listed, not proposed
            proposals.append({
                "key": proposal_key(Feed.Kind.KVSTORE, app["name"], collection["name"]), "kind": Feed.Kind.KVSTORE, "product": product,
                "app": app["name"], "source": collection["name"], "name": f"{product}: {collection['name']}", "role": found["role"],
                "mapping": found["mapping"], "confidence": found["confidence"], "why": found["why"], "columns": columns[:40], "sample": _sample(rows),
                "recommended": found["role"] == Feed.Role.CONTROLS and found["confidence"] >= 0.6, "every_minutes": 60,
            })
        try:
            saved = [s for s in client.saved_searches(app["name"]) if not s["disabled"]]
        except SplunkError as exc:
            saved = []
            result["problems"].append(f"{entry['label']}: its saved searches could not be listed ({exc})")
        entry["saved"], entry["alerts"] = len(saved), sum(1 for s in saved if s["alert"])
        for search in [s for s in saved if s["scheduled"] and not s["alert"]][:MAX_SAVED]:
            proposals.append({
                "key": proposal_key(Feed.Kind.SAVED, app["name"], search["name"]), "kind": Feed.Kind.SAVED, "product": product, "app": app["name"],
                "source": search["name"], "name": f"{product}: {search['name']}", "role": Feed.Role.DATASET, "mapping": {}, "confidence": 0.3,
                "why": search["description"] or "a report the platform runs on a schedule", "columns": [], "sample": [], "recommended": False,
                "every_minutes": 240,
            })
        try:
            entry["datamodels"] = client.datamodels(app["name"])[:60]
        except SplunkError:
            pass
        result["apps"].append(entry)

    names = ", ".join(a["label"] for a in result["apps"])
    proposals.append({
        "key": proposal_key(Feed.Kind.HOSTS, "", "hosts"), "kind": Feed.Kind.HOSTS, "product": "Splunk", "app": "", "source": HOSTS_SEARCH,
        "name": "Hosts that send records to Splunk", "role": Feed.Role.HOSTS, "mapping": {"host": "host", "last": "lastTime", "count": "totalCount"},
        "confidence": 0.9, "why": "which assets of an ATO the platform hears from, and which have gone quiet", "columns": ["host", "lastTime", "totalCount"],
        "sample": [], "recommended": True, "every_minutes": 60,
    })
    proposals.append({
        "key": proposal_key(Feed.Kind.ALERTS, "", "alerts"), "kind": Feed.Kind.ALERTS, "product": "Splunk", "app": "", "source": "",
        "name": "Alerts that fired" + (f" ({names})" if names else ""), "role": Feed.Role.ALERTS,
        "mapping": {"name": "name", "severity": "severity", "time": "fired_at", "count": "count"}, "confidence": 0.9,
        "why": "what the platform's own searches raised, Q-Audit's and Q-BA2's among them", "columns": ["name", "severity", "fired_at", "count", "app"],
        "sample": [], "recommended": True, "every_minutes": 30,
    })
    result["proposals"] = mark_feeds(connection, proposals)
    Connection.objects.filter(pk=connection.pk).update(discovered=result)
    connection.discovered = result
    return result


def mark_feeds(connection: Connection, proposals: list[dict]) -> list[dict]:
    """Say of each proposal whether it is a feed already (as the feeds stand now, not as they stood when it was made)."""
    existing = {proposal_key(f.kind, f.app, f.source if f.kind in (Feed.Kind.KVSTORE, Feed.Kind.SAVED) else ("hosts" if f.kind == Feed.Kind.HOSTS else "alerts")): f.pk
                for f in connection.feeds.all()}
    for proposal in proposals:
        proposal["feed"] = existing.get(proposal["key"])
    return proposals


def adopt(connection: Connection, keys: list[str], system=None) -> list[Feed]:
    """Make feeds of the proposals an administrator selected. One that is a feed already is left as it is."""
    made = []
    wanted = set(keys)
    for proposal in (connection.discovered or {}).get("proposals", []):
        if proposal["key"] not in wanted:
            continue
        clash = connection.feeds.filter(kind=proposal["kind"], app=proposal["app"])
        if proposal["kind"] in (Feed.Kind.KVSTORE, Feed.Kind.SAVED):
            clash = clash.filter(source=proposal["source"])
        if clash.exists():
            continue
        made.append(Feed.objects.create(
            connection=connection, name=proposal["name"][:160], kind=proposal["kind"], product=proposal.get("product", "")[:40],
            app=proposal["app"], source=proposal["source"], role=proposal["role"], mapping=proposal.get("mapping") or {},
            every_minutes=proposal.get("every_minutes") or 60, earliest="-30d" if proposal["kind"] == Feed.Kind.HOSTS else "-24h",
            system=system if proposal["role"] == Feed.Role.CONTROLS and "system" not in (proposal.get("mapping") or {}) else None,
        ))
    return made
