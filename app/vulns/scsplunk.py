"""Tenable.sc's results as Splunk holds them: by repository, each repository an ATO's.

Where Tenable.sc logs to Splunk (Tenable's add-on, or Qmulos's for SecurityCenter), an index holds one record per
finding per host, in the shape of Tenable.sc's own vulnerability records, each naming the *repository* its host is in.
That index (`sc_vulnerability` unless another is named) is read through the Splunk connection that is already there
for monitoring, with the same token:

  1. *Which repositories are there* (`list_search`): one row per repository, with how many hosts and when the newest
     record arrived. Read with the connection's other feeds (conmon/sync.py) and kept as `ScRepository`.
  2. *Which ATO a repository is*: one that is called as an ATO is called (its acronym, name or eMASS ID) is that ATO's
     without being asked. The others wait for a person: an ATO that exists, an ATO made on the spot, or *hold*, for an
     ATO that is made later. Nothing of a repository is imported until it has an ATO.
  3. *Its findings* (`detail_search`): the newest record of every finding of every host of the repository, in the days
     looked at. They are imported as a scan of those hosts is (ingest/pipeline.py): a host's findings that are no
     longer reported are closed, the import is listed with the others, and it can be undone.

Add-ons name their fields differently (`pluginID` or `plugin_id`, `repository.name` or `repository`), so every value
is looked for under each name it is known to go by (`FIELDS`). Only reading is done.
"""
from __future__ import annotations

import csv
import io
import logging
import re
import tempfile
from datetime import datetime, timezone as dt_timezone

from django.utils import timezone

log = logging.getLogger("rmfready.tenable")

KEY = "sc_splunk"
DEFAULT_INDEX = "sc_vulnerability"
DEFAULT_DAYS = 30
NO_REPOSITORY = "(no repository)"
MAX_ROWS = 500_000
PURPOSE = "s.repos"
# Every value of a record, under the names the add-ons give it (the first that holds something is taken).
FIELDS = {
    "repository": ("repository.name", "repository_name", "repositoryName", "repository"),
    "ip": ("ip", "dest_ip", "host_ip", "dest"),
    "dns": ("dnsName", "dns_name", "dest_dns", "dns"),
    "netbios": ("netbiosName", "netbios_name", "dest_nt_host"),
    "mac": ("macAddress", "mac_address", "mac"),
    "os": ("operatingSystem", "operating_system", "os"),
    "plugin": ("pluginID", "plugin_id", "plugin.id", "signature_id"),
    "name": ("pluginName", "plugin_name", "plugin.name", "signature"),
    "family": ("family.name", "family_name", "plugin_family", "pluginFamily"),
    "family_type": ("family.type", "family_type", "pluginType"),
    "severity_id": ("severity.id", "severity_id", "vendor_severity_id"),
    "severity": ("severity.name", "severity_name", "vendor_severity", "severity", "riskFactor"),
    "port": ("port", "dest_port"),
    "protocol": ("protocol", "transport"),
    "cve": ("cve", "cves"),
    "xref": ("xref", "xrefs", "cross_references"),
    "stig": ("stigSeverity", "stig_severity"),
    "cvss2": ("baseScore", "cvss_base_score", "cvssV2BaseScore"),
    "cvss3": ("cvssV3BaseScore", "cvss3_base_score"),
    "exploit": ("exploitAvailable", "exploit_available"),
    "synopsis": ("synopsis",),
    "description": ("description",),
    "solution": ("solution",),
    "see_also": ("seeAlso", "see_also"),
    "text": ("pluginText", "plugin_text", "plugin_output"),
    "first": ("firstSeen", "first_seen", "first_found"),
    "last": ("lastSeen", "last_seen", "last_found"),
    "patch": ("patchPubDate", "patch_publication_date"),
    "published": ("vulnPubDate", "vuln_publication_date"),
    "modified": ("pluginModDate", "plugin_modification_date"),
    "state": ("state",),
    "mitigated": ("hasBeenMitigated", "has_been_mitigated"),
}
# Tenable.sc numbers the checks of a configuration audit (a STIG or CIS audit file) from one million up, and calls their
# family type "compliance". They are results of a benchmark, not vulnerabilities: a scan file's are left out of an
# import too (vulns/parsers.py), and Qmulos's add-on for SecurityCenter writes exactly these.
COMPLIANCE_FROM = 1_000_000
SEVERITY = {"info": 0, "informational": 0, "none": 0, "low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}
WORD = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
COLUMNS = ["Plugin", "Plugin Name", "Family", "Severity", "IP Address", "Protocol", "Port", "Exploit?", "Repository", "MAC Address", "DNS Name", "NetBIOS Name",
           "Operating System", "Plugin Text", "Synopsis", "Description", "Solution", "See Also", "CVE", "Cross References", "STIG Severity", "CVSS V2 Base Score",
           "CVSS V3 Base Score", "First Discovered", "Last Observed", "Vuln Publication Date", "Patch Publication Date", "Plugin Modification Date"]
_INDEX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_*-]{0,79}$")


# --------------------------------------------------------------------------- #
# Where it is read from
# --------------------------------------------------------------------------- #
def options() -> dict:
    """{"index", "days"}: which index holds Tenable.sc's records, and how many days of it are looked at."""
    from core.models import Setting

    row = Setting.objects.filter(key=KEY).first()
    kept = row.value if row and isinstance(row.value, dict) else {}
    index = str(kept.get("index") or DEFAULT_INDEX).strip()
    try:
        days = max(1, min(int(kept.get("days") or DEFAULT_DAYS), 365))
    except (TypeError, ValueError):
        days = DEFAULT_DAYS
    return {"index": index if _INDEX.match(index) else DEFAULT_INDEX, "days": days}


def save_options(index: str, days) -> tuple[dict, str]:
    """Keep the index and the days. Returns (what was kept, a problem or '')."""
    from core.models import Setting

    index = (index or "").strip()
    if not _INDEX.match(index):
        return options(), "An index name is letters, digits, _ and - (a * stands for any)."
    try:
        days = max(1, min(int(days), 365))
    except (TypeError, ValueError):
        return options(), "The days are a number from 1 to 365."
    Setting.objects.update_or_create(key=KEY, defaults={"value": {"index": index, "days": days}})
    return {"index": index, "days": days}, ""


def _names(what: str) -> str:
    """The names a value goes by, as the arguments of a coalesce() (a name with a dot in it is quoted, as SPL wants a
    field so named)."""
    return ", ".join(f"'{name}'" if "." in name else name for name in FIELDS[what])


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def list_search(index: str = DEFAULT_INDEX) -> str:
    """One row per repository: how many hosts it holds records of, how many records, when the newest arrived."""
    return (f"search index={index} | eval repository=coalesce({_names('repository')}, {_quote(NO_REPOSITORY)}) "
            f"| eval rr_host=coalesce({_names('ip')}, {_names('dns')}, host) "
            "| stats dc(rr_host) as hosts count as records max(_time) as latest by repository | sort repository")


def detail_search(index: str, repository: str) -> str:
    """The newest record of every finding of every host of one repository. The repository is named in the search
    itself where it has a name (Splunk then looks only at the records that hold the word), and held to exactly."""
    wanted = _quote(repository)
    named = "" if repository == NO_REPOSITORY else " (" + " OR ".join(f"{_quote(name)}={wanted}" for name in FIELDS["repository"]) + ")"
    table = " ".join(_quote(name) if "." in name else name for names in FIELDS.values() for name in names)
    return (f"search index={index}{named} | eval rr_repository=coalesce({_names('repository')}, {_quote(NO_REPOSITORY)}) | search rr_repository={wanted} "
            f"| eval rr_host=coalesce({_names('ip')}, {_names('dns')}, host), rr_plugin=coalesce({_names('plugin')}, \"0\"), "
            f"rr_port=coalesce({_names('port')}, \"0\"), rr_protocol=coalesce({_names('protocol')}, \"\") "
            f"| dedup rr_host rr_plugin rr_port rr_protocol sortby -_time | table _time host {table}")


# --------------------------------------------------------------------------- #
# One record, whatever its fields are called
# --------------------------------------------------------------------------- #
def _text(value) -> str:
    if isinstance(value, (list, tuple)):
        value = next((item for item in value if str(item or "").strip()), "")
    return "" if value is None else str(value).strip()


def pick(row: dict, what: str) -> str:
    for name in FIELDS[what]:
        found = _text(row.get(name))
        if found:
            return found
    return ""


def _day(value: str) -> str:
    """A moment Tenable.sc keeps as seconds since 1970 (or -1 for none), as a day; a date that is written out stays."""
    text = (value or "").strip()
    if not text or text in ("-1", "0"):
        return ""
    try:
        stamp = float(text)
    except ValueError:
        return text[:10]
    if stamp <= 0:
        return ""
    try:
        return datetime.fromtimestamp(stamp, dt_timezone.utc).date().isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def severity_of(row: dict) -> int | None:
    """0 (information) to 4 (critical), or None for a record that says nothing of how severe it is."""
    number = pick(row, "severity_id")
    if number.isdigit() and int(number) <= 4:
        return int(number)
    for name in FIELDS["severity"]:
        word = _text(row.get(name)).lower()
        if word in SEVERITY:
            return SEVERITY[word]
        if word.isdigit() and int(word) <= 4:
            return int(word)
    return None


def normal(row: dict) -> dict | None:
    """One record as this program reads it, or None for one that names no host."""
    ip, dns = pick(row, "ip"), pick(row, "dns")
    host = ip or dns or _text(row.get("host"))
    if not host:
        return None
    last = pick(row, "last") or _text(row.get("_time"))
    return {
        "host": host, "ip": ip if re.match(r"^[0-9a-fA-F:.]+$", ip) else "", "dns": dns, "netbios": pick(row, "netbios").rsplit("\\", 1)[-1], "mac": pick(row, "mac"),
        "os": pick(row, "os"), "plugin": pick(row, "plugin"), "name": pick(row, "name"), "family": pick(row, "family"), "severity": severity_of(row),
        "port": pick(row, "port") or "0", "protocol": pick(row, "protocol"), "cve": pick(row, "cve"), "xref": pick(row, "xref"), "stig": pick(row, "stig"),
        "cvss2": pick(row, "cvss2"), "cvss3": pick(row, "cvss3"), "exploit": pick(row, "exploit"), "synopsis": pick(row, "synopsis"),
        "description": pick(row, "description"), "solution": pick(row, "solution"), "see_also": pick(row, "see_also"), "text": pick(row, "text"),
        "first": _day(pick(row, "first")), "last": _day(last) if re.match(r"^-?\d+(\.\d+)?$", last or "") else (last or "")[:10],
        "patch": _day(pick(row, "patch")), "published": _day(pick(row, "published")), "modified": _day(pick(row, "modified")),
        "fixed": pick(row, "state").lower() in ("fixed", "mitigated", "closed") or pick(row, "mitigated") in ("1", "true", "True"),
        "compliance": pick(row, "family_type").lower() == "compliance" or (pick(row, "plugin").isdigit() and int(pick(row, "plugin")) >= COMPLIANCE_FROM),
    }


def write_csv(rows, sink, repository: str) -> dict:
    """Write records as the scan export this program imports (app/vulns/csvscan.py), one line per finding that is open
    and one for every host besides, so that a host with nothing open is still a host that was scanned. What a plugin
    says of itself is written once, with the first of its findings. The checks of a configuration audit are not findings:
    their host was scanned, and they are counted and left out. Returns {"hosts", "findings", "records", "left", "compliance"}."""
    writer = csv.writer(sink)
    writer.writerow(COLUMNS)
    hosts: dict[str, dict] = {}
    described: set[str] = set()
    stats = {"hosts": 0, "findings": 0, "records": 0, "left": 0, "compliance": 0}
    for raw in rows:
        stats["records"] += 1
        record = normal(raw)
        if record is None:
            stats["left"] += 1
            continue
        host = hosts.setdefault(record["host"].lower(), {"record": record, "last": ""})
        host["last"] = max(host["last"], record["last"] or "")
        for name in ("dns", "netbios", "mac", "os", "ip"):
            if record[name] and not host["record"].get(name):
                host["record"][name] = record[name]
        if record["compliance"]:
            stats["compliance"] += 1
            continue
        severity = record["severity"]
        if record["fixed"] or not severity or not record["plugin"].isdigit() or record["plugin"] == "0":
            continue                    # nothing open of it: a line of information, a finding that was fixed, a record of no plugin
        first = record["plugin"] not in described
        described.add(record["plugin"])
        stats["findings"] += 1
        writer.writerow([record["plugin"], record["name"], record["family"], WORD[severity], record["ip"] or record["host"], record["protocol"], record["port"],
                         "Yes" if record["exploit"].lower() in ("yes", "true", "1") else "", repository, record["mac"], record["dns"], record["netbios"], record["os"],
                         record["text"][:4000], record["synopsis"] if first else "", record["description"] if first else "", record["solution"] if first else "",
                         record["see_also"] if first else "", record["cve"], record["xref"], record["stig"], record["cvss2"], record["cvss3"], record["first"],
                         record["last"], record["published"], record["patch"], record["modified"]])
    for host in hosts.values():
        record = host["record"]
        writer.writerow([19506, "Nessus Scan Information", "Settings", "Info", record["ip"] or record["host"], "", 0, "", repository, record["mac"], record["dns"],
                         record["netbios"], record["os"], "", "", "", "", "", "", "", "", "", "", "", host["last"], "", "", ""])
    stats["hosts"] = len(hosts)
    return stats


# --------------------------------------------------------------------------- #
# The repositories, and which ATO each is
# --------------------------------------------------------------------------- #
def repo_key(name: str) -> str:
    from conmon import mapping

    return mapping.system_key(name) or (name or "").strip().lower()[:200]


def note(connection, rows: list[dict], now=None) -> dict:
    """Keep the list of repositories as Splunk has it now, and give every repository that is called as an ATO is called
    to that ATO. Returns {"found", "matched": [names], "waiting": [names], "assigned", "held"}."""
    from conmon import mapping
    from conmon.sync import Systems

    from .models import ScRepository

    now = now or timezone.now()
    known = {repo.key: repo for repo in ScRepository.objects.filter(connection=connection)}
    own = Systems().own
    matched, seen = [], set()
    for row in rows:
        name = _text(row.get("repository"))
        if not name:
            continue
        key = repo_key(name)
        seen.add(key)
        try:
            hosts, records = int(float(_text(row.get("hosts")) or 0)), int(float(_text(row.get("records")) or 0))
        except ValueError:
            hosts = records = 0
        values = {"name": name[:200], "hosts": hosts, "records": records, "last_event_at": mapping.moment(row.get("latest")), "seen_at": now, "gone": False}
        repo = known.get(key)
        if repo is None:
            repo = known[key] = ScRepository.objects.create(connection=connection, key=key, **values)
        else:
            for field, value in values.items():
                setattr(repo, field, value)
            repo.save(update_fields=list(values))
        if repo.system_id is None and not repo.hold and name != NO_REPOSITORY and own.get(mapping.system_key(name)):
            ScRepository.objects.filter(pk=repo.pk).update(system_id=own[mapping.system_key(name)], matched=True)
            repo.system_id, repo.matched = own[mapping.system_key(name)], True
            matched.append(name)
    ScRepository.objects.filter(connection=connection).exclude(key__in=seen).update(gone=True)
    rows_now = [repo for repo in known.values() if repo.key in seen]
    return {"found": len(rows_now), "matched": matched, "waiting": sorted(repo.name for repo in rows_now if repo.system_id is None and not repo.hold),
            "assigned": sum(1 for repo in rows_now if repo.system_id), "held": sum(1 for repo in rows_now if repo.hold and repo.system_id is None)}


def due(connection=None) -> list:
    """The repositories that have an ATO and hold records newer than what was last pulled."""
    from .models import ScRepository

    found = ScRepository.objects.filter(gone=False).exclude(system=None).select_related("system", "connection")
    if connection is not None:
        found = found.filter(connection=connection)
    return [repo for repo in found if repo.last_event_at is not None and (repo.pulled_event_at is None or repo.last_event_at > repo.pulled_event_at)]


def pull(repo, username: str = "") -> dict:
    """Queue the import of a repository's findings into its ATO. The search runs in the import itself (`collect`), in
    the background. Returns {"ok", "error", "job"}."""
    from ingest.models import Job
    from ingest.views import start_job

    from .models import ScRepository

    if repo.system_id is None:
        return {"ok": False, "error": f"{repo.name} has no ATO yet: choose one first.", "job": None}
    running = Job.objects.filter(pk=repo.job_id, status__in=[Job.Status.QUEUED, Job.Status.RUNNING, Job.Status.STAGING]).first() if repo.job_id else None
    if running is not None:
        return {"ok": True, "error": "", "job": running, "already": True}
    job = Job.objects.create(kind=Job.Kind.IMPORT, status=Job.Status.STAGING, system=repo.system, username=username or "schedule",
                             label=f"Tenable.sc repository {repo.name} (from Splunk) into {repo.system.acronym}"[:200],
                             options={"origin": "splunk_sc", "repository": repo.pk, "complete": True})
    ScRepository.objects.filter(pk=repo.pk).update(job=job, message="")
    repo.job = job
    start_job(job, wait_seconds=0)
    return {"ok": True, "error": "", "job": job}


def collect(job, transport=None) -> dict:
    """Bring a repository's findings into its import job: run the search, and store what it returns as the job's file.
    Raises ingest.pipeline.ImportProblem with the reason when it cannot. Returns what was found, for the job's summary."""
    from conmon import sync
    from ingest import pipeline

    from .models import ScRepository

    repo = ScRepository.objects.filter(pk=(job.options or {}).get("repository")).select_related("connection").first()
    if repo is None:
        raise pipeline.ImportProblem("The repository this import was for is no longer listed.")
    chosen = options()
    newest = repo.last_event_at
    try:
        client = sync.client_for(repo.connection, transport)
        rows, truncated = client.search(detail_search(chosen["index"], repo.name), earliest=f"-{chosen['days']}d", max_rows=MAX_ROWS)
    except Exception as exc:  # noqa: BLE001 - whatever Splunk or the connection says is what the import says
        ScRepository.objects.filter(pk=repo.pk).update(message=str(exc)[:1000])
        raise pipeline.ImportProblem(f"Splunk could not be asked for {repo.name}: {exc}") from exc
    with tempfile.TemporaryFile("w+", encoding="utf-8", newline="") as text:
        stats = write_csv(rows, text, repo.name)
        if not stats["hosts"]:
            message = (f"Splunk holds no record of a host of {repo.name} in index {chosen['index']} in the last {chosen['days']} days"
                       + (f" ({stats['records']} records name no host)." if stats["records"] else "."))
            ScRepository.objects.filter(pk=repo.pk).update(message=message)
            raise pipeline.ImportProblem(message)
        text.seek(0)
        data = io.BytesIO(text.read().encode("utf-8"))
    name = re.sub(r"[^A-Za-z0-9._ -]+", "_", repo.name)[:120].strip(" .") or "repository"
    pipeline.store(job, data, f"{name} (Tenable.sc repository, from Splunk).csv", origin=f"Splunk index {chosen['index']}, repository {repo.name}")
    note_text = (f"{stats['findings']:,} open findings on {stats['hosts']:,} hosts"
                 + (f"; {stats['compliance']:,} checks of a configuration audit left out (they are not vulnerabilities)" if stats["compliance"] else "")
                 + (f"; only the first {MAX_ROWS:,} records were taken" if truncated else ""))
    ScRepository.objects.filter(pk=repo.pk).update(pulled_at=timezone.now(), pulled_event_at=newest, message=note_text)
    return {**stats, "truncated": truncated, "index": chosen["index"], "days": chosen["days"]}


def after_listing(connection, rows: list[dict], now=None, start: bool = True) -> dict:
    """What follows a reading of the list of repositories: keep it, match what can be matched, and queue the import of
    every repository that has an ATO and something new."""
    told = note(connection, rows, now)
    queued = []
    if start:
        for repo in due(connection):
            if pull(repo)["ok"]:
                queued.append(repo.name)
    return {**told, "queued": queued}
