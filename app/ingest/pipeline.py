"""The import pipeline: store what was uploaded, work out what each file is, import it.

One import is one job, whatever it holds: a .zip baseline of checklists, a few .nessus scans, a
POA&M export, a software baseline workbook, or a mix; uploaded, or taken from a folder the person
named (ingest/folders.py). The job

  0. for a folder: finds the evidence files under it and copies in what is new or has changed,
  1. unpacks archives (members are stored under generated names; nothing is written to a path a
     member chose),
  2. identifies every file by its content,
  3. saves the before-image of the data those kinds of file can change (core/undo.py), so the whole
     upload can be undone in one step,
  4. imports each file in its own transaction: a bad file fails alone,
  5. records what changed.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.db import connection
from django.utils import timezone

from accounts.models import User
from core import undo
from core.audit import audit
from core.models import DataVersion
from conmon.sync import FeedProblem
from core.tabular import SheetError, read_sheets
from poam.emass import PoamImportError, looks_like_poam, read_poam_sheet, replace_poam
from software.parsers import SoftwareParseError, parse_report
from software.services import import_report
from stigs.export import keep_source
from stigs.inspec import looks_like_inspec, parse_inspec
from stigs.parsers import ChecklistParseError, parse_ckl, parse_cklb, parse_xccdf
from stigs.services import adopt_library_identity, cci_pks, import_checklist, register_benchmarks
from vulns import csvscan
from vulns.parsers import NessusParseError
from vulns.services import import_nessus

from . import archives
from .models import ImportFile, Job

log = logging.getLogger(__name__)

CKL, CKLB, XCCDF, INSPEC, NESSUS, POAM, SOFTWARE, SHEET, ZIP = "ckl", "cklb", "xccdf", "inspec", "nessus", "poam", "software", "sheet", "zip"
NESSUS_CSV, DATASET, NETWORK = "nessuscsv", "dataset", "network"
KIND_LABEL = {CKL: "STIG checklist (.ckl)", CKLB: "STIG checklist (.cklb)", XCCDF: "SCAP / XCCDF results or a STIG",
              INSPEC: "CINC Auditor / InSpec results", NESSUS: "Nessus scan", NESSUS_CSV: "Scan results (CSV export)", POAM: "eMASS POA&M",
              SOFTWARE: "Software baseline", DATASET: "Monitoring export (Qmulos / Splunk)", NETWORK: "Network evidence (a device's output, nmap)", ZIP: "Archive"}
# The data of the ATO a kind of file changes: what is saved before the import, so that it can be undone. A monitoring
# export changes none of it (conmon/ keeps what the monitoring platform said apart from the evidence).
GROUP_FOR = {CKL: "stig", CKLB: "stig", XCCDF: "stig", INSPEC: "stig", NESSUS: "vuln", NESSUS_CSV: "vuln", POAM: "poam", SOFTWARE: "software"}
GROUP_LABEL = {"stig": "STIG checklists", "vuln": "vulnerability scans", "poam": "POA&M", "software": "software baseline"}
ARCHIVE_EXTENSIONS = {".zip", ".tar", ".tgz", ".gz", ".bz2", ".tbz2", ".tbz", ".xz", ".txz", ".7z", ".rar"}
# What a device's output and a scan of a network are saved as: read only where the words in them are recognised (netparse).
TEXT_EXTENSIONS = {".txt", ".log", ".cfg", ".conf", ".config", ".gnmap", ".nmap", ".out", ".cli"}
IMPORTABLE_EXTENSIONS = {".ckl", ".cklb", ".nessus", ".xml", ".json", ".xlsx", ".xlsm", ".csv", ".tsv"} | TEXT_EXTENSIONS | ARCHIVE_EXTENSIONS
SNIFF_BYTES = 64 * 1024
MAX_ZIP_MEMBERS = 5000
MAX_ZIP_BYTES = 8 * 1024**3
MAX_ZIP_DEPTH = 3
SUPPORTED = (
    "STIG checklists (.ckl, .cklb, SCAP / XCCDF and ARF result .xml, CINC Auditor / InSpec result .json), a STIG itself (the .zip "
    "DISA or a vendor publishes, or its -xccdf.xml), Nessus / ACAS scans (.nessus) and scan results exported as .csv, an eMASS "
    "POA&M export (.xlsx, .xlsm or .csv), software baseline reports (.xlsx or .csv), exports of a monitoring platform "
    "(Qmulos / Splunk .csv or .json), network evidence (a Cisco show tech-support or configuration, a Juniper, Palo Alto, Fortinet or "
    "Check Point configuration, nmap's XML output), and archives of any of "
    "those (.zip, .tar, .tar.gz, .tgz, .gz)"
)
USER_ERRORS = (ChecklistParseError, NessusParseError, PoamImportError, SoftwareParseError, SheetError, FeedProblem)


class ImportProblem(ValueError):
    """An import that cannot proceed for a reason the person uploading can fix."""


# --------------------------------------------------------------------------- #
# Storage
# --------------------------------------------------------------------------- #
def safe_name(name: str) -> str:
    base = os.path.basename((name or "upload").replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._") or "upload"
    return base[-150:]


def job_dir(job: Job) -> Path:
    return Path(settings.UPLOAD_DIR) / f"job-{job.pk}"


def store(job: Job, fileobj, name: str, *, archive: str = "", origin: str = "", limit: int | None = None,
          modified: float | None = None) -> ImportFile:
    """Copy a readable binary stream into the job's folder and register it.

    `origin` is where the file lay under the folder it is imported from. With `limit`, a stream that turns out longer
    (a compressed file does not say how large it will be) is dropped and ImportProblem raised. `modified` is when the
    original was last changed (in its folder, or as its archive records it): the copy is given that time, which is what
    the files of an import are put in order by (written_at).
    """
    folder = job_dir(job)
    folder.mkdir(parents=True, exist_ok=True)
    row = ImportFile.objects.create(job=job, name=os.path.basename((name or "upload").replace("\\", "/"))[:255] or "upload", archive=archive[:255],
                                    origin=origin)
    relative = Path(f"job-{job.pk}") / f"{row.pk}__{safe_name(name)}"
    target = Path(settings.UPLOAD_DIR) / relative
    digest = hashlib.sha256()
    size = 0
    chunks = fileobj.chunks() if hasattr(fileobj, "chunks") else iter(lambda: fileobj.read(1024 * 1024), b"")
    try:
        with open(target, "wb") as out:
            for chunk in chunks:
                if not chunk:
                    break
                size += len(chunk)
                if limit is not None and size > limit:
                    raise ImportProblem(f"{row.name} unpacks to more than {limit // (1024 * 1024):,} MB.")
                out.write(chunk)
                digest.update(chunk)
    except Exception:
        target.unlink(missing_ok=True)
        row.delete()
        raise
    if modified and modified > 0:
        stamp = min(float(modified), time.time())       # (a clock that ran ahead does not make a file the newest for ever)
        try:
            os.utime(target, (stamp, stamp))
        except (OSError, OverflowError, ValueError):
            pass                                        # the copy keeps the time it was made: it is read where it arrived
    row.stored_path, row.size, row.sha256 = str(relative), size, digest.hexdigest()
    row.save(update_fields=["stored_path", "size", "sha256"])
    return row


def written_at(row: ImportFile) -> float:
    """When the file a row stands for was last changed, as far as the import can tell: the time of its original where
    it came out of a folder or an archive, the moment it arrived where a browser sent it."""
    try:
        return row.absolute_path.stat().st_mtime
    except OSError:
        return 0.0


def cleanup(job: Job) -> None:
    shutil.rmtree(job_dir(job), ignore_errors=True)


# --------------------------------------------------------------------------- #
# Identification
# --------------------------------------------------------------------------- #
_XML_PROLOG = re.compile(rb"\A(?:\s+|<\?.*?\?>|<!--.*?-->|<!DOCTYPE[^>]*>)*", re.S)
_XML_ROOT = re.compile(rb"\A<(?:[A-Za-z_][\w.\-]*:)?([A-Za-z_][\w.\-]*)")
_XML_KINDS = {
    b"CHECKLIST": CKL,
    b"NessusClientData_v2": NESSUS,
    b"Benchmark": XCCDF,
    b"TestResult": XCCDF,
    b"asset-report-collection": XCCDF,
    b"data-stream-collection": XCCDF,
}


def _as_utf8(head: bytes) -> bytes:
    """Sniffing works on UTF-8; Windows PowerShell writes redirected output as UTF-16."""
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return head.decode("utf-16", "ignore").encode("utf-8")
        except UnicodeError:
            return head
    return head[3:] if head[:3] == b"\xef\xbb\xbf" else head


def _network_words(text: bytes) -> bool:
    """Is this the output of a network device, or of a scan of a network (validation/netparse)?"""
    from validation import netparse

    try:
        return bool(netparse.whose(netparse.decode(text).replace("\r\n", "\n")))
    except Exception:  # noqa: BLE001 - a file that cannot even be looked at is simply not this
        return False


def _tool_log(head: bytes, name: str) -> bool:
    """(5.7) The log a tool keeps of its own run, which is never evidence whatever it quotes: Evaluate-STIG writes one
    beside its checklists (Evaluate-STIG.log, in the format of Microsoft's log viewer, each line `<![LOG[...]LOG]!>`),
    and a log of a scan of a switch quotes the switch's configuration line by line."""
    base = Path(name.replace("\\", "/")).name.lower()
    start = head.lstrip(b"\xef\xbb\xbf\xff\xfe \t\r\n")[:4096]
    if start.startswith(b"<![LOG[") or start.replace(b"\x00", b"").startswith(b"<![LOG["):
        return True
    return base.startswith("evaluate-stig") and Path(base).suffix in TEXT_EXTENSIONS


def sniff(head: bytes, name: str) -> str | None:
    """What a file is, from its first bytes (and its name only where the content cannot say). None: nothing we import."""
    ext = Path(name).suffix.lower()
    if _tool_log(head, name):
        return None
    fmt = archives.archive_format(head)
    if fmt == archives.ZIP and (ext in (".xlsx", ".xlsm") or b"[Content_Types].xml" in head[:8192] or b"xl/workbook" in head[:8192]):
        return SHEET
    if fmt is not None:
        return ZIP          # every kind of archive is opened by `expand`, which says so when it cannot be
    text = _as_utf8(head).lstrip()
    if text[:1] == b"<":
        body = text[_XML_PROLOG.match(text).end():]
        m = _XML_ROOT.match(body)
        root = m.group(1) if m else b""
        if root in (b"nmaprun", b"config") and _network_words(text):
            return NETWORK                  # nmap's XML output, or a Palo Alto configuration
        return _XML_KINDS.get(root)
    if text[:1] in (b"{", b"["):
        if b'"stigs"' in text and any(k in text for k in (b'"stig_name"', b'"rule_id_src"', b'"group_id"', b'"target_data"', b'"cklb_version"')):
            return CKLB
        if looks_like_inspec(text):
            return INSPEC
        from conmon import files as monitoring

        if monitoring.looks_like_export(text, name):
            return DATASET
        return NETWORK if text[:1] == b"{" and not text.lstrip(b"{ \r\n\t").startswith(b'"') and _network_words(text) else None      # ("{master:0}" before a Junos prompt)
    if ext in (".csv", ".tsv"):
        return SHEET
    return NETWORK if _network_words(text) else None


def classify_sheet(data: bytes, name: str):
    """A spreadsheet is scan results, a POA&M, a software baseline report or an export of the monitoring platform:
    decide by its columns. Returns (kind, parsed); `parsed` is None for the kinds that are read when they are imported."""
    sheets = read_sheets(data, name)
    for _title, rows in sheets:
        # First: an export of scan results also has a Description and a Severity column, which is all a POA&M needs.
        if csvscan.looks_like_scan(rows):
            return NESSUS_CSV, None
    for _title, rows in sheets:
        if looks_like_poam(rows):
            items, info = read_poam_sheet(rows)
            return POAM, (items, info)
    try:
        return SOFTWARE, parse_report(data, name)
    except SoftwareParseError:
        pass
    from conmon import files as monitoring

    if monitoring.looks_like_table(sheets, name):
        return DATASET, None
    raise ImportProblem(
        "Not recognised as scan results, an eMASS POA&M export, a software baseline report or a monitoring export. Scan results "
        "need Plugin, Host and Severity columns; a POA&M a weakness description column; a software baseline a Software Name column."
    )


# --------------------------------------------------------------------------- #
# Archives
# --------------------------------------------------------------------------- #
def _skip_member(member_name: str, base: str) -> bool:
    parts = [p.lower() for p in member_name.replace("\\", "/").split("/")]
    # macOS resource forks, and the folder Evaluate-STIG moves files to when they fail its own validation.
    return not base or base.startswith(".") or "__macosx" in parts or "bad_ckl" in parts


def _drop(rows: list[ImportFile]) -> None:
    for child in rows:
        try:
            child.absolute_path.unlink(missing_ok=True)
        except OSError:
            pass
        child.delete()


def expand(job: Job, row: ImportFile, depth: int = 0, spent: dict | None = None) -> tuple[int, list[str]]:
    """Register the importable members of an archive as files of the job. Returns (how many, what was left out).

    An archive that cannot be read through to its end contributes nothing: what had been taken out of it is dropped.
    The limits on files and bytes are for the archive and every archive in it together (`spent`).
    """
    ignored: list[str] = []
    added = 0
    taken: list[ImportFile] = []
    spent = spent if spent is not None else {"files": 0, "bytes": 0}
    with open(row.absolute_path, "rb") as fh:
        fmt = archives.archive_format(fh.read(SNIFF_BYTES))
    packed = written_at(row) or None            # a member the archive gives no time for is as old as the archive itself
    try:
        for member in archives.members(row.absolute_path, fmt, row.name):
            spent["files"] += 1
            if spent["files"] > MAX_ZIP_MEMBERS:
                raise ImportProblem(f"The archive has more than {MAX_ZIP_MEMBERS:,} files; split it into smaller archives.")
            base = os.path.basename(member.name)
            if _skip_member(member.name, base):
                continue
            ext = Path(base).suffix.lower()
            if ext not in IMPORTABLE_EXTENSIONS:
                ignored.append(base)
                continue
            if member.encrypted:
                ignored.append(f"{base} (encrypted)")
                continue
            spent["bytes"] += member.size or 0
            if spent["bytes"] > MAX_ZIP_BYTES:
                raise ImportProblem("The archive expands to more than 8 GiB; split it into smaller archives.")
            stream = member.open()
            if stream is None:
                continue
            try:
                head = stream.read(SNIFF_BYTES)
                kind = sniff(head, base)
                if kind is None:
                    ignored.append(base)
                    continue
                if kind == ZIP and depth + 1 >= MAX_ZIP_DEPTH:
                    ignored.append(f"{base} (archive nested too deeply)")
                    continue
                child = store(job, archives.Prefixed(head, stream), base, archive=row.name, limit=MAX_ZIP_BYTES - spent["bytes"] + (member.size or 0),
                              modified=member.modified or packed)
            finally:
                stream.close()
            taken.append(child)
            if member.size is None:
                spent["bytes"] += child.size
            if kind == ZIP:
                try:
                    more, more_ignored = expand(job, child, depth + 1, spent)
                except ImportProblem as exc:
                    _finish_file(child, ImportFile.Status.FAILED, str(exc), kind=ZIP)
                    continue
                _finish_file(child, ImportFile.Status.DONE, "", {"type": "zip", "files": more, "ignored": more_ignored[:40]}, kind=ZIP)
                added += more
                ignored.extend(more_ignored)
            else:
                added += 1
    except archives.ArchiveProblem as exc:
        _drop(taken)
        raise ImportProblem(str(exc)) from exc
    except ImportProblem:
        _drop(taken)
        raise
    except archives.DAMAGED as exc:
        # found while a member was being read, not while the archive was opened: cut short, or corrupt inside
        _drop(taken)
        raise ImportProblem(f"The archive is damaged or cut short ({exc.__class__.__name__}: {exc}).") from exc
    return added, ignored


# --------------------------------------------------------------------------- #
# Importing one file
# --------------------------------------------------------------------------- #
def _finish_file(row: ImportFile, status: str, message: str = "", summary: dict | None = None, kind: str | None = None) -> None:
    row.status = status
    row.message = message
    if summary is not None:
        row.summary = summary
    if kind is not None:
        row.kind = kind
    row.save(update_fields=["status", "message", "summary", "kind"])


def _merge_checklists(summaries: list[dict]) -> dict:
    if len(summaries) == 1:
        return summaries[0]
    merged = {"type": "checklist", "asset": ", ".join(dict.fromkeys(s["asset"] for s in summaries)), "stigs": [], "warnings": [],
              "asset_created": any(s.get("asset_created") for s in summaries), "format": summaries[0].get("format", "")}
    for s in summaries:
        merged["stigs"].extend(s["stigs"])
        merged["warnings"].extend(w for w in s.get("warnings", []) if w not in merged["warnings"])
    return merged


def _keep(row: ImportFile, fmt: str, summary: dict) -> dict:
    """Keep the uploaded file of checklists that were stored, so that they can be exported whole later (stigs/export.py).

    A file that is identical to the one a checklist on file was imported from changes nothing, and is skipped. Where that
    checklist has no kept file yet (it was imported by a release before 2.4, or its file was cleaned up), this upload
    supplies it: the entry then says so, so that "skipped" does not read as "nothing happened".
    """
    stigs = summary.get("stigs", [])
    stored = any(not entry.get("skipped") and not entry.get("history") for entry in stigs)
    supplies = False
    if not stored and row.sha256 and stigs:
        from stigs.models import Checklist, ChecklistSource

        supplies = (Checklist.objects.filter(file_sha256=row.sha256).exists()
                    and not ChecklistSource.objects.filter(sha256=row.sha256).exists())
    if stored or supplies:
        try:
            kept = keep_source(row.absolute_path.read_bytes(), sha256=row.sha256, fmt=fmt, filename=row.name)
        except OSError:
            log.exception("could not keep the uploaded checklist file %s", row.name)
            return summary
        if not kept:
            summary.setdefault("warnings", []).append(
                "The file is too large to keep: its checklists can be exported, but rebuilt from the results on file.")
        elif supplies:
            for entry in stigs:
                if str(entry.get("skipped") or "").startswith("identical"):
                    entry["skipped"] = f"{entry['skipped']}; the file is now kept, so the checklist is exported field for field"
    return summary


def _held(row: ImportFile, system, parsed) -> None:
    """Evidence that was uploaded for particular systems (a deployment's, or one system's: artifacts/services.py) is
    written to those systems and to no other. A checklist of a machine that is not one of them is refused here, by
    name, before anything is written. Where the person said the file is of the one system it was uploaded for, whatever
    name it gives the host, the checklist is taken as that system's (`bind`)."""
    options = row.job.options or {}
    allowed = options.get("assets")
    if allowed is None:
        return
    from core.models import Asset

    bound = options.get("bind")
    if bound:
        asset = Asset.objects.filter(pk=bound, system=system).first()
        if asset is not None:
            parsed.host_name, parsed.host_fqdn, parsed.host_ip = asset.hostname, asset.fqdn or "", asset.ip_address or parsed.host_ip
            return
    named = parsed.host_name or parsed.host_fqdn or parsed.host_ip
    if not named:
        raise ImportProblem("The checklist names no host, so it cannot be tied to a system. Upload it for the system it is of, and say that it is that system's.")
    found = Asset.locate(system, hostname=parsed.host_name, fqdn=parsed.host_fqdn, ip=parsed.host_ip)
    if found is None or found.pk not in allowed:
        raise ImportProblem(f"The checklist is of {named}, which is not " + ("the system it was uploaded for" if len(allowed) == 1 else "a system of this deployment")
                            + ". Nothing was imported from it: add that system to the deployment, upload the file for the system it is of, or (where the host is "
                              "merely named differently in the file) say that it is that system's.")


def _saved(row: ImportFile):
    """When the file was last saved, as a time (None where it cannot be told)."""
    stamp = written_at(row)
    return datetime.fromtimestamp(stamp, tz=timezone.get_current_timezone()) if stamp else None


def _import_one(row: ImportFile, system, parsed_sheets: dict, pks: dict) -> dict:
    path = row.absolute_path
    if row.kind in (CKL, CKLB):
        with open(path, "rb") as fh:
            parsed = (parse_cklb if row.kind == CKLB else parse_ckl)(fh)
        _held(row, system, parsed)
        return _keep(row, row.kind, import_checklist(parsed, system=system, filename=row.name, sha256=row.sha256, pks=pks, dated=_saved(row)))
    if row.kind == XCCDF:
        with open(path, "rb") as fh:
            results, library = parse_xccdf(fh, row.name)
        if not results:
            # The STIG itself, DISA's or a vendor's: its rules and CCIs go into the library, so checklists of it read
            # against the controls and its release is known. Nothing of the ATO changes. Rules every program shares are
            # replaced only by an ISSM or an administrator.
            username = getattr(row.job, "username", "") or ""
            replaces = User.objects.filter(username=username, role__in=("issm", "admin")).exists()
            summary = register_benchmarks(library, pks, replaces=replaces)
            for entry in summary["benchmarks"]:
                if replaces and entry["updated"]:
                    audit(None, "stig.updated", entry["stig"], username=username, was=entry["was"], version=entry["version"], rules=entry["rules"])
            return summary
        for found in results:
            _held(row, system, found)
        merged = _merge_checklists([import_checklist(p, system=system, filename=row.name, sha256=row.sha256, pks=pks, dated=_saved(row)) for p in results])
        return _keep(row, results[0].fmt, merged)
    if row.kind == INSPEC:
        with open(path, "rb") as fh:
            results = parse_inspec(fh, row.name)
        for found in results:
            _held(row, system, found)
        recognised = [adopt_library_identity(stig) for parsed in results for stig in parsed.stigs]
        merged = _merge_checklists([import_checklist(p, system=system, filename=row.name, sha256=row.sha256, pks=pks, dated=_saved(row)) for p in results])
        if not all(recognised):
            merged.setdefault("warnings", []).append(
                "The scan profile is not one of a STIG in the library: its results are stored under the profile's own name, "
                "and read against the controls through the CCIs the profile cites.")
        return _keep(row, "inspec", merged)
    if row.kind == NESSUS:
        # a result pulled from Tenable.sc may be applied to an ATO with only some of its hosts (vulns/tenable.py): the
        # same file with other hosts is then another import, so the hosts are part of what tells it apart
        wanted = ((row.job.options or {}).get("hosts") or "").strip()
        only, digest = None, row.sha256
        if wanted:
            import hashlib

            from vulns import tenable

            only = tenable.host_filter(wanted)
            digest = hashlib.sha256(f"{row.sha256}|{wanted}".encode("utf-8")).hexdigest() if only is not None else row.sha256
        allowed = (row.job.options or {}).get("assets")
        if allowed is not None:
            # The evidence of a deployment: a host of the scan is read when it is one of the deployment's systems, as the
            # importer itself would find it (by its name, else by its address), and no other host is. So the scan of a
            # whole network, uploaded for a deployment, makes no record of a machine that is not part of it.
            from core.models import Asset

            wanted_ids = set(allowed)

            def only(name: str = "", ip: str = "", fqdn: str = "") -> bool:        # noqa: F811 - the stricter test replaces the one by name
                found = Asset.locate(system, hostname=name, fqdn=fqdn, ip=ip)
                return found is not None and found.pk in wanted_ids
        with open(path, "rb") as fh:
            return import_nessus(fh, system=system, filename=row.name, sha256=digest, only=only)
    if row.kind == NESSUS_CSV:
        parsed_sheets.pop(row.pk, None)
        # an export is what an analyst filtered it to, and closes nothing; what this program itself asked for in full
        # (every finding of every host of a repository) is the whole of what there is, and does
        whole = bool((row.job.options or {}).get("complete"))
        return import_nessus(None, system=system, filename=row.name, sha256=row.sha256, events=csvscan.iter_csv(path.read_bytes(), row.name),
                             partial=not whole)
    if row.kind == DATASET:
        parsed_sheets.pop(row.pk, None)
        from conmon import files as monitoring

        return monitoring.import_export(path.read_bytes(), row.name, system=system, sha256=row.sha256)
    if row.kind == NETWORK:
        from validation import evidence, netparse

        data = path.read_bytes()
        parsed = None
        allowed = (row.job.options or {}).get("assets")
        if allowed is not None:
            # (the evidence of a deployment: a device's output is written to a device of that deployment and to no other)
            from core.models import Asset

            parsed = netparse.read(netparse.decode(data), row.name) if len(data) <= netparse.MAX_BYTES else None
            if parsed is not None and parsed.kind == "device":
                bound = (row.job.options or {}).get("bind")
                target = Asset.objects.filter(pk=bound, system=system).first() if bound else None
                if target is not None:
                    parsed.device = target.hostname
                    parsed.facts["device"]["hostname"] = target.hostname
                else:
                    found = Asset.locate(system, hostname=netparse.common.short(parsed.device), fqdn=parsed.device if "." in parsed.device else "")
                    if found is None or found.pk not in allowed:
                        raise ImportProblem(f"The output is of {parsed.device or 'a device that does not name itself'}, which is not "
                                            + ("the system it was uploaded for" if len(allowed) == 1 else "a system of this deployment")
                                            + ". Nothing was read from it: add that device to the deployment, or upload the file for the device it is of and say that it is that device's.")
        try:
            return evidence.bring_in(system, data, row.name, getattr(row.job, "username", "") or "", sha256=row.sha256, parsed=parsed).summary()
        except evidence.EvidenceProblem as exc:
            raise ImportProblem(str(exc)) from exc
    if row.kind == POAM:
        items, info = parsed_sheets.pop(row.pk, (None, None))
        if items is None:
            _kind, (items, info) = classify_sheet(path.read_bytes(), row.name)
        summary = replace_poam(items, system=system)
        if info.get("ignored_columns"):
            summary["ignored_columns"] = info["ignored_columns"][:20]
        return summary
    if row.kind == SOFTWARE:
        parsed = parsed_sheets.pop(row.pk, None) or parse_report(path.read_bytes(), row.name)
        return import_report(parsed, system=system, filename=row.name, sha256=row.sha256)
    raise ImportProblem(f"Unrecognised file type. Supported: {SUPPORTED}.")


def _skip_reason(summary: dict) -> str:
    """Why an import changed nothing (duplicate or older evidence), or ''."""
    if summary.get("skipped"):
        return str(summary["skipped"])
    stigs = summary.get("stigs")
    if summary.get("type") == "checklist" and stigs and all(s.get("skipped") for s in stigs):
        reasons = list(dict.fromkeys(str(s["skipped"]) for s in stigs))
        return reasons[0] if len(reasons) == 1 else "; ".join(reasons)
    return ""


# --------------------------------------------------------------------------- #
# The job
# --------------------------------------------------------------------------- #
def _headline(system) -> dict:
    from posture.services import headline, scorecard_for

    return headline(scorecard_for(system))


def _aggregate(job: Job) -> dict:
    files = Counter()
    kinds = Counter()
    stig = Counter()
    vuln = Counter()
    library = Counter()
    library_names: list[str] = []
    extra: dict = {}
    older: list[str] = []                   # the days of the scans and checklists that were older than what was on file
    warnings: list[str] = []
    ignored: list[str] = []
    for row in job.files.all():
        s = row.summary or {}
        if row.kind == ZIP:
            ignored.extend(s.get("ignored", []))
            continue
        files[row.status] += 1
        if row.status != ImportFile.Status.DONE:
            continue
        kinds[row.kind] += 1
        for w in s.get("warnings", []):
            if w not in warnings:
                warnings.append(w)
        if s.get("type") == "checklist":
            stig["assets_new"] += 1 if s.get("asset_created") else 0
            for entry in s.get("stigs", []):
                if entry.get("skipped"):
                    continue
                if entry.get("history"):                # older than the one on file: in the timeline
                    stig["history"] += 1
                    older.append(entry.get("dated", ""))
                    continue
                stig["checklists"] += 1
                stig["replaced"] += 1 if entry.get("replaced_previous") else 0
                for name in ("open", "cat1_open", "not_reviewed", "newly_open", "newly_closed", "rules", "unmapped"):
                    stig[name] += entry.get(name, 0) or 0
        elif s.get("type") == "benchmark":
            for entry in s.get("benchmarks", []):
                library["benchmarks"] += 1
                for name in ("rules", "new_rules", "mapped", "derived", "unmapped"):
                    library[name] += entry.get(name, 0) or 0
                library["created"] += 1 if entry.get("created") else 0
                library["updated"] += 1 if entry.get("updated") else 0
                if entry.get("updated") and len(library_names) < 60:
                    library_names.append(f"{entry.get('stig', '')} {entry.get('was', '')} -> {entry.get('version', '')}")
        elif s.get("type") == "nessus":
            vuln["scans"] += 1
            for name in ("hosts", "new_assets", "critical", "high", "medium", "low", "new_findings", "reopened", "fixed", "history_findings"):
                vuln[name] += s.get(name, 0) or 0
            if s.get("history_hosts"):
                vuln["history"] += 1
                older.append(s.get("scan_date", ""))
        elif s.get("type") == "dataset":
            total = extra.setdefault("monitoring", {"files": 0, "rows": 0, "names": []})
            total["files"] += 1
            total["rows"] += s.get("rows", 0) or 0
            total["names"].append(str(s.get("name", ""))[:80])
        elif s.get("type") == "network":
            total = extra.setdefault("network", {"files": 0, "devices": [], "scans": 0, "subnets": []})
            total["files"] += 1
            if s.get("kind") == "device":
                total["devices"].append(str(s.get("device", ""))[:60])
            else:
                total["scans"] += 1
            total["subnets"] = list(dict.fromkeys(total["subnets"] + list(s.get("subnets") or [])))[:40]
        elif s.get("type") == "poam":
            extra["poam"] = {k: v for k, v in s.items() if k not in ("type", "warnings")}
        elif s.get("type") == "software":
            # several reports in one upload (a Linux and a Windows one, typically): add them up
            total = extra.setdefault("software", {"reports": 0, "titles": 0, "unapproved": 0, "names": []})
            total["reports"] += 1
            total["titles"] += s.get("titles", 0) or 0
            total["unapproved"] += s.get("unapproved", 0) or 0
            total["names"].append(str(s.get("report", ""))[:80])
    return {
        "files": {"done": files[ImportFile.Status.DONE], "skipped": files[ImportFile.Status.SKIPPED], "failed": files[ImportFile.Status.FAILED]},
        "kinds": dict(kinds),
        "stig": dict(stig),
        "vuln": dict(vuln),
        "library": {**dict(library), "names": library_names} if library else {},
        **extra,
        "timeline": {"scans": vuln["history"], "checklists": stig["history"], "first": min(older), "last": max(older)} if any(older) else {},
        "warnings": warnings[:25],
        "ignored": ignored[:40],
        "ignored_count": len(ignored),
    }


def _data_files(job: Job) -> int:
    """Files of the job that changed the ATO's own data (a STIG added to the library changes none, nor does an export
    of the monitoring platform)."""
    return sum(1 for row in job.files.filter(status=ImportFile.Status.DONE).exclude(kind=ZIP)
               if (row.summary or {}).get("type") not in ("benchmark", "dataset"))


def _label(job: Job, groups: list[str], done: int) -> str:
    what = ", ".join(GROUP_LABEL[g] for g in groups) or "files"
    system = job.system.acronym if job.system_id else "?"
    where = f" from {job.source_path}" if job.source_path else ""
    return f"Imported {what} into {system}{where} ({done} file{'s' if done != 1 else ''})"[:300]


def run_import(job: Job) -> Job:
    """Carry an import job through to the end. Safe to call again for a job that was interrupted."""
    system = job.system
    if system is None:
        return _fail(job, "The ATO this upload was for no longer exists.")
    try:
        # 0. a folder: find what is new under it and bring it here (once: a job that was interrupted after this goes on
        #    with what it had copied; one interrupted in the middle of it starts the folder again)
        if job.source_path and not (job.summary or {}).get("scan"):
            from . import folders

            if job.files.exists():
                job.files.all().delete()
                cleanup(job)
            try:
                scan = folders.collect(job)
            except ImportProblem as exc:
                return _fail(job, str(exc))
            job.summary = {**(job.summary or {}), "scan": scan}
            job.save(update_fields=["summary"])

        # 0b. a repository of Tenable.sc as Splunk holds it: its findings are asked of Splunk and stored as this job's file
        #     (vulns/scsplunk.py), once, as a folder is
        if (job.options or {}).get("origin") == "splunk_sc" and not (job.summary or {}).get("pulled"):
            from vulns import scsplunk

            if job.files.exists():
                job.files.all().delete()
                cleanup(job)
            try:
                pulled = scsplunk.collect(job)
            except ImportProblem as exc:
                return _fail(job, str(exc))
            job.summary = {**(job.summary or {}), "pulled": pulled}
            job.save(update_fields=["summary"])

        # 1. archives
        for row in list(job.files.filter(status=ImportFile.Status.QUEUED)):
            with open(row.absolute_path, "rb") as fh:
                head = fh.read(SNIFF_BYTES)
            if sniff(head, row.name) == ZIP:
                try:
                    count, ignored = expand(job, row)
                    if not count and not row.origin:
                        raise ImportProblem(f"The archive contains nothing importable. Supported: {SUPPORTED}.")
                    _finish_file(row, ImportFile.Status.DONE, "", {"type": "zip", "files": count, "ignored": ignored[:40]}, kind=ZIP)
                except ImportProblem as exc:
                    _finish_file(row, ImportFile.Status.FAILED, str(exc), kind=ZIP)

        # 2. what is each file
        parsed_sheets: dict = {}
        pending = list(job.files.filter(status=ImportFile.Status.QUEUED))
        for row in pending:
            kind = None
            try:
                with open(row.absolute_path, "rb") as fh:
                    head = fh.read(SNIFF_BYTES)
                kind = sniff(head, row.name)
                if kind is None:
                    raise ImportProblem(f"Unrecognised file type. Supported: {SUPPORTED}.")
                if kind == SHEET:
                    kind, parsed = classify_sheet(row.absolute_path.read_bytes(), row.name)
                    parsed_sheets[row.pk] = parsed
                row.kind = kind
                row.save(update_fields=["kind"])
            except (ImportProblem, *USER_ERRORS) as exc:
                if (kind == SHEET and row.archive) or (kind in (None, SHEET) and row.origin):
                    # A file that merely sits in the archive or the folder (DISA's STIG packages carry cross-reference and
                    # readiness workbooks; a share holds whatever people keep there): not evidence, and not a failure.
                    _finish_file(row, ImportFile.Status.SKIPPED, "Not evidence: not scan results, a POA&M export, a software baseline report "
                                                                 "or a monitoring export.")
                else:
                    _finish_file(row, ImportFile.Status.FAILED, str(exc))
            except OSError as exc:
                _finish_file(row, ImportFile.Status.FAILED, f"The uploaded file could not be read: {exc}")
        pending = [row for row in pending if row.status == ImportFile.Status.QUEUED]
        groups = sorted({GROUP_FOR[row.kind] for row in pending if row.kind in GROUP_FOR}, key=list(GROUP_LABEL).index)
        job.total = job.files.exclude(kind=ZIP).count()
        job.done = job.files.exclude(kind=ZIP).exclude(status=ImportFile.Status.QUEUED).count()
        job.phase = "importing"
        job.save(update_fields=["total", "done", "phase"])
        if not pending and not job.action_id:
            return _finish(job, before=None)

        # 3. the before-image (once: a resumed job keeps the one it took)
        if not job.action_id:
            before = _headline(system)
            job.action = undo.begin(username=job.username, kind="import", label=f"Import into {system.acronym}", system=system, groups=groups)
            job.summary = {**(job.summary or {}), "before": before, "groups": groups}
            job.save(update_fields=["action", "summary"])

        # 4. import, the oldest file first. Where two files say different things of one host (this quarter's checklist
        #    in the folder and last quarter's in an archive beside it, two exports of the POA&M), what is read last is
        #    what stays on file, and that has to be the newer one: a checklist kept by hand and a POA&M export carry no
        #    date inside that could settle it. A file's time is its own in the folder or the archive it came out of;
        #    files a browser sent together have the times they arrived at, and keep that order.
        pending.sort(key=lambda row: (written_at(row), row.pk))
        pks = cci_pks()
        for row in pending:
            try:
                summary = _import_one(row, system, parsed_sheets, pks)
                reason = _skip_reason(summary)
                if reason:
                    _finish_file(row, ImportFile.Status.SKIPPED, reason[0].upper() + reason[1:], summary)
                else:
                    _finish_file(row, ImportFile.Status.DONE, "", summary)
            except (ImportProblem, *USER_ERRORS) as exc:
                _finish_file(row, ImportFile.Status.FAILED, str(exc))
            except Exception as exc:  # a bug or an environmental failure: this file fails, the job goes on
                log.exception("import job %s: %s crashed", job.pk, row.name)
                _finish_file(row, ImportFile.Status.FAILED, f"Unexpected error ({exc.__class__.__name__}): {exc}")
            Job.objects.filter(pk=job.pk).update(done=job.done + 1)
            job.done += 1
        return _finish(job, before=(job.summary or {}).get("before"))
    except Exception as exc:
        log.exception("import job %s failed", job.pk)
        return _fail(job, f"Unexpected error ({exc.__class__.__name__}): {exc}")


def _finish(job: Job, *, before: dict | None) -> Job:
    summary = _aggregate(job)
    done = summary["files"]["done"]
    changed = _data_files(job)
    groups = (job.summary or {}).get("groups", [])
    summary["groups"] = groups
    pulled = (job.summary or {}).get("pulled")
    if pulled:
        summary["pulled"] = pulled              # what Splunk was asked for and returned (vulns/scsplunk.py), kept with the outcome
    scan = (job.summary or {}).get("scan")
    if scan:
        summary["scan"] = scan
    if job.action_id:
        if changed:
            label = _label(job, groups, changed)
            undo.finish(job.action, label=label, detail={"job": job.pk, "files": summary["files"]})
            job.label = label
        else:  # nothing of the ATO changed (only STIGs added to the library, or nothing at all): no history entry
            undo.discard(job.action)
            job.action = None
            if done:
                count = summary["library"].get("benchmarks", 0)
                job.label = f"Added {count} STIG{'s' if count != 1 else ''} to the library"
    if summary["library"].get("benchmarks"):
        _note_library(job, summary)
        _follow_library(job, summary)
    if done and not changed:
        DataVersion.bump()  # the library changed: release figures and rule mappings may read differently
        try:
            from posture.services import refresh_snapshots

            refresh_snapshots()
        except Exception:
            log.exception("import job %s: could not refresh the posture snapshots after a library change", job.pk)
    if changed and job.system_id:
        try:  # new findings may fall under a risk acceptance or a whitelist entry, and a new POA&M may accept others
            from core import derived

            derived.refresh(job.system)
        except Exception:
            log.exception("import job %s: could not rebuild the risk-acceptance and whitelist marks", job.pk)
        DataVersion.bump()
        try:
            from posture.services import refresh_snapshots

            refresh_snapshots([job.system_id])
            summary["before"] = before
            summary["after"] = _headline(job.system)
        except Exception:
            log.exception("import job %s: could not refresh the posture snapshot", job.pk)
        if connection.vendor == "postgresql":
            try:
                with connection.cursor() as cursor:
                    cursor.execute("ANALYZE")
            except Exception:
                log.exception("ANALYZE failed")
    files = summary["files"]
    if done or files["skipped"]:
        job.status = Job.Status.DONE
        job.message = "" if done else "Nothing new: every file was already on file."
    elif scan and not files["failed"]:
        # A folder with nothing to bring in is not a failure: it is what a watched folder says most of the time.
        job.status = Job.Status.DONE
        if scan.get("unchanged"):
            count = scan["unchanged"]
            job.message = (f"Nothing new: the {count:,} evidence file{'s' if count != 1 else ''} in {scan.get('path', 'the folder')} "
                           f"{'have' if count != 1 else 'has'} not changed since {'they were' if count != 1 else 'it was'} imported.")
        else:
            job.message = f"No evidence files were found in {scan.get('path', 'the folder')}. Supported: {SUPPORTED}."
    else:
        job.status = Job.Status.FAILED
        job.message = "No file could be imported." if files["failed"] else f"Nothing importable was uploaded. Supported: {SUPPORTED}."
    job.summary = summary
    job.phase = ""
    job.finished_at = timezone.now()
    job.save()
    cleanup(job)
    _after_folder(job)
    audit(None, "import.finished", job.label or f"job {job.pk}", username=job.username, job=job.pk, status=job.status,
          system=job.system.acronym if job.system_id else "", **files)
    return job


def _follow_library(job: Job, summary: dict) -> None:
    """STIGs were added to the library: the built-in capabilities mapped from one of them follow its newest release."""
    try:
        from controls.refdata import sync_capabilities

        changed = sync_capabilities()
        if changed["components"]:
            summary["library"]["capabilities"] = changed["components"]
    except Exception:  # the mappings as they were stay in force; the next start brings them in line
        log.exception("import job %s: could not bring the capability catalog in line with the library", job.pk)


def _note_library(job: Job, summary: dict) -> None:
    """A whole DISA library came in with this upload (by its name, or by its size): record which one is on file now."""
    try:
        from stigs import library

        name = next((row.name for row in job.files.filter(kind=ZIP) if library.is_library_name(row.name)), "")
        if name or summary["library"].get("benchmarks", 0) >= 50:
            library.note_import(name or "STIG library upload", {**summary["library"], "names": summary["library"].get("names", [])}, job.username)
            summary["library"]["label"] = library.library_label(name)
    except Exception:
        log.exception("import job %s: could not record the library import", job.pk)


def _after_folder(job: Job) -> None:
    """An import from a folder has ended: note what became of each file, and tell the watched folder it was started for."""
    if not job.source_path:
        return
    try:
        from . import folders

        folders.remember(job)
    except Exception:
        log.exception("import job %s: could not note which files of the folder were read", job.pk)
    if job.source_id:
        from .models import Source

        files = (job.summary or {}).get("files", {})
        message = job.message or (f"{files.get('done', 0)} imported" + (f", {files['skipped']} skipped" if files.get("skipped") else "")
                                  + (f", {files['failed']} failed" if files.get("failed") else ""))
        Source.objects.filter(pk=job.source_id).update(last_run_at=job.finished_at or timezone.now(), last_status=job.status, last_message=message[:2000])


def _fail(job: Job, message: str) -> Job:
    if job.action_id and job.action.state == job.action.State.APPLIED and not job.files.filter(status=ImportFile.Status.DONE).exists():
        undo.discard(job.action)
        job.action = None
    job.status = Job.Status.FAILED
    job.message = message
    job.phase = ""
    job.finished_at = timezone.now()
    job.save()
    cleanup(job)
    _after_folder(job)
    return job
