"""Handing a checklist back: as the .ckl STIG Viewer 2 writes, or as the .cklb STIG Viewer 3 writes.

A checklist on file is exported as it was reported: every status in the exported file is the one the
tool or the reviewer recorded. Nothing recorded in this application changes a status (until 5.6 a rule
an ISSO had validated as remediated was exported as Not a Finding; that is gone, see posture/worklist.py).

Where the file that was uploaded is still on hand (stigs.ChecklistSource: every checklist imported
since 2.4), the export is that file read again in full: every status, finding detail, comment and
severity override is what the tool or the reviewer wrote.
A checklist imported before 2.4 is rebuilt from what the database kept (the finding details of the
checks that were not open were not kept then).

Whatever the source, one writer produces the file, and the result is checked before it is handed
out: against the element order and the enumerations of DISA's checklist schema
(U_Checklist_Schema_V2.xsd, version 2.5) and against what STIG Viewer 3 reads when it imports a .ckl
or loads a .cklb. A file that would not pass is not handed out.
"""
from __future__ import annotations

import copy
import gzip
import io
import json
import re
import uuid
import zipfile
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from defusedxml import ElementTree as SafeET
from django.utils import timezone

from core.models import normalize_hostname

from .models import Checklist, ChecklistSource, Finding
from .parsers import ChecklistParseError, ParsedChecklist, ParsedStig, norm_override, norm_severity, norm_status, parse_xccdf

CKL, CKLB = "ckl", "cklb"
FORMATS = {CKL: "STIG Viewer 2 checklist (.ckl)", CKLB: "STIG Viewer 3 checklist (.cklb)"}
MAX_FIELD = 32767          # eMASS refuses a finding detail or comment longer than this
MAX_SOURCE = 96 * 1024**2  # a results file larger than this is not kept (its checklists are rebuilt from the database)
TRUNCATED = "\n[cut to fit the 32,767 characters a checklist field may hold]"

# ---- DISA's checklist schema (U_Checklist_Schema_V2.xsd, version 2.5): the names, their order, the allowed values
ASSET_FIELDS = ["ROLE", "ASSET_TYPE", "MARKING", "HOST_NAME", "HOST_IP", "HOST_MAC", "HOST_GUID", "HOST_FQDN", "TARGET_COMMENT", "TECH_AREA",
                "TARGET_KEY", "STIG_GUID", "WEB_OR_DATABASE", "WEB_DB_SITE", "WEB_DB_INSTANCE"]
ASSET_OPTIONAL = {"MARKING", "HOST_GUID", "TARGET_COMMENT", "STIG_GUID"}
ROLES = ["None", "Workstation", "Member Server", "Domain Controller"]
ASSET_TYPES = ["Computing", "Non-Computing"]
TECH_AREAS = ["", "Application Review", "Boundary Security", "CDS Admin Review", "CDS Technical Review", "Database Review",
              "Domain Name System (DNS)", "Exchange Server", "Host Based System Security (HBSS)", "Internal Network", "Mobility",
              "Releasable Networks (REL)", "Releaseable Networks (REL)", "Traditional Security", "UNIX OS", "VVOIP Review", "Web Review",
              "Windows OS", "Other Review"]
SI_NAMES = ["version", "classification", "customname", "stigid", "description", "filename", "releaseinfo", "title", "uuid", "notice", "source"]
VULN_ATTRIBUTES = ["Vuln_Num", "Severity", "Group_Title", "Rule_ID", "Rule_Ver", "Rule_Title", "Vuln_Discuss", "IA_Controls", "Check_Content",
                   "Fix_Text", "False_Positives", "False_Negatives", "Documentable", "Mitigations", "Potential_Impact", "Third_Party_Tools",
                   "Mitigation_Control", "Responsibility", "Security_Override_Guidance", "Check_Content_Ref", "Weight", "Class", "STIGRef",
                   "TargetKey", "STIG_UUID", "LEGACY_ID", "CCI_REF"]
REPEATED = ("LEGACY_ID", "CCI_REF")
CKL_STATUS = {"O": "Open", "NF": "NotAFinding", "NA": "Not_Applicable", "NR": "Not_Reviewed"}
CKLB_STATUS = {"O": "open", "NF": "not_a_finding", "NA": "not_applicable", "NR": "not_reviewed"}
OVERRIDES = ["", "low", "medium", "high"]
# STIG_DATA attribute -> the key the same value has in a .cklb rule
CKLB_KEY = {
    "Severity": "severity", "Group_Title": "group_title", "Rule_Ver": "rule_version", "Rule_Title": "rule_title", "Vuln_Discuss": "discussion",
    "IA_Controls": "ia_controls", "Check_Content": "check_content", "Fix_Text": "fix_text", "False_Positives": "false_positives",
    "False_Negatives": "false_negatives", "Documentable": "documentable", "Mitigations": "mitigations", "Potential_Impact": "potential_impacts",
    "Third_Party_Tools": "third_party_tools", "Mitigation_Control": "mitigation_control", "Responsibility": "responsibility",
    "Security_Override_Guidance": "security_override_guidance", "Weight": "weight", "Class": "classification",
}
TARGET_KEY = {"ASSET_TYPE": "target_type", "HOST_NAME": "host_name", "HOST_IP": "ip_address", "HOST_MAC": "mac_address", "HOST_FQDN": "fqdn",
              "TARGET_COMMENT": "comments", "ROLE": "role", "TECH_AREA": "technology_area", "WEB_DB_SITE": "web_db_site",
              "WEB_DB_INSTANCE": "web_db_instance"}
_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f￾￿]")
_HEADER_COMMENT = re.compile(rb"<!--(.*?)-->", re.S)
_ES_VERSION = re.compile(r"<Evaluate-STIG>\s*<version>([^<]{1,40})</version>\s*</Evaluate-STIG>")
_ES_STIG = re.compile(r"<Evaluate-STIG>\s*<time>([^<]{1,60})</time>\s*<module>\s*<name>([^<]{0,120})</name>\s*<version>([^<]{0,40})</version>\s*</module>\s*"
                      r"</Evaluate-STIG>")
NAMESPACE = uuid.UUID("7d0f1c1e-6f0b-5a0e-9d57-2c7f4a8f6b11")   # for the identifiers a rebuilt checklist needs, so that an export is repeatable


class ExportError(ValueError):
    """A checklist that cannot be handed out, with a reason a person can act on."""


# --------------------------------------------------------------------------- #
# The document: everything either format carries, in one shape
# --------------------------------------------------------------------------- #
@dataclass
class DocRule:
    data: list[tuple[str, str]]          # STIG_DATA, in the order of the file (LEGACY_ID and CCI_REF repeat)
    status: str = "NR"                   # O | NF | NA | NR
    finding_details: str = ""
    comments: str = ""
    severity_override: str = ""          # "" | low | medium | high
    severity_justification: str = ""
    raw: dict | None = None              # the .cklb rule this was read from: what it carries beyond the above is kept

    def get(self, name: str) -> str:
        return next((value for key, value in self.data if key == name), "")

    def all(self, name: str) -> list[str]:
        return [value for key, value in self.data if key == name and value]

    @property
    def vuln_num(self) -> str:
        return self.get("Vuln_Num")


@dataclass
class DocStig:
    info: list[tuple[str, str]]          # SI_DATA, in the order of the file
    rules: list[DocRule] = field(default_factory=list)
    comment: str = ""                    # the comment at the top of the iSTIG (Evaluate-STIG records its scan module and time there)
    raw: dict | None = None

    def get(self, name: str) -> str:
        return next((value for key, value in self.info if key == name), "")


@dataclass
class Doc:
    asset: dict[str, str]
    stigs: list[DocStig] = field(default_factory=list)
    header_comment: str = ""             # the comment before the root element (which tool wrote the file)
    raw: dict | None = None
    origin: str = "file"                 # file | database
    dropped: list[str] = field(default_factory=list)   # what the source carried that the schema has no place for


def clean(text) -> str:
    """Text as a checklist can hold it: no characters XML forbids, one kind of line ending."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    return _ILLEGAL.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def _fit(text: str, limit: int = MAX_FIELD) -> str:
    return text if len(text) <= limit else text[: limit - len(TRUNCATED)].rstrip() + TRUNCATED


# --------------------------------------------------------------------------- #
# Reading .ckl and .cklb in full
# --------------------------------------------------------------------------- #
def read_ckl(data: bytes) -> Doc:
    """A .ckl with everything it holds: every asset field, every STIG_DATA attribute in order, the tool's comments."""
    try:
        parser = SafeET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
        parser.feed(data)
        root = parser.close()
    except Exception as exc:  # defusedxml raises several unrelated types
        raise ExportError(f"The stored checklist file can no longer be read: {exc}") from exc
    if root.tag != "CHECKLIST":
        raise ExportError("The stored file is not a STIG Viewer checklist.")
    doc = Doc(asset={})
    head = data[: max(0, data.find(b"<CHECKLIST"))]
    found = _HEADER_COMMENT.search(head)
    if found:
        doc.header_comment = found.group(1).decode("utf-8", "replace").strip()
    asset = root.find("ASSET")
    for child in (asset if asset is not None else []):
        if isinstance(child.tag, str):
            if child.tag in ASSET_FIELDS:
                doc.asset.setdefault(child.tag, clean(child.text))
            else:
                doc.dropped.append(f"asset field {child.tag}")
    for istig in root.iter("iSTIG"):
        stig = DocStig(info=[])
        for child in istig:
            if child.tag is ET.Comment:
                if not stig.comment and not stig.info and not stig.rules:
                    stig.comment = (child.text or "").strip()
                continue
            if child.tag == "STIG_INFO":
                for si in child.findall("SI_DATA"):
                    name = (si.findtext("SID_NAME") or "").strip()
                    if name in SI_NAMES:
                        stig.info.append((name, clean(si.findtext("SID_DATA"))))
                    elif name:
                        doc.dropped.append(f"STIG information {name}")
            elif child.tag == "VULN":
                rule = DocRule(data=[])
                for sd in child.findall("STIG_DATA"):
                    name = (sd.findtext("VULN_ATTRIBUTE") or "").strip()
                    if name in VULN_ATTRIBUTES:
                        rule.data.append((name, clean(sd.findtext("ATTRIBUTE_DATA"))))
                    elif name:
                        doc.dropped.append(f"rule attribute {name}")
                if not rule.vuln_num:
                    continue
                rule.status = norm_status(child.findtext("STATUS"))
                rule.finding_details = clean(child.findtext("FINDING_DETAILS"))
                rule.comments = clean(child.findtext("COMMENTS"))
                rule.severity_override = norm_override(child.findtext("SEVERITY_OVERRIDE"))
                rule.severity_justification = clean(child.findtext("SEVERITY_JUSTIFICATION"))
                stig.rules.append(rule)
        if stig.rules:
            doc.stigs.append(stig)
    if not doc.stigs:
        raise ExportError("The stored checklist holds no STIG rules.")
    doc.dropped = list(dict.fromkeys(doc.dropped))
    return doc


def read_cklb(data: bytes) -> Doc:
    """A .cklb, with the whole document kept beside the fields that are read from it."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        text = data.decode("utf-16", "replace")
    try:
        raw = json.loads(text)
    except ValueError as exc:
        raise ExportError(f"The stored checklist file can no longer be read: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("stigs"), list):
        raise ExportError("The stored file is not a STIG Viewer 3 checklist.")
    target = raw.get("target_data") if isinstance(raw.get("target_data"), dict) else {}
    asset = {name: clean(target.get(key)) for name, key in TARGET_KEY.items() if target.get(key) not in (None, "")}
    asset["WEB_OR_DATABASE"] = "true" if (target.get("is_web_database") or target.get("web_database")) else "false"
    if target.get("classification"):
        asset["MARKING"] = clean(target.get("classification"))
    doc = Doc(asset=asset, raw=raw)
    es = raw.get("evaluate-stig")
    if isinstance(es, dict) and es.get("version"):
        doc.header_comment = f"<Evaluate-STIG><version>{clean(es['version'])}</version></Evaluate-STIG>"
    for entry in raw["stigs"]:
        if not isinstance(entry, dict):
            continue
        stig = DocStig(raw=entry, info=[
            ("version", clean(entry.get("version"))), ("classification", "UNCLASSIFIED"), ("customname", ""),
            ("stigid", clean(entry.get("stig_id"))), ("description", ""), ("filename", ""),
            ("releaseinfo", clean(entry.get("release_info"))), ("title", clean(entry.get("stig_name") or entry.get("display_name"))),
            ("uuid", clean(entry.get("uuid"))), ("notice", "terms-of-use"), ("source", ""),
        ])
        es_stig = entry.get("evaluate-stig")
        if isinstance(es_stig, dict) and es_stig.get("time"):
            module = es_stig.get("module") if isinstance(es_stig.get("module"), dict) else {}
            stig.comment = (f"<Evaluate-STIG><time>{clean(es_stig['time'])}</time><module><name>{clean(module.get('name'))}</name>"
                            f"<version>{clean(module.get('version'))}</version></module></Evaluate-STIG>")
        for item in entry.get("rules") or []:
            if not isinstance(item, dict):
                continue
            vuln_num = clean(item.get("group_id") or item.get("group_id_src")).strip()
            if not vuln_num:
                continue
            tree = item.get("group_tree")
            group_title = clean(item.get("group_title"))
            if isinstance(tree, list) and tree and isinstance(tree[0], dict) and tree[0].get("title"):
                group_title = clean(tree[0]["title"])   # the SRG requirement, as STIG Viewer writes it into a .ckl
            ref = item.get("check_content_ref")
            values = {
                "Vuln_Num": vuln_num, "Group_Title": group_title, "Rule_ID": clean(item.get("rule_id_src") or item.get("rule_id")),
                "Check_Content_Ref": clean(ref.get("name") if isinstance(ref, dict) else ref) or "M",
                "STIGRef": _stig_ref(stig), "TargetKey": clean(item.get("reference_identifier") or entry.get("reference_identifier")),
                "STIG_UUID": clean(item.get("stig_uuid") or entry.get("uuid")),
                **{name: clean(item.get(key)) for name, key in CKLB_KEY.items() if name != "Group_Title"},
            }
            rule = DocRule(raw=item, data=[(name, values.get(name, "")) for name in VULN_ATTRIBUTES if name not in REPEATED])
            legacy = [clean(v) for v in (item.get("legacy_ids") or []) if v]
            rule.data.extend(("LEGACY_ID", v) for v in (legacy + ["", ""])[: max(2, len(legacy))])
            rule.data.extend(("CCI_REF", clean(v)) for v in (item.get("ccis") or []) if v)
            rule.status = norm_status(item.get("status"))
            rule.finding_details = clean(item.get("finding_details"))
            rule.comments = clean(item.get("comments"))
            overrides = item.get("overrides") if isinstance(item.get("overrides"), dict) else {}
            severity = overrides.get("severity")
            if isinstance(severity, dict):
                rule.severity_override = norm_override(severity.get("severity"))
                rule.severity_justification = clean(severity.get("reason") or severity.get("Reason"))
            elif isinstance(severity, str):
                rule.severity_override = norm_override(severity)
            stig.rules.append(rule)
        if stig.rules:
            doc.stigs.append(stig)
    if not doc.stigs:
        raise ExportError("The stored checklist holds no STIG rules.")
    return doc


def _stig_ref(stig: DocStig) -> str:
    version = f"Version {stig.get('version')}, " if stig.get("version") else ""
    return f"{stig.get('title')} :: {version}{stig.get('releaseinfo')}".strip()


# --------------------------------------------------------------------------- #
# Building the document from results in another format, or from the database
# --------------------------------------------------------------------------- #
def _stig_uuid(stig_id: str, version, release_info: str) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{stig_id}|{version}|{release_info}"))


def _rule_data(*, vuln_num, severity, group_title, rule_id, rule_ver, title, discussion, check_text, fix_text, ccis, stig_ref, stig_uuid) -> list[tuple[str, str]]:
    values = {
        "Vuln_Num": vuln_num, "Severity": severity, "Group_Title": group_title, "Rule_ID": rule_id or vuln_num, "Rule_Ver": rule_ver,
        "Rule_Title": title, "Vuln_Discuss": discussion, "Check_Content": check_text, "Fix_Text": fix_text, "Documentable": "false",
        "Check_Content_Ref": "M", "Weight": "10.0", "Class": "Unclass", "STIGRef": stig_ref, "STIG_UUID": stig_uuid,
    }
    data = [(name, clean(values.get(name, ""))) for name in VULN_ATTRIBUTES if name not in REPEATED]
    data.extend([("LEGACY_ID", ""), ("LEGACY_ID", "")])
    data.extend(("CCI_REF", clean(cci)) for cci in ccis or [])
    return data


def _info(*, stig_id, title, version, release_info, filename, publisher) -> list[tuple[str, str]]:
    return [("version", str(version or "")), ("classification", "UNCLASSIFIED"), ("customname", ""), ("stigid", clean(stig_id)), ("description", ""),
            ("filename", clean(filename)), ("releaseinfo", clean(release_info)), ("title", clean(title)),
            ("uuid", _stig_uuid(stig_id, version, release_info)), ("notice", "terms-of-use"), ("source", clean(publisher))]


def from_parsed(parsed: ParsedChecklist, stig: ParsedStig, filename: str = "") -> Doc:
    """One evaluation that arrived as XCCDF, ARF or scanner results, as a checklist document."""
    asset = {"ROLE": parsed.role or "None", "ASSET_TYPE": "Computing", "HOST_NAME": parsed.host_name, "HOST_IP": parsed.host_ip,
             "HOST_MAC": parsed.host_mac, "HOST_FQDN": parsed.host_fqdn, "TECH_AREA": parsed.tech_area,
             "TARGET_COMMENT": f"Converted by RMF Ready from {parsed.tool or parsed.fmt.upper() + ' results'}"
                               + (f" ({filename})" if filename else "") + ".",
             "WEB_OR_DATABASE": "true" if (parsed.web_or_database or parsed.web_db_site or parsed.web_db_instance) else "false",
             "WEB_DB_SITE": parsed.web_db_site, "WEB_DB_INSTANCE": parsed.web_db_instance}
    if parsed.marking:
        asset["MARKING"] = parsed.marking
    info = _info(stig_id=stig.stig_id, title=stig.title, version=stig.version, release_info=stig.release_info, filename="",
                 publisher=stig.publisher)
    out = DocStig(info=info)
    ref, key = _stig_ref(out), out.get("uuid")
    for f in stig.findings:
        out.rules.append(DocRule(
            data=_rule_data(vuln_num=f.vuln_num, severity=f.severity or "medium", group_title=f.group_title, rule_id=f.rule_id, rule_ver=f.rule_ver,
                            title=f.title, discussion=f.discussion, check_text=f.check_text, fix_text=f.fix_text, ccis=f.ccis, stig_ref=ref,
                            stig_uuid=key),
            status=f.status, finding_details=clean(f.finding_details), comments=clean(f.comments),
            severity_override=norm_override(f.severity_override), severity_justification=clean(f.severity_justification)))
    return Doc(asset=asset, stigs=[out])


def from_database(checklist: Checklist) -> Doc:
    """A checklist rebuilt from what the database kept of it (one imported before the uploaded files were kept)."""
    from django.conf import settings

    from .services import FORMAT_LABEL

    version = getattr(settings, "VERSION", "")
    asset_row, bench = checklist.asset, checklist.benchmark
    site, _, instance = (checklist.qualifier or "").partition(" / ")
    asset = {"ROLE": "None", "ASSET_TYPE": "Computing", "HOST_NAME": asset_row.hostname, "HOST_IP": asset_row.ip_address,
             "HOST_MAC": asset_row.mac_address, "HOST_FQDN": asset_row.fqdn, "TECH_AREA": "",
             "TARGET_COMMENT": f"Rebuilt by RMF Ready {version} from the results it has on file; the uploaded file "
                               f"({checklist.source_filename or FORMAT_LABEL.get(checklist.source_format, checklist.source_format)}) was not kept.",
             "WEB_OR_DATABASE": "true" if checklist.qualifier else "false", "WEB_DB_SITE": site, "WEB_DB_INSTANCE": instance}
    info = _info(stig_id=bench.stig_id, title=bench.title, version=checklist.version, release_info=checklist.release_info,
                 filename="", publisher=bench.publisher if "by its rule numbering" not in (bench.publisher or "") else "")
    out = DocStig(info=info)
    ref, key = _stig_ref(out), out.get("uuid")
    severity = {1: "high", 2: "medium", 3: "low"}
    for f in checklist.findings.select_related("rule").order_by("rule__rule_ver", "rule__vuln_num", "pk"):
        r = f.rule
        out.rules.append(DocRule(
            data=_rule_data(vuln_num=r.vuln_num, severity=severity.get(r.severity, "medium"), group_title=r.group_title, rule_id=r.rule_id,
                            rule_ver=r.rule_ver, title=r.title, discussion=r.discussion, check_text=r.check_text, fix_text=r.fix_text,
                            ccis=r.ccis, stig_ref=ref, stig_uuid=key),
            # the status the checklist reported (a mark an earlier version left on it is not that: posture/worklist.py takes those off)
            status=Finding.Status.OPEN if f.remediated is not None else f.status,
            finding_details=clean(f.finding_details), comments=clean(f.comments), severity_override=norm_override(f.severity_override)))
    return Doc(asset=asset, stigs=[out], origin="database")


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #
def _el(tag: str, value, indent: str) -> str:
    return f"{indent}<{tag}>{escape(clean(value))}</{tag}>\n"


def _comment(text: str) -> str:
    """Text that can stand inside an XML comment."""
    return re.sub(r"-{2,}", "-", clean(text)).strip().rstrip("-")


def _coerce_asset(asset: dict[str, str]) -> dict[str, str]:
    """The asset fields as the schema allows them: its roles, its types, its technology areas, a boolean."""
    out = {name: clean(asset.get(name, "")) for name in ASSET_FIELDS if name in asset or name not in ASSET_OPTIONAL}
    role = next((r for r in ROLES if r.lower() == out.get("ROLE", "").strip().lower()), "None")
    out["ROLE"] = role
    out["ASSET_TYPE"] = next((t for t in ASSET_TYPES if t.lower() == out.get("ASSET_TYPE", "").strip().lower()), "Computing")
    out["TECH_AREA"] = next((t for t in TECH_AREAS if t.lower() == out.get("TECH_AREA", "").strip().lower()), "")
    out["WEB_OR_DATABASE"] = "true" if out.get("WEB_OR_DATABASE", "").strip().lower() in ("true", "1", "yes") else "false"
    if "MARKING" in out and not out["MARKING"].strip():
        del out["MARKING"]
    return out


def _ordered_data(rule: DocRule, stig: DocStig) -> list[tuple[str, str]]:
    """The STIG_DATA of a rule as STIG Viewer writes it: every attribute, once, in its order, then the legacy
    identifiers (two places, as STIG Viewer leaves them) and the CCIs. An attribute the source did not carry is
    written with the value STIG Viewer itself gives it."""
    first: dict[str, str] = {}
    for name, value in rule.data:
        if name in VULN_ATTRIBUTES and name not in REPEATED:
            first.setdefault(name, value)
    defaults = {"Rule_ID": rule.vuln_num, "Severity": "medium", "Documentable": "false", "Check_Content_Ref": "M", "Weight": "10.0",
                "Class": "Unclass", "STIGRef": _stig_ref(stig), "STIG_UUID": stig.get("uuid")}
    out = []
    for name in VULN_ATTRIBUTES:
        if name in REPEATED:
            continue
        value = first.get(name)
        if value is None or (name in ("Rule_ID", "Severity") and not value.strip()):
            value = defaults.get(name, "")
        out.append((name, norm_severity(value) if name == "Severity" else value))
    legacy = [value for name, value in rule.data if name == "LEGACY_ID"]
    out.extend(("LEGACY_ID", value) for value in (legacy + ["", ""])[: max(2, len(legacy))])
    out.extend(("CCI_REF", value) for value in dict.fromkeys(rule.all("CCI_REF")))
    return out


def write_ckl(doc: Doc) -> bytes:
    """The document as STIG Viewer 2 writes a checklist: its element order, tab indentation and header comment."""
    asset = _coerce_asset(doc.asset)
    if "TARGET_KEY" not in doc.asset or not asset.get("TARGET_KEY"):
        asset["TARGET_KEY"] = next((rule.get("TargetKey") for stig in doc.stigs for rule in stig.rules if rule.get("TargetKey")), "")
    from django.conf import settings

    out = ['<?xml version="1.0" encoding="UTF-8"?>\n', f"<!--{_comment(doc.header_comment) or 'DISA STIG Viewer :: 2.17'}-->\n",
           f"<!--Exported by RMF Ready {_comment(getattr(settings, 'VERSION', ''))}-->\n", "<CHECKLIST>\n", "\t<ASSET>\n"]
    for name in ASSET_FIELDS:
        if name in asset:
            out.append(_el(name, asset[name], "\t\t"))
    out.append("\t</ASSET>\n\t<STIGS>\n")
    for stig in doc.stigs:
        out.append("\t\t<iSTIG>\n")
        if stig.comment:
            out.append(f"\t\t\t<!--{_comment(stig.comment)}-->\n")
        out.append("\t\t\t<STIG_INFO>\n")
        info: dict[str, str] = {}
        for name, value in stig.info:
            if name in SI_NAMES and name not in info:   # the first value of a name wins
                info[name] = value
        for name in ("version", "stigid", "releaseinfo", "title"):   # what a reader looks for is always there
            info.setdefault(name, "")
        for name, value in info.items():
            out.append("\t\t\t\t<SI_DATA>\n" + _el("SID_NAME", name, "\t\t\t\t\t") + _el("SID_DATA", value, "\t\t\t\t\t") + "\t\t\t\t</SI_DATA>\n")
        out.append("\t\t\t</STIG_INFO>\n")
        for rule in stig.rules:
            out.append("\t\t\t<VULN>\n")
            for name, value in _ordered_data(rule, stig):
                out.append("\t\t\t\t<STIG_DATA>\n" + _el("VULN_ATTRIBUTE", name, "\t\t\t\t\t") + _el("ATTRIBUTE_DATA", value, "\t\t\t\t\t")
                           + "\t\t\t\t</STIG_DATA>\n")
            out.append(_el("STATUS", CKL_STATUS.get(rule.status, "Not_Reviewed"), "\t\t\t\t"))
            out.append(_el("FINDING_DETAILS", _fit(clean(rule.finding_details)), "\t\t\t\t"))
            out.append(_el("COMMENTS", _fit(clean(rule.comments)), "\t\t\t\t"))
            override = rule.severity_override if rule.severity_override in OVERRIDES else ""
            out.append(_el("SEVERITY_OVERRIDE", override, "\t\t\t\t"))
            out.append(_el("SEVERITY_JUSTIFICATION", _fit(clean(rule.severity_justification)) if override else "", "\t\t\t\t"))
            out.append("\t\t\t</VULN>\n")
        out.append("\t\t</iSTIG>\n")
    out.append("\t</STIGS>\n</CHECKLIST>\n")
    return "".join(out).encode("utf-8")


def _cklb_rule(rule: DocRule, stig_uuid: str) -> dict:
    """A rule as STIG Viewer 3 holds it. One read from a .cklb keeps everything it had; only what a reviewer sets is written over."""
    if rule.raw is not None:
        out = copy.deepcopy(rule.raw)
    else:
        rule_id = rule.get("Rule_ID") or rule.vuln_num
        out = {
            "group_id_src": rule.vuln_num,
            "group_tree": [{"id": rule.vuln_num, "title": rule.get("Group_Title"), "description": "<GroupDescription></GroupDescription>"}],
            "group_id": rule.vuln_num, "rule_id_src": rule_id, "rule_id": re.sub(r"_rule$", "", rule_id),
            "check_content_ref": {"href": "", "name": rule.get("Check_Content_Ref") or "M"},
            "legacy_ids": rule.all("LEGACY_ID"), "ccis": rule.all("CCI_REF"), "reference_identifier": rule.get("TargetKey"),
            "uuid": str(uuid.uuid5(NAMESPACE, f"{stig_uuid}|{rule.vuln_num}")), "stig_uuid": stig_uuid,
            **{key: rule.get(name) for name, key in CKLB_KEY.items()},
        }
        out["severity"] = norm_severity(out.get("severity"))
        out["documentable"] = out.get("documentable") or "false"
        out["weight"] = out.get("weight") or "10.0"
        out["classification"] = out.get("classification") or "Unclass"
    out["status"] = CKLB_STATUS.get(rule.status, "not_reviewed")
    out["finding_details"] = _fit(clean(rule.finding_details))
    out["comments"] = _fit(clean(rule.comments))
    overrides = out.get("overrides") if isinstance(out.get("overrides"), dict) else {}
    if rule.severity_override in ("low", "medium", "high"):
        overrides = {**overrides, "severity": {"severity": rule.severity_override, "reason": _fit(clean(rule.severity_justification))}}
    else:
        overrides = {key: value for key, value in overrides.items() if key != "severity"}
    out["overrides"] = overrides
    if not out.get("uuid"):
        out["uuid"] = str(uuid.uuid5(NAMESPACE, f"{stig_uuid}|{rule.vuln_num}"))
    out["group_id"] = clean(out.get("group_id") or rule.vuln_num)
    out["rule_id_src"] = clean(out.get("rule_id_src") or out.get("rule_id") or rule.vuln_num)
    out["rule_id"] = clean(out.get("rule_id") or re.sub(r"_rule$", "", out["rule_id_src"]))
    out["stig_uuid"] = clean(out.get("stig_uuid") or stig_uuid)
    for name in ("rule_version", "rule_title", "severity", "check_content", "fix_text", "discussion"):
        if not isinstance(out.get(name), str):
            out[name] = clean(out.get(name))
    out["severity"] = norm_severity(out["severity"])
    for name in ("ccis", "legacy_ids"):
        if name not in out or out[name] == "":
            out[name] = []
        elif out[name] is not None and not isinstance(out[name], list):   # (a null is how Evaluate-STIG writes "none", and stays)
            out[name] = [clean(out[name])]
    if not isinstance(out.get("group_tree"), list):
        out["group_tree"] = [{"id": out["group_id"], "title": clean(out.get("group_title")), "description": "<GroupDescription></GroupDescription>"}]
    if not isinstance(out.get("check_content_ref"), dict):
        out["check_content_ref"] = {"href": "", "name": clean(out.get("check_content_ref")) or "M"}
    return out


def write_cklb(doc: Doc, title: str = "") -> bytes:
    """The document as STIG Viewer 3 saves a checklist (cklb_version 1.0)."""
    asset = _coerce_asset(doc.asset)
    stigs = []
    for stig in doc.stigs:
        key = stig.get("uuid") or _stig_uuid(stig.get("stigid"), stig.get("version"), stig.get("releaseinfo"))
        entry = copy.deepcopy({k: v for k, v in stig.raw.items() if k != "rules"}) if stig.raw is not None else {
            "stig_name": stig.get("title"),
            "display_name": re.sub(r"\s*Security Technical Implementation Guide\s*$", "", stig.get("title")) or stig.get("title"),
            "stig_id": stig.get("stigid"), "release_info": stig.get("releaseinfo"), "version": stig.get("version"), "uuid": key,
            "reference_identifier": next((r.get("TargetKey") for r in stig.rules if r.get("TargetKey")), ""),
        }
        if not entry.get("uuid"):
            entry["uuid"] = key
        for name in ("stig_name", "display_name", "stig_id"):
            if not isinstance(entry.get(name), str):
                entry[name] = clean(entry.get(name)) or stig.get("title" if name != "stig_id" else "stigid")
        entry["rules"] = [_cklb_rule(rule, entry["uuid"]) for rule in stig.rules]
        entry["size"] = len(entry["rules"])
        made = _ES_STIG.search(stig.comment or "")
        if made and "evaluate-stig" not in entry:
            entry["evaluate-stig"] = {"time": made.group(1), "module": {"name": made.group(2), "version": made.group(3)}}
        stigs.append(entry)
    target = {
        "target_type": asset["ASSET_TYPE"], "host_name": asset.get("HOST_NAME", ""), "ip_address": asset.get("HOST_IP", ""),
        "mac_address": asset.get("HOST_MAC", ""), "fqdn": asset.get("HOST_FQDN", ""), "comments": asset.get("TARGET_COMMENT", ""),
        "role": asset["ROLE"], "is_web_database": asset["WEB_OR_DATABASE"] == "true", "technology_area": asset["TECH_AREA"],
        "web_db_site": asset.get("WEB_DB_SITE", ""), "web_db_instance": asset.get("WEB_DB_INSTANCE", ""),
        "classification": asset.get("MARKING") or None,
    }
    if doc.raw is not None:
        out = {key: copy.deepcopy(value) for key, value in doc.raw.items() if key not in ("stigs", "target_data")}
        kept = doc.raw.get("target_data") if isinstance(doc.raw.get("target_data"), dict) else {}
        target = {**target, **{key: value for key, value in kept.items() if key not in target}}
    else:
        out = {}
    out.setdefault("title", title or asset.get("HOST_NAME") or "checklist")
    out.setdefault("id", str(uuid.uuid5(NAMESPACE, "|".join([asset.get("HOST_NAME", "")] + [s["uuid"] for s in stigs]))))
    out.update(active=False, mode=2, has_path=True, target_data=target, stigs=stigs)
    out["cklb_version"] = str(out.get("cklb_version") or "1.0")
    made = _ES_VERSION.search(doc.header_comment or "")
    if made and "evaluate-stig" not in out:
        out["evaluate-stig"] = {"version": made.group(1)}
    return json.dumps(out, indent=2, ensure_ascii=False).encode("utf-8")


# --------------------------------------------------------------------------- #
# Checking what was written
# --------------------------------------------------------------------------- #
def check_ckl(data: bytes) -> list[str]:
    """What is wrong with a .ckl: against DISA's checklist schema (element order, required elements, enumerations) and
    against what STIG Viewer 3 needs to import it. An empty list: nothing."""
    try:
        root = SafeET.fromstring(data)
    except Exception as exc:
        return [f"not well-formed XML: {exc}"]
    problems: list[str] = []

    def sequence(parent, expected: list[str], optional=(), repeat=()) -> None:
        """The children of `parent` must be `expected`, in that order: optional ones may be absent, repeating ones may repeat."""
        names = [child.tag for child in parent if isinstance(child.tag, str)]
        at = 0
        for name in expected:
            found = 0
            while at < len(names) and names[at] == name and (found == 0 or name in repeat):
                found += 1
                at += 1
            if not found and name not in optional:
                problems.append(f"<{parent.tag}>: <{name}> is missing or out of order")
        if at < len(names):
            problems.append(f"<{parent.tag}>: <{names[at]}> is not allowed there")

    if root.tag != "CHECKLIST":
        return [f"the root element is <{root.tag}>, not <CHECKLIST>"]
    sequence(root, ["ASSET", "STIGS"])
    asset = root.find("ASSET")
    if asset is not None:
        sequence(asset, ASSET_FIELDS, optional=ASSET_OPTIONAL)
        for name, allowed in (("ROLE", ROLES), ("ASSET_TYPE", ASSET_TYPES), ("TECH_AREA", TECH_AREAS)):
            if asset.find(name) is not None and (asset.findtext(name) or "") not in allowed:
                problems.append(f"<{name}> has a value the schema does not list: {asset.findtext(name)!r}")
        if (asset.findtext("WEB_OR_DATABASE") or "") not in ("true", "false", "1", "0"):
            problems.append("<WEB_OR_DATABASE> is not a boolean")
    stigs = root.find("STIGS")
    istigs = list(stigs) if stigs is not None else []
    if stigs is not None and (not istigs or any(child.tag != "iSTIG" for child in istigs)):
        problems.append("<STIGS> must hold one or more <iSTIG> and nothing else")
    for number, istig in enumerate((child for child in istigs if child.tag == "iSTIG"), start=1):
        where = f"STIG {number}"
        sequence(istig, ["STIG_INFO", "VULN"], repeat=("VULN",))
        info = istig.find("STIG_INFO")
        entries = list(info) if info is not None else []
        names = []
        for si in entries:
            if si.tag != "SI_DATA":
                problems.append(f"{where}: <{si.tag}> is not allowed in <STIG_INFO>")
                continue
            sequence(si, ["SID_NAME", "SID_DATA"], optional=("SID_DATA",))
            names.append(si.findtext("SID_NAME") or "")
            if names[-1] not in SI_NAMES:
                problems.append(f"{where}: SID_NAME {names[-1]!r} is not one the schema lists")
        if len(entries) < 2:
            problems.append(f"{where}: STIG Viewer 3 needs at least two <SI_DATA>")
        if "title" not in names or any(si.findtext("SID_NAME") == "title" and si.find("SID_DATA") is None for si in entries if si.tag == "SI_DATA"):
            problems.append(f"{where}: STIG Viewer 3 needs the title, with its <SID_DATA>")
        vulns = istig.findall("VULN")
        if not vulns:
            problems.append(f"{where}: no <VULN>")
        for vuln in vulns:
            attributes = [sd.findtext("VULN_ATTRIBUTE") or "" for sd in vuln.findall("STIG_DATA")]
            label = f"{where}, {vuln.findtext('STIG_DATA/ATTRIBUTE_DATA') or 'a rule'}"
            sequence(vuln, ["STIG_DATA", "STATUS", "FINDING_DETAILS", "COMMENTS", "SEVERITY_OVERRIDE", "SEVERITY_JUSTIFICATION"], repeat=("STIG_DATA",))
            for sd in vuln.findall("STIG_DATA"):
                sequence(sd, ["VULN_ATTRIBUTE", "ATTRIBUTE_DATA"])
            for name in attributes:
                if name not in VULN_ATTRIBUTES:
                    problems.append(f"{label}: VULN_ATTRIBUTE {name!r} is not one the schema lists")
            for name in ("Vuln_Num", "Rule_ID"):
                if name not in attributes:
                    problems.append(f"{label}: STIG Viewer 3 needs the attribute {name}")
            if len(attributes) < 2:
                problems.append(f"{label}: STIG Viewer 3 needs at least two <STIG_DATA>")
            if (vuln.findtext("STATUS") or "") not in CKL_STATUS.values():
                problems.append(f"{label}: STATUS {vuln.findtext('STATUS')!r} is not one the schema lists")
            if (vuln.findtext("SEVERITY_OVERRIDE") or "") not in OVERRIDES:
                problems.append(f"{label}: SEVERITY_OVERRIDE {vuln.findtext('SEVERITY_OVERRIDE')!r} is not one the schema lists")
            for name in ("FINDING_DETAILS", "COMMENTS"):
                if len(vuln.findtext(name) or "") > MAX_FIELD:
                    problems.append(f"{label}: {name} is longer than the {MAX_FIELD:,} characters eMASS accepts")
        if len(problems) > 40:
            break
    return problems[:40]


def check_cklb(data: bytes) -> list[str]:
    """What is wrong with a .cklb, against what STIG Viewer 3 reads when it loads one."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError as exc:
        return [f"not JSON: {exc}"]
    problems: list[str] = []
    if not isinstance(doc, dict):
        return ["the document is not a JSON object"]
    for name, kind in (("title", str), ("id", str), ("stigs", list), ("target_data", dict), ("cklb_version", str)):
        if not isinstance(doc.get(name), kind):
            problems.append(f"'{name}' is missing or not a {kind.__name__}")
    target = doc.get("target_data") if isinstance(doc.get("target_data"), dict) else {}
    for name in ("target_type", "host_name", "ip_address", "mac_address", "fqdn", "comments", "role", "technology_area", "web_db_site", "web_db_instance"):
        if not isinstance(target.get(name), str):
            problems.append(f"target_data.{name} is missing or not text")
    if not isinstance(target.get("is_web_database"), bool):
        problems.append("target_data.is_web_database is not a boolean")
    for number, stig in enumerate(doc.get("stigs") if isinstance(doc.get("stigs"), list) else [], start=1):
        where = f"STIG {number}"
        if not isinstance(stig, dict) or not isinstance(stig.get("rules"), list) or not stig.get("rules"):
            problems.append(f"{where}: no rules")
            continue
        for name in ("stig_name", "display_name", "stig_id", "uuid"):
            if not isinstance(stig.get(name), str):
                problems.append(f"{where}: '{name}' is missing or not text")
        if stig.get("size") != len(stig["rules"]):
            problems.append(f"{where}: 'size' does not match the number of rules")
        for rule in stig["rules"]:
            label = f"{where}, {rule.get('group_id') if isinstance(rule, dict) else 'a rule'}"
            if not isinstance(rule, dict):
                problems.append(f"{where}: a rule is not an object")
                continue
            if rule.get("status") not in CKLB_STATUS.values():
                problems.append(f"{label}: status {rule.get('status')!r} is not one STIG Viewer 3 counts")
            for name in ("group_id", "rule_id", "rule_id_src", "rule_version", "rule_title", "severity", "check_content", "fix_text", "discussion",
                         "comments", "finding_details", "uuid", "stig_uuid"):
                if not isinstance(rule.get(name), str):
                    problems.append(f"{label}: '{name}' is missing or not text")
            for name in ("ccis", "legacy_ids", "group_tree"):
                if name not in rule or not isinstance(rule[name], (list, type(None))) or (name == "group_tree" and rule[name] is None):
                    problems.append(f"{label}: '{name}' is missing or not a list")
            if not isinstance(rule.get("overrides"), dict):
                problems.append(f"{label}: 'overrides' is not an object")
            if not isinstance(rule.get("check_content_ref"), dict):
                problems.append(f"{label}: 'check_content_ref' is not an object")
            for name in ("finding_details", "comments"):
                if len(rule.get(name) or "") > MAX_FIELD:
                    problems.append(f"{label}: {name} is longer than the {MAX_FIELD:,} characters eMASS accepts")
        if len(problems) > 40:
            break
    return problems[:40]


CHECKERS = {CKL: check_ckl, CKLB: check_cklb}


# --------------------------------------------------------------------------- #
# The uploaded file of a checklist
# --------------------------------------------------------------------------- #
def keep_source(data: bytes, *, sha256: str, fmt: str, filename: str = "") -> bool:
    """Keep an uploaded results file (once per content). Returns whether it is on hand afterwards."""
    if not sha256 or not data:
        return False
    if ChecklistSource.objects.filter(sha256=sha256).exists():
        return True
    if len(data) > MAX_SOURCE:
        return False
    ChecklistSource.objects.get_or_create(sha256=sha256, defaults={
        "fmt": fmt[:8], "filename": (filename or "")[:255], "size": len(data), "data": gzip.compress(data, compresslevel=6, mtime=0)})
    return True


def source_of(checklist: Checklist) -> ChecklistSource | None:
    if not checklist.file_sha256:
        return None
    return ChecklistSource.objects.filter(sha256=checklist.file_sha256).first()


def unused_sources():
    """The kept files that no checklist on file was imported from any more (their checklists were replaced or removed)."""
    return ChecklistSource.objects.exclude(sha256__in=Checklist.objects.exclude(file_sha256="").values("file_sha256"))


def _same_stig(stig_id: str, title: str, checklist: Checklist) -> bool:
    from .services import benchmark_key

    bench = checklist.benchmark
    key = benchmark_key(stig_id, title)
    return bool(key and key == bench.stig_id) or bool(title and title.strip().lower() == (bench.title or "").strip().lower()) \
        or bool(stig_id and stig_id == bench.stig_id)


def _pick(doc: Doc, checklist: Checklist) -> Doc:
    """Of a file with several STIGs, the one this checklist is."""
    if len(doc.stigs) > 1:
        chosen = [s for s in doc.stigs if _same_stig(s.get("stigid"), s.get("title"), checklist)]
        if not chosen:
            wanted = set(checklist.findings.values_list("rule__vuln_num", flat=True))
            chosen = sorted(doc.stigs, key=lambda s: -len(wanted & {r.vuln_num for r in s.rules}))[:1]
        doc.stigs = chosen[:1]
    return doc


def _from_results(data: bytes, source: ChecklistSource, checklist: Checklist) -> Doc | None:
    """The evaluation of this checklist inside a results file that is not itself a checklist (XCCDF, ARF, scanner results)."""
    if source.fmt == "inspec":
        from .inspec import parse_inspec
        from .services import adopt_library_identity

        results = parse_inspec(io.BytesIO(data), source.filename)
        for parsed in results:      # scanner results name their profile: read them as the STIG they were imported as
            for stig in parsed.stigs:
                adopt_library_identity(stig)
    else:
        results, _library = parse_xccdf(io.BytesIO(data), source.filename)
    host = checklist.asset.hostname
    wanted = set(checklist.findings.values_list("rule__vuln_num", flat=True))
    candidates = []
    for parsed in results:
        names = {normalize_hostname(parsed.host_name), normalize_hostname(parsed.host_fqdn), (parsed.host_ip or "").strip()} - {""}
        for stig in parsed.stigs:
            have = {f.vuln_num for f in stig.findings}
            if _same_stig(stig.stig_id, stig.title, checklist) or (wanted and len(have & wanted) >= 0.9 * len(wanted)):
                candidates.append((host in names or bool(checklist.asset.ip_address and checklist.asset.ip_address in names), parsed, stig))
    if not candidates:
        return None
    candidates.sort(key=lambda c: not c[0])
    if len(candidates) > 1 and not candidates[0][0]:
        return None   # several hosts in the file and none of them recognisably this one
    _matched, parsed, stig = candidates[0]
    return from_parsed(parsed, stig, source.filename)


# --------------------------------------------------------------------------- #
# Exporting
# --------------------------------------------------------------------------- #
@dataclass
class Export:
    name: str
    data: bytes
    origin: str          # file: rebuilt from the uploaded file · database: rebuilt from what the database kept
    rules: int = 0
    dropped: list[str] = field(default_factory=list)


def _slug(text: str, limit: int = 80) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "_", text or "").strip("_.")[:limit]


def file_name(checklist: Checklist, fmt: str) -> str:
    """<host>_<STIG>[_<site or instance>]_V<version>R<release>_<date of the evaluation>.<format>"""
    parts = [_slug(checklist.asset.hostname, 60) or "asset", _slug(checklist.benchmark.stig_id, 70) or "STIG"]
    if checklist.qualifier:
        parts.append(_slug(checklist.qualifier, 40))
    if checklist.version or checklist.release:
        parts.append(f"V{checklist.version}R{checklist.release}")
    if checklist.evidence_date:
        parts.append(timezone.localtime(checklist.evidence_date).strftime("%Y%m%d"))
    return "_".join(p for p in parts if p) + "." + fmt


def document_for(checklist: Checklist) -> Doc:
    """The checklist as a document: from the uploaded file where it is on hand, else from the database."""
    source = source_of(checklist)
    doc = None
    if source is not None:
        try:
            data = gzip.decompress(bytes(source.data))
            if source.fmt == CKL:
                doc = _pick(read_ckl(data), checklist)
            elif source.fmt == CKLB:
                doc = _pick(read_cklb(data), checklist)
            else:
                doc = _from_results(data, source, checklist)
        except (ExportError, ChecklistParseError, OSError, EOFError, ValueError):
            doc = None   # the kept file cannot be read any more: what the database holds still can
        if doc is not None and not _matches(doc, checklist):
            doc = None
    if doc is None:
        doc = from_database(checklist)
    return doc


def _matches(doc: Doc, checklist: Checklist) -> bool:
    """Is the document the evaluation this checklist was imported from? (The same rules, give or take a few.)"""
    if not doc.stigs:
        return False
    have = {rule.vuln_num for rule in doc.stigs[0].rules}
    wanted = set(checklist.findings.values_list("rule__vuln_num", flat=True))
    return bool(wanted) and len(have & wanted) >= 0.9 * len(wanted)


def export(checklist: Checklist, fmt: str = CKL) -> Export:
    """One checklist as a file that STIG Viewer, eMASS and the tools that read their formats accept."""
    if fmt not in FORMATS:
        raise ExportError("Choose .ckl or .cklb.")
    doc = document_for(checklist)
    name = file_name(checklist, fmt)
    data = write_ckl(doc) if fmt == CKL else write_cklb(doc, title=name.rsplit(".", 1)[0])
    problems = CHECKERS[fmt](data)
    if problems:
        raise ExportError(f"{name} would not pass the checklist schema and was not written: " + "; ".join(problems[:3]))
    return Export(name=name, data=data, origin=doc.origin, rules=sum(len(s.rules) for s in doc.stigs), dropped=doc.dropped)


def export_archive(checklists, fmt: str, out) -> dict:
    """Write the checklists into a .zip on `out` (a file object), one file each, with a manifest of what was written."""
    summary = {"files": 0, "rebuilt": 0, "failed": []}
    names: set[str] = set()
    lines = ["File\tHost\tSTIG\tRelease\tRules\tSource"]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for checklist in checklists:
            try:
                made = export(checklist, fmt)
            except ExportError as exc:
                summary["failed"].append(f"{checklist.asset.hostname} / {checklist.benchmark.short_title}: {exc}")
                continue
            name, n = made.name, 2
            while name.lower() in names:
                stem, _, ext = made.name.rpartition(".")
                name, n = f"{stem}_{n}.{ext}", n + 1
            names.add(name.lower())
            archive.writestr(name, made.data)
            summary["files"] += 1
            summary["rebuilt"] += 1 if made.origin == "database" else 0
            lines.append("\t".join([name, checklist.asset.hostname, checklist.benchmark.short_title, checklist.version_label, str(made.rules),
                                    "the uploaded file" if made.origin == "file" else "rebuilt from the database"]))
        for problem in summary["failed"]:
            lines.append(f"NOT WRITTEN\t{problem}")
        archive.writestr("MANIFEST.tsv", "\n".join(lines) + "\n")
    return summary
