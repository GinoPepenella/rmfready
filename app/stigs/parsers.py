"""Parsers for STIG evaluation results.

  * .ckl        STIG Viewer 2.x XML          (STIG Viewer, Evaluate-STIG, SCC, STIG Manager)
  * .cklb       STIG Viewer 3.x JSON         (STIG Viewer, Evaluate-STIG)
  * XCCDF       <Benchmark> + <TestResult>   (SCC, Evaluate-STIG -Output XCCDF, OpenSCAP)
  * ARF         <asset-report-collection>    (SCC, Evaluate-STIG -Output ARF)
  * InSpec      JSON report                  (CINC Auditor / Chef InSpec; read in stigs/inspec.py)

Every format produces the same ParsedChecklist structure. Nothing here depends on the benchmark
being one of DISA's: a vendor's checklist in the same format (a VMware STIG readiness guide, for
example) parses the same way, and its rules carry whatever CCIs the file gives them.

Parsing is defensive: these files are hand-edited and tool-generated in many dialects, so unknown
values degrade to safe defaults instead of failing the import.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from defusedxml import ElementTree as SafeET
from django.utils import timezone

MAX_TEXT = 20000
# How much a format tells us about one evaluation. When the same scan arrives in
# two formats, the richer one wins: XCCDF carries no severity override and no
# check text, ARF additionally lacks rule titles.
FORMAT_RICHNESS = {"ckl": 5, "cklb": 5, "inspec": 4, "xccdf": 3, "arf": 2}


class ChecklistParseError(ValueError):
    pass


@dataclass
class ParsedFinding:
    vuln_num: str
    rule_id: str = ""
    rule_ver: str = ""
    group_title: str = ""
    title: str = ""
    severity: str = ""  # base severity: high | medium | low; "" when the file does not say
    discussion: str = ""
    check_text: str = ""
    fix_text: str = ""
    ccis: list[str] = field(default_factory=list)
    # What the rule cites besides CCIs, for a benchmark that cites none: DISA SRG requirements and SP 800-53 controls.
    srg_ids: list[str] = field(default_factory=list)
    nist: list[str] = field(default_factory=list)
    status: str = "NR"  # O | NF | NA | NR
    finding_details: str = ""
    comments: str = ""
    severity_override: str = ""
    severity_justification: str = ""

    @property
    def effective_severity(self) -> str:
        return self.severity_override or self.severity


@dataclass
class ParsedStig:
    stig_id: str
    title: str
    version: int = 0
    release: int = 0
    release_info: str = ""
    findings: list[ParsedFinding] = field(default_factory=list)
    # False when the file does not state the benchmark ID (ARF names the STIG by its content file,
    # the Evaluate-STIG CSV only by its title); the STIG is then matched by title.
    id_reliable: bool = True
    evaluated_at: datetime | None = None
    module: str = ""  # e.g. "Scan-RHEL9_Checks 1.2026.5.14"
    publisher: str = ""  # who published the benchmark, where the file says ("DISA", "STIG.DOD.MIL")


@dataclass
class ParsedChecklist:
    fmt: str
    host_name: str = ""
    host_ip: str = ""
    host_mac: str = ""
    host_fqdn: str = ""
    role: str = ""
    tech_area: str = ""
    target_comment: str = ""  # the asset block's free text: where the machine sits, where a site notes it (validation/placement.py)
    web_or_database: bool = False
    web_db_site: str = ""
    web_db_instance: str = ""
    stigs: list[ParsedStig] = field(default_factory=list)
    tool: str = ""  # e.g. "Evaluate-STIG 1.2604.2"
    marking: str = ""
    evaluated_at: datetime | None = None
    facts: dict = field(default_factory=dict)  # os_name, os_version, manufacturer, model, serial_number

    @property
    def qualifier(self) -> str:
        if not (self.web_or_database or self.web_db_site or self.web_db_instance):
            return ""
        return " / ".join(p for p in (self.web_db_site, self.web_db_instance) if p)[:200]


# --------------------------------------------------------------------------- #
# Normalisers
# --------------------------------------------------------------------------- #
_STATUS = {
    # STIG Viewer / CKL / CKLB
    "open": "O",
    "notafinding": "NF",
    "notapplicable": "NA",
    "notreviewed": "NR",
    # Evaluate-STIG's internal codes (its CSV and JSON output)
    "o": "O",
    "nf": "NF",
    "na": "NA",
    "nr": "NR",
    # XCCDF results
    "pass": "NF",
    "fixed": "NF",
    "fail": "O",
    "notchecked": "NR",
    "error": "NR",
    "unknown": "NR",
    "informational": "NR",
    "": "NR",
}
_SEVERITY = {"high": "high", "medium": "medium", "low": "low", "cati": "high", "catii": "medium", "catiii": "low",
             "i": "high", "ii": "medium", "iii": "low", "critical": "high"}
# XCCDF and ARF have no field for a severity override. Evaluate-STIG still says so in the text it
# writes: with the new severity when an answer file set it, without it when a scan module did.
# Where Evaluate-STIG's comments begin when they were appended to the finding details (ARF has no
# separate place for them): comments come from answer files and always open with one of these lines.
_ES_COMMENT_START = re.compile(r"\n\s*\n(?=(?:\*\*\* )?Evaluate-STIG answer file is )")
_ES_AF_OVERRIDE = re.compile(r"answer file is setting SeverityOverride to '(low|medium|high)'", re.I)
_ID_PREFIX = re.compile(r"^xccdf_[A-Za-z0-9.\-]+_(?:group|rule|benchmark|testresult|profile)_(.+)$")
_SV_RULE = re.compile(r"^SV-(\d+)r\d+(?:_rule)?$", re.I)
_VULN_ID = re.compile(r"^V-[A-Za-z0-9][A-Za-z0-9._-]*$")
SRG_ID = re.compile(r"SRG-[A-Z]{2,5}-\d{6}(?:-[A-Z0-9]{2,6}-\d{5,6})?")
_NIST_ITEM = re.compile(r"^[A-Z]{2}-\d{1,2}(?:\s*\(\s*(?:\d{1,2}|[a-z])\s*\))*(?:\s+[a-z]\b)?$")


def norm_status(raw: str | None) -> str:
    key = re.sub(r"[^a-z]", "", (raw or "").lower())
    return _STATUS.get(key, "NR")


def norm_severity(raw: str | None, default: str = "medium") -> str:
    key = re.sub(r"[^a-z]", "", (raw or "").lower())
    return _SEVERITY.get(key, default)


def norm_override(raw: str | None) -> str:
    key = re.sub(r"[^a-z]", "", (raw or "").lower())
    return _SEVERITY.get(key, "")


def parse_release(release_info: str | None) -> int:
    m = re.search(r"Release:\s*(\d+)(?:\.(\d+))?", release_info or "", flags=re.I)
    if not m:
        return 0
    # SCAP benchmarks write "Release: 2.4" (version.release); manual STIGs write "Release: 4".
    return int(m.group(2) or m.group(1))


def to_int(raw) -> int:
    m = re.search(r"\d+", str(raw or ""))
    return int(m.group(0)) if m else 0


def parse_version(raw: str | None, release_info: str | None = "") -> tuple[int, int]:
    """Benchmark version text -> (version, release).

    'V3R2' (Evaluate-STIG), '3' + 'Release: 2 Benchmark Date: ...' (DISA manual STIG),
    '002.004' (DISA SCAP benchmark).
    """
    text = (raw or "").strip()
    m = re.match(r"^[Vv]\s*(\d+)\s*[Rr]\s*(\d+)$", text)
    if m:
        return int(m.group(1)), int(m.group(2))
    m = re.match(r"^0*(\d+)\.0*(\d+)$", text)
    if m:
        return int(m.group(1)), int(m.group(2))
    return to_int(text), parse_release(release_info)


def parse_time(raw) -> datetime | None:
    """ISO 8601 (as written by .NET, PowerShell and SCAP tools) -> aware datetime, to the second."""
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        value = None
        for fmt in ("%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y", "%Y-%m-%d"):
            try:
                value = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        if value is None:
            return None
    if timezone.is_naive(value):
        value = timezone.make_aware(value, timezone.get_current_timezone())
    return value.replace(microsecond=0)


def qualifier_key(text: str | None) -> str:
    """Order- and punctuation-insensitive key for a web site / database qualifier.

    The CKL says 'master / MSSQLSERVER' where the Evaluate-STIG file name says
    'MSSQLSERVER_master'; both must land on the same checklist.
    """
    return "".join(sorted(re.findall(r"[a-z0-9]+", (text or "").lower())))


def _clip(text: str | None, limit: int = MAX_TEXT) -> str:
    # XML parsers turn CRLF into LF, JSON and CSV keep it: store one form so formats compare equal.
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    return text if len(text) <= limit else text[:limit] + "\n… [truncated]"


def _ccis(values) -> list[str]:
    """Distinct CCI identifiers in a stable order (so the same rule compares equal across formats)."""
    out = set()
    for value in values or []:
        for token in re.findall(r"CCI-\d+", str(value or ""), flags=re.I):
            out.add(token.upper())
    return sorted(out)


def _slug_stig_id(stig_id: str, title: str) -> str:
    stig_id = (stig_id or "").strip()
    if stig_id:
        return stig_id[:200]
    slug = re.sub(r"[^A-Za-z0-9]+", "_", (title or "").strip()).strip("_")
    return (slug or "Unknown_STIG")[:200]


_SPECIFIC_ID = re.compile(r"(?i)(?:^|[_-])(STIG|SRG|benchmark)$")


def benchmark_key(stig_id: str, title: str) -> str:
    """The identifier a benchmark is stored under.

    DISA gives every benchmark an identifier of its own (RHEL_9_STIG, VMW_vSphere_8-0_ESXi_STIG). Guides
    written in the same format by vendors often do not: VMware's readiness guides are called "Manager",
    "PostgreSQL", "Tomcat", "ESXi", names several unrelated products share. Such a benchmark is told apart
    by its title, so two products never end up as one benchmark.
    """
    stig_id = (stig_id or "").strip()
    title = " ".join((title or "").split())
    generic = bool(stig_id) and (" " in stig_id or not (_SPECIFIC_ID.search(stig_id) or re.search(r"[_.]", stig_id)))
    if generic and len(title) >= 8 and title.lower() != stig_id.lower():
        return re.sub(r"[^A-Za-z0-9]+", "_", title).strip("_")[:200]
    return stig_id[:200]


def _read(source) -> bytes:
    if hasattr(source, "read"):
        data = source.read()
    else:
        with open(source, "rb") as fh:
            data = fh.read()
    return data.encode("utf-8") if isinstance(data, str) else data


def _decode(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16"):
        try:
            return data.decode(encoding)
        except UnicodeError:
            continue
    return data.decode("latin-1")


def _tool_label(product: str, version: str = "") -> str:
    return " ".join(part for part in (product.strip(), version.strip()) if part)[:120]


# --------------------------------------------------------------------------- #
# .ckl (XML)
# --------------------------------------------------------------------------- #
# Evaluate-STIG records itself in XML comments: one before the root (its version) and one at the top
# of each <iSTIG> (when that STIG was evaluated, and by which scan module).
_ES_VERSION_COMMENT = re.compile(rb"<!--\s*<Evaluate-STIG>\s*<version>([^<]{1,40})</version>\s*</Evaluate-STIG>\s*-->")
_ES_STIG_COMMENT = re.compile(
    rb"<!--\s*<Evaluate-STIG>\s*<time>([^<]{1,60})</time>\s*<module>\s*<name>([^<]{0,120})</name>\s*"
    rb"<version>([^<]{0,40})</version>\s*</module>\s*</Evaluate-STIG>\s*-->"
)


def parse_ckl(source) -> ParsedChecklist:
    """`source` is a path or binary file object."""
    data = _read(source)
    try:
        root = SafeET.fromstring(data)
    except Exception as exc:  # defusedxml raises several unrelated types
        raise ChecklistParseError(f"Not a readable CKL file: {exc}") from exc
    if root.tag != "CHECKLIST":
        raise ChecklistParseError(f"Unexpected root element <{root.tag}>; expected <CHECKLIST>.")

    def asset(tag: str) -> str:
        return (root.findtext(f"ASSET/{tag}") or "").strip()

    parsed = ParsedChecklist(
        fmt="ckl",
        host_name=asset("HOST_NAME"),
        host_ip=asset("HOST_IP"),
        host_mac=asset("HOST_MAC"),
        host_fqdn=asset("HOST_FQDN"),
        role=asset("ROLE"),
        tech_area=asset("TECH_AREA"),
        target_comment=asset("TARGET_COMMENT")[:8000],
        web_or_database=asset("WEB_OR_DATABASE").lower() == "true",
        web_db_site=asset("WEB_DB_SITE"),
        web_db_instance=asset("WEB_DB_INSTANCE"),
        marking=asset("MARKING")[:120],
    )
    es_version = _ES_VERSION_COMMENT.search(data[:4096])
    if es_version:
        parsed.tool = _tool_label("Evaluate-STIG", es_version.group(1).decode("utf-8", "replace"))
    es_stigs = [
        (parse_time(m.group(1).decode("utf-8", "replace")),
         _tool_label(m.group(2).decode("utf-8", "replace"), m.group(3).decode("utf-8", "replace")))
        for m in _ES_STIG_COMMENT.finditer(data)
    ]

    istigs = list(root.iter("iSTIG"))
    for index, istig in enumerate(istigs):
        info = {}
        for si in istig.findall("STIG_INFO/SI_DATA"):
            name = (si.findtext("SID_NAME") or "").strip().lower()
            if name:
                info[name] = (si.findtext("SID_DATA") or "").strip()
        title = info.get("title", "")
        stig = ParsedStig(
            stig_id=_slug_stig_id(info.get("stigid", ""), title),
            title=title or info.get("stigid", "Unknown STIG"),
            version=to_int(info.get("version")),
            release=parse_release(info.get("releaseinfo")),
            release_info=info.get("releaseinfo", "")[:200],
            publisher=info.get("source", "")[:120],
        )
        if len(es_stigs) == len(istigs):
            stig.evaluated_at, stig.module = es_stigs[index]
        elif es_stigs:
            stig.evaluated_at, stig.module = es_stigs[0][0], ""
        for vuln in istig.findall("VULN"):
            values: dict[str, str] = {}
            ccis: list[str] = []
            for sd in vuln.findall("STIG_DATA"):
                attr = (sd.findtext("VULN_ATTRIBUTE") or "").strip()
                value = (sd.findtext("ATTRIBUTE_DATA") or "").strip()
                if attr == "CCI_REF":
                    ccis.append(value)
                elif attr and attr not in values:
                    values[attr] = value
            vuln_num = values.get("Vuln_Num", "")
            if not vuln_num:
                continue
            stig.findings.append(
                ParsedFinding(
                    vuln_num=vuln_num[:40],
                    rule_id=values.get("Rule_ID", "")[:120],
                    rule_ver=values.get("Rule_Ver", "")[:160],
                    group_title=values.get("Group_Title", "")[:300],
                    title=_clip(values.get("Rule_Title", ""), 2000),
                    severity=norm_severity(values.get("Severity")),
                    discussion=_clip(values.get("Vuln_Discuss", "")),
                    check_text=_clip(values.get("Check_Content", "")),
                    fix_text=_clip(values.get("Fix_Text", "")),
                    ccis=_ccis(ccis),
                    status=norm_status(vuln.findtext("STATUS")),
                    finding_details=_clip(vuln.findtext("FINDING_DETAILS")),
                    comments=_clip(vuln.findtext("COMMENTS")),
                    severity_override=norm_override(vuln.findtext("SEVERITY_OVERRIDE")),
                    severity_justification=_clip(vuln.findtext("SEVERITY_JUSTIFICATION"), 4000),
                )
            )
        if stig.findings:
            parsed.stigs.append(stig)

    if not parsed.stigs:
        raise ChecklistParseError("The checklist contains no STIG rules.")
    parsed.evaluated_at = min((s.evaluated_at for s in parsed.stigs if s.evaluated_at), default=None)
    return parsed


# --------------------------------------------------------------------------- #
# .cklb (JSON)
# --------------------------------------------------------------------------- #
def parse_cklb(source) -> ParsedChecklist:
    try:
        doc = json.loads(_decode(_read(source)))
    except Exception as exc:
        raise ChecklistParseError(f"Not a readable CKLB file: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("stigs"), list):
        raise ChecklistParseError("Not a CKLB document (no 'stigs' array).")

    target = doc.get("target_data") or {}

    def tgt(key: str) -> str:
        return str(target.get(key) or "").strip()

    parsed = ParsedChecklist(
        fmt="cklb",
        host_name=tgt("host_name"),
        host_ip=tgt("ip_address"),
        host_mac=tgt("mac_address"),
        host_fqdn=tgt("fqdn"),
        role=tgt("role"),
        tech_area=tgt("technology_area"),
        target_comment=tgt("comments")[:8000],
        web_or_database=bool(target.get("is_web_database")),
        web_db_site=tgt("web_db_site"),
        web_db_instance=tgt("web_db_instance"),
        marking=tgt("classification")[:120],
    )
    es = doc.get("evaluate-stig")
    if isinstance(es, dict) and es.get("version"):
        parsed.tool = _tool_label("Evaluate-STIG", str(es["version"]))

    for entry in doc["stigs"]:
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("stig_name") or entry.get("display_name") or "").strip()
        release_info = str(entry.get("release_info") or "").strip()
        stig = ParsedStig(
            stig_id=_slug_stig_id(str(entry.get("stig_id") or ""), title),
            title=title or str(entry.get("stig_id") or "Unknown STIG"),
            version=to_int(entry.get("version")),
            release=parse_release(release_info),
            release_info=release_info[:200],
        )
        es_stig = entry.get("evaluate-stig")
        if isinstance(es_stig, dict):
            stig.evaluated_at = parse_time(es_stig.get("time"))
            module = es_stig.get("module")
            if isinstance(module, dict):
                stig.module = _tool_label(str(module.get("name") or ""), str(module.get("version") or ""))
        for rule in entry.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            vuln_num = str(rule.get("group_id") or rule.get("group_id_src") or "").strip()
            if not vuln_num:
                continue
            override = ""
            justification = ""
            overrides = rule.get("overrides")
            if isinstance(overrides, dict):
                sev = overrides.get("severity")
                if isinstance(sev, dict):
                    override = norm_override(sev.get("severity"))
                    justification = str(sev.get("reason") or "")
                elif isinstance(sev, str):
                    override = norm_override(sev)
            # The SRG title. Evaluate-STIG puts the *rule* title in "group_title" and the SRG title in
            # group_tree; STIG Viewer puts the SRG title in both. Prefer the tree so both read alike.
            group_title = str(rule.get("group_title") or "")
            tree = rule.get("group_tree")
            if isinstance(tree, list) and tree and isinstance(tree[0], dict) and tree[0].get("title"):
                group_title = str(tree[0]["title"])
            stig.findings.append(
                ParsedFinding(
                    vuln_num=vuln_num[:40],
                    rule_id=str(rule.get("rule_id_src") or rule.get("rule_id") or "")[:120],
                    rule_ver=str(rule.get("rule_version") or "")[:160],
                    group_title=group_title[:300],
                    title=_clip(str(rule.get("rule_title") or ""), 2000),
                    severity=norm_severity(rule.get("severity")),
                    discussion=_clip(str(rule.get("discussion") or "")),
                    check_text=_clip(str(rule.get("check_content") or "")),
                    fix_text=_clip(str(rule.get("fix_text") or "")),
                    ccis=_ccis(rule.get("ccis") or []),
                    status=norm_status(rule.get("status")),
                    finding_details=_clip(str(rule.get("finding_details") or "")),
                    comments=_clip(str(rule.get("comments") or "")),
                    severity_override=override,
                    severity_justification=_clip(justification, 4000),
                )
            )
        if stig.findings:
            parsed.stigs.append(stig)

    if not parsed.stigs:
        raise ChecklistParseError("The checklist contains no STIG rules.")
    parsed.evaluated_at = min((s.evaluated_at for s in parsed.stigs if s.evaluated_at), default=None)
    return parsed


# --------------------------------------------------------------------------- #
# XCCDF results, ARF, and plain benchmarks
# --------------------------------------------------------------------------- #
def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _kids(elem, name: str) -> list:
    return [child for child in elem if _local(child.tag) == name]


def _kid(elem, name: str):
    for child in elem:
        if _local(child.tag) == name:
            return child
    return None


def _text(elem, name: str) -> str:
    child = _kid(elem, name) if elem is not None else None
    return "".join(child.itertext()).strip() if child is not None else ""


def _strip_id(raw: str | None) -> str:
    raw = (raw or "").strip()
    m = _ID_PREFIX.match(raw)
    return m.group(1) if m else raw


def _short_id(raw: str) -> str:
    """A Vuln-ID sized key for content that has none (non-DISA benchmarks)."""
    raw = raw.strip()
    if len(raw) <= 40:
        return raw
    return raw[:31] + "~" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]


def _vuln_num(group_id: str, rule_id: str) -> str:
    """The key a rule is known by within its benchmark.

    DISA numbers a group V-<n> and its one rule SV-<n>r<rev>_rule; guides written in DISA's format
    by vendors use the same shape with their own numbering (V-NMGR-4X-000007). Other XCCDF content
    (SCAP Security Guide, CIS) puts many rules in one group, so there the rule's own id is the key.
    """
    group_id, rule_id = _strip_id(group_id), _strip_id(rule_id)
    if re.match(r"^V-\d+$", group_id, flags=re.I):
        return group_id.upper()
    m = _SV_RULE.match(rule_id)
    if m:  # DISA numbers a rule SV-<n>r<rev>_rule under group V-<n>
        return f"V-{m.group(1)}"
    if _VULN_ID.match(group_id):
        return _short_id(group_id)
    return _short_id(rule_id or group_id)


def _discussion(description: str) -> str:
    """DISA packs several pseudo-XML sections into <description>; the discussion is the one people read."""
    m = re.search(r"<VulnDiscussion>(.*?)</VulnDiscussion>", description, flags=re.S | re.I)
    if m:
        return m.group(1).strip()
    return re.sub(r"<[^>]{1,60}>", "", description).strip()


@dataclass
class _Benchmark:
    stig: ParsedStig
    rules: dict[str, ParsedFinding]  # keyed by the rule id exactly as rule-results reference it


def _benchmark_identity(elem, source_name: str = "") -> ParsedStig:
    raw_id = _strip_id(elem.get("id"))
    title = _text(elem, "title")
    release_info = ""
    for plain in _kids(elem, "plain-text"):
        if (plain.get("id") or "").lower() == "release-info":
            release_info = "".join(plain.itertext()).strip()
    version, release = parse_version(_text(elem, "version"), release_info)
    reliable = bool(raw_id)
    stig_id = raw_id
    if raw_id.lower().endswith(".xml") or "-xccdf" in raw_id.lower():
        # Evaluate-STIG's ARF puts the content file name here, e.g. U_MS_DotNet_Framework_4-0_STIG_V2R8_Manual-xccdf.xml
        reliable = False
        stig_id = re.sub(r"(?i)(_manual)?-xccdf(\.xml)*$", "", raw_id)
        stig_id = re.sub(r"(?i)\.xml$", "", stig_id)
        stig_id = re.sub(r"(?i)_V\d+R\d+", "", stig_id)
        stig_id = re.sub(r"(?i)^(U|CUI|FOUO)_", "", stig_id)
    if not stig_id:
        reliable = False
        stig_id = _slug_stig_id("", title or source_name)
    publisher = ""
    for reference in _kids(elem, "reference"):
        said = [" ".join("".join(child.itertext()).split()) for child in reference if _local(child.tag) in ("publisher", "source")]
        publisher = " / ".join(dict.fromkeys(text for text in said if text)) or publisher
    return ParsedStig(
        stig_id=stig_id[:200],
        title=(title or stig_id)[:300],
        version=version,
        release=release,
        release_info=release_info[:200],
        id_reliable=reliable,
        publisher=publisher[:120],
    )


def _citations(node) -> tuple[list[str], list[str], list[str]]:
    """(CCIs, SRG requirements, SP 800-53 controls) a rule or rule-result cites.

    DISA's content names CCIs in <ident system="http://cyber.mil/cci">; content generated from the
    SCAP Security Guide names them, the SRG requirement and the controls in <reference> elements.
    """
    ccis: list[str] = []
    srgs: list[str] = []
    nist: list[str] = []
    for child in node:
        name = _local(child.tag)
        if name not in ("ident", "reference"):
            continue
        text = " ".join("".join(child.itertext()).split())
        where = f"{child.get('system') or ''} {child.get('href') or ''}".lower()
        if "cci" in where or re.fullmatch(r"CCI-\d{6}", text, flags=re.I):
            ccis.append(text)
        elif SRG_ID.fullmatch(text):
            srgs.append(text)
        elif ("800-53" in where or "nist" in where) and len(text) <= 24 and _NIST_ITEM.match(text):
            nist.append(text)
    return ccis, list(dict.fromkeys(srgs)), list(dict.fromkeys(nist))


def _rule_meta(group, rule) -> ParsedFinding:
    description = _text(rule, "description")
    check_text = ""
    for check in _kids(rule, "check"):
        check_text = _text(check, "check-content") or check_text
    idents, srgs, nist = _citations(rule)
    group_id = group.get("id") if group is not None else ""
    group_title = (_text(group, "title") if group is not None else "")[:300]
    severity = (rule.get("severity") or "").strip().lower()
    return ParsedFinding(
        vuln_num=_vuln_num(group_id or "", rule.get("id") or "")[:40],
        rule_id=_strip_id(rule.get("id"))[:120],
        rule_ver=_text(rule, "version")[:160],
        group_title=group_title,
        title=_clip(_text(rule, "title"), 2000),
        severity=norm_severity(severity, "") if severity else "",
        discussion=_clip(_discussion(description)),
        check_text=_clip(check_text),
        fix_text=_clip(_text(rule, "fixtext")),
        ccis=_ccis(idents),
        srg_ids=srgs,
        nist=nist,
    )


def _read_benchmark(elem, source_name: str = "") -> _Benchmark:
    bench = _Benchmark(stig=_benchmark_identity(elem, source_name), rules={})

    def walk(node, group) -> None:
        for child in node:
            name = _local(child.tag)
            if name == "Group":
                walk(child, child)
            elif name == "Rule":
                rule_id = (child.get("id") or "").strip()
                if rule_id and rule_id not in bench.rules:
                    bench.rules[rule_id] = _rule_meta(group, child)

    walk(elem, None)
    return bench


def _tool_from_test_result(test_result) -> str:
    system = (test_result.get("test-system") or "").strip()
    version = (test_result.get("version") or "").strip()
    parts = [p for p in re.split(r"[:/]", system) if p]
    lowered = system.lower()
    if "evaluate-stig" in lowered:
        tail = parts[-1] if parts and re.match(r"^\d", parts[-1]) else ""
        return _tool_label("Evaluate-STIG", version or tail)
    if ":scc" in lowered or "scap compliance checker" in lowered:
        tail = parts[-1] if parts and re.match(r"^\d", parts[-1]) else ""
        return _tool_label("SCC", version or tail)
    if "openscap" in lowered:
        tail = parts[-1] if parts and re.match(r"^\d", parts[-1]) else ""
        return _tool_label("OpenSCAP", version or tail)
    if lowered.startswith("cpe:"):
        fields = [p for p in system.split(":") if p not in ("cpe", "2.3", "a", "/a", "*", "-")]
        product = fields[1] if len(fields) > 1 else (fields[0] if fields else "")
        ver = fields[2] if len(fields) > 2 else ""
        return _tool_label(product.replace("_", " ").replace("-", " ").title(), version or ver)
    return system[:120]


_FACT_ALIASES = {
    "hostname": "host_name", "host_name": "host_name", "fqdn": "fqdn",
    "macaddress": "mac", "mac": "mac", "ipv4address": "ipv4", "ipv4": "ipv4",
    "manufacturer": "manufacturer", "model": "model",
    "serialnumber": "serial_number", "serial_number": "serial_number",
    "osname": "os_name", "os_name": "os_name", "osversion": "os_version", "os_version": "os_version",
    "role": "role", "site": "site", "instance": "instance", "webordatabase": "web_or_database",
}


def _usable_ip(value: str) -> bool:
    return bool(value) and value != "0.0.0.0" and not value.startswith("127.") and value != "::1"


def _read_test_result(test_result, bench: _Benchmark | None, fmt: str) -> ParsedChecklist | None:
    facts: dict[str, list[str]] = {}
    container = _kid(test_result, "target-facts")
    for fact in (_kids(container, "fact") if container is not None else []):
        key = _FACT_ALIASES.get((fact.get("name") or "").rsplit(":", 1)[-1].strip().lower())
        value = "".join(fact.itertext()).strip()
        if key and value:
            facts.setdefault(key, []).append(value)

    def first(key: str) -> str:
        return facts.get(key, [""])[0]

    addresses = ["".join(a.itertext()).strip() for a in _kids(test_result, "target-address")]
    ip = next((a for a in addresses if _usable_ip(a) and ":" not in a), "") or next(
        (a for a in facts.get("ipv4", []) if _usable_ip(a)), ""
    ) or next((a for a in addresses if _usable_ip(a)), "")
    evaluated = parse_time(test_result.get("start-time")) or parse_time(test_result.get("end-time"))
    parsed = ParsedChecklist(
        fmt=fmt,
        host_name=_text(test_result, "target") or first("host_name"),
        host_ip=ip,
        host_mac=", ".join(dict.fromkeys(facts.get("mac", [])))[:255],
        host_fqdn=first("fqdn"),
        role=first("role"),
        web_or_database=first("web_or_database").lower() == "true",
        web_db_site=first("site"),
        web_db_instance=first("instance"),
        tool=_tool_from_test_result(test_result),
        evaluated_at=evaluated,
        facts={k: first(k) for k in ("os_name", "os_version", "manufacturer", "model", "serial_number") if first(k)},
    )

    if bench is not None:
        stig = ParsedStig(**{k: getattr(bench.stig, k) for k in ("stig_id", "title", "version", "release", "release_info", "id_reliable", "publisher")})
    else:
        ref = _kid(test_result, "benchmark")
        raw = _strip_id(ref.get("id") if ref is not None else "") or _strip_id(test_result.get("id"))
        stig = ParsedStig(stig_id=_slug_stig_id(raw, raw), title=raw or "Unknown STIG", id_reliable=bool(ref is not None and ref.get("id")))
    stig.evaluated_at = evaluated

    seen: set[str] = set()
    for result in _kids(test_result, "rule-result"):
        outcome = re.sub(r"[^a-z]", "", _text(result, "result").lower())
        if outcome == "notselected":
            continue  # not part of the evaluated profile
        idref = (result.get("idref") or "").strip()
        meta = bench.rules.get(idref) if bench is not None else None
        if meta is None:
            idents, srgs, nist = _citations(result)
            meta = ParsedFinding(vuln_num=_vuln_num("", idref)[:40], rule_id=_strip_id(idref)[:120], ccis=_ccis(idents), srg_ids=srgs, nist=nist)
        if not meta.vuln_num or meta.vuln_num in seen:
            continue
        seen.add(meta.vuln_num)

        message = "\n\n".join("".join(m.itertext()).strip() for m in _kids(result, "message")).strip()
        remark = ""
        for node in result.iter():
            if _local(node.tag) == "remark":
                remark = "".join(node.itertext()).strip()
                break
        details = message
        if remark and details.endswith(remark):
            # Evaluate-STIG writes "<finding details>\r\n\r\n<comments>" into <message> and repeats the comments in sm:remark.
            details = details[: -len(remark)].rstrip()
        elif not remark:
            # Its ARF has no sm:remark, so the comments can only be recognised by how they begin.
            cut = _ES_COMMENT_START.search("\n\n" + details)
            if cut:
                remark = ("\n\n" + details)[cut.end():].strip()
                details = ("\n\n" + details)[: cut.start()].strip()
        severity = meta.severity or norm_severity(result.get("severity"), "")
        override = _ES_AF_OVERRIDE.search(remark or message)
        stig.findings.append(
            ParsedFinding(
                vuln_num=meta.vuln_num,
                rule_id=meta.rule_id,
                rule_ver=meta.rule_ver or (result.get("version") or "").strip()[:160],
                group_title=meta.group_title,
                title=meta.title,
                severity=severity,
                discussion=meta.discussion,
                check_text=meta.check_text,
                fix_text=meta.fix_text,
                ccis=meta.ccis,
                srg_ids=meta.srg_ids,
                nist=meta.nist,
                status=norm_status(outcome),
                finding_details=_clip(details),
                comments=_clip(remark),
                severity_override=norm_override(override.group(1)) if override else "",
                severity_justification="Set by an Evaluate-STIG answer file (see comments)." if override else "",
            )
        )
    if not stig.findings:
        return None
    parsed.stigs.append(stig)
    return parsed


def parse_xccdf(source, source_name: str = "") -> tuple[list[ParsedChecklist], list[ParsedStig]]:
    """Read an XCCDF or ARF document.

    Returns (results, benchmarks): one ParsedChecklist per <TestResult>, and, when the
    document holds no results at all, the benchmarks it defines (reference data whose
    "findings" carry only rule text).
    """
    data = _read(source)
    try:
        root = SafeET.fromstring(data)
    except Exception as exc:
        raise ChecklistParseError(f"Not a readable XCCDF / ARF file: {exc}") from exc

    is_arf = _local(root.tag) == "asset-report-collection"
    fmt = "arf" if is_arf else "xccdf"
    parents = {child: parent for parent in root.iter() for child in parent}
    benchmarks: list[tuple[object, _Benchmark]] = []
    for elem in root.iter():
        if _local(elem.tag) == "Benchmark":
            benchmarks.append((elem, _read_benchmark(elem, source_name)))

    def benchmark_for(test_result) -> _Benchmark | None:
        node = parents.get(test_result)
        while node is not None:
            for elem, bench in benchmarks:
                if elem is node:
                    return bench
            node = parents.get(node)
        ref = _kid(test_result, "benchmark")
        wanted = _strip_id(ref.get("id") if ref is not None else "")
        for elem, bench in benchmarks:
            if wanted and _strip_id(elem.get("id")) == wanted:
                return bench
        # Fall back to the definition that knows the most rules.
        return max((bench for _, bench in benchmarks), key=lambda b: len(b.rules), default=None)

    results: list[ParsedChecklist] = []
    test_results = [elem for elem in root.iter() if _local(elem.tag) == "TestResult"]
    for test_result in test_results:
        bench = benchmark_for(test_result)
        if bench is not None and is_arf:
            # In an ARF the report's own benchmark may be a bare skeleton; borrow rule text from a fuller copy.
            for _, other in benchmarks:
                for rule_id, meta in other.rules.items():
                    current = bench.rules.get(rule_id)
                    if current is None or (not current.title and meta.title):
                        bench.rules[rule_id] = meta
        parsed = _read_test_result(test_result, bench, fmt)
        if parsed is not None:
            results.append(parsed)

    if test_results and not results:
        raise ChecklistParseError("The file has a test result but no rule results in it.")
    if results:
        return results, []

    library: list[ParsedStig] = []
    for _, bench in benchmarks:
        if not bench.rules:
            continue
        stig = bench.stig
        stig.findings = [meta for meta in bench.rules.values() if meta.vuln_num]
        library.append(stig)
    if not library:
        raise ChecklistParseError(
            f"No XCCDF benchmark or test result found (root element <{_local(root.tag)}>)."
        )
    return [], library
