"""Results of CINC Auditor / Chef InSpec (`--reporter json`), read as STIG checklists.

VMware publishes its STIGs and STIG Readiness Guides as InSpec profiles (vmware/dod-compliance-and-automation),
and CINC Auditor is the tool that runs them. One report can cover several STIGs: a wrapper profile pulls in one
profile per STIG (ESXi, vCenter, virtual machines, ...), and each of those becomes its own checklist here.

Status, as MITRE's Heimdall and SAF tooling read the same file:

    a waiver on the control           not reviewed (a waiver is a decision for a person to record, not a result)
    impact 0                          not applicable
    a test failed                     open
    a test raised an error            not reviewed
    tests ran and all passed          not a finding
    only skipped, or nothing at all   not reviewed

The report does not say which host it is for in a field of its own. The profiles take the host as an input
(the ESXi host name, the virtual machine's name, the vCenter address), and the report repeats the inputs, so
that is where the host is read from; failing that, from the name of the file.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .parsers import (MAX_TEXT, SRG_ID, ChecklistParseError, ParsedChecklist, ParsedFinding, ParsedStig, _ccis, _clip, _decode, _read, _short_id,
                      parse_time)

MAX_DETAILS = 30000
MAX_CONTROLS = 20000
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
# Inputs that name what was scanned, most specific first (a virtual machine before its host before the vCenter).
HOST_INPUTS = ("vmname", "vm_name", "vmhostname", "vmhost_name", "esxihostname", "esxi_hostname", "esx_hostname", "esxhostname", "hostname",
               "host_name", "fqdn", "target", "targethost", "target_host", "nsxmanager", "nsx_manager", "nsxmanagerfqdn", "vcenter", "vcenterfqdn",
               "vcenter_fqdn", "vcenterserver", "server", "url", "host")
GENERIC_NAMES = {"results", "result", "report", "output", "out", "scan", "inspec", "cinc", "cinc-auditor", "hdf", "json"}


def looks_like_inspec(text: bytes) -> bool:
    """Is this the beginning of a CINC Auditor / InSpec JSON report?"""
    return b'"profiles"' in text and b'"controls"' in text and (b'"platform"' in text or b'"statistics"' in text or b'"sha256"' in text)


def _clean(value) -> str:
    if value is None:
        return ""
    return _ANSI.sub("", value if isinstance(value, str) else str(value))


def _description(control: dict, label: str) -> str:
    descriptions = control.get("descriptions")
    if isinstance(descriptions, list):
        for item in descriptions:
            if isinstance(item, dict) and item.get("label") == label:
                return _clean(item.get("data"))
    elif isinstance(descriptions, dict):
        return _clean(descriptions.get(label))
    return ""


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)]


def _counts(results: list[dict]) -> dict[str, int]:
    counts = {"passed": 0, "failed": 0, "skipped": 0, "error": 0}
    for result in results:
        status = str(result.get("status") or "").lower()
        if result.get("backtrace") or status == "error":
            counts["error"] += 1
        elif status in counts:
            counts[status] += 1
    return counts


def _status(control: dict, results: list[dict], waiver: dict) -> str:
    if waiver and (waiver.get("skipped_due_to_waiver") or waiver.get("run") is False):
        return "NR"
    try:
        impact = float(control.get("impact", 0.5))
    except (TypeError, ValueError):
        impact = 0.5
    if impact == 0:
        return "NA"
    counts = _counts(results)
    if counts["failed"]:
        return "O"
    if counts["error"]:
        return "NR"
    return "NF" if counts["passed"] else "NR"


def _severity(control: dict, tags: dict) -> str:
    tagged = str(tags.get("severity") or "").lower()
    if tagged in ("low", "medium", "high"):
        return tagged
    if tagged == "critical":
        return "high"
    try:
        impact = float(control.get("impact", 0.5))
    except (TypeError, ValueError):
        impact = 0.5
    if impact == 0:
        return "medium"   # not applicable here: the profile sets the impact to 0 and no longer says what the rule weighs
    return "high" if impact >= 0.7 else ("medium" if impact >= 0.4 else "low")


def _details(control_id: str, results: list[dict], tool: str) -> str:
    """What the scanner found, failures first: the text a reviewer reads in the finding details."""
    counts = _counts(results)
    lines = [f"Automated check {control_id}" + (f" ({tool})" if tool else ""),
             "Tests: {passed} passed, {failed} failed, {skipped} skipped, {error} errored".format(**counts), ""]
    if not results:
        lines.append("No test results were returned for this control.")
    order = {"failed": 0, "error": 1, "skipped": 2, "passed": 3}

    def kind(result: dict) -> str:
        return "error" if result.get("backtrace") else str(result.get("status") or "unknown").lower()

    for result in sorted(results, key=lambda r: order.get(kind(r), 4)):
        lines.append(f"[{kind(result).upper()}] {_clean(result.get('code_desc')).strip()}")
        for key in ("message", "skip_message"):
            message = _clean(result.get(key)).strip()
            if message:
                lines.extend("    " + part for part in message.splitlines())
        if kind(result) == "error" and result.get("exception"):
            lines.append(f"    exception: {_clean(result.get('exception')).strip()}")
    text = "\n".join(lines).rstrip()
    return text if len(text) <= MAX_DETAILS else text[:MAX_DETAILS].rstrip() + "\n\n[cut: the scanner's own report has the rest]"


def _waiver_note(waiver: dict) -> str:
    if not waiver:
        return ""
    parts = ["A waiver is on file for this control in the scan profile."]
    for key, label in (("justification", "Justification"), ("expiration_date", "Expires"), ("message", "Note")):
        value = _clean(waiver.get(key)).strip()
        if value:
            parts.append(f"{label}: {value}")
    return "\n".join(parts)


def _host_from_inputs(profiles: list[dict]) -> str:
    found: dict[str, str] = {}
    for profile in profiles:
        for entry in (profile.get("inputs") or profile.get("attributes") or []):
            if not isinstance(entry, dict):
                continue
            name = re.sub(r"[^a-z_]", "", str(entry.get("name") or "").lower())
            options = entry.get("options") if isinstance(entry.get("options"), dict) else {}
            value = options.get("value")
            if isinstance(value, str) and value.strip() and name not in found:
                found[name] = value.strip()
    for name in HOST_INPUTS:
        value = found.get(name, "")
        # a value the scanner masked, a URL path or a pattern is not a host name
        if value and len(value) <= 253 and not re.search(r"[\s*<>|\\]", value) and "REDACTED" not in value.upper():
            return re.sub(r"^[a-z]+://", "", value).split("/")[0].split(":")[0] or ""
    return ""


def _host_from_name(source_name: str) -> str:
    stem = Path(source_name or "").name
    stem = re.sub(r"(?i)\.(json|hdf)$", "", stem)
    stem = re.sub(r"(?i)[-_. ]*(results?|report|output|inspec|cinc(-auditor)?|hdf)$", "", stem)
    return "" if stem.lower() in GENERIC_NAMES else stem


def _version(text: str) -> tuple[int, int]:
    """A profile version ('2.0.4', 'V2R4', '1.0.5') as (version, release) where it reads as one, else (0, 0)."""
    text = (text or "").strip()
    m = re.match(r"^[Vv](\d+)[Rr](\d+)$", text)
    if m:
        return int(m.group(1)), int(m.group(2))
    return 0, 0


def parse_inspec(source, source_name: str = "") -> list[ParsedChecklist]:
    """Read a CINC Auditor / InSpec JSON report: one ParsedChecklist per profile that has controls of its own."""
    try:
        doc = json.loads(_decode(_read(source)))
    except Exception as exc:
        raise ChecklistParseError(f"Not a readable CINC Auditor / InSpec report: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("profiles"), list):
        raise ChecklistParseError("Not a CINC Auditor / InSpec JSON report (no 'profiles' list).")
    profiles = [p for p in doc["profiles"] if isinstance(p, dict)]
    problems = [f"{p.get('name')}: {p.get('status')} {p.get('status_message') or p.get('skip_message') or ''}".strip()
                for p in profiles if str(p.get("status") or "loaded") not in ("loaded", "")]
    if sum(len(p.get("controls") or []) for p in profiles) > MAX_CONTROLS:
        raise ChecklistParseError("The report has more controls than a scan of one target can have.")

    # A wrapper profile repeats the controls of the profiles it includes: each control belongs to the innermost
    # profile that defines it, and takes its results from whichever copy has them.
    parent_of = {p.get("name"): p.get("parent_profile") for p in profiles}

    def depth(name) -> int:
        level, seen = 0, set()
        while parent_of.get(name) and name not in seen:
            seen.add(name)
            name = parent_of[name]
            level += 1
        return level

    owner: dict[str, tuple[int, int]] = {}
    results_of: dict[str, list] = {}
    waiver_of: dict[str, dict] = {}
    for index, profile in enumerate(profiles):
        level = depth(profile.get("name"))
        for control in profile.get("controls") or []:
            if not isinstance(control, dict):
                continue
            cid = str(control.get("id") or "")
            if not cid:
                continue
            if cid not in owner or level > owner[cid][0]:
                owner[cid] = (level, index)
            if isinstance(control.get("results"), list) and control["results"] and not results_of.get(cid):
                results_of[cid] = [r for r in control["results"] if isinstance(r, dict)]
            if isinstance(control.get("waiver_data"), dict) and control["waiver_data"] and not waiver_of.get(cid):
                waiver_of[cid] = control["waiver_data"]

    tool = ("CINC Auditor / InSpec " + str(doc.get("version") or "")).strip()
    started = [r.get("start_time") for results in results_of.values() for r in results if isinstance(r.get("start_time"), str)]
    evaluated = parse_time(min(started)) if started else None
    host = _host_from_inputs(profiles) or _host_from_name(source_name)
    if not host:
        raise ChecklistParseError(
            "The scan results do not say which host they are for, and the file name does not either. Name the file after the "
            "host (for example esx01.lab.local.json), or upload the .ckl written for the scan.")
    platform = doc.get("platform") if isinstance(doc.get("platform"), dict) else {}
    os_name = " ".join(str(platform.get(key) or "") for key in ("name", "release")).strip()
    is_address = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))

    out: list[ParsedChecklist] = []
    for index, profile in enumerate(profiles):
        findings: list[ParsedFinding] = []
        seen: set[str] = set()
        for control in profile.get("controls") or []:
            if not isinstance(control, dict):
                continue
            cid = str(control.get("id") or "")
            if not cid or owner.get(cid, (0, -1))[1] != index:
                continue
            tags = control.get("tags") if isinstance(control.get("tags"), dict) else {}
            vuln_num = _short_id(str(tags.get("gid") or cid))[:40]
            if vuln_num in seen:
                continue
            seen.add(vuln_num)
            results, waiver = results_of.get(cid, []), waiver_of.get(cid) or {}
            group_title = str(tags.get("gtitle") or "")
            srgs = list(dict.fromkeys(SRG_ID.findall(" ".join([group_title] + _as_list(tags.get("satisfies"))))))
            findings.append(ParsedFinding(
                vuln_num=vuln_num, rule_id=str(tags.get("rid") or "")[:120], rule_ver=str(tags.get("stig_id") or cid)[:160],
                group_title=group_title[:300], title=_clip(_clean(control.get("title")), 2000), severity=_severity(control, tags),
                discussion=_clip(_description(control, "default") or _clean(control.get("desc")), MAX_TEXT),
                check_text=_clip(_description(control, "check") or _clean(tags.get("check")), MAX_TEXT),
                fix_text=_clip(_description(control, "fix") or _clean(tags.get("fix")), MAX_TEXT),
                ccis=_ccis(_as_list(tags.get("cci"))), srg_ids=srgs, nist=[n for n in _as_list(tags.get("nist")) if len(n) <= 24],
                status=_status(control, results, waiver), finding_details=_clip(_details(cid, results, tool), MAX_DETAILS + 200),
                comments=_clip(_waiver_note(waiver), 4000),
            ))
        if not findings:
            continue
        title = " ".join(str(profile.get("title") or profile.get("name") or "").split())
        version, release = _version(str(profile.get("version") or ""))
        stig = ParsedStig(
            stig_id=re.sub(r"[^A-Za-z0-9]+", "_", str(profile.get("name") or title)).strip("_")[:200] or "InSpec_profile",
            title=(title or str(profile.get("name") or "InSpec profile"))[:300], version=version, release=release,
            release_info=(f"InSpec profile {profile.get('name')} {profile.get('version') or ''}".strip())[:200],
            findings=findings, id_reliable=False, evaluated_at=evaluated, module=str(profile.get("name") or "")[:120],
        )
        out.append(ParsedChecklist(
            fmt="inspec", host_name="" if is_address else host, host_ip=host if is_address else "",
            host_fqdn=host if ("." in host and not is_address) else "", stigs=[stig], tool=tool, evaluated_at=evaluated,
            facts={"os_name": os_name} if os_name else {},
        ))
    if not out:
        raise ChecklistParseError("The report holds no controls" + (": " + "; ".join(problems[:3]) if problems else "."))
    return out
