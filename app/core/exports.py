"""Data packages: everything a role needs of a program, in one download (5.3).

A package is a .zip of the sheets the pages already offer as CSV, each written by its own page and by nothing else, so
a figure in a package can never differ from the page it was taken from. What a package adds is what makes the sheets
usable by somebody who was not looking at the page:

    manifest.json   the program, who made the package and when, and for every sheet: the page it comes from, its
                    columns, how many rows it holds, and its SHA-256
    README.txt      the same in a few lines, and the identifiers the sheets share with eMASS, STIG Viewer, ACAS and
                    Splunk, so that they can be joined there

A sheet is asked of its page as the person who asks for the package: one that their role may not open is left out and
the manifest says so. Nothing is computed here.
"""
from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import zipfile
from urllib.parse import urlencode

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.http import Http404, QueryDict
from django.urls import resolve, reverse
from django.utils import timezone

#   file      the name of the sheet in the package
#   page      the URL name of the page that writes it
#   params    what the page is asked besides format=csv
#   about     what the sheet is, in a line
SYSTEMS = ("systems.csv", "assets", {}, "Every system in the inventory, with what is open on it")
STIG_OPEN = ("stig-findings-open.csv", "stig_findings", {}, "Open STIG findings: host, STIG, Vuln ID, Rule ID, severity, CCIs")
VULN_OPEN = ("vulnerabilities-open.csv", "vuln_findings", {}, "Open vulnerabilities: host, plugin, severity, CVE, first seen")
POAM = ("poam.csv", "poam", {}, "The POA&M as on file, item by item")
RISK = ("risk-acceptances.csv", "risk", {}, "Risk acceptances: what each covers, who accepted it, when it ends")
PACKAGES: dict[str, dict] = {
    "isso": {
        "label": "ISSO working set", "for": "The work list of one program: what is open, where, and what is tracked.", "roles": ("analyst", "admin", "viewer"),
        "sheets": [
            SYSTEMS, STIG_OPEN, VULN_OPEN,
            ("cat1-and-critical.csv", "cat1", {}, "Open CAT I rules and critical or high vulnerabilities, with their POA&M state"),
            ("remediation-by-rule.csv", "remediate", {}, "What to fix, one rule with every host it is open on"),
            POAM, RISK,
            ("hardware.csv", "hardware", {}, "The hardware baseline, as the hosts reported it"),
            ("software.csv", "software", {}, "The software baseline: titles, versions, hosts"),
        ],
    },
    "issm": {
        "label": "ISSM program view", "for": "Every program side by side, and the POA&M and risk of the one selected.", "roles": ("issm",),
        "sheets": [
            ("programs.csv", "issm", {}, "Every program: authorization, score, what needs attention"),
            ("review-status.csv", "review_status", {}, "Where each program stands in its review"),
            ("findings-and-deficiencies.csv", "review_findings", {}, "What is not compliant, across the programs"),
            ("trends-by-month.csv", "issm_trends", {"period": "month"}, "The program at the end of each month"),
            POAM, RISK,
        ],
    },
    "sca": {
        "label": "SCA assessment package", "for": "Control by control: the status, what stands behind it, and the evidence with its hashes.", "roles": ("sca", "validator"),
        "sheets": [
            ("controls.csv", "controls", {}, "Every control of the baseline: status and what answers it"),
            ("evidence-index.csv", "evidence", {}, "Every file in the evidence repository: kind, review, SHA-256, dates"),
            ("system-health.csv", "validation", {}, "Each system against the health checks"),
            SYSTEMS, STIG_OPEN, VULN_OPEN, POAM, RISK,
        ],
    },
}
# The identifiers the sheets carry, and what each is in the tool it comes from.
KEYS = [
    ("Control", "NIST SP 800-53 control, written AC-2 or AC-2(1), in the revision the manifest names"),
    ("CCI", "DISA Control Correlation Identifier, written CCI-000015"),
    ("Vuln ID, Rule ID", "DISA STIG identifiers, written V-230221 and SV-230221r858734_rule, as STIG Viewer and eMASS show them"),
    ("Plugin", "Nessus / ACAS plugin ID, as Tenable.sc shows it"),
    ("CVE", "CVE identifier, written CVE-2026-12345"),
    ("Host, Asset", "The host name as the inventory holds it: lower case, without the domain"),
    ("SHA-256", "The hash of a file as it was uploaded, in hexadecimal"),
]


def suggested(user) -> str:
    """The package meant for a person's role."""
    role = getattr(user, "role", "")
    return next((key for key, spec in PACKAGES.items() if role in spec["roles"]), "isso")


def _sheet(request, page: str, params: dict) -> tuple[bytes | None, str]:
    """(the CSV the page writes for this person, '') or (None, why it is left out)."""
    path = reverse(page)
    match = resolve(path)
    asked = copy.copy(request)
    asked.method = "GET"
    query = QueryDict(mutable=True)
    query.update({**params, "format": "csv"})
    asked.GET, asked.POST = query, QueryDict()
    asked.path = asked.path_info = path
    asked.resolver_match = match
    try:
        response = match.func(asked, *match.args, **match.kwargs)
    except PermissionDenied:
        return None, "your role may not open the page it comes from"
    except Http404:
        return None, "the page has nothing for this program"
    if response.status_code in (301, 302, 403):
        return None, "your role may not open the page it comes from"
    if response.status_code != 200 or "text/csv" not in response.get("Content-Type", ""):
        return None, "the page had no sheet to give"
    body = b"".join(response.streaming_content) if response.streaming else response.content
    return body, ""


def _shape(body: bytes) -> tuple[list[str], int]:
    """(the columns, how many rows) of a sheet, read as a spreadsheet reads it: a line break inside a cell is not a row."""
    reader = csv.reader(io.StringIO(body.decode("utf-8-sig", errors="replace"), newline=""))
    header = next(reader, [])
    return header, sum(1 for _row in reader)


def _readme(manifest: dict) -> str:
    program = manifest["program"]
    lines = [
        f"{manifest['label']}: {program['acronym']} ({program['name']})",
        f"Made {manifest['generated_at']} by {manifest['generated_by']} with {manifest['product']} {manifest['version']}.",
        f"NIST SP 800-53 Revision {program['revision']}, {program['baseline']}." + (f" eMASS {program['emass_id']}." if program["emass_id"] else ""),
    ]
    if manifest["marking"]:
        lines.append(f"Marking of the installation it came from: {manifest['marking']}. Handle the package accordingly.")
    lines += ["", "Every sheet is the CSV its own page offers, as of the moment above. manifest.json has the columns, the row count",
              "and the SHA-256 of each.", "", "Sheets:"]
    for entry in manifest["files"]:
        if entry.get("left_out"):
            lines.append(f"  {entry['file']:34} left out: {entry['left_out']}")
        else:
            lines.append(f"  {entry['file']:34} {entry['rows']:>7,} rows   {entry['about']}")
    lines += ["", "Identifiers the sheets share with other tools:"]
    lines += [f"  {name:18} {what}" for name, what in KEYS]
    return "\r\n".join(lines) + "\r\n"


def build(request, key: str) -> tuple[bytes, dict]:
    """(the .zip, its manifest) of one package, for the program the session is on and the person who asks."""
    from .context import classification_banner

    spec = PACKAGES[key]
    system = request.scope.system
    banner = classification_banner()
    manifest = {
        "product": settings.APP_NAME, "version": settings.VERSION, "package": key, "label": spec["label"],
        "program": {"acronym": system.acronym, "name": system.name, "emass_id": system.package_id or "", "revision": system.revision,
                    "baseline": system.baseline_label},
        "generated_at": timezone.localtime().isoformat(timespec="seconds"),
        "generated_by": getattr(request.user, "label", "") or request.user.get_username(),
        "marking": banner["text"] if banner else "",
        "files": [],
        "identifiers": {name: what for name, what in KEYS},
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, page, params, about in spec["sheets"]:
            entry = {"file": name, "about": about, "source": reverse(page) + ("?" + urlencode(params) if params else "")}
            body, why = _sheet(request, page, params)
            if body is None:
                entry["left_out"] = why
            else:
                columns, rows = _shape(body)
                archive.writestr(name, body)
                entry.update({"rows": rows, "columns": columns, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()})
            manifest["files"].append(entry)
        archive.writestr("manifest.json", json.dumps(manifest, indent=1, ensure_ascii=False) + "\n")
        archive.writestr("README.txt", _readme(manifest))
    return buffer.getvalue(), manifest
