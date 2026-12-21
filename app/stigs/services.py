"""Turning a parsed checklist into the current STIG evidence of an asset."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from controls.models import Cci
from collect import smbios
from core.models import Asset

from . import srg
from .models import SEVERITY_TO_CAT, UNRESOLVED, Benchmark, Checklist, ChecklistRun, ExcludedBenchmark, Finding, Rule, version_label
from .parsers import FORMAT_RICHNESS, ChecklistParseError, ParsedChecklist, ParsedFinding, ParsedStig, benchmark_key, qualifier_key  # noqa: F401 (benchmark_key is part of this module's interface)

RULE_FIELDS = ("rule_id", "rule_ver", "group_title", "title", "severity", "discussion", "check_text", "fix_text", "ccis")
RULE_UPDATE_FIELDS = RULE_FIELDS + ("cci_source",)
_STATUS_PREFIX = {"O": "o", "NR": "nr", "NF": "nf", "NA": "na"}
FORMAT_LABEL = {"ckl": "CKL", "cklb": "CKLB", "xccdf": "XCCDF", "arf": "ARF", "inspec": "CINC Auditor / InSpec"}
DETAIL_LIMIT = 4000


def cci_pks() -> dict[str, int]:
    return dict(Cci.objects.values_list("cci_id", "pk"))


def _link_ccis(rules: list[Rule], pks: dict[str, int], *, replace: bool) -> None:
    """Make the rule -> CCI rows match each rule's `ccis` list."""
    through = Rule.cci_refs.through
    if replace and rules:
        through.objects.filter(rule__in=rules).delete()
    links = [
        through(rule_id=rule.pk, cci_id=pks[cci])
        for rule in rules
        for cci in dict.fromkeys(rule.ccis or [])
        if cci in pks
    ]
    if links:
        through.objects.bulk_create(links, batch_size=2000, ignore_conflicts=True)


def relink_rules() -> int:
    """Rebuild every rule -> CCI link (after the CCI list was reloaded)."""
    pks = cci_pks()
    rules = list(Rule.objects.only("id", "ccis"))
    with transaction.atomic():
        Rule.cci_refs.through.objects.all().delete()
        _link_ccis(rules, pks, replace=False)
    return len(rules)


def _rule_values(pf: ParsedFinding) -> dict:
    """What a file states about a rule. Empty means "the file does not say"."""
    return {
        "rule_id": pf.rule_id,
        "rule_ver": pf.rule_ver,
        "group_title": pf.group_title,
        "title": pf.title,
        "severity": SEVERITY_TO_CAT.get(pf.severity),
        "discussion": pf.discussion,
        "check_text": pf.check_text,
        "fix_text": pf.fix_text,
        "ccis": pf.ccis,
    }


def _is_placeholder_title(rule: Rule) -> bool:
    return not rule.title or rule.title in (rule.vuln_num, rule.rule_ver)


def sync_rules(benchmark: Benchmark, findings: list[ParsedFinding], *, update_existing: bool, pks: dict[str, int],
               complete: bool = False) -> dict[str, Rule]:
    """Make sure every rule in the file exists, and learn what the file knows about each.

    Formats differ in how much rule text they carry, so a value is only ever replaced by another
    value, never by nothing, and text from an older release than the one on file only fills gaps.

    CCIs: what the file cites is used as it stands. A rule the file gives no CCI for takes them from
    the SRG requirement or the control it names (stigs/srg.py) and is marked as derived; a derived
    mapping only ever fills a gap, and gives way as soon as a file cites the rule's CCIs itself.

    `complete` says the file is the benchmark itself, whole (a STIG as published, not a checklist of
    it): where it is also the newest release, rules it no longer has are marked retired.
    """
    existing = {r.vuln_num: r for r in Rule.objects.filter(benchmark=benchmark)}
    to_create: list[Rule] = []
    to_update: list[Rule] = []
    relink: list[Rule] = []
    for pf in findings:
        values = _rule_values(pf)
        derived, source = ([], "") if values["ccis"] else srg.derive(pf)
        rule = existing.get(pf.vuln_num)
        if rule is None:
            values["title"] = values["title"] or pf.rule_ver or pf.vuln_num
            values["severity"] = values["severity"] or 2
            if derived:
                values["ccis"] = derived
            rule = Rule(benchmark=benchmark, vuln_num=pf.vuln_num, cci_source=source if derived else "", **values)
            existing[pf.vuln_num] = rule
            to_create.append(rule)
            continue
        if not rule.pk:
            continue  # the same Vuln ID twice in one file
        changed = False
        for name in RULE_FIELDS:
            value = values[name]
            if value in ("", None, []):
                continue
            current = getattr(rule, name)
            if current == value:
                continue
            gap = current in ("", None, []) or (name == "title" and _is_placeholder_title(rule))
            # CCIs the file cites always replace CCIs that were only derived, whatever the release
            if update_existing or gap or (name == "ccis" and rule.cci_source):
                setattr(rule, name, value)
                changed = True
                if name == "ccis":
                    relink.append(rule)
        if values["ccis"] and rule.cci_source:
            rule.cci_source = ""
            changed = True
        elif derived and not rule.ccis:
            rule.ccis, rule.cci_source = derived, source
            relink.append(rule)
            changed = True
        if changed:
            to_update.append(rule)
    if to_create:
        Rule.objects.bulk_create(to_create, batch_size=500)
        if any(r.pk is None for r in to_create):  # a database that does not return keys from a bulk insert
            existing = {r.vuln_num: r for r in Rule.objects.filter(benchmark=benchmark)}
            to_create = [existing[r.vuln_num] for r in to_create]
        _link_ccis(to_create, pks, replace=False)
    if to_update:
        Rule.objects.bulk_update(to_update, RULE_UPDATE_FIELDS, batch_size=200)
    if relink:
        _link_ccis(relink, pks, replace=True)
    if complete and update_existing:
        named = [pf.vuln_num for pf in findings]
        Rule.objects.filter(benchmark=benchmark, retired=False).exclude(vuln_num__in=named).update(retired=True)
        Rule.objects.filter(benchmark=benchmark, retired=True, vuln_num__in=named).update(retired=False)
    return existing


DISA_NUMBERED = "DISA (by its rule numbering)"


def disa_numbered(vuln_nums) -> bool:
    """DISA assigns every rule it publishes a number of its own (V-230221). A guide written in DISA's format by someone
    else carries the author's numbering instead (V-NMGR-4X-000007). A file that names no publisher (a .cklb never does)
    is told apart by that."""
    seen = [v for v in vuln_nums if v][:60]
    return bool(seen) and all(re.fullmatch(r"V-\d{3,}", v) for v in seen)


def resolve_benchmark(stig: ParsedStig) -> Benchmark:
    """Find (or create) the benchmark a file talks about: by its ID when the file states one, else by title.

    Any checklist is accepted, DISA's or not: a benchmark this installation has never seen (a vendor's
    STIG-format guide, for example) is created from the file, and its rules map to controls through the
    CCIs the file itself carries.
    """
    title = (stig.title or "").strip()
    key = benchmark_key(stig.stig_id, title)
    by_title = len(title) >= 8 and title.lower() != "unknown stig"
    found = None
    if stig.id_reliable:
        found = Benchmark.objects.filter(stig_id=key).first()
        if found is None and key != stig.stig_id and by_title:
            # stored under the file's own generic identifier by an earlier version: same title, so the same benchmark
            found = Benchmark.objects.filter(stig_id=stig.stig_id[:200], title__iexact=title).first()
            if found is not None and not Benchmark.objects.filter(stig_id=key).exists():
                found.stig_id = key
                found.save(update_fields=["stig_id"])
        if found is not None and found.provisional_id:
            Benchmark.objects.filter(pk=found.pk).update(provisional_id=False)
            found.provisional_id = False
    if found is None and by_title:
        found = Benchmark.objects.filter(title__iexact=title).order_by("provisional_id", "id").first()
        if found is not None and stig.id_reliable and found.provisional_id and not Benchmark.objects.filter(stig_id=key).exists():
            found.stig_id = key
            found.provisional_id = False
            found.save(update_fields=["stig_id", "provisional_id"])
    if found is None:
        stig_id = key or "Unknown_STIG"
        if not stig.id_reliable:
            found = Benchmark.objects.filter(stig_id=stig_id).first()
        if found is None:
            found = Benchmark.objects.create(stig_id=stig_id, title=title[:300] or stig_id, provisional_id=not stig.id_reliable,
                                             publisher=(stig.publisher or "")[:120])
    publisher = stig.publisher or (DISA_NUMBERED if disa_numbered(f.vuln_num for f in stig.findings) else "")
    if publisher and not found.publisher:
        found.publisher = publisher[:120]
        Benchmark.objects.filter(pk=found.pk).update(publisher=found.publisher)
    return found


def adopt_library_identity(stig: ParsedStig) -> bool:
    """Scanner results (CINC Auditor / InSpec) name the profile that ran, not the STIG it implements. Where their
    rules are those of a benchmark in the STIG library, by Vuln ID or by STIG ID, the results are read as a checklist
    of that benchmark: they then land on the same checklist as a .ckl of the same scan, and are compared with the
    same release. Returns whether a benchmark was recognised.
    """
    from django.db.models import Q

    findings = [f for f in stig.findings if f.vuln_num]
    if not findings:
        return False
    # A rule is the same rule when its STIG ID is the same; its Vuln ID alone says so only where one side has no STIG ID
    # (numbers are reused across unrelated content, STIG IDs are not).
    by_stig_id = {f.rule_ver.lower(): f for f in findings if f.rule_ver}
    by_number = {f.vuln_num: f for f in findings}
    matched: dict[int, set[int]] = {}
    numbered: dict[int, int] = {}
    for benchmark_id, vuln_num, rule_ver in (Rule.objects.filter(Q(vuln_num__in=list(by_number)) | Q(rule_ver__in=[f.rule_ver for f in findings if f.rule_ver]))
                                             .values_list("benchmark_id", "vuln_num", "rule_ver")):
        hit = by_stig_id.get((rule_ver or "").lower()) if rule_ver else None
        if hit is None:
            other = by_number.get(vuln_num)
            if other is not None and (not other.rule_ver or not rule_ver):
                hit = other
        elif hit.vuln_num == vuln_num:
            numbered[benchmark_id] = numbered.get(benchmark_id, 0) + 1
        if hit is not None:
            matched.setdefault(benchmark_id, set()).add(id(hit))
    candidates = {pk: len(found) for pk, found in matched.items()}
    if not candidates:
        return False
    rows = {b.pk: b for b in Benchmark.objects.filter(pk__in=candidates)}
    # the most rules in common; of two that tie, the one whose Vuln IDs agree as well, then DISA's, then the newer
    best = max(rows.values(), key=lambda b: (candidates[b.pk], numbered.get(b.pk, 0), b.is_disa, b.latest_version, b.latest_release, -b.pk))
    if candidates[best.pk] < 0.6 * len(findings):
        return False
    known = list(Rule.objects.filter(benchmark=best).only("vuln_num", "rule_ver", "rule_id"))
    rule_by_number = {r.vuln_num: r for r in known}
    rule_by_stig_id = {r.rule_ver.lower(): r for r in known if r.rule_ver}
    same_revision = 0
    for f in findings:
        rule = rule_by_stig_id.get(f.rule_ver.lower()) if f.rule_ver else rule_by_number.get(f.vuln_num)
        if rule is None:
            continue
        f.vuln_num = rule.vuln_num   # a profile that carries no Vuln ID is matched by its STIG ID
        if f.rule_id and rule.rule_id and f.rule_id.lower() == rule.rule_id.lower():
            same_revision += 1
    stig.stig_id, stig.title, stig.id_reliable = best.stig_id, best.title, True
    stig.publisher = stig.publisher or best.publisher
    if (stig.version, stig.release) == (0, 0) and same_revision >= 0.8 * len(findings):
        # every rule is at the revision of the library's release: that is the release the profile was written for
        stig.version, stig.release = best.latest_version, best.latest_release
        stig.release_info = best.latest_release_info or stig.release_info
    return True


def register_benchmarks(library: list[ParsedStig], pks: dict[str, int] | None = None, *, replaces: bool = True) -> dict:
    """Add benchmarks that came without results (a STIG's own XCCDF, DISA's or a vendor's) to the library.

    The rules and their CCIs become known, so result files that carry less (a bare test result, an
    older checklist) read against the controls, and the release is noted as the newest seen.
    Rules already known, which every program shares, are only replaced where `replaces` (the bundled library, or the
    upload of an ISSM or administrator); otherwise only rules not known yet are added.
    """
    pks = pks if pks is not None else cci_pks()
    entries = []
    for stig in library:
        with transaction.atomic():
            existed = Benchmark.objects.filter(stig_id=benchmark_key(stig.stig_id, stig.title)).values_list("latest_version", "latest_release").first()
            benchmark = resolve_benchmark(stig)
            before = (benchmark.latest_version, benchmark.latest_release)
            is_newest = _note_release(benchmark, stig)
            known = set(Rule.objects.filter(benchmark=benchmark).values_list("vuln_num", flat=True))
            rules = sync_rules(benchmark, stig.findings, update_existing=is_newest and replaces, pks=pks, complete=True)
        named = {pf.vuln_num for pf in stig.findings}
        mapped = sum(1 for vuln_num in named if rules[vuln_num].ccis)
        derived = sum(1 for vuln_num in named if rules[vuln_num].ccis and rules[vuln_num].cci_source)
        after = (benchmark.latest_version, benchmark.latest_release)
        entries.append({
            "stig": benchmark.short_title, "benchmark": benchmark.pk, "version": version_label(stig.version, stig.release),
            "rules": len(named), "new_rules": len(named - known), "mapped": mapped, "derived": derived, "unmapped": len(named) - mapped,
            "origin": benchmark.origin_label, "newest": is_newest,
            # new to this installation, or known and moved to a newer release by this file
            "created": existed is None and not known, "updated": bool(known) and before != (0, 0) and after > before,
            "was": version_label(*before),
        })
    warnings = []
    unmapped = sum(e["unmapped"] for e in entries)
    if unmapped:
        warnings.append(f"{unmapped} rule(s) cite no CCI, SRG requirement or control, so they cannot be read against a control.")
    derived = sum(e["derived"] for e in entries)
    if derived:
        warnings.append(f"{derived} rule(s) cite no CCI of their own; their CCIs were taken from the SRG requirement or control they name.")
    return {"type": "benchmark", "benchmarks": entries, "warnings": warnings}


def _note_release(benchmark: Benchmark, stig: ParsedStig) -> bool:
    """Record the file's release as the newest known when it is. Returns whether it is the newest."""
    if stig.version > 99 or stig.release > 99:   # it would stand as the newest release for good
        raise ChecklistParseError(f"{stig.title or stig.stig_id}: DISA has no such release ({version_label(stig.version, stig.release)}).")
    if (stig.version, stig.release) == (0, 0):
        return (benchmark.latest_version, benchmark.latest_release) == (0, 0)
    is_newest = (stig.version, stig.release) >= (benchmark.latest_version, benchmark.latest_release)
    if is_newest:
        changed = (benchmark.latest_version, benchmark.latest_release) != (stig.version, stig.release)
        benchmark.latest_version = stig.version
        benchmark.latest_release = stig.release
        if stig.release_info or changed:
            benchmark.latest_release_info = stig.release_info
        if stig.title and (stig.id_reliable or not benchmark.title):
            benchmark.title = stig.title[:300]
        benchmark.save()
    return is_newest


_ES_FILE = re.compile(r"_V\d+R\d+_\d{8}-\d{6}\.(?:xccdf|arf)\.xml$", re.I)


def apply_filename_qualifier(parsed: ParsedChecklist, filename: str) -> None:
    """Recover the web site / database instance of an Evaluate-STIG XCCDF or ARF file from its name.

    Those formats do not record which IIS site or SQL instance was evaluated; the file name does
    (<host>_<ShortName>[_<site or instance>]_V#R#_<stamp>). Without this, two sites of one server
    would overwrite each other.
    """
    if parsed.fmt not in ("xccdf", "arf") or not parsed.tool.startswith("Evaluate-STIG"):
        return
    if parsed.web_db_site or parsed.web_db_instance:
        return
    name = re.sub(r"^Partial_", "", Path(filename or "").name)
    m = _ES_FILE.search(name)
    host = (parsed.host_name or "").strip()
    if not m or not host or not name.lower().startswith(host.lower() + "_"):
        return
    _short_name, _, qualifier = name[len(host) + 1 : m.start()].partition("_")
    if qualifier:
        parsed.web_or_database = True
        parsed.web_db_site = qualifier.replace("_", " ")[:200]


def _clip(text: str) -> str:
    return text if len(text) <= DETAIL_LIMIT else text[:DETAIL_LIMIT] + "\n… [truncated]"


def _runs(asset, benchmark, wanted_qualifier: str) -> list[ChecklistRun]:
    """The earlier runs kept of one benchmark on one asset (one web site or database of it), newest first."""
    return [run for run in ChecklistRun.objects.filter(asset=asset, benchmark=benchmark).order_by("-ran_at", "-id") if qualifier_key(run.qualifier) == wanted_qualifier]


def _open_rules(results) -> dict:
    """{"1": [rule ids], "2": [...], "3": [...], "nr": [...]} of (rule id, status, CAT)."""
    out: dict[str, list[int]] = {}
    for rule_pk, status, cat in results:
        if status in UNRESOLVED:
            out.setdefault(str(cat) if status == Finding.Status.OPEN else "nr", []).append(rule_pk)
    return out


def _keep_run(previous: Checklist, results) -> None:
    """The checklist a newer one takes the place of: what it said stays, for the timeline."""
    ChecklistRun.objects.create(
        system_id=previous.system_id, asset_id=previous.asset_id, benchmark_id=previous.benchmark_id, qualifier=previous.qualifier,
        ran_at=previous.dated or previous.imported_at, version=previous.version, release=previous.release, source_filename=previous.source_filename,
        file_sha256=previous.file_sha256, imported_at=previous.imported_at, counts={name: getattr(previous, name) for name in Checklist.COUNT_FIELDS},
        open_rules=_open_rules(results))


def _add_older(previous: Checklist, stig: ParsedStig, rules: dict, *, ran_at, filename: str, sha256: str, now, wanted_qualifier: str) -> dict:
    """A checklist older than the one on file (5.8): what is open now does not change. What it said is kept for the
    timeline, and a finding it already reported, and every run since, has been open since its day."""
    runs = _runs(previous.asset, previous.benchmark, wanted_qualifier)
    if any(run.ran_at == ran_at or (sha256 and run.file_sha256 == sha256) for run in runs):
        return {"skipped": "already in the timeline"}
    counts: Counter = Counter()
    results, seen = [], set()
    for pf in stig.findings:
        rule = rules[pf.vuln_num]
        if rule.pk in seen:
            continue
        seen.add(rule.pk)
        cat = min(SEVERITY_TO_CAT.get(pf.severity_override) or SEVERITY_TO_CAT.get(pf.severity) or rule.severity, rule.severity)
        counts[f"{_STATUS_PREFIX[pf.status]}{cat}"] += 1
        results.append((rule.pk, pf.status, cat))
    run = ChecklistRun.objects.create(
        system_id=previous.system_id, asset_id=previous.asset_id, benchmark_id=previous.benchmark_id, qualifier=previous.qualifier, ran_at=ran_at,
        version=stig.version, release=stig.release, source_filename=(filename or "")[:255], file_sha256=sha256, imported_at=now,
        counts={name: counts.get(name, 0) for name in Checklist.COUNT_FIELDS}, open_rules=_open_rules(results))
    # since when: back from the checklist on file, run by run, for as long as each one reports the rule unresolved
    back = [(one.ran_at, {pk for group in one.open_rules.values() for pk in group}) for one in sorted([*runs, run], key=lambda one: one.ran_at, reverse=True)]
    changed = []
    for finding in previous.findings.filter(status__in=UNRESOLVED).only("pk", "rule_id", "first_seen"):
        start, resolved = previous.dated, None
        for when, held in back:
            if finding.rule_id not in held:
                resolved = when                     # it was not open then: it has been open since the run after that one at the most
                break
            start = when
        if finding.first_seen is None or start < finding.first_seen or (resolved is not None and finding.first_seen <= resolved):
            finding.first_seen = start
            changed.append(finding)
    Finding.objects.bulk_update(changed, ["first_seen"], batch_size=500)
    return {"history": True, "dated": timezone.localtime(ran_at).date().isoformat(), "open": sum(counts.get(f"o{cat}", 0) for cat in (1, 2, 3)), "cat1_open": counts.get("o1", 0)}


@transaction.atomic
def import_checklist(parsed: ParsedChecklist, *, system, filename: str = "", sha256: str = "", now=None,
                     pks: dict[str, int] | None = None, dated=None) -> dict:
    """Store a checklist as the current evidence for its asset.

    The checklist already on file for the same asset and benchmark is replaced, and the "unresolved
    since" date of findings that are still open carries forward. When the file says when the checks
    ran (Evaluate-STIG and SCC do), that time decides: an older run never replaces a newer one, and
    the same run arriving in a second format is recognised instead of being imported twice. Where it
    does not say (a checklist kept by hand), `dated`, when the file itself was last saved, decides.

    The older of the two is not thrown away (5.8): what it said is kept as a ChecklistRun, whichever of
    them was imported first, and the timeline is drawn from those.
    """
    now = now or timezone.now()
    if dated is not None:
        dated = None if dated.year < 1990 else min(dated, now)      # (a clock that was never set; one that runs ahead)
    warnings: list[str] = []
    apply_filename_qualifier(parsed, filename)
    if not (parsed.host_name or parsed.host_fqdn or parsed.host_ip):
        warnings.append("No host name, FQDN or IP in the file; the file name was used to identify the asset.")
    asset, asset_created = Asset.resolve(
        system,
        hostname=parsed.host_name,
        fqdn=parsed.host_fqdn,
        ip=parsed.host_ip,
        mac=parsed.host_mac,
        os_name=parsed.facts.get("os_name", ""),
        role=parsed.role,
        fallback=Path(filename or "unknown").stem,
        tech_area=parsed.tech_area,
        comment=parsed.target_comment,
        serial=smbios.serial(parsed.facts.get("serial_number", "")),
        when=max((ran for ran in (stig.evaluated_at or parsed.evaluated_at for stig in parsed.stigs) if ran), default=None) or dated,
    )
    pks = pks if pks is not None else cci_pks()
    results = []
    newest_evidence = None
    wanted_qualifier = qualifier_key(parsed.qualifier)
    # STIGs this ATO has taken out of its metrics: a new checklist of one is stored, and counted nowhere.
    left_out = excluded_benchmarks(system)

    for stig in parsed.stigs:
        evaluated = stig.evaluated_at or parsed.evaluated_at
        if evaluated and evaluated > now:
            evaluated = now  # a scanner clock running ahead must not make evidence look newer than it can be
        benchmark = resolve_benchmark(stig)
        is_newest = _note_release(benchmark, stig)
        # a checklist only adds rules not known yet: what all programs share of a rule is the library's
        rules = sync_rules(benchmark, stig.findings, update_existing=False, pks=pks)

        previous = next(
            (c for c in Checklist.objects.filter(asset=asset, benchmark=benchmark).order_by("-imported_at", "-id")
             if qualifier_key(c.qualifier) == wanted_qualifier),
            None,
        )
        qualifier = previous.qualifier if previous is not None and previous.qualifier else parsed.qualifier
        entry = {"stig": benchmark.short_title, "version": version_label(stig.version, stig.release)}
        if evaluated:
            entry["evaluated"] = timezone.localtime(evaluated).strftime("%Y-%m-%d %H:%M")
        if previous is not None and sha256 and previous.file_sha256 == sha256:
            entry["skipped"] = "identical to the checklist already on file"
            results.append(entry)
            continue
        if previous is not None and evaluated and previous.evaluated_at:
            if evaluated == previous.evaluated_at and FORMAT_RICHNESS.get(parsed.fmt, 0) <= FORMAT_RICHNESS.get(previous.source_format, 0):
                entry["skipped"] = (
                    f"the same evaluation is already on file (imported as {FORMAT_LABEL.get(previous.source_format, previous.source_format)})"
                )
                results.append(entry)
                continue
        ran_at = evaluated or dated
        if previous is not None and ran_at and previous.dated and ran_at < previous.dated:
            entry.update(_add_older(previous, stig, rules, ran_at=ran_at, filename=filename, sha256=sha256, now=now, wanted_qualifier=wanted_qualifier))
            results.append(entry)
            continue

        prev_status: dict[int, str] = {}
        prev_first_seen: dict[int, object] = {}
        if previous is not None:
            results_before = []
            for rule_pk, status, first_seen, remediated, cat in previous.findings.values_list("rule_id", "status", "first_seen", "remediated", "severity"):
                if remediated is not None:
                    status = Finding.Status.OPEN   # what the checklist on file said (a mark an earlier version left; see posture/worklist.py)
                prev_status[rule_pk] = status
                results_before.append((rule_pk, status, cat))
                if status in UNRESOLVED and first_seen:
                    prev_first_seen[rule_pk] = first_seen
            if not (evaluated and evaluated == previous.evaluated_at):      # (the same run, in a format that says more)
                _keep_run(previous, results_before)
            previous.delete()

        counted = benchmark.pk not in left_out and asset.lifecycle == Asset.Lifecycle.ACTIVE
        checklist = Checklist.objects.create(
            system=system, asset=asset, benchmark=benchmark, qualifier=qualifier, version=stig.version, release=stig.release,
            counted=counted,
            release_info=stig.release_info, source_format=parsed.fmt, source_filename=(filename or "")[:255], file_sha256=sha256,
            evaluated_at=evaluated, tool=(f"{parsed.tool} · {stig.module}" if parsed.tool and stig.module else (parsed.tool or stig.module))[:120],
            imported_at=now, dated_at=dated,
        )
        rows: list[Finding] = []
        counts: Counter = Counter()
        seen: set[int] = set()
        newly_open = newly_closed = unmapped = 0
        for pf in stig.findings:
            rule = rules[pf.vuln_num]
            if rule.pk in seen:
                continue
            seen.add(rule.pk)
            # Effective severity: an override in the file, else what the file says, else what is known of the rule; a file
            # can make a finding more severe than the rule is, never less (counting it for less is a risk acceptance).
            cat = min(SEVERITY_TO_CAT.get(pf.severity_override) or SEVERITY_TO_CAT.get(pf.severity) or rule.severity, rule.severity)
            unresolved = pf.status in UNRESOLVED
            before = prev_status.get(rule.pk)
            if previous is not None:
                if pf.status == "O" and before != "O":
                    newly_open += 1
                elif before == "O" and pf.status in ("NF", "NA"):
                    newly_closed += 1
            counts[f"{_STATUS_PREFIX[pf.status]}{cat}"] += 1
            if not rule.ccis and pf.status != "NA":
                unmapped += 1
            rows.append(Finding(
                checklist=checklist, rule=rule, asset=asset, system=system, status=pf.status, severity=cat, counted=counted,
                severity_override=pf.severity_override,
                finding_details=_clip(pf.finding_details) if unresolved else "",
                comments=_clip(pf.comments) if unresolved else "",
                first_seen=(prev_first_seen.get(rule.pk) or ran_at or now) if unresolved else None,
            ))
        Finding.objects.bulk_create(rows, batch_size=1000)
        for name in Checklist.COUNT_FIELDS:
            setattr(checklist, name, counts.get(name, 0))
        checklist.total = sum(counts.values())
        checklist.unmapped = unmapped
        checklist.save()
        evidence_time = evaluated or now
        if newest_evidence is None or evidence_time > newest_evidence:
            newest_evidence = evidence_time

        entry.update({
            "rules": checklist.total,
            "open": checklist.open_total,
            "cat1_open": checklist.o1,
            "not_reviewed": checklist.nr_total,
            "replaced_previous": previous is not None,
            "newly_open": newly_open,
            "newly_closed": newly_closed,
        })
        if unmapped:
            entry["unmapped"] = unmapped
        if not is_newest:
            entry["outdated"] = f"benchmark is {version_label(stig.version, stig.release)}; newest seen is {benchmark.latest_label}"
        if not counted:
            entry["excluded"] = True
        results.append(entry)

    if newest_evidence and (asset.last_checklist_at is None or newest_evidence > asset.last_checklist_at):
        Asset.objects.filter(pk=asset.pk).update(last_checklist_at=newest_evidence)
    unmapped_total = sum(r.get("unmapped", 0) for r in results)
    if unmapped_total:
        warnings.append(f"{unmapped_total} check(s) cite no CCI, so they count toward STIG compliance but cannot be read against a control.")
    outdated = [r["stig"] for r in results if r.get("outdated")]
    if outdated:
        warnings.append("Older benchmark release than the newest seen: " + ", ".join(outdated) + ".")
    excluded = sorted({r["stig"] for r in results if r.get("excluded")})
    if excluded:
        warnings.append("Stored but not counted, because this ATO has taken the STIG out of its metrics (STIG library): "
                        + ", ".join(excluded) + ".")
    summary = {"type": "checklist", "asset": asset.hostname, "asset_created": asset_created, "format": parsed.fmt, "stigs": results, "warnings": warnings}
    if parsed.tool:
        summary["tool"] = parsed.tool
    return summary


# --------------------------------------------------------------------------- #
# Which STIGs count for an ATO (the checkboxes of the STIG library)
# --------------------------------------------------------------------------- #
def excluded_benchmarks(system) -> set[int]:
    return set(ExcludedBenchmark.objects.filter(system=system).values_list("benchmark_id", flat=True))


def apply_exclusions(system) -> int:
    """Make the `counted` marks of an ATO's checklists and findings match its excluded STIGs. Returns how many rows changed.

    The marks are derived data: they are rebuilt after an import, an undo or a change of the boxes, so that
    every figure can leave an excluded STIG out with one indexed filter.
    """
    left_out = excluded_benchmarks(system)
    # ... and the systems a deployment is still bringing in (core.Asset.lifecycle): their checklists are on file and
    # count in nothing until the deployment is approved
    pending = list(Asset.objects.filter(system=system, lifecycle=Asset.Lifecycle.ONBOARDING).values_list("pk", flat=True))
    checklists = Checklist.objects.filter(system=system)
    findings = Finding.objects.filter(system=system)
    changed = 0
    if left_out or pending:
        out = Q(benchmark_id__in=left_out) | Q(asset_id__in=pending)
        changed += checklists.filter(out, counted=True).update(counted=False)
        changed += checklists.exclude(out).filter(counted=False).update(counted=True)
        off = list(checklists.filter(counted=False).values_list("pk", flat=True))
        changed += findings.filter(checklist_id__in=off, counted=True).update(counted=False)
        changed += findings.exclude(checklist_id__in=off).filter(counted=False).update(counted=True)
    else:
        changed += checklists.filter(counted=False).update(counted=True)
        changed += findings.filter(counted=False).update(counted=True)
    return changed


def set_included(system, benchmark_ids, include: bool, username: str = "") -> int:
    """Check or uncheck STIGs for an ATO. Returns how many changed; the caller rebuilds the marks."""
    ids = [int(pk) for pk in benchmark_ids]
    if not ids:
        return 0
    if include:
        deleted, _ = ExcludedBenchmark.objects.filter(system=system, benchmark_id__in=ids).delete()
        return deleted
    have = set(ExcludedBenchmark.objects.filter(system=system, benchmark_id__in=ids).values_list("benchmark_id", flat=True))
    known = set(Benchmark.objects.filter(pk__in=ids).values_list("pk", flat=True))
    now = timezone.now()
    rows = [ExcludedBenchmark(system=system, benchmark_id=pk, created_by=username[:150], created_at=now) for pk in ids if pk in known and pk not in have]
    ExcludedBenchmark.objects.bulk_create(rows)
    return len(rows)
