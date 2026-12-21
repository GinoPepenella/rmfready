"""Which findings are risk accepted, and keeping that current.

An acceptance is a rule ("scan findings on hosts whose operating system contains 'CentOS Linux 7'").
Findings are matched against the acceptances in effect and the result is stored on each finding
(`accepted`, plus which decision covers it), so every count in the application is one indexed
filter away from "open and not accepted".

A whitelist entry (a host, or every host of an operating system) works the same way for scan
findings: its findings are marked, drop out of every open count, and are reported apart as
whitelisted. An entry names the host or the operating system, never a scan, so it keeps applying
to every scan uploaded afterwards. Where a risk acceptance covers a finding as well, the finding is
reported as risk accepted: the decision that has an owner and a date takes precedence.

The marks are derived data. `reapply` rebuilds them for an ATO and is called after everything that
can change the answer: an import, a change to an acceptance or to the whitelist, a POA&M upload,
an undo or redo, a change to the tailoring, and once a day (an acceptance can expire without anyone
touching it).
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field

from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone

from core.models import Setting, System
from poam.models import PoamItem
from stigs.models import UNRESOLVED, Finding
from vulns.models import Plugin, VulnFinding

from .models import RiskAcceptance, Whitelist

log = logging.getLogger(__name__)

DAY_KEY = "risk_applied_day"
MAX_TERMS = 200
MAX_TERM_LENGTH = 160
_checked_day = None  # per process: the day this process last made sure the marks are current


# --------------------------------------------------------------------------- #
# Reading what a person typed
# --------------------------------------------------------------------------- #
def parse_terms(text) -> list[str]:
    """'CentOS Linux 7; Red Hat Enterprise Linux Server release 7' or one per line -> the distinct terms, in order."""
    out: list[str] = []
    for chunk in re.split(r"[;\n]+", str(text or "")):
        term = " ".join(chunk.split())[:MAX_TERM_LENGTH]
        if term and term.lower() not in {t.lower() for t in out}:
            out.append(term)
    return out[:MAX_TERMS]


def parse_tokens(text) -> list[str]:
    """Identifiers separated by commas, semicolons, spaces or new lines (host names, Vuln IDs, STIG IDs)."""
    out: list[str] = []
    for token in re.split(r"[,;\s]+", str(text or "")):
        token = token.strip()[:MAX_TERM_LENGTH]
        if token and token not in out:
            out.append(token)
    return out[:MAX_TERMS]


def parse_plugin_ids(text) -> tuple[list[int], list[str]]:
    """Plugin numbers -> (ids, what could not be read as one)."""
    ids: list[int] = []
    bad: list[str] = []
    for token in parse_tokens(text):
        if token.isdigit() and 0 < int(token) < 2_000_000_000:
            if int(token) not in ids:
                ids.append(int(token))
        else:
            bad.append(token)
    return ids, bad


def parse_cves(text) -> tuple[list[str], list[str]]:
    ids: list[str] = []
    bad: list[str] = []
    for token in parse_tokens(text):
        if re.fullmatch(r"CVE-\d{4}-\d{3,}", token, flags=re.I):
            if token.upper() not in ids:
                ids.append(token.upper())
        else:
            bad.append(token)
    return ids, bad


# --------------------------------------------------------------------------- #
# From an acceptance to the findings it covers
# --------------------------------------------------------------------------- #
def _any(parts: list[Q]) -> Q:
    out = Q()
    for part in parts:
        out |= part
    return out


def _host_q(term: str) -> Q:
    """One host: its name, FQDN or address as written, or a pattern with * at either end."""
    text = term.strip().lower()
    if "*" not in text:
        # assets are keyed by their short host name (or by their address when no name is known)
        names = {text} if re.fullmatch(r"[\d.]+|[0-9a-f:]*:[0-9a-f:]*", text) else {text, text.split(".", 1)[0]}
        return Q(asset__hostname__in=sorted(names)) | Q(asset__fqdn__iexact=text) | Q(asset__ip_address=text)
    head, _, tail = text.partition("*")
    tail = tail.replace("*", "")
    if text.startswith("*") and text.endswith("*"):
        return Q(asset__hostname__icontains=text.strip("*"))
    q = Q()
    if head:
        q &= Q(asset__hostname__istartswith=head)
    if tail:
        q &= Q(asset__hostname__iendswith=tail)
    return q


def where_q(ra: RiskAcceptance) -> Q:
    """The assets an acceptance applies to (an empty Q: all of them)."""
    q = Q()
    if ra.os_terms or ra.os_labels:
        # words looked for in what an asset reports, or operating systems exactly as detected: either is enough
        parts = [Q(asset__os_name__icontains=term) for term in ra.os_terms or []]
        if ra.os_labels:
            parts.append(Q(asset__os_label__in=list(ra.os_labels)))
        q &= _any(parts)
    if ra.host_terms:
        q &= _any([_host_q(term) for term in ra.host_terms])
    return q


def _has(ra: RiskAcceptance, names) -> bool:
    return any(getattr(ra, name) for name in names)


def is_unbounded(ra: RiskAcceptance) -> bool:
    """Names neither a place nor a thing: it would accept everything in the ATO."""
    return not _has(ra, RiskAcceptance.TERM_FIELDS)


def _plugins_with_cves(cves: list[str]) -> list[int]:
    wanted = {c.upper() for c in cves}
    return [pk for pk, listed in Plugin.objects.exclude(cves=[]).values_list("pk", "cves") if wanted & {str(c).upper() for c in listed or []}]


def vuln_q(ra: RiskAcceptance, cfg: dict) -> Q | None:
    """The scan findings an acceptance covers; None when it covers none."""
    if not ra.covers_vulns or is_unbounded(ra):
        return None
    what: list[Q] = []
    if ra.plugin_ids:
        what.append(Q(plugin__plugin_id__in=[int(p) for p in ra.plugin_ids]))
    what.extend(Q(plugin__family__icontains=term) for term in ra.plugin_families)
    if ra.cves:
        what.append(Q(plugin_id__in=_plugins_with_cves(ra.cves)))
    what.extend(Q(plugin__name__icontains=term) for term in ra.text_terms)
    if not what and _has(ra, RiskAcceptance.STIG_FIELDS):
        return None  # it names STIG content only
    limit = int(ra.max_severity)
    if not cfg["risk_acceptance"]["covers_cat1"]:
        limit = min(limit, 2)
    q = where_q(ra) & Q(severity__lte=limit)
    if what:
        q &= _any(what)
    if not cfg["risk_acceptance"]["covers_kev"]:
        q &= ~Q(plugin__known_exploited=True)
    return q


def stig_q(ra: RiskAcceptance, cfg: dict) -> Q | None:
    """The STIG findings an acceptance covers; None when it covers none."""
    if not ra.covers_stigs or is_unbounded(ra):
        return None
    what: list[Q] = []
    what.extend(Q(rule__benchmark__title__icontains=term) | Q(rule__benchmark__stig_id__icontains=term) for term in ra.benchmark_terms)
    if ra.rule_ids:
        ids = set(ra.rule_ids) | {i.upper() for i in ra.rule_ids}
        part = Q(rule__vuln_num__in=ids) | Q(rule__rule_ver__in=ids)
        for token in ids:
            if token.upper().startswith("SV-"):
                # the SV number as written, or with the revision DISA appends to it ("SV-257777" names SV-257777r1155676_rule).
                # Never by its first characters alone: SV-25777 is not SV-257777.
                name = re.sub(r"_rule$", "", token, flags=re.I)
                part |= Q(rule__rule_id__iexact=name) | Q(rule__rule_id__iexact=f"{name}_rule")
                if re.fullmatch(r"[A-Za-z0-9._-]+", name):
                    part |= Q(rule__rule_id__iregex=r"^" + name.replace(".", r"\.") + r"r[0-9]+(_rule)?$")
        what.append(part)
    what.extend(Q(rule__title__icontains=term) for term in ra.text_terms)
    if not what and _has(ra, RiskAcceptance.VULN_FIELDS):
        return None  # it names scan findings only
    # CAT I is the counterpart of critical and high, CAT II of medium, CAT III of low.
    limit = int(ra.max_severity)
    lowest_cat = 1 if limit >= 3 else (2 if limit == 2 else 3)
    if not cfg["risk_acceptance"]["covers_cat1"]:
        lowest_cat = max(lowest_cat, 2)
    q = where_q(ra) & Q(severity__gte=lowest_cat)
    if what:
        q &= _any(what)
    return q


def _config(cfg: dict | None) -> dict:
    if cfg is not None:
        return cfg
    from posture.config import get_config

    return get_config()


# --------------------------------------------------------------------------- #
# Applying
# --------------------------------------------------------------------------- #
@transaction.atomic
def reapply(system, cfg: dict | None = None, today=None) -> dict:
    """Rebuild the risk-acceptance marks of one ATO. Returns how many findings are now accepted."""
    cfg = _config(cfg)
    today = today or timezone.localdate()
    vulns = VulnFinding.objects.filter(system=system)
    stigs = Finding.objects.filter(system=system)
    vulns.filter(Q(accepted=True) | Q(accepted_ra__isnull=False) | Q(accepted_poam__isnull=False) | Q(accepted_wl__isnull=False)).update(
        accepted=False, accepted_ra=None, accepted_poam=None, accepted_wl=None)
    stigs.filter(Q(accepted=True) | Q(accepted_ra__isnull=False) | Q(accepted_poam__isnull=False)).update(
        accepted=False, accepted_ra=None, accepted_poam=None)
    open_vulns = vulns.filter(state=VulnFinding.State.OPEN, accepted=False)
    unresolved = stigs.filter(status__in=UNRESOLVED, accepted=False)
    counts = {"vuln": 0, "stig": 0, "acceptances": 0, "poam_items": 0, "whitelisted": 0, "whitelist_entries": 0}

    # The first acceptance that covers a finding keeps it (oldest first), so each finding names one decision.
    for ra in RiskAcceptance.objects.filter(system=system, is_active=True).order_by("pk"):
        if ra.expires_on and ra.expires_on < today:
            continue
        counts["acceptances"] += 1
        q = vuln_q(ra, cfg)
        if q is not None:
            counts["vuln"] += open_vulns.filter(q).update(accepted=True, accepted_ra=ra.pk)
        q = stig_q(ra, cfg)
        if q is not None:
            counts["stig"] += unresolved.filter(q).update(accepted=True, accepted_ra=ra.pk)

    # A POA&M item in status Risk Accepted accepts the checks it lists by Vuln ID or plugin number.
    if cfg["risk_acceptance"]["from_poam"]:
        cat1 = cfg["risk_acceptance"]["covers_cat1"]
        kev = cfg["risk_acceptance"]["covers_kev"]
        items = PoamItem.objects.filter(system=system, status=PoamItem.Status.RISK_ACCEPTED).order_by("row", "pk")
        for item in items:
            if item.risk_accepted_until and item.risk_accepted_until < today:
                continue
            plugin_ids = [int(p) for p in item.plugin_ids or [] if str(p).isdigit()]
            from_scans = from_stigs = 0
            if plugin_ids:
                rows = open_vulns.filter(plugin__plugin_id__in=plugin_ids)
                if not cat1:
                    rows = rows.filter(severity__lte=2)
                if not kev:
                    rows = rows.exclude(plugin__known_exploited=True)
                from_scans = rows.update(accepted=True, accepted_poam=item.pk)
            if item.vuln_ids:
                rows = unresolved.filter(rule__vuln_num__in=list(item.vuln_ids))
                if not cat1:
                    rows = rows.filter(severity__gte=2)
                from_stigs = rows.update(accepted=True, accepted_poam=item.pk)
            counts["vuln"] += from_scans
            counts["stig"] += from_stigs
            if from_scans or from_stigs:
                counts["poam_items"] += 1

    # 5.4: what an ongoing POA&M item lists is documented: a plan and a date stand behind it. It is set aside (it
    # leaves the open counts and the score) and stays marked with its item, so that every page can say "on the POA&M".
    # After the acceptances, so that a finding somebody accepted is reported as accepted.
    closes_stig, closes_vuln = cfg["risk_acceptance"].get("poam_closes_stig", True), cfg["risk_acceptance"].get("poam_closes_vuln", True)
    counts["documented"] = {"vuln": 0, "stig": 0, "items": 0}
    if closes_stig or closes_vuln:
        for item in PoamItem.objects.filter(system=system, status=PoamItem.Status.ONGOING).order_by("row", "pk"):
            plugin_ids = [int(p) for p in item.plugin_ids or [] if str(p).isdigit()]
            from_scans = from_stigs = 0
            if closes_vuln and plugin_ids:
                from_scans = open_vulns.filter(plugin__plugin_id__in=plugin_ids).update(accepted=True, accepted_poam=item.pk)
            if closes_stig and item.vuln_ids:
                from_stigs = unresolved.filter(rule__vuln_num__in=list(item.vuln_ids)).update(accepted=True, accepted_poam=item.pk)
            counts["documented"]["vuln"] += from_scans
            counts["documented"]["stig"] += from_stigs
            counts["documented"]["items"] += 1 if (from_scans or from_stigs) else 0

    # Whitelisted hosts and operating systems: whatever is still open on them is left out of the counts. This comes
    # last, so a finding a risk acceptance covers is reported as risk accepted. Hosts before operating systems, so a
    # host named on its own keeps its own entry.
    entries = list(Whitelist.objects.filter(system=system).order_by("kind", "pk"))
    for entry in sorted(entries, key=lambda e: (e.kind != Whitelist.Kind.HOST, e.pk)):
        counts["whitelist_entries"] += 1
        where = Q(asset__hostname=entry.value) if entry.kind == Whitelist.Kind.HOST else Q(asset__os_label=entry.value)
        counts["whitelisted"] += open_vulns.filter(where).update(accepted=True, accepted_wl=entry.pk)
    return counts


def reapply_all(cfg: dict | None = None) -> int:
    """Rebuild the marks of every ATO and note the day it was done."""
    cfg = _config(cfg)
    today = timezone.localdate()
    done = 0
    for system in System.objects.all():
        reapply(system, cfg, today)
        done += 1
    Setting.put(DAY_KEY, today.isoformat())
    return done


def ensure_current() -> bool:
    """Make sure the marks were rebuilt today (an acceptance may have expired overnight). True when it had to."""
    global _checked_day
    today = timezone.localdate()
    if _checked_day == today:
        return False
    try:
        if Setting.get(DAY_KEY) != today.isoformat():
            from core.models import DataVersion

            reapply_all()
            DataVersion.bump()
            _checked_day = today
            return True
        _checked_day = today
    except Exception:  # never let housekeeping break a page
        log.exception("could not refresh the risk-acceptance marks")
    return False


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def coverage(system, ra: RiskAcceptance, cfg: dict | None = None) -> dict:
    """What an acceptance covers right now among the unresolved findings, whether or not it is saved or in effect."""
    cfg = _config(cfg)
    out = {"vuln": {4: 0, 3: 0, 2: 0, 1: 0}, "vuln_total": 0, "vuln_hosts": 0, "plugins": [], "plugin_count": 0, "kev": 0,
           "stig": {1: 0, 2: 0, 3: 0}, "stig_total": 0, "stig_hosts": 0, "rules": 0, "benchmarks": [], "applies_vuln": False, "applies_stig": False}
    q = vuln_q(ra, cfg)
    if q is not None:
        out["applies_vuln"] = True
        rows = VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN).filter(q)
        for severity, n in rows.values_list("severity").annotate(n=Count("id")).order_by():
            if severity in out["vuln"]:
                out["vuln"][severity] += n
        out["vuln_total"] = sum(out["vuln"].values())
        out["vuln_hosts"] = rows.values("asset").distinct().count()
        out["kev"] = rows.filter(plugin__known_exploited=True).count()
        plugins = (rows.values("plugin__plugin_id", "plugin__name", "plugin__family", "severity")
                   .annotate(n=Count("id"), hosts=Count("asset", distinct=True)).order_by("-severity", "-n"))
        out["plugin_count"] = rows.values("plugin").distinct().count()
        out["plugins"] = [{"plugin_id": r["plugin__plugin_id"], "name": r["plugin__name"], "family": r["plugin__family"],
                           "severity": r["severity"], "n": r["n"], "hosts": r["hosts"]} for r in plugins[:12]]
    q = stig_q(ra, cfg)
    if q is not None:
        out["applies_stig"] = True
        rows = Finding.objects.filter(system=system, status__in=UNRESOLVED).filter(q)
        for severity, n in rows.values_list("severity").annotate(n=Count("id")).order_by():
            out["stig"][severity if severity in (1, 2, 3) else 2] += n
        out["stig_total"] = sum(out["stig"].values())
        out["stig_hosts"] = rows.values("asset").distinct().count()
        out["rules"] = rows.values("rule").distinct().count()
        benchmarks = rows.values("rule__benchmark__title").annotate(n=Count("id")).order_by("-n")
        out["benchmarks"] = [{"title": r["rule__benchmark__title"], "n": r["n"]} for r in benchmarks[:8]]
    out["total"] = out["vuln_total"] + out["stig_total"]
    out["cat1"] = out["vuln"][4] + out["vuln"][3] + out["stig"][1]
    return out


def documented_q(system=None) -> Q:
    """The findings an ongoing POA&M item documents (5.4): marked accepted, so that they are set aside (counted neither for nor against), and yet not
    risk accepted. A figure or a badge that says "risk accepted" leaves them out and says "on the POA&M" for them.
    Without a system: those of every ATO (a mark names one item, so the item's status alone decides)."""
    items = PoamItem.objects.filter(status=PoamItem.Status.ONGOING)
    return Q(accepted=True, accepted_poam__in=(items if system is None else items.filter(system=system)).values("pk"))


def accepted_counts(system) -> dict:
    """Per acceptance, per POA&M item and per whitelist entry: how many findings each one covers at the moment."""
    by_ra: dict[int, dict] = {}
    by_poam: dict[int, dict] = {}
    by_wl: dict[int, int] = {}
    for model, key in ((VulnFinding, "vuln"), (Finding, "stig")):
        rows = model.objects.filter(system=system, accepted=True).values_list("accepted_ra", "accepted_poam").annotate(n=Count("id")).order_by()
        for ra, poam, n in rows:
            if ra is not None:
                by_ra.setdefault(ra, {"vuln": 0, "stig": 0})[key] += n
            elif poam is not None:
                by_poam.setdefault(poam, {"vuln": 0, "stig": 0})[key] += n
    for entry, n in (VulnFinding.objects.filter(system=system, accepted_wl__isnull=False).values_list("accepted_wl")
                     .annotate(n=Count("id")).order_by()):
        by_wl[entry] = n
    # (5.4) of the POA&M's part, what is documented by an ongoing item, apart from what an item in status Risk Accepted accepts
    ongoing = set(PoamItem.objects.filter(system=system, pk__in=by_poam, status=PoamItem.Status.ONGOING).values_list("pk", flat=True))
    documented = {"vuln": sum(c["vuln"] for pk, c in by_poam.items() if pk in ongoing), "stig": sum(c["stig"] for pk, c in by_poam.items() if pk in ongoing),
                  "items": len(ongoing)}
    return {"ra": by_ra, "poam": by_poam, "whitelist": by_wl, "documented": documented}


def summary(system, cfg: dict | None = None, today=None) -> dict:
    """The few numbers about an ATO's risk acceptances that the score and the dashboards use."""
    cfg = _config(cfg)
    today = today or timezone.localdate()
    soon = cfg["risk_acceptance"]["expiring_days"]
    rows = list(RiskAcceptance.objects.filter(system=system).values_list("is_active", "expires_on"))
    live = expired = suspended = expiring = undated = 0
    for is_active, expires_on in rows:
        if not is_active:
            suspended += 1
        elif expires_on and expires_on < today:
            expired += 1
        else:
            live += 1
            if expires_on is None:
                undated += 1
            elif (expires_on - today).days <= soon:
                expiring += 1
    counts = accepted_counts(system)
    return {
        "total": len(rows), "live": live, "expired": expired, "suspended": suspended, "expiring": expiring, "undated": undated,
        "poam_items": len(counts["poam"]) - counts["documented"]["items"],
        # findings an ongoing POA&M item documents: closed for the counts, and said apart from what was accepted
        "documented": counts["documented"],
        # what is risk accepted: by an acceptance, or by a POA&M item in status Risk Accepted (not what an ongoing item documents)
        "stig": sum(c["stig"] for c in counts["ra"].values()) + sum(c["stig"] for c in counts["poam"].values()) - counts["documented"]["stig"],
        "vuln": sum(c["vuln"] for c in counts["ra"].values()) + sum(c["vuln"] for c in counts["poam"].values()) - counts["documented"]["vuln"],
        "whitelist_entries": Whitelist.objects.filter(system=system).count(),
        "whitelisted": sum(counts["whitelist"].values()),
        "quick": RiskAcceptance.objects.filter(system=system, quick=True).count(),
    }


def operating_systems(system, limit: int = 40) -> list[dict]:
    """The operating systems reported for the ATO's assets, most common first (to choose terms from)."""
    from core.models import Asset

    rows = Asset.operational.filter(system=system).exclude(os_name="").values_list("os_name").annotate(n=Count("id")).order_by("-n", "os_name")
    return [{"name": name, "n": n} for name, n in rows[:limit]]


# --------------------------------------------------------------------------- #
# The whitelist, and operating systems as they are detected
# --------------------------------------------------------------------------- #
def whitelisted_assets(system) -> set[int]:
    """The ids of the assets a whitelist entry covers, by name or by operating system."""
    from core.models import Asset

    hosts, systems = [], []
    for kind, value in Whitelist.objects.filter(system=system).values_list("kind", "value"):
        (hosts if kind == Whitelist.Kind.HOST else systems).append(value)
    if not hosts and not systems:
        return set()
    where = Q()
    if hosts:
        where |= Q(hostname__in=hosts)
    if systems:
        where |= Q(os_label__in=systems)
    return set(Asset.objects.filter(system=system).filter(where).values_list("pk", flat=True))


def set_whitelist(system, kind: str, wanted: set[str], shown: set[str], username: str = "") -> dict:
    """Make the whitelist of one kind match the boxes of a submitted list.

    `shown` is every value the list offered, `wanted` the ones selected: entries for values that were not on
    the page (another page of a long list, a host no longer on file) are left as they are.
    """
    now = timezone.now()
    existing = {e.value: e for e in Whitelist.objects.filter(system=system, kind=kind)}
    added = removed = 0
    for value in sorted(wanted & shown):
        if value and value not in existing:
            Whitelist.objects.create(system=system, kind=kind, value=value[:255], created_by=username[:150], created_at=now)
            added += 1
    for value in sorted((shown - wanted) & set(existing)):
        existing[value].delete()
        removed += 1
    return {"added": added, "removed": removed}


def detected_systems(system) -> list[dict]:
    """Every operating system detected on the ATO's hosts, with what is open on it and how it is treated.

    A row is one operating system (product and major release, core/oslabel.py): how many hosts report it, how
    many of them were scanned, the scan findings still counted, and whether the operating system is whitelisted
    or under a risk acceptance in effect.
    """
    from core.models import Asset
    from core.oslabel import display

    rows: dict[str, dict] = {}
    for label, n, scanned in (Asset.operational.filter(system=system).values_list("os_label")
                              .annotate(n=Count("id"), scanned=Count("id", filter=Q(last_scan_at__isnull=False))).order_by()):
        rows[label] = {"label": label, "name": display(label), "hosts": n, "scanned": scanned, "open": {4: 0, 3: 0, 2: 0, 1: 0},
                       "open_total": 0, "accepted": 0, "whitelisted_findings": 0, "stig_open": 0, "stig_accepted": 0,
                       "whitelist": None, "acceptances": [], "suspended": [], "lapsed": [], "quick": None}
    for label, severity, accepted, listed, n in (
        VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN)
        .values_list("asset__os_label", "severity", "accepted", "accepted_wl").annotate(n=Count("id")).order_by()
    ):
        row = rows.get(label)
        if row is None:
            continue
        if listed is not None:
            row["whitelisted_findings"] += n
        elif accepted:
            row["accepted"] += n
        elif severity in row["open"]:
            row["open"][severity] += n
            row["open_total"] += n
    for label, accepted, n in (Finding.objects.filter(system=system, counted=True, status__in=UNRESOLVED)
                               .values_list("asset__os_label", "accepted").annotate(n=Count("id")).order_by()):
        row = rows.get(label)
        if row is not None:
            row["stig_accepted" if accepted else "stig_open"] += n
    # (5.4) of what is not counted, what an ongoing POA&M item documents: closed, and not risk accepted
    for row in rows.values():
        row["documented"] = row["stig_documented"] = 0
    for label, n in (VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted_wl__isnull=True).filter(documented_q(system))
                     .values_list("asset__os_label").annotate(n=Count("id")).order_by()):
        if label in rows:
            rows[label]["documented"] += n
    for label, n in (Finding.objects.filter(system=system, counted=True, status__in=UNRESOLVED).filter(documented_q(system))
                     .values_list("asset__os_label").annotate(n=Count("id")).order_by()):
        if label in rows:
            rows[label]["stig_documented"] += n
    for row in rows.values():
        row["risk_accepted_now"] = max(0, row["accepted"] - row["documented"]) + max(0, row["stig_accepted"] - row["stig_documented"])
    for entry in Whitelist.objects.filter(system=system, kind=Whitelist.Kind.OS):
        if entry.value in rows:
            rows[entry.value]["whitelist"] = entry
    today = timezone.localdate()
    reported = reported_names(system)
    for ra in RiskAcceptance.objects.filter(system=system).order_by("pk"):
        if not (ra.os_labels or ra.os_terms):
            continue
        expired = bool(ra.expires_on and ra.expires_on < today)
        for label, row in rows.items():
            if not names_system(ra, label, reported.get(label, ())):
                continue
            if expired:
                row["lapsed"].append(ra)        # past its last day: it needs a new date, not a tick
            elif not ra.is_active:
                row["suspended"].append(ra)     # on file and switched off: one tick puts it back in effect
            else:
                row["acceptances"].append(ra)
                if ra.quick and is_os_only(ra) and label in (ra.os_labels or []) and row["quick"] is None:
                    row["quick"] = ra
    out = sorted(rows.values(), key=lambda r: (not r["label"], -r["hosts"], r["name"].lower()))
    for row in out:
        row["risk_accepted"] = bool(row["acceptances"])
        row["cat1"] = row["open"][4] + row["open"][3]
    return out


def names_system(ra: RiskAcceptance, label: str, reported=()) -> bool:
    """Whether an acceptance names an operating system: as it is detected, or with words.

    Words ("CentOS Linux release 7") are looked for where the findings are matched (where_q): in what the hosts
    report, of which `reported` holds the texts for this operating system; and in the detected name itself.
    """
    if not label:
        return False
    if label in (ra.os_labels or []):
        return True
    for term in ra.os_terms or []:
        words = " ".join(str(term).split()).lower()
        if words and (words in label.lower() or any(words in str(text).lower() for text in reported)):
            return True
    return False


def reported_names(system) -> dict[str, set[str]]:
    """Operating system as detected -> the texts the hosts that run it report."""
    from core.models import Asset

    out: dict[str, set[str]] = {}
    for label, name in Asset.operational.filter(system=system).exclude(os_name="").values_list("os_label", "os_name").distinct():
        out.setdefault(label, set()).add(name)
    return out


def is_os_only(ra: RiskAcceptance) -> bool:
    """Names operating systems as detected and nothing else: what the one-click box creates and may remove again."""
    return bool(ra.os_labels) and not any(getattr(ra, name) for name in RiskAcceptance.TERM_FIELDS if name != "os_labels")


QUICK_JUSTIFICATION = ("Recorded from the list of detected operating systems. Enter why the risk is acceptable and what "
                       "mitigates it, as the Authorizing Official's decision states it.")
QUICK_APPROVER = "To be entered"


def accept_systems(system, wanted: set[str], shown: set[str], username: str = "", approved_by: str = "", reference: str = "",
                   expires_on=None) -> dict:
    """Make the risk acceptances of the operating systems match the boxes of the operating-system list.

    A box is a switch. Ticking an operating system accepts the scan and STIG findings of the hosts that run it: an
    acceptance of it that was suspended is put back in effect, and where there is none one is recorded, to be
    completed with the decision's details. Clearing the tick takes the acceptance out of effect again: one that a
    select alone recorded is removed, and one that was written out is suspended, so the decision stays on file and
    the next tick brings it back. An acceptance past its last day is left alone: it needs a new date, not a tick.

    `shown` is every operating system the list offered and `wanted` the ones selected; what was not on the page is
    not touched. Returns the counts, and the titles of what was suspended and put back.
    """
    now = timezone.now()
    today = timezone.localdate()
    labels = {label for label in (shown | wanted) if label}
    reported = reported_names(system)
    live: dict[str, list[RiskAcceptance]] = {}
    parked: dict[str, list[RiskAcceptance]] = {}
    quick: dict[str, RiskAcceptance] = {}
    for ra in RiskAcceptance.objects.filter(system=system).order_by("pk"):
        if ra.expires_on and ra.expires_on < today:
            continue
        for label in sorted(labels):
            if not names_system(ra, label, reported.get(label, ())):
                continue
            if not ra.is_active:
                parked.setdefault(label, []).append(ra)
                continue
            live.setdefault(label, []).append(ra)
            if ra.quick and is_os_only(ra) and len(ra.os_labels) == 1:
                quick.setdefault(label, ra)
    result = {"added": 0, "removed": 0, "suspended": 0, "resumed": 0, "suspended_titles": [], "resumed_titles": []}
    handled: set[int] = set()   # an acceptance can name several operating systems: it is switched once

    def switch(ra: RiskAcceptance, on: bool) -> None:
        ra.is_active = on
        ra.updated_by, ra.updated_at = username[:150], now
        ra.save(update_fields=["is_active", "updated_by", "updated_at"])
        handled.add(ra.pk)
        result["resumed" if on else "suspended"] += 1
        result["resumed_titles" if on else "suspended_titles"].append(ra.title)

    for label in sorted(wanted & shown):
        if not label or label in live:
            continue
        if parked.get(label):
            for ra in parked[label]:
                if ra.pk not in handled:
                    switch(ra, True)
            continue
        RiskAcceptance.objects.create(
            system=system, title=f"Operating system: {label}"[:200], scope=RiskAcceptance.Scope.BOTH, os_labels=[label],
            justification=QUICK_JUSTIFICATION, approved_by=(approved_by.strip() or QUICK_APPROVER)[:200], reference=reference.strip()[:200],
            approved_on=today, expires_on=expires_on, is_active=True, quick=True,
            created_by=username[:150], created_at=now, updated_by=username[:150], updated_at=now,
        )
        result["added"] += 1
    for label in sorted(shown - wanted):
        for ra in live.get(label, []):
            if ra.pk in handled:
                continue
            if quick.get(label) is ra:
                handled.add(ra.pk)
                ra.delete()
                result["removed"] += 1
            else:
                switch(ra, False)
    return result


# --------------------------------------------------------------------------- #
# The risk acceptance pool: STIG rules waiting for a decision
# --------------------------------------------------------------------------- #
def pool_rows(system) -> list[dict]:
    """Every rule in the ATO's pool with what a decision on it would cover: the findings, the hosts, the controls."""
    from collections import defaultdict

    from controls import engine as control_engine

    from .models import PoolItem

    items = list(PoolItem.objects.filter(system=system).select_related("rule", "rule__benchmark"))
    if not items:
        return []
    rule_ids = [item.rule_id for item in items]
    found: dict[int, dict] = defaultdict(lambda: {"open": 0, "nr": 0, "accepted": 0, "documented": 0, "hosts": set(), "since": None, "details": "", "worst": 3})
    ongoing = set(PoamItem.objects.filter(system=system, status=PoamItem.Status.ONGOING).values_list("pk", flat=True))
    for f in (Finding.objects.filter(system=system, counted=True, rule_id__in=rule_ids, status__in=UNRESOLVED)
              .select_related("asset").only("rule_id", "status", "severity", "accepted", "accepted_poam", "first_seen", "finding_details", "asset__hostname")):
        row = found[f.rule_id]
        if f.accepted:
            row["accepted"] += 1
            if f.accepted_poam in ongoing:          # (5.4) on the POA&M, not risk accepted
                row["documented"] += 1
        else:
            row["open" if f.status == Finding.Status.OPEN else "nr"] += 1
        row["hosts"].add(f.asset.hostname)
        row["worst"] = min(row["worst"], f.severity if f.severity in (1, 2, 3) else 2)
        if f.first_seen and (row["since"] is None or f.first_seen < row["since"]):
            row["since"] = f.first_seen
        if not row["details"] and f.finding_details:
            row["details"] = f.finding_details
    by_cci = control_engine.catalog(system.revision)["cci_controls"]
    controls_of: dict[int, set[str]] = defaultdict(set)
    from stigs.models import Rule

    for rule_id, cci_id in Rule.cci_refs.through.objects.filter(rule_id__in=rule_ids).values_list("rule_id", "cci_id"):
        controls_of[rule_id].update(by_cci.get(cci_id, ()))
    out = []
    for item in items:
        row = found.get(item.rule_id) or {"open": 0, "nr": 0, "accepted": 0, "hosts": set(), "since": None, "details": "", "worst": 3}
        rule = item.rule
        out.append({
            "item": item, "rule": rule, "benchmark": rule.benchmark,
            "cat": min(row["worst"], rule.severity) if (row["open"] or row["nr"] or row["accepted"]) else rule.severity,
            "open": row["open"], "nr": row["nr"], "accepted": row["accepted"], "documented": row["documented"], "findings": row["open"] + row["nr"],
            "hosts": sorted(row["hosts"]), "since": row["since"], "details": row["details"],
            "controls": sorted(controls_of.get(item.rule_id, ()), key=_control_order),
        })
    out.sort(key=lambda r: (r["cat"], r["benchmark"].short_title.lower(), r["rule"].ref))
    return out


def _control_order(control_id: str) -> tuple:
    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", control_id)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0)) if m else (control_id, 0, 0)


def add_to_pool(system, rule_ids, username: str = "") -> int:
    """Put STIG rules in the ATO's pool (those already in it are left alone). Returns how many were added."""
    from stigs.models import Rule

    from .models import PoolItem

    wanted = {int(pk) for pk in rule_ids if str(pk).isdigit()}
    if not wanted:
        return 0
    # only rules this ATO has a result for can be pooled
    known = set(Finding.objects.filter(system=system, rule_id__in=wanted).values_list("rule_id", flat=True).distinct())
    have = set(PoolItem.objects.filter(system=system, rule_id__in=known).values_list("rule_id", flat=True))
    now = timezone.now()
    rows = [PoolItem(system=system, rule_id=pk, added_by=username[:150], added_at=now)
            for pk in sorted(known - have) if Rule.objects.filter(pk=pk).exists()]
    PoolItem.objects.bulk_create(rows)
    return len(rows)


def commit_pool(system, *, title: str, justification: str, approved_by: str, reference: str = "", approved_on=None, expires_on=None,
                username: str = "", item_ids=None) -> tuple[list[RiskAcceptance], int]:
    """Record the decision on the pool: a risk acceptance that names every rule in it, and an empty pool.

    The acceptance applies to STIG findings of those rules on every asset of the ATO, so it covers each
    checklist on file and each one uploaded later. `item_ids` commits only those lines (the rest stay pooled).
    An acceptance names at most MAX_TERMS rules (what its form can hold and show), so a larger pool is recorded
    as several acceptances, "part 1 of 2" and so on, each with the same decision. Returns them and the rule count.
    """
    from .models import PoolItem

    items = PoolItem.objects.filter(system=system).select_related("rule", "rule__benchmark")
    if item_ids is not None:
        items = items.filter(pk__in=list(item_ids))
    items = list(items)
    if not items:
        raise ValueError("Nothing is waiting for a decision.")
    named: dict[str, str] = {}   # Vuln ID -> the note written beside it ('' when none), worst category first
    for item in sorted(items, key=lambda i: (i.rule.severity, i.rule.vuln_num)):
        note = f"{item.rule.vuln_num} ({item.rule.ref}): {item.note.strip()}" if item.note.strip() else ""
        named[item.rule.vuln_num] = named.get(item.rule.vuln_num) or note
    rule_ids = list(named)
    parts = [rule_ids[i:i + MAX_TERMS] for i in range(0, len(rule_ids), MAX_TERMS)]
    now = timezone.now()
    made = []
    for number, chunk in enumerate(parts, start=1):
        suffix = f" (part {number} of {len(parts)})" if len(parts) > 1 else ""
        notes = [named[v] for v in chunk if named[v]]
        text = justification.strip()
        if notes:
            text = (text + "\n\n" if text else "") + "Per rule:\n" + "\n".join(notes)
        made.append(RiskAcceptance.objects.create(
            system=system, title=title.strip()[:200 - len(suffix)] + suffix, scope=RiskAcceptance.Scope.STIG, rule_ids=chunk,
            justification=text, approved_by=approved_by.strip()[:200], reference=reference.strip()[:200],
            approved_on=approved_on, expires_on=expires_on, is_active=True,
            created_by=username[:150], created_at=now, updated_by=username[:150], updated_at=now,
        ))
    PoolItem.objects.filter(pk__in=[item.pk for item in items]).delete()
    return made, len(rule_ids)


POOL_COLUMNS = ["System", "eMASS ID", "CAT", "STIG", "Release", "Vuln ID", "Rule ID (SV)", "STIG ID", "Requirement", "Hosts affected",
                "Host names", "Open", "Not reviewed", "Unresolved since", "Controls", "CCIs", "Justification and mitigation proposed",
                "Finding details (from the checklist)", "Fix the STIG asks for", "Requested by", "On"]


def pool_export(system, rows: list[dict]) -> list[list]:
    """The pool as the lines of a request for risk acceptance: one per rule, worst first."""
    out = []
    for r in rows:
        rule, bench = r["rule"], r["benchmark"]
        out.append([
            system.acronym, system.package_id, {1: "CAT I", 2: "CAT II", 3: "CAT III"}.get(r["cat"], ""), bench.short_title, bench.latest_label,
            rule.vuln_num, rule.sv_id, rule.rule_ver, " ".join((rule.title or "").split()), len(r["hosts"]), ", ".join(r["hosts"]),
            r["open"], r["nr"], r["since"].date() if r["since"] else "", ", ".join(r["controls"]), ", ".join(rule.ccis or []),
            " ".join(r["item"].note.split()), " ".join((r["details"] or "").split())[:1500], " ".join((rule.fix_text or "").split())[:1500],
            r["item"].added_by, r["item"].added_at.date(),
        ])
    return out


POOL_HOST_COLUMNS = ["System", "Host", "IP address", "Operating system", "CAT", "STIG", "Vuln ID", "Rule ID (SV)", "STIG ID", "Requirement",
                     "Status on this host", "Unresolved since", "Finding details (from the checklist)", "Comments (from the checklist)",
                     "Justification and mitigation proposed"]


def pool_export_hosts(system, rows: list[dict]) -> list[list]:
    """The same request seen from the machines: one line per host and rule, host by host, worst first."""
    from core.oslabel import display

    by_rule = {r["rule"].pk: r for r in rows}
    if not by_rule:
        return []
    findings = (Finding.objects.filter(system=system, counted=True, rule_id__in=list(by_rule), status__in=UNRESOLVED)
                .select_related("asset").order_by("asset__hostname", "severity", "rule__vuln_num", "pk"))
    cats = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
    out = []
    for f in findings.iterator(chunk_size=2000):
        r = by_rule[f.rule_id]
        rule = r["rule"]
        status = "Risk accepted already" if f.accepted else f.get_status_display()
        out.append([
            system.acronym, f.asset.hostname, f.asset.ip_address, display(f.asset.os_label), cats.get(f.severity, ""),
            r["benchmark"].short_title, rule.vuln_num, rule.sv_id, rule.rule_ver, " ".join((rule.title or "").split()), status,
            f.first_seen.date() if f.first_seen else "", " ".join((f.finding_details or "").split())[:1500],
            " ".join((f.comments or "").split())[:800], " ".join(r["item"].note.split()),
        ])
    return out


# --------------------------------------------------------------------------- #
# (5.7) Risk accepting STIG findings picked on a list
# --------------------------------------------------------------------------- #
REACHES = ("selected", "program", "programs")


def sv_of(rule) -> str:
    """A rule's SV number without its revision ('SV-257777r1155676_rule' -> 'SV-257777'). An acceptance that names it
    goes on covering the rule when DISA revises it (stig_q). A rule that has none is named by its Vuln ID."""
    name = re.sub(r"r\d+$", "", rule.sv_id, flags=re.I) if rule.rule_id else ""
    return name or rule.vuln_num


@dataclass
class Planned:
    """One acceptance a reach would record: these rules, on these hosts of one ATO (none named: on every host of it)."""

    system: System
    rules: list
    hosts: list[str] = field(default_factory=list)
    findings: int = 0           # unresolved findings it takes out of the counts today
    on_hosts: int = 0           # on how many hosts

    @property
    def title(self) -> str:
        names = [sv_of(rule) for rule in self.rules]
        what = ", ".join(names) if len(names) <= 3 else f"{names[0]}, {names[1]} and {len(names) - 2} more STIG rules"
        where = (f"on {self.hosts[0]}" if len(self.hosts) == 1 else f"on {len(self.hosts)} hosts") if self.hosts else f"in {self.system.acronym}"
        return f"{what} {where}"[:200]


def _covered():
    """The findings an acceptance takes out of the counts: unresolved, counted, not accepted already."""
    return Finding.objects.filter(status__in=UNRESOLVED, counted=True, accepted=False)


def _chunks(items: list, size: int = MAX_TERMS) -> list[list]:
    return [items[i:i + size] for i in range(0, len(items), size)] or [[]]


def _probe(system, rules: list, hosts: list[str]) -> RiskAcceptance:
    """The acceptance a plan would record, unsaved: what it covers is worked out the way the saved one's will be."""
    return RiskAcceptance(system=system, scope=RiskAcceptance.Scope.STIG, max_severity=RiskAcceptance.Limit.ALL,
                          rule_ids=[sv_of(rule) for rule in rules], host_terms=list(hosts))


def _hits(probe: RiskAcceptance, cfg: dict):
    q = stig_q(probe, cfg)
    return _covered().filter(system=probe.system).filter(q) if q is not None else Finding.objects.none()


def accept_plan(system, *, rules=(), findings=(), programs=(), cfg: dict | None = None) -> dict:
    """What risk accepting the STIG findings picked on a list would record, for each of the three reaches:

        selected   just them: each rule on the hosts picked for it, and a rule picked as a whole on the hosts it is
                   open on now (the default)
        program    each rule on every host of this ATO it is open on, and any it opens on later
        programs   the same in every ATO of `programs` (those the person may work in) where it is open now

    `rules` are rule ids picked as a whole (a list of rules), `findings` the ids of findings picked one by one (a list
    of findings, host by host). An acceptance names a rule by its SV number without the revision, so it covers the
    rule under any revision DISA gives it: the counts are worked out the same way, and an ATO that imported another
    release of the STIG is one where the rule is open. Returns {"picked": [{"rule", "hosts"}], "rules": [Rule], and per
    reach a list of Planned}. Nothing is recorded here."""
    cfg = _config(cfg)
    picked: dict[int, set[str]] = defaultdict(set)
    rule_of: dict = {}
    wanted_rules = [int(pk) for pk in rules if str(pk).isdigit()]
    wanted_findings = [int(pk) for pk in findings if str(pk).isdigit()]
    if wanted_rules:
        # (as the lists of CAT I rules count them: open, counted, not accepted; and a rule that is open nowhere and was not
        # reviewed on some hosts, which the Remediate page and the rule's own page list too, on those)
        for status in (Finding.Status.OPEN, Finding.Status.NOT_REVIEWED):
            for row in (Finding.objects.filter(system=system, rule_id__in=[pk for pk in wanted_rules if status == Finding.Status.OPEN or pk not in opened], status=status,
                                               counted=True, accepted=False).select_related("rule", "asset").only("rule", "asset__hostname")):
                picked[row.rule_id].add(row.asset.hostname)
                rule_of[row.rule_id] = row.rule
            opened = set(picked)
    if wanted_findings:
        for row in (Finding.objects.filter(system=system, pk__in=wanted_findings, status__in=UNRESOLVED, accepted=False)
                    .select_related("rule", "asset").only("rule", "asset__hostname")):
            picked[row.rule_id].add(row.asset.hostname)
            rule_of[row.rule_id] = row.rule
    order = sorted(picked, key=lambda pk: (sv_of(rule_of[pk]), pk))
    plan = {"picked": [{"rule": rule_of[pk], "hosts": sorted(picked[pk])} for pk in order], "rules": [rule_of[pk] for pk in order],
            "selected": [], "program": [], "programs": []}
    if not picked:
        return plan

    def planned(where, pks, hosts) -> Planned:
        part = [rule_of[pk] for pk in pks]
        hit = _hits(_probe(where, part, hosts), cfg)
        return Planned(where, part, list(hosts), hit.count(), hit.values("asset").distinct().count())

    # just them: rules that were picked on the same hosts share an acceptance (an acceptance is its rules on its hosts:
    # two rules picked on different hosts are two acceptances, so that neither covers the other's hosts)
    groups: dict[tuple, list[int]] = defaultdict(list)
    for pk in order:
        groups[tuple(sorted(picked[pk]))].append(pk)
    for hosts, pks in groups.items():
        for rule_part in _chunks(pks):
            for host_part in _chunks(list(hosts)):
                plan["selected"].append(planned(system, rule_part, host_part))

    # every host of an ATO, now and later
    plan["program"] = [planned(system, rule_part, []) for rule_part in _chunks(order)]
    # which of the rules are open in each of the other ATOs, under whatever revision they have there
    name_of = {}
    for pk in order:
        name_of.setdefault(sv_of(rule_of[pk]).upper(), pk)
        name_of.setdefault(rule_of[pk].vuln_num.upper(), pk)
    for other in programs:
        found: set[int] = set()
        for rule_part in _chunks(order):
            for rule_id, vuln_num in _hits(_probe(other, [rule_of[pk] for pk in rule_part], []), cfg).values_list("rule__rule_id", "rule__vuln_num").distinct():
                sv = re.sub(r"r\d+$", "", re.sub(r"_rule$", "", (rule_id or "").strip(), flags=re.I), flags=re.I).upper()
                pk = name_of.get(sv) if sv else None
                found.add(pk if pk is not None else name_of.get((vuln_num or "").upper()))
        found.discard(None)
        plan["programs"].extend(planned(other, rule_part, []) for rule_part in _chunks([pk for pk in order if pk in found]) if rule_part)
    return plan


def record_planned(planned: list[Planned], *, justification: str, approved_by: str, reference: str = "", approved_on=None, expires_on=None,
                   username: str = "") -> list[RiskAcceptance]:
    """Write the acceptances of a plan (accept_plan). The caller wraps it in an undo entry per ATO."""
    now = timezone.now()
    made = []
    for item in planned:
        made.append(RiskAcceptance.objects.create(
            system=item.system, title=item.title, scope=RiskAcceptance.Scope.STIG, max_severity=RiskAcceptance.Limit.ALL,
            rule_ids=[sv_of(rule) for rule in item.rules], host_terms=list(item.hosts),
            justification=justification.strip(), approved_by=approved_by.strip()[:200], reference=reference.strip()[:200],
            approved_on=approved_on or timezone.localdate(), expires_on=expires_on, is_active=True, quick=False,
            created_by=username[:150], created_at=now, updated_by=username[:150], updated_at=now,
        ))
    return made
