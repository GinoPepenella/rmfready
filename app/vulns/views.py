from __future__ import annotations

from datetime import timedelta

from django.contrib import messages
from django.db.models import Count, Max, Min, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from core import charts, undo
from core.audit import audit
from core.models import Asset
from core.oslabel import display as os_display
from core.permissions import has_role
from core.scope import require_system
from core.util import csv_response, paginate, safe_next, stamp
from core.views import asset_rows
from poam.models import PoamItem
from posture import insights, timeline
from posture.config import get_config
from posture.services import scorecard_for
from risk import services as risk_services
from risk.models import RiskAcceptance, Whitelist

from . import counting
from .models import CAT_TO_SEVERITIES, SEVERITY_TO_CAT, Plugin, Scan, ScanHost, VulnFinding


@require_system
def vuln_summary(request):
    system = request.scope.system
    cfg = get_config()
    card = scorecard_for(system, cfg)
    f = card.facts
    v = f["vuln"]
    sla = cfg["vuln"]["sla_days"]
    vc = counting.shown(v, counting.mode(request.user))            # (5.4.1) each vulnerability once, or every finding
    noun = vc["noun"].capitalize()
    bands = insights.vuln_age_bands(system, unique=vc["unique"])
    spec = {
        "severity": charts.bar(["Critical", "High", "Medium", "Low"], [{"name": f"Open {vc['noun']}", "values": [vc["critical"], vc["high"], vc["medium"], vc["low"]]}],
                               horizontal=True, colours=["s-critical", "s-serious", "s-warning", "s-muted"], label_width=70),
        "ages": charts.bar([b["label"] for b in bands], [{"name": f"Critical and high {vc['noun']}", "values": [b["count"] for b in bands]}],
                           colours=charts.ORDINAL),
    }
    families = insights.plugin_families(system, unique=vc["unique"])
    w = cfg["severity_weights"]
    hosts = []
    for r in sorted(asset_rows(system, cfg), key=lambda r: -(w["cat1"] * (r["vulns"][4] + r["vulns"][3]) + w["cat2"] * r["vulns"][2] + w["cat3"] * r["vulns"][1]))[:12]:
        weight = w["cat1"] * (r["vulns"][4] + r["vulns"][3]) + w["cat2"] * r["vulns"][2] + w["cat3"] * r["vulns"][1]
        if not weight:
            continue
        hosts.append({
            "label": r["asset"].hostname, "sub": r["asset"].os_name, "href": f"/vulns/findings/?asset={r['asset'].pk}", "value": weight,
            "display": f"{r['vulns'][4]} / {r['vulns'][3]} / {r['vulns'][2]} / {r['vulns'][1]}",
            "parts": [{"label": "Critical", "tone": "s-critical", "value": w["cat1"] * r["vulns"][4]},
                      {"label": "High", "tone": "s-serious", "value": w["cat1"] * r["vulns"][3]},
                      {"label": "Medium", "tone": "s-warning", "value": w["cat2"] * r["vulns"][2]},
                      {"label": "Low", "tone": "s-muted", "value": w["cat3"] * r["vulns"][1]}],
        })
    # (5.8) by the dates of the scans themselves, so that older scans show where they belong, whenever they were uploaded
    suffix = "_unique" if vc["unique"] else ""
    trend = timeline.of(system).series([f"{key}{suffix}" for key in ("critical", "high", "medium")], {f"{key}{suffix}": vc[key] for key in ("critical", "high", "medium")})
    if trend:
        spec["trend"] = charts.line(trend["days"], [
            {"name": "Critical", "tone": "critical", "values": trend[f"critical{suffix}"]},
            {"name": "High", "tone": "serious", "values": trend[f"high{suffix}"]},
            {"name": "Medium", "tone": "warning", "values": trend[f"medium{suffix}"]},
        ], y_min=0)
    a = f["assets"]
    return render(request, "vulns/summary.html", {
        "system": system, "card": card, "pillar": card.pillar("vuln"), "v": v, "vc": vc, "noun": noun, "assets": a, "sla": sla, "spec": spec, "bands": bands,
        "top_plugins": insights.top_plugins(system, 15), "hosts": hosts,
        "families": [{"label": row["family"], "value": row["n"],
                      "note": "all critical or high" if row["serious"] == row["n"] else (f"{row['serious']} critical or high" if row["serious"] else "")}
                     for row in families],
        "scans": Scan.objects.filter(system=system).order_by("-ended_at")[:5],
        "cfg": cfg, "whitelisted": v.get("whitelisted") or {}, "trend_since": trend["days"][0] if trend else "",
        "systems": [row for row in risk_services.detected_systems(system) if row["scanned"]][:8],
    })


@require_POST
def vuln_count(request):
    """The switch on the Vulnerabilities pages: count each vulnerability once, or every finding (kept for the person)."""
    counting.set_mode(request.user, request.POST.get("count", ""))
    return redirect(safe_next(request, reverse("vulns")))


def _pending_asset(request, system) -> bool:
    """Is the page asked for the findings of one system that is pending a deployment?"""
    asset = request.GET.get("asset", "")
    return asset.isdigit() and Asset.objects.filter(pk=int(asset), system=system, lifecycle=Asset.Lifecycle.ONBOARDING).exists()


@require_system
def vuln_findings(request):
    system = request.scope.system
    cfg = get_config()
    qs = VulnFinding.objects.filter(system=system).select_related("plugin", "asset")
    # The findings of a system that a deployment is still bringing in count nowhere, and are listed only when that
    # system is asked for by name (its page in the deployment leads here).
    if not _pending_asset(request, system):
        qs = qs.filter(counted=True)
    # "Open" means what counts against the ATO: a finding under a risk acceptance, or on a whitelisted host,
    # has a state of its own.
    state = request.GET.get("state", "open")
    if state == "open":
        qs = qs.filter(state=VulnFinding.State.OPEN, accepted=False)
    elif state == "accepted":
        qs = qs.filter(state=VulnFinding.State.OPEN, accepted=True, accepted_wl__isnull=True)
    elif state == "risk_accepted":        # (5.4) under a risk acceptance, not documented by an ongoing POA&M item
        qs = qs.filter(state=VulnFinding.State.OPEN, accepted=True, accepted_wl__isnull=True).exclude(risk_services.documented_q(system))
    elif state == "poam":                 # (5.4) documented by an ongoing POA&M item: closed for the counts
        qs = qs.filter(state=VulnFinding.State.OPEN, accepted_wl__isnull=True).filter(risk_services.documented_q(system))
    elif state == "whitelisted":
        qs = qs.filter(state=VulnFinding.State.OPEN, accepted_wl__isnull=False)
    elif state == "fixed":
        qs = qs.filter(state=state)
    acceptance = request.GET.get("acceptance", "")
    if acceptance.isdigit():
        qs = qs.filter(accepted_ra=int(acceptance))
    severity = request.GET.get("severity", "")
    if severity in ("1", "2", "3", "4"):
        qs = qs.filter(severity=int(severity))
    elif severity == "serious":
        qs = qs.filter(severity__in=CAT_TO_SEVERITIES[1])
    now = timezone.now()
    overdue = request.GET.get("overdue") == "1"
    if overdue:
        late = Q()
        for c in (1, 2, 3):
            late |= Q(severity__in=CAT_TO_SEVERITIES[c], first_seen__lt=now - timedelta(days=cfg["vuln"]["sla_days"][f"cat{c}"]))
        qs = qs.filter(late, state=VulnFinding.State.OPEN, accepted=False)
    exploit = request.GET.get("exploit", "")
    if exploit == "kev":
        qs = qs.filter(plugin__known_exploited=True)
    elif exploit == "yes":
        qs = qs.filter(plugin__exploit_available=True)
    asset = request.GET.get("asset", "")
    asset_obj = None
    if asset.isdigit():
        qs = qs.filter(asset_id=int(asset))
        asset_obj = Asset.objects.filter(pk=int(asset), system=system).first()
    query = request.GET.get("q", "").strip()
    if query:
        cond = Q(plugin__name__icontains=query) | Q(asset__hostname__icontains=query) | Q(plugin__cves__icontains=query) | Q(plugin__iavm__icontains=query)
        if query.isdigit():
            cond |= Q(plugin__plugin_id=int(query))
        qs = qs.filter(cond)
    qs = qs.order_by("-severity", "first_seen", "asset__hostname")

    sla = {sev: cfg["vuln"]["sla_days"][f"cat{cat}"] for sev, cat in SEVERITY_TO_CAT.items()}
    if request.GET.get("format") == "csv":
        audit(request, "export.vulnerabilities", system.acronym)
        return csv_response(
            f"{system.acronym}-vulnerabilities-{stamp()}.csv",
            ["Asset", "IP", "Plugin ID", "Plugin", "Severity", "Port", "Protocol", "State", "First seen", "Last seen", "Fixed",
             "Age (days)", "CVSS", "CVEs", "IAVM", "Exploit available", "Known exploited", "Solution"],
            ([x.asset.hostname, x.asset.ip_address, x.plugin.plugin_id, x.plugin.name, x.severity_label, x.port, x.protocol,
              ("Whitelisted" if x.accepted_wl else "Risk accepted") if x.accepted else x.get_state_display(), x.first_seen, x.last_seen,
              x.fixed_at, x.age_days, x.plugin.cvss,
              x.plugin.cves, x.plugin.iavm,
              "yes" if x.plugin.exploit_available else "", "yes" if x.plugin.known_exploited else "", x.plugin.solution]
             for x in qs.iterator(chunk_size=2000)),
        )
    page = paginate(request, qs, 100)
    for item in page:
        item.is_late = item.state == VulnFinding.State.OPEN and not item.accepted and item.age_days > sla.get(item.severity, 10**6)
    return render(request, "vulns/findings.html", {
        "system": system, "page": page, "state": state, "severity": severity, "overdue": overdue, "exploit": exploit,
        "asset_obj": asset_obj, "q": query,
        "acceptance": RiskAcceptance.objects.filter(pk=int(acceptance), system=system).first() if acceptance.isdigit() else None,
    })


@require_system
def vuln_plugin(request, plugin_id: int):
    system = request.scope.system
    cfg = get_config()
    plugin = get_object_or_404(Plugin, plugin_id=plugin_id)
    findings = VulnFinding.objects.filter(system=system, plugin=plugin, counted=True).select_related("asset")
    show = request.GET.get("show", "open")
    listed = findings if show == "all" else findings.filter(state=VulnFinding.State.OPEN)
    live = Q(state="open", accepted=False)
    stats = findings.aggregate(
        open=Count("id", filter=live),
        fixed=Count("id", filter=Q(state="fixed")),
        hosts=Count("asset_id", filter=live, distinct=True),
        oldest=Min("first_seen", filter=live),
        latest=Max("last_seen"),
        accepted=Count("id", filter=Q(state="open", accepted=True, accepted_wl__isnull=True)),
        whitelisted=Count("id", filter=Q(state="open", accepted_wl__isnull=False)),
    )
    # (5.4) of the accepted, what an ongoing POA&M item documents (its own query: "accepted" names an aggregate above)
    stats["documented"] = findings.filter(state="open", accepted_wl__isnull=True).filter(risk_services.documented_q(system)).count()
    cat = plugin.cat
    poam = [p for p in PoamItem.objects.filter(system=system) if plugin.plugin_id in [int(x) for x in p.plugin_ids or []]]
    return render(request, "vulns/plugin.html", {
        "system": system, "plugin": plugin, "page": paginate(request, listed.order_by("state", "first_seen"), 100), "stats": stats,
        "show": show, "sla_days": cfg["vuln"]["sla_days"][f"cat{cat}"] if cat else None, "poam": poam,
    })


@require_system
def vuln_scans(request):
    system = request.scope.system
    scans = Scan.objects.filter(system=system).order_by("-ended_at")
    page = paginate(request, scans, 50)
    hosts = ScanHost.objects.filter(scan__system=system, is_latest=True)
    feeds = hosts.exclude(plugin_feed="").values_list("plugin_feed").annotate(n=Count("id")).order_by("-plugin_feed")[:5]
    return render(request, "vulns/scans.html", {
        "system": system, "page": page,
        "feeds": [{"feed": feed, "n": n} for feed, n in feeds],
        "hosts": hosts.count(), "systems": [row for row in risk_services.detected_systems(system) if row["scanned"]],
    })


# --------------------------------------------------------------------------- #
# Hosts and the whitelist
# --------------------------------------------------------------------------- #
NO_OS = "~none"  # how the list names "no operating system identified" in a form (an empty value cannot be selected)


def _host_rows(system) -> list[dict]:
    """Every scanned host with what is open on it, and whether a whitelist entry or a risk acceptance covers it."""
    counts: dict[int, dict] = {}
    for asset_id, severity, accepted, listed, n in (
        VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN)
        .values_list("asset_id", "severity", "accepted", "accepted_wl").annotate(n=Count("id")).order_by()
    ):
        row = counts.setdefault(asset_id, {4: 0, 3: 0, 2: 0, 1: 0, "accepted": 0, "listed": 0})
        if listed is not None:
            row["listed"] += n
        elif accepted:
            row["accepted"] += n
        elif severity in row:
            row[severity] += n
    # (5.4) of `accepted`, what an ongoing POA&M item documents: on the POA&M, not risk accepted
    for asset_id, n in (VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted_wl__isnull=True).filter(risk_services.documented_q(system))
                        .values_list("asset_id").annotate(n=Count("id")).order_by()):
        if asset_id in counts:
            counts[asset_id]["documented"] = n
    by_host = {e.value: e for e in Whitelist.objects.filter(system=system, kind=Whitelist.Kind.HOST)}
    by_os = {e.value: e for e in Whitelist.objects.filter(system=system, kind=Whitelist.Kind.OS)}
    rows = []
    for asset in Asset.operational.filter(system=system, last_scan_at__isnull=False).order_by("hostname"):
        c = counts.get(asset.pk, {4: 0, 3: 0, 2: 0, 1: 0, "accepted": 0, "listed": 0})
        rows.append({
            "asset": asset, "os": os_display(asset.os_label), "os_label": asset.os_label, "counts": c,
            "open": c[4] + c[3] + c[2] + c[1], "serious": c[4] + c[3],
            "entry": by_host.get(asset.hostname), "via_os": by_os.get(asset.os_label),
        })
        rows[-1]["whitelisted"] = bool(rows[-1]["entry"] or rows[-1]["via_os"])
    return rows


@require_system
def vuln_hosts(request):
    """The hosts the scans found, and the whitelist: select a host or an operating system to leave its scan
    findings out of every count. An entry names the host or the operating system, so it holds for every later scan."""
    system = request.scope.system
    if request.method == "POST":
        if not has_role(request.user, "analyst"):
            messages.error(request, "Changing the whitelist needs the analyst role.")
            return redirect("vuln_hosts")
        kind = request.POST.get("kind", "")
        back = request.POST.get("next", "") or ""
        target = back if back.startswith("/vulns/hosts/") else "/vulns/hosts/"
        if kind not in (Whitelist.Kind.HOST, Whitelist.Kind.OS):
            messages.error(request, "Nothing to save.")
            return redirect(target)
        decode = (lambda v: "" if v == NO_OS else v) if kind == Whitelist.Kind.OS else (lambda v: v)
        shown = {decode(v) for v in request.POST.getlist("shown")}
        wanted = {decode(v) for v in request.POST.getlist("listed")}
        what = "hosts" if kind == Whitelist.Kind.HOST else "operating systems"
        try:
            with undo.record(request, "whitelist.save", f"Changed the whitelist of {system.acronym} ({what})", system=system,
                             groups=["whitelist"]) as action:
                result = risk_services.set_whitelist(system, kind, wanted, shown, request.user.get_username())
                if not result["added"] and not result["removed"]:
                    raise _Unchanged()
                action.label = (f"Whitelist of {system.acronym}: " + ", ".join(part for part in (
                    f"{result['added']} {what[:-1]}{'s' if result['added'] != 1 else ''} added" if result["added"] else "",
                    f"{result['removed']} removed" if result["removed"] else "") if part))[:300]
                action.save(update_fields=["label"])
        except _Unchanged:
            messages.info(request, "Nothing changed: the boxes are as they were.")
            return redirect(target)
        except undo.UndoError as exc:
            messages.error(request, str(exc))
            return redirect(target)
        audit(request, "whitelist.saved", system.acronym, kind=kind, added=result["added"], removed=result["removed"])
        counts = risk_services.accepted_counts(system)["whitelist"]
        messages.success(request, f"Whitelist saved: {result['added']} added, {result['removed']} removed. "
                                  f"{sum(counts.values()):,} scan finding(s) are now left out of the counts, on this and every later scan. "
                                  "It can be undone from the history.")
        return redirect(target)

    rows = _host_rows(system)
    total = len(rows)
    scanned_names = {r["asset"].hostname for r in rows}
    systems = [row for row in risk_services.detected_systems(system) if row["scanned"]]
    for row in systems:
        row["token"] = row["label"] or NO_OS
    show = request.GET.get("show", "")
    if show == "listed":
        rows = [r for r in rows if r["whitelisted"]]
    elif show == "counted":
        rows = [r for r in rows if not r["whitelisted"]]
    elif show == "open":
        rows = [r for r in rows if r["open"] and not r["whitelisted"]]
    os_filter = request.GET.get("os", "")
    if os_filter:
        wanted_label = "" if os_filter == NO_OS else os_filter
        rows = [r for r in rows if r["os_label"] == wanted_label]
    query = request.GET.get("q", "").strip().lower()
    if query:
        rows = [r for r in rows if query in r["asset"].hostname.lower() or query in (r["asset"].ip_address or "")
                or query in (r["asset"].os_name or "").lower() or query in (r["asset"].fqdn or "").lower()]
    sort = request.GET.get("sort", "")
    if sort == "open":
        rows.sort(key=lambda r: (-r["serious"], -r["open"], r["asset"].hostname))
    elif sort == "os":
        rows.sort(key=lambda r: (r["os"].lower(), r["asset"].hostname))
    if request.GET.get("format") == "csv":
        audit(request, "export.vuln_hosts", system.acronym)
        return csv_response(
            f"{system.acronym}-scanned-hosts-{stamp()}.csv",
            ["Host", "IP address", "Operating system", "As reported", "Last scan", "Critical", "High", "Medium", "Low",
             "Risk accepted findings", "Whitelisted findings", "Whitelisted", "Of the accepted, on POA&M"],
            ([r["asset"].hostname, r["asset"].ip_address, r["os"], r["asset"].os_name, r["asset"].last_scan_at, r["counts"][4], r["counts"][3],
              r["counts"][2], r["counts"][1], r["counts"]["accepted"], r["counts"]["listed"],
              "host" if r["entry"] else ("operating system" if r["via_os"] else ""), r["counts"].get("documented", 0)] for r in rows),
        )
    v = scorecard_for(system).facts["vuln"]
    return render(request, "vulns/hosts.html", {
        "system": system, "page": paginate(request, rows, 100), "total": total, "shown": len(rows), "systems": systems,
        "show": show, "os": os_filter, "q": request.GET.get("q", ""), "sort": sort, "no_os": NO_OS,
        "whitelisted": v.get("whitelisted") or {}, "v": v,
        "entries": {"host": Whitelist.objects.filter(system=system, kind=Whitelist.Kind.HOST).count(),
                    "os": Whitelist.objects.filter(system=system, kind=Whitelist.Kind.OS).count()},
        # entries for hosts that no scan on file names at present: still in force for the next scan, and removable
        "orphans": [e for e in Whitelist.objects.filter(system=system, kind=Whitelist.Kind.HOST) if e.value not in scanned_names][:50],
    })


class _Unchanged(Exception):
    """Raised inside undo.record to drop a history entry for a form that changed nothing."""
