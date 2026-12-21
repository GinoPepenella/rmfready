from __future__ import annotations

from django.contrib import messages
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.formats import date_format
from django.views.decorators.http import require_POST

from core import undo
from core.audit import audit
from core.permissions import has_role, programs_for, require_role
from core.scope import owned_or_404, require_system
from core.forms import DateInput
from core.util import csv_response, safe_next, stamp, xlsx_bytes, xlsx_response
from poam.models import PoamItem
from posture.config import get_config
from posture.services import scorecard_for
from stigs.models import UNRESOLVED, Finding
from vulns.models import SEVERITY_LABEL, VulnFinding

from . import services
from .forms import AcceptanceForm
from .models import PoolItem, RiskAcceptance

NO_OS = "~none"  # "no operating system identified" in a form (an empty value cannot be selected)


class _Unchanged(Exception):
    """Raised inside undo.record to drop the history entry of a form that changed nothing."""


def _covers_text(ra: RiskAcceptance) -> list[tuple[str, str]]:
    """What an acceptance names, as (label, value) pairs for a page or an export."""
    rows = []
    for label, values in (
        ("Operating system", ra.os_labels), ("Operating system contains", ra.os_terms), ("Hosts", ra.host_terms),
        ("Plugin IDs", [str(p) for p in ra.plugin_ids or []]),
        ("Plugin family contains", ra.plugin_families), ("CVEs", ra.cves), ("STIG title contains", ra.benchmark_terms),
        ("STIG rules", ra.rule_ids), ("Plugin name or rule title contains", ra.text_terms),
    ):
        if values:
            rows.append((label, "; ".join(values)))
    return rows


def _accept_systems(request, system):
    """The tick boxes of the operating-system list: record, or remove again, a risk acceptance per operating system."""
    if not has_role(request.user, "analyst"):
        messages.error(request, "Recording a risk acceptance needs the analyst role.")
        return redirect("risk")
    decode = lambda value: "" if value == NO_OS else value  # noqa: E731
    shown = {decode(v) for v in request.POST.getlist("shown")} - {""}
    wanted = {decode(v) for v in request.POST.getlist("accepted")} - {""}
    expires = None
    raw = (request.POST.get("expires_on") or "").strip()
    if raw:
        try:
            from datetime import date

            expires = date.fromisoformat(raw)
        except ValueError:
            messages.error(request, "The expiry date is not a date.")
            return redirect(reverse("risk") + "#os")
        if expires < timezone.localdate():
            messages.error(request, "The expiry date is in the past: the acceptance would cover nothing.")
            return redirect(reverse("risk") + "#os")
    try:
        with undo.record(request, "risk.os", f"Risk accepted operating systems for {system.acronym}", system=system, groups=["acceptance"]) as action:
            result = services.accept_systems(system, wanted, shown, request.user.get_username(), approved_by=request.POST.get("approved_by", ""),
                                             reference=request.POST.get("reference", ""), expires_on=expires)
            if not any(result[key] for key in ("added", "removed", "suspended", "resumed")):
                raise _Unchanged()
            action.label = (f"Risk acceptance of operating systems for {system.acronym}: " + ", ".join(part for part in (
                f"{result['added']} accepted" if result["added"] else "", f"{result['resumed']} put back in effect" if result["resumed"] else "",
                f"{result['suspended']} suspended" if result["suspended"] else "", f"{result['removed']} removed" if result["removed"] else "") if part))[:300]
            action.save(update_fields=["label"])
    except _Unchanged:
        messages.info(request, "Nothing changed: the boxes are as they were.")
        return redirect(reverse("risk") + "#os")
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(reverse("risk") + "#os")
    audit(request, "risk.os", system.acronym, added=result["added"], removed=result["removed"], suspended=result["suspended"],
          resumed=result["resumed"])
    summary = services.summary(system)

    def named(titles):
        return ", ".join(f"“{title}”" for title in titles[:3]) + (f" and {len(titles) - 3} more" if len(titles) > 3 else "")

    parts = []
    if result["added"]:
        parts.append(f"{result['added']} operating system{'s' if result['added'] != 1 else ''} risk accepted.")
    if result["resumed"]:
        parts.append(f"Put back in effect: {named(result['resumed_titles'])}.")
    if result["suspended"]:
        parts.append(f"Suspended: {named(result['suspended_titles'])}. The decision stays on file, the findings it covered count as open "
                     "again, and ticking the box puts it back in effect.")
    if result["removed"]:
        parts.append(f"{result['removed']} acceptance{'s' if result['removed'] != 1 else ''} recorded by a select alone removed.")
    parts.append(f"{summary['vuln']:,} scan finding(s) and {summary['stig']:,} STIG finding(s) of {system.acronym} are now risk accepted "
                 "and left out of the open counts.")
    if result["added"]:
        parts.append("Open each new acceptance to enter the decision's details.")
    messages.success(request, " ".join(parts))
    return redirect(reverse("risk") + "#os")


@require_system
def risk_list(request):
    system = request.scope.system
    if request.method == "POST" and request.POST.get("action") == "os":
        return _accept_systems(request, system)
    cfg = get_config()
    card = scorecard_for(system, cfg)  # also makes sure today's expiries have been applied
    counts = services.accepted_counts(system)
    rows = []
    for ra in RiskAcceptance.objects.filter(system=system):
        covered = counts["ra"].get(ra.pk, {"vuln": 0, "stig": 0})
        rows.append({"ra": ra, "vuln": covered["vuln"], "stig": covered["stig"], "total": covered["vuln"] + covered["stig"],
                     "covers": _covers_text(ra), "expiring": ra.is_live and ra.days_left is not None
                     and ra.days_left <= cfg["risk_acceptance"]["expiring_days"]})
    rows.sort(key=lambda r: ({"expired": 0, "live": 1, "suspended": 2}[r["ra"].state], r["ra"].title.lower()))

    poam_rows = []
    items = {item.pk: item for item in PoamItem.objects.filter(system=system, status=PoamItem.Status.RISK_ACCEPTED)}
    for pk, item in items.items():
        covered = counts["poam"].get(pk, {"vuln": 0, "stig": 0})
        poam_rows.append({"item": item, "vuln": covered["vuln"], "stig": covered["stig"], "total": covered["vuln"] + covered["stig"],
                          "names": len(item.vuln_ids or []) + len(item.plugin_ids or []),
                          "lapsed": bool(item.risk_accepted_until and item.risk_accepted_until < timezone.localdate())})
    poam_rows.sort(key=lambda r: (-r["total"], r["item"].row))

    if request.GET.get("format") == "csv":
        audit(request, "export.risk_acceptances", system.acronym)
        lines = [[r["ra"].title, r["ra"].state_label, r["ra"].get_scope_display(), " | ".join(f"{k}: {v}" for k, v in r["covers"]),
                  r["ra"].get_max_severity_display(), r["vuln"], r["stig"], r["ra"].approved_by, r["ra"].reference, r["ra"].approved_on,
                  r["ra"].expires_on, r["ra"].justification, "Entered here"] for r in rows]
        lines += [[r["item"].title, "Lapsed" if r["lapsed"] else "In effect", "The checks the item lists", r["item"].security_checks, "", r["vuln"],
                   r["stig"], r["item"].office, f"POA&M item {r['item'].emass_id or r['item'].row}", "", r["item"].risk_accepted_until,
                   r["item"].mitigations or r["item"].comments, "eMASS POA&M (status Risk Accepted)"] for r in poam_rows]
        return csv_response(
            f"{system.acronym}-risk-acceptances-{stamp()}.csv",
            ["Risk accepted", "State", "Applies to", "Covers", "Highest severity covered", "Scan findings covered", "STIG findings covered",
             "Accepted by", "Recorded in", "Accepted on", "Expires", "Justification", "Source"], lines)

    f = card.facts
    # (5.4) what is risk accepted, apart from what an ongoing POA&M item documents (also left out of the counts)
    accepted_vuln = f["vuln"].get("risk_accepted") or f["vuln"].get("accepted") or {}
    documented = {"stig": f["stig"].get("documented", 0), "vuln": (f["vuln"].get("documented") or {}).get("total", 0)}
    documented["total"] = documented["stig"] + documented["vuln"]
    systems = services.detected_systems(system)
    for row in systems:
        row["token"] = row["label"] or NO_OS
    return render(request, "risk/list.html", {
        "systems": [row for row in systems if row["label"]], "unidentified": next((row for row in systems if not row["label"]), None),
        "pool_count": PoolItem.objects.filter(system=system).count(), "whitelisted": f["vuln"].get("whitelisted") or {},
        "os_expires": DateInput().render("expires_on", None, attrs={"id": "os-expires"}),
        "system": system, "rows": rows, "poam_rows": poam_rows, "cfg": cfg, "summary": f.get("acceptance") or {},
        "accepted_vuln": accepted_vuln, "documented": documented,
        "accepted_stig": {c: f["stig"][f"cat{c}"].get("risk_accepted", f["stig"][f"cat{c}"].get("accepted", 0)) for c in (1, 2, 3)},
        "accepted_stig_total": f["stig"].get("risk_accepted", f["stig"].get("accepted", 0)), "controls_accepted": max(0, f["controls"].get("accepted", 0) - f["controls"].get("documented_controls", 0)),
        "from_poam": cfg["risk_acceptance"]["from_poam"], "residual": cfg["risk_acceptance"]["residual_weight"],
    })


def _prefill(request, system) -> dict:
    """Start a new acceptance from what the person was looking at: a POA&M item, an operating system, a plugin or a rule."""
    initial: dict = {"approved_on": None, "is_active": True}
    poam = request.GET.get("poam", "")
    if poam.isdigit():
        item = PoamItem.objects.filter(pk=int(poam), system=system).first()
        if item is not None:
            initial.update({
                "title": item.title[:200], "reference": f"eMASS POA&M item {item.emass_id or item.row}"[:200],
                "justification": (item.mitigations or item.comments or item.description)[:4000], "approved_by": item.office[:200],
                "expires_on": item.risk_accepted_until, "plugin_ids": ", ".join(str(p) for p in item.plugin_ids or []),
                "rule_ids": ", ".join(item.vuln_ids or []),
            })
    for name in ("os", "plugin", "rule", "benchmark", "host"):
        value = (request.GET.get(name) or "").strip()[:services.MAX_TERM_LENGTH]
        if value:
            field = {"os": "os_terms", "plugin": "plugin_ids", "rule": "rule_ids", "benchmark": "benchmark_terms", "host": "host_terms"}[name]
            initial[field] = value
            if name in ("plugin",):
                initial["scope"] = RiskAcceptance.Scope.VULN
            elif name in ("rule", "benchmark"):
                initial["scope"] = RiskAcceptance.Scope.STIG
    return initial


@require_role("analyst")
@require_system
def risk_edit(request, pk: int | None = None):
    ra = owned_or_404(request, RiskAcceptance, pk=pk) if pk else None
    system = request.scope.system
    cfg = get_config()
    preview = None
    if request.method == "POST":
        saving = request.POST.get("action") == "save"   # the button pressed; everything else is read through the form
        form = AcceptanceForm(request.POST)
        if form.is_valid():
            candidate = form.apply_to(RiskAcceptance(system=system, pk=ra.pk if ra else None))
            if saving:
                now = timezone.now()
                name = request.user.get_username()[:150]
                try:
                    verb = "Changed" if ra else "Recorded"
                    with undo.record(request, "risk.save", f"{verb} risk acceptance for {system.acronym}: {candidate.title}"[:300],
                                     system=system, groups=["acceptance"]):
                        target = form.apply_to(ra or RiskAcceptance(system=system, created_by=name, created_at=now))
                        target.updated_by, target.updated_at = name, now
                        # a one-click acceptance stops being one once the decision's own details have been entered
                        if target.quick and target.justification.strip() != services.QUICK_JUSTIFICATION and target.approved_by.strip() != services.QUICK_APPROVER:
                            target.quick = False
                        target.save()
                except undo.UndoError as exc:
                    messages.error(request, str(exc))
                else:
                    covered = services.accepted_counts(system)["ra"].get(target.pk, {"vuln": 0, "stig": 0})
                    audit(request, "risk.saved", f"{system.acronym}: {target.title}", scope=target.scope, live=target.is_live,
                          vuln=covered["vuln"], stig=covered["stig"], expires=str(target.expires_on or ""))
                    if target.is_live:
                        messages.success(request, f"{verb} “{target.title}”. It covers {covered['vuln']:,} scan finding(s) and "
                                                  f"{covered['stig']:,} STIG finding(s), which no longer count as open.")
                    else:
                        messages.warning(request, f"{verb} “{target.title}”, but it is {target.state_label.lower()}: it covers nothing until that changes.")
                    return redirect("risk_detail", pk=target.pk)
            preview = services.coverage(system, candidate, cfg)
    else:
        form = AcceptanceForm(initial=AcceptanceForm.initial_from(ra) if ra else _prefill(request, system))
    return render(request, "risk/form.html", {
        "system": system, "form": form, "ra": ra, "preview": preview, "cfg": cfg,
        "operating_systems": services.operating_systems(system),
        "groups": [
            ("where", "Scope", "Leave both empty for every asset of the ATO.", [form[n] for n in AcceptanceForm.WHERE]),
            ("scans", "Scan findings", "Any one of these is enough. All empty: every scan finding on the assets above.",
             [form[n] for n in AcceptanceForm.SCANS]),
            ("stigs", "STIG findings", "Any one of these is enough. All empty: every STIG finding on the assets above.",
             [form[n] for n in AcceptanceForm.STIGS]),
            ("shared", "By words", "", [form[n] for n in AcceptanceForm.SHARED]),
        ],
        "decision": [form[n] for n in AcceptanceForm.DECISION],
        "head": [form["title"], form["scope"], form["max_severity"]],
    })


@require_system
def risk_detail(request, pk: int):
    ra = owned_or_404(request, RiskAcceptance, pk=pk)
    system = request.scope.system
    cfg = get_config()
    scorecard_for(system, cfg)  # makes sure today's expiries have been applied
    covered_vulns = VulnFinding.objects.filter(system=system, accepted_ra=ra.pk)
    covered_stigs = Finding.objects.filter(system=system, accepted_ra=ra.pk)
    would = services.coverage(system, ra, cfg)
    return render(request, "risk/detail.html", {
        "system": system, "ra": ra, "covers": _covers_text(ra), "would": would, "cfg": cfg,
        "vuln_count": covered_vulns.count(), "stig_count": covered_stigs.count(),
        "vulns": covered_vulns.select_related("plugin", "asset").order_by("-severity", "asset__hostname")[:25],
        "stigs": covered_stigs.select_related("rule", "rule__benchmark", "asset").order_by("severity", "asset__hostname")[:25],
        "severity_label": SEVERITY_LABEL, "can_edit": has_role(request.user, "analyst"),
        "expiring": ra.is_live and ra.days_left is not None and ra.days_left <= cfg["risk_acceptance"]["expiring_days"],
        "limited": [name for name, on in (("CAT I STIG findings and critical or high vulnerabilities", cfg["risk_acceptance"]["covers_cat1"]),
                                          ("known-exploited vulnerabilities", cfg["risk_acceptance"]["covers_kev"])) if not on],
    })


@require_POST
@require_role("analyst")
@require_system
def risk_delete(request, pk: int):
    ra = owned_or_404(request, RiskAcceptance, pk=pk)   # a request that changes data never follows to another ATO: 404
    system = request.scope.system
    title = ra.title
    try:
        with undo.record(request, "risk.delete", f"Removed risk acceptance from {system.acronym}: {title}"[:300], system=system, groups=["acceptance"]):
            ra.delete()
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect("risk_detail", pk=pk)
    audit(request, "risk.deleted", f"{system.acronym}: {title}")
    messages.success(request, f"Removed “{title}”. The findings it covered count as open again.")
    return redirect("risk")


@require_POST
@require_role("analyst")
@require_system
def risk_toggle(request, pk: int):
    """Suspend an acceptance, or put it back in effect, with one click. The decision stays on file either way."""
    ra = owned_or_404(request, RiskAcceptance, pk=pk)   # a request that changes data never follows to another ATO: 404
    system = request.scope.system
    target = safe_next(request, reverse("risk_detail", args=[ra.pk]))
    on = not ra.is_active
    verb = "Reinstated" if on else "Suspended"
    try:
        with undo.record(request, "risk.toggle", f"{verb} risk acceptance for {system.acronym}: {ra.title}"[:300], system=system,
                         groups=["acceptance"]):
            ra.is_active = on
            ra.updated_by, ra.updated_at = request.user.get_username()[:150], timezone.now()
            ra.save(update_fields=["is_active", "updated_by", "updated_at"])
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(target)
    covered = services.accepted_counts(system)["ra"].get(ra.pk, {"vuln": 0, "stig": 0})
    audit(request, "risk.toggled", f"{system.acronym}: {ra.title}", live=ra.is_live, vuln=covered["vuln"], stig=covered["stig"])
    if not on:
        messages.success(request, f"Suspended “{ra.title}”. The findings it covered count as open again; the decision stays on file and "
                                  "can be put back in effect at any time.")
    elif ra.is_expired:
        messages.warning(request, f"“{ra.title}” is switched on again, but it expired on {date_format(ra.expires_on, 'j M Y')}: it covers "
                                  "nothing until it is edited with the renewed date.")
    else:
        messages.success(request, f"“{ra.title}” is in effect again. It covers {covered['vuln']:,} scan finding(s) and "
                                  f"{covered['stig']:,} STIG finding(s), which no longer count as open.")
    return redirect(target)


# --------------------------------------------------------------------------- #
# The pool: STIG rules waiting for a decision
# --------------------------------------------------------------------------- #
@require_system
def risk_pool(request):
    """Rules put aside for a risk acceptance decision: export them as the request, then commit the decision in one step."""
    system = request.scope.system
    if request.method == "POST":
        if not has_role(request.user, "analyst"):
            messages.error(request, "Changing the risk requests needs the analyst role.")
            return redirect("risk_pool")
        return _pool_post(request, system)
    rows = services.pool_rows(system)
    return render(request, "risk/pool.html", {
        "system": system, "rows": rows, "today": timezone.localdate(),
        "totals": {"rules": len(rows), "findings": sum(r["findings"] for r in rows), "cat1": sum(1 for r in rows if r["cat"] == 1),
                   "hosts": len({h for r in rows for h in r["hosts"]}), "noted": sum(1 for r in rows if r["item"].note.strip()),
                   "stigs": len({r["benchmark"].pk for r in rows})},
        "default_title": f"Risk acceptance of {len(rows)} STIG rule{'s' if len(rows) != 1 else ''} for {system.acronym}",
        "accepted_on": DateInput().render("approved_on", timezone.localdate(), attrs={"id": "pool-approved-on"}),
        "expires_on": DateInput().render("expires_on", None, attrs={"id": "pool-expires-on"}),
    })


def _pool_post(request, system):
    action = request.POST.get("action", "")
    name = request.user.get_username()
    target = safe_next(request, reverse("risk_pool"))
    try:
        if action == "add":
            ids = {int(v) for v in request.POST.getlist("rule") if v.isdigit()}
            # rules picked host by host (the Risk accept form): a request is made for the rule
            picked = [int(v) for v in request.POST.getlist("finding") if v.isdigit()][:5000]
            ids |= set(Finding.objects.filter(system=system, pk__in=picked).values_list("rule_id", flat=True)) if picked else set()
            if not ids:
                messages.error(request, "Select at least one rule to request approval for.")
                return redirect(target)
            with undo.record(request, "pool.add", f"Requested risk acceptance of STIG rules of {system.acronym}", system=system,
                             groups=["acceptance_pool"]) as entry:
                added = services.add_to_pool(system, ids, name)
                if not added:
                    raise _Unchanged()
                entry.label = f"Requested risk acceptance of {added} STIG rule{'s' if added != 1 else ''} of {system.acronym}"[:300]
                entry.save(update_fields=["label"])
            audit(request, "pool.added", system.acronym, rules=added)
            messages.success(request, f"{added} rule{'s' if added != 1 else ''} sent for approval. Nothing is accepted "
                                      "until the decision is recorded.")
            return redirect(target)
        if action == "save":
            # the notes typed beside the rules, and the boxes selected for removal
            remove = {int(v) for v in request.POST.getlist("remove") if v.isdigit()}
            items = list(PoolItem.objects.filter(system=system))
            changed = [item for item in items if item.pk not in remove and f"note-{item.pk}" in request.POST
                       and request.POST.get(f"note-{item.pk}", "").strip() != item.note]
            if not remove and not changed:
                raise _Unchanged()
            with undo.record(request, "pool.save", f"Changed the risk requests of {system.acronym}", system=system, groups=["acceptance_pool"]):
                for item in changed:
                    item.note = request.POST.get(f"note-{item.pk}", "").strip()[:4000]
                    item.save(update_fields=["note"])
                removed, _ = PoolItem.objects.filter(system=system, pk__in=remove).delete()
            audit(request, "pool.saved", system.acronym, notes=len(changed), removed=removed)
            messages.success(request, f"Saved: {len(changed)} note{'s' if len(changed) != 1 else ''} changed, {removed} rule{'s' if removed != 1 else ''} taken out.")
            return redirect("risk_pool")
        if action == "commit":
            from datetime import date

            def read_date(field, label):
                raw = (request.POST.get(field) or "").strip()
                if not raw:
                    return None
                try:
                    return date.fromisoformat(raw)
                except ValueError:
                    raise ValueError(f"{label} is not a date.") from None

            title = request.POST.get("title", "").strip()
            approved_by = request.POST.get("approved_by", "").strip()
            justification = request.POST.get("justification", "").strip()
            approved_on, expires_on = read_date("approved_on", "Accepted on"), read_date("expires_on", "Expires")
            if not title or not approved_by or not justification:
                raise ValueError("Give the acceptance a title, say who accepted the risk, and state the justification.")
            if approved_on and expires_on and expires_on < approved_on:
                raise ValueError("The expiry date is before the date the risk was accepted.")
            if expires_on and expires_on < timezone.localdate():
                raise ValueError("The expiry date is in the past: the acceptance would cover nothing.")
            with undo.record(request, "pool.commit", f"Recorded the decision on the risk requests of {system.acronym}", system=system,
                             groups=["acceptance", "acceptance_pool"]) as entry:
                made, count = services.commit_pool(system, title=title, justification=justification, approved_by=approved_by,
                                                   reference=request.POST.get("reference", ""), approved_on=approved_on, expires_on=expires_on,
                                                   username=name)
                entry.label = f"Risk accepted {count} STIG rule{'s' if count != 1 else ''} for {system.acronym}: {title}"[:300]
                entry.save(update_fields=["label"])
            by_acceptance = services.accepted_counts(system)["ra"]
            covered = sum(by_acceptance.get(ra.pk, {"stig": 0})["stig"] for ra in made)
            audit(request, "pool.committed", f"{system.acronym}: {title}", rules=count, stig=covered, acceptances=len(made))
            messages.success(request, f"Recorded “{title}”: {count} rule{'s' if count != 1 else ''} risk accepted"
                                      + (f", as {len(made)} acceptances (one names at most {services.MAX_TERMS} rules)" if len(made) > 1 else "")
                                      + f". {covered:,} STIG finding{'s' if covered != 1 else ''} on the checklists of {system.acronym} no longer "
                                        "count as open, and the same rules are accepted on every checklist uploaded from now on.")
            return redirect("risk_detail", pk=made[0].pk) if len(made) == 1 else redirect("risk")
    except _Unchanged:
        messages.info(request, "Nothing changed.")
        return redirect(target)
    except ValueError as exc:
        messages.error(request, str(exc))
        return redirect(reverse("risk_pool") + ("#commit" if action == "commit" else ""))
    except undo.UndoError as exc:
        messages.error(request, str(exc))
        return redirect(target)
    messages.error(request, "Nothing to do.")
    return redirect(target)


@require_system
def risk_pool_export(request):
    """The pool as the request that is forwarded for a decision (CSV, or a formatted workbook).

    One line per rule by default; `layout=hosts` gives one line per host and rule. The workbook holds both.
    """
    system = request.scope.system
    rows = services.pool_rows(system)
    lines = services.pool_export(system, rows)
    audit(request, "export.risk_pool", system.acronym, rules=len(lines), layout=request.GET.get("layout", "") or "rules")
    name = f"{system.acronym}-risk-acceptance-request-{stamp()}"
    if request.GET.get("layout") == "hosts" and request.GET.get("format") != "xlsx":
        return csv_response(f"{system.acronym}-risk-acceptance-request-by-host-{stamp()}.csv", services.POOL_HOST_COLUMNS,
                            services.pool_export_hosts(system, rows))
    if request.GET.get("format") == "xlsx":
        cats = {1: "CAT I", 2: "CAT II", 3: "CAT III"}
        cover = [
            ["System", f"{system.acronym} · {system.name}"], ["eMASS ID", system.package_id], ["Control catalog", f"NIST SP 800-53 Revision {system.revision}"],
            ["Prepared on", timezone.localdate()], ["Prepared by", request.user.get_username()], ["ISSM", system.issm], ["ISSO", system.isso], ["", ""],
            ["STIG rules in this request", len(rows)],
        ] + [[f"  {label}", sum(1 for r in rows if r["cat"] == cat)] for cat, label in cats.items()] + [
            ["Findings these rules have open", sum(r["findings"] for r in rows)], ["Hosts affected", len({h for r in rows for h in r["hosts"]})], ["", ""],
            ["Requested decision", "Accept the risk of the rules listed on the sheet Rules for this system, as justified per rule."],
            ["Accepted by (name, role)", ""], ["Date", ""], ["Valid until", ""], ["Reference (memo, eMASS artifact)", ""],
        ]
        data = xlsx_bytes([("Request", ["Risk acceptance request", ""], cover), ("Rules", services.POOL_COLUMNS, lines),
                           ("By host", services.POOL_HOST_COLUMNS, services.pool_export_hosts(system, rows))])
        return xlsx_response(f"{name}.xlsx", data)
    return csv_response(f"{name}.csv", services.POOL_COLUMNS, lines)


# --------------------------------------------------------------------------- #
# Apply, and the systems an acceptance covers (5.4)
# --------------------------------------------------------------------------- #
WHAT = [
    ("rule", "A STIG rule", "SV-257777, V-204392 or RHEL-07-020230. Several: separate with a comma."),
    ("plugin", "A vulnerability", "A plugin ID (33850) or a CVE (CVE-2024-6387). Several: separate with a comma."),
    ("os", "An operating system", "Everything open on the systems that run it."),
    ("vulns", "All open vulnerabilities", "Every open scan finding, up to the severity chosen."),
    ("hosts", "Everything open on the systems selected", "Scan findings and STIG findings alike."),
]


def _apply_data(request, system) -> tuple[dict, list[str], bool]:
    """The acceptance the Apply page describes, as the form of an acceptance takes it; what is missing; and whether it
    is of every system (which the longer form does not take: it is said here, in so many words, or not at all)."""
    post = request.POST
    what = post.get("what", "")
    hosts = [name.strip() for name in post.getlist("host") if name.strip()][:2000]
    problems = []
    blanket = False
    data = {"scope": RiskAcceptance.Scope.BOTH, "max_severity": post.get("max_severity") or str(RiskAcceptance.Limit.ALL), "is_active": "on",
            "justification": post.get("justification", ""), "approved_by": post.get("approved_by", ""), "reference": post.get("reference", ""),
            "approved_on": post.get("approved_on", ""), "expires_on": post.get("expires_on", ""), "host_terms": ", ".join(hosts)}
    where = f"on {len(hosts)} system{'s' if len(hosts) != 1 else ''}" if hosts else "on every system"
    if what == "rule":
        rules = post.get("rule", "").strip()
        data.update(scope=RiskAcceptance.Scope.STIG, rule_ids=rules)
        title = f"{rules[:120]} {where}"
        if not rules:
            problems.append("Give the STIG rule: its SV number, its Vuln ID or its STIG ID.")
    elif what == "plugin":
        typed = post.get("plugin", "").strip()
        tokens = [token for token in services.parse_tokens(typed)]
        data.update(scope=RiskAcceptance.Scope.VULN, plugin_ids=", ".join(t for t in tokens if t.isdigit()),
                    cves=", ".join(t for t in tokens if t.upper().startswith("CVE-")))
        title = f"{typed[:120]} {where}"
        if not data["plugin_ids"] and not data["cves"]:
            problems.append("Give a plugin ID or a CVE.")
    elif what == "os":
        label = post.get("os", "").strip()
        data.update(os_labels=label)
        title = f"{label} {where}"
        if not label:
            problems.append("Choose the operating system.")
    elif what == "vulns":
        data.update(scope=RiskAcceptance.Scope.VULN)
        if not hosts:
            blanket = True                      # every system: an acceptance that names nothing covers nothing, so it is named "*"
            data["host_terms"] = "every-system"
        title = f"All open vulnerabilities {where}"
    elif what == "hosts":
        title = f"Everything open {where}"
        if not hosts:
            problems.append("Select the systems.")
    else:
        title = ""
        problems.append("Choose what is accepted.")
    data["title"] = (post.get("title", "").strip() or title)[:200]
    return data, problems, blanket


@require_role("analyst")
@require_system
def risk_apply(request):
    """Accept one thing (a STIG rule, a vulnerability, an operating system, every open vulnerability, or all that is
    open on some systems), on every system or on the ones selected, in one step. The longer form is still there."""
    from core.models import Asset

    system = request.scope.system
    cfg = get_config()
    preview, problems, form = None, [], None
    if request.method == "POST":
        data, problems, blanket = _apply_data(request, system)
        form = AcceptanceForm(data)
        if not problems and form.is_valid():
            if blanket:
                form.cleaned_data["host_terms"] = ["*"]
            candidate = form.apply_to(RiskAcceptance(system=system))
            preview = services.coverage(system, candidate, cfg)
            if request.POST.get("action") == "save":
                now, name = timezone.now(), request.user.get_username()[:150]
                try:
                    with undo.record(request, "risk.save", f"Recorded risk acceptance for {system.acronym}: {candidate.title}"[:300], system=system, groups=["acceptance"]):
                        target = form.apply_to(RiskAcceptance(system=system, created_by=name, created_at=now))
                        target.updated_by, target.updated_at = name, now
                        target.save()
                except undo.UndoError as exc:
                    messages.error(request, str(exc))
                else:
                    covered = services.accepted_counts(system)["ra"].get(target.pk, {"vuln": 0, "stig": 0})
                    audit(request, "risk.saved", f"{system.acronym}: {target.title}", scope=target.scope, live=target.is_live, vuln=covered["vuln"], stig=covered["stig"],
                          hosts=len(target.host_terms or []), expires=str(target.expires_on or ""))
                    messages.success(request, f"Accepted “{target.title}”: {covered['vuln']:,} scan finding(s) and {covered['stig']:,} STIG finding(s) no longer count as open.")
                    return redirect("risk_detail", pk=target.pk)
        elif not problems:
            problems = [f"{form.fields[name].label or name}: {' '.join(errors)}" for name, errors in form.errors.items()]
    assets = list(Asset.operational.filter(system=system).order_by("hostname").values("hostname", "ip_address", "os_label", "os_name"))
    picked = set(request.POST.getlist("host")) if request.method == "POST" else {h for h in (request.GET.get("host") or "").split(",") if h}
    labels = sorted({asset["os_label"] for asset in assets if asset["os_label"]})
    asked = request.POST if request.method == "POST" else request.GET
    return render(request, "risk/apply.html", {
        "system": system, "what": WHAT, "chosen": asked.get("what") or ("rule" if asked.get("rule") else "plugin" if asked.get("plugin") else "os" if asked.get("os") else "rule"),
        "assets": assets, "picked": picked, "os_labels": labels, "asked": asked, "preview": preview, "problems": problems,
        # the two scales are named apart: a vulnerability has a severity, a STIG finding a category
        "limits": [(4, "Vulnerabilities: Critical to Low · STIG: CAT I to III"), (3, "Vulnerabilities: High and below · STIG: CAT I to III"),
                   (2, "Vulnerabilities: Medium and below · STIG: CAT II and III"), (1, "Vulnerabilities: Low · STIG: CAT III")],
        "limit": str(asked.get("max_severity") or RiskAcceptance.Limit.ALL),
        "date_on": DateInput().render("approved_on", asked.get("approved_on") or None, attrs={"id": "ap-on"}),
        "date_until": DateInput().render("expires_on", asked.get("expires_on") or None, attrs={"id": "ap-until"}),
    })


@require_system
def risk_systems(request):
    """The systems that have something accepted: how much, and under which acceptance."""
    from django.db.models import Count

    from core.models import Asset

    system = request.scope.system
    titles = {ra.pk: ra for ra in RiskAcceptance.objects.filter(system=system)}
    rows: dict[int, dict] = {}

    def add(found, kind):
        for asset_id, ra, poam, n in found.values_list("asset_id", "accepted_ra", "accepted_poam").annotate(n=Count("id")).order_by():
            if asset_id is None:
                continue
            row = rows.setdefault(asset_id, {"stig": 0, "vuln": 0, "by": {}})
            row[kind] += n
            key = ("ra", ra) if ra else ("poam", 0) if poam else ("wl", 0)
            row["by"][key] = row["by"].get(key, 0) + n

    # (5.4) what an ongoing POA&M item documents is closed for the counts but is not risk accepted: it is not listed here
    documented = services.documented_q(system)
    add(Finding.objects.filter(system=system, accepted=True).exclude(documented), "stig")
    add(VulnFinding.objects.filter(system=system, accepted=True).exclude(documented), "vuln")
    on_poam = {"stig": Finding.objects.filter(system=system, counted=True, status__in=UNRESOLVED).filter(documented).count(),
               "vuln": VulnFinding.objects.filter(system=system, state=VulnFinding.State.OPEN, accepted_wl__isnull=True).filter(documented).count()}
    assets = {asset.pk: asset for asset in Asset.objects.filter(system=system, pk__in=rows)}
    chosen = request.GET.get("acceptance", "")
    q = (request.GET.get("q") or "").strip().lower()
    listed = []
    for asset_id, row in rows.items():
        asset = assets.get(asset_id)
        if asset is None or (q and q not in f"{asset.hostname} {asset.ip_address} {asset.os_name}".lower()):
            continue
        if chosen.isdigit() and ("ra", int(chosen)) not in row["by"]:
            continue
        reasons = []
        for (kind, pk), n in sorted(row["by"].items(), key=lambda item: -item[1]):
            if kind == "ra" and pk in titles:
                reasons.append({"label": titles[pk].title, "url": reverse("risk_detail", args=[pk]), "n": n})
            elif kind == "poam":            # an item in status Risk Accepted (an ongoing item's findings are not listed here)
                reasons.append({"label": "POA&M item in status Risk Accepted", "url": reverse("poam") + "?status=accepted", "n": n})
            else:
                reasons.append({"label": "Whitelisted", "url": reverse("vuln_hosts"), "n": n})
        listed.append({"asset": asset, "stig": row["stig"], "vuln": row["vuln"], "total": row["stig"] + row["vuln"], "reasons": reasons})
    listed.sort(key=lambda row: (-row["total"], row["asset"].hostname))
    if request.GET.get("format") == "csv":
        audit(request, "export.risk_systems", system.acronym)
        return csv_response(f"{system.acronym}-risk-accepted-systems-{stamp()}.csv", ["Host", "IP address", "Operating system", "STIG findings accepted", "Scan findings accepted", "Under"],
                            ([row["asset"].hostname, row["asset"].ip_address, row["asset"].os_name, row["stig"], row["vuln"],
                              "; ".join(f"{reason['label']} ({reason['n']})" for reason in row["reasons"])] for row in listed))
    return render(request, "risk/systems.html", {
        "system": system, "rows": listed, "q": request.GET.get("q", ""), "chosen": chosen,
        "acceptances": [ra for ra in titles.values() if ra.is_live], "can_apply": has_role(request.user, "analyst"),
        "totals": {"systems": len(listed), "stig": sum(row["stig"] for row in listed), "vuln": sum(row["vuln"] for row in listed)},
        "on_poam": {**on_poam, "total": on_poam["stig"] + on_poam["vuln"]},
    })


# --------------------------------------------------------------------------- #
# (5.7) Risk accept what was picked on a list of CAT I findings
# --------------------------------------------------------------------------- #
REACH_WORDS = {"selected": "just the selection", "program": "every host of the ATO", "programs": "every program"}


def _date(raw: str):
    from datetime import date

    raw = (raw or "").strip()
    return date.fromisoformat(raw) if raw else None


@require_POST
@require_role("analyst")
@require_system
def risk_accept(request):
    """Risk accept STIG rules picked on a list, asking how far: just them (the default: each rule on the hosts picked,
    a rule picked as a whole on the hosts it is open on now), every host of this ATO with them open (and any later),
    or every program the person may work in where they are open. The rules come as `rule` (picked as a whole) and
    `finding` (picked host by host); the page asks, and a second post with `confirm` records the decision."""
    system = request.scope.system
    back = safe_next(request, reverse("cat1"))
    programs = list(programs_for(request.user))
    plan = services.accept_plan(system, rules=request.POST.getlist("rule"), findings=request.POST.getlist("finding"), programs=programs)
    if not plan["picked"]:
        messages.info(request, "Nothing to risk accept: the findings picked are no longer open, or are accepted already.")
        return redirect(back)
    reach = request.POST.get("reach") if request.POST.get("reach") in services.REACHES else "selected"
    asked = {key: request.POST.get(key, "") for key in ("approved_by", "justification", "reference", "approved_on", "expires_on")}
    problems: list[str] = []
    if request.POST.get("confirm") == "1":
        approved_on = expires_on = None
        try:
            approved_on, expires_on = _date(asked["approved_on"]), _date(asked["expires_on"])
        except ValueError:
            problems.append("A date is not a date.")
        if not asked["approved_by"].strip():
            problems.append("Say who accepted the risk: the name and role, for example the Authorizing Official.")
        if not asked["justification"].strip():
            problems.append("Say why the risk is acceptable and what mitigates it.")
        if expires_on and expires_on < timezone.localdate():
            problems.append("The expiry date is in the past: the acceptance would cover nothing.")
        if not plan[reach]:
            problems.append("Nothing is open at that reach now: choose another.")
        if not problems:
            planned = plan[reach]
            username = request.user.get_username()
            made, by_system = [], {}
            for item in planned:
                by_system.setdefault(item.system.pk, []).append(item)
            try:
                for items in by_system.values():
                    where = items[0].system
                    label = f"Risk accepted {items[0].title if len(items) == 1 else f'{len(items)} acceptances'} ({REACH_WORDS[reach]})"
                    with undo.record(request, "risk.save", label[:300], system=where, groups=["acceptance"]):
                        made += services.record_planned(items, justification=asked["justification"], approved_by=asked["approved_by"],
                                                        reference=asked["reference"], approved_on=approved_on, expires_on=expires_on, username=username)
            except undo.UndoError as exc:
                messages.error(request, str(exc))
                return redirect(back)
            covered = sum(item.findings for item in planned)
            programs_touched = sorted({item.system.acronym for item in planned})
            for item in made:
                audit(request, "risk.saved", f"{item.system.acronym}: {item.title}", scope=item.scope, live=item.is_live, reach=reach,
                      rules=len(item.rule_ids), hosts=len(item.host_terms or []), expires=str(item.expires_on or ""))
            where_words = f" in {len(programs_touched)} programs ({', '.join(programs_touched)})" if len(programs_touched) > 1 else ""
            messages.success(request, f"Risk accepted{where_words}: {covered:,} STIG finding{'s' if covered != 1 else ''} no longer count as open. "
                                      + ("The acceptance is under Risk Acceptance, where it can be changed or taken back." if len(made) == 1
                                         else f"The {len(made)} acceptances are under Risk Acceptance, where each can be changed or taken back."))
            return redirect(back)
    return render(request, "risk/accept.html", {
        "system": system, "plan": plan, "reach": reach, "asked": asked, "problems": problems, "back": back,
        "many_programs": len(programs) > 1, "names": [services.sv_of(rule) for rule in plan["rules"]],
        "picks": {name: [value for value in request.POST.getlist(name) if value.isdigit()][:5000] for name in ("rule", "finding")},
        "totals": {key: {"findings": sum(item.findings for item in plan[key]), "hosts": sum(item.on_hosts for item in plan[key]),
                         "programs": sorted({item.system.acronym for item in plan[key]})} for key in services.REACHES},
        # (this program first)
        "by_program": [(acronym, sum(i.findings for i in plan["programs"] if i.system.acronym == acronym))
                       for acronym in sorted({item.system.acronym for item in plan["programs"]}, key=lambda name: (name != system.acronym, name))],
        "date_on": DateInput().render("approved_on", asked["approved_on"] or timezone.localdate().isoformat(), attrs={"id": "ra-on"}),
        "date_until": DateInput().render("expires_on", asked["expires_on"] or None, attrs={"id": "ra-until"}),
    })
