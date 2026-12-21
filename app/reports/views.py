"""Reports: the base templates, the form a report is tailored with, and the report itself."""
from __future__ import annotations

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from core.audit import audit
from core.permissions import has_role, require_role
from core.scope import require_system

from . import library
from .models import Report


@require_system
def reports(request):
    system = request.scope.system
    return render(request, "reports/list.html", {
        "system": system, "templates": library.TEMPLATES, "saved": Report.objects.filter(system=system), "can_save": has_role(request.user, "analyst"),
        "labels": library.LABEL,
    })


def _options(source, base: dict | None = None) -> dict:
    """What the form says of a report (also read from the address of one that was not kept)."""
    base = base or {}
    return {
        "name": (source.get("name") or base.get("name") or "").strip()[:160],
        "title": (source.get("title") or base.get("title") or "").strip()[:200],
        "prepared_by": (source.get("prepared_by") or base.get("prepared_by") or "").strip()[:200],
        "prepared_for": (source.get("prepared_for") or base.get("prepared_for") or "").strip()[:200],
        "cover": source.get("cover", "1") != "0" if "cover" in source or not base else base.get("cover", True),
        "contents": source.get("contents", "1") != "0" if "contents" in source or not base else base.get("contents", True),
    }


@require_system
def report_edit(request, pk: int | None = None):
    """Tailor a report: the chapters, and what the cover says. Generate it as it stands, or keep the choice."""
    system = request.scope.system
    kept = get_object_or_404(Report, pk=pk, system=system) if pk else None
    template = library.TEMPLATE.get(kept.template if kept else request.GET.get("template") or request.POST.get("template") or "readiness") or library.TEMPLATE["readiness"]
    if request.method == "POST":
        if not has_role(request.user, "analyst"):
            messages.error(request, "Keeping a report needs the analyst role. It can still be generated.")
            return redirect("reports")
        chosen = library.clean(request.POST.getlist("s"))
        options = _options(request.POST)
        if not chosen:
            messages.error(request, "Choose at least one chapter.")
        else:
            report = kept or Report(system=system, created_by=request.user.get_username()[:150])
            report.name = options["name"] or options["title"] or template["name"]
            report.template, report.sections = template["key"], chosen
            report.title, report.prepared_by, report.prepared_for = options["title"], options["prepared_by"], options["prepared_for"]
            report.cover, report.contents = request.POST.get("cover") == "1", request.POST.get("contents") == "1"
            report.updated_at = timezone.now()
            report.save()
            audit(request, "report.saved", f"{system.acronym}: {report.name}", chapters=len(chosen))
            messages.success(request, f"Saved “{report.name}”.")
            return redirect("report", pk=report.pk)
    chosen = set(kept.sections if kept else template["sections"])
    return render(request, "reports/form.html", {
        "system": system, "report": kept, "template": template, "groups": library.grouped(), "chosen": chosen, "can_save": has_role(request.user, "analyst"),
        "options": {"name": kept.name, "title": kept.title, "prepared_by": kept.prepared_by, "prepared_for": kept.prepared_for, "cover": kept.cover, "contents": kept.contents} if kept
        else {"name": "", "title": f"{template['name']}: {system.acronym}", "prepared_by": getattr(request.user, "label", ""), "prepared_for": "", "cover": True, "contents": True},
    })


@require_system
def report(request, pk: int | None = None):
    """The report, written from the data on file now: one that was kept, or one described by its address."""
    system = request.scope.system
    if pk:
        kept = get_object_or_404(Report, pk=pk, system=system)
        template = library.TEMPLATE.get(kept.template) or library.TEMPLATE["readiness"]
        keys = library.clean(kept.sections)
        options = {"title": kept.title or kept.name, "prepared_by": kept.prepared_by, "prepared_for": kept.prepared_for, "cover": kept.cover, "contents": kept.contents}
    else:
        kept = None
        template = library.TEMPLATE.get(request.GET.get("template") or "readiness") or library.TEMPLATE["readiness"]
        keys = library.clean(request.GET.getlist("s")) or library.clean(template["sections"])
        options = _options(request.GET)
        options["title"] = options["title"] or f"{template['name']}: {system.acronym}"
    from directory.services import window

    context = library.build(system, keys, days=window(request.user))
    audit(request, "report.generated", f"{system.acronym}: {options['title']}"[:255], chapters=len(keys))
    from vulns import counting

    context.update({"system": system, "report": kept, "template": template, "keys": keys, "options": options,
                    "chapters": [(number, key, library.LABEL[key]) for number, key in enumerate(keys, start=1)],
                    # (5.4.1) vulnerabilities counted as the person who writes the report counts them, and said so in it
                    "vc": counting.shown(context["facts"]["vuln"], counting.mode(request.user))})
    return render(request, "reports/report.html", context)


@require_POST
@require_role("analyst")
@require_system
def report_delete(request, pk: int):
    kept = get_object_or_404(Report, pk=pk, system=request.scope.system)
    name = kept.name
    kept.delete()
    audit(request, "report.deleted", f"{request.scope.system.acronym}: {name}")
    messages.success(request, f"Removed “{name}”.")
    return redirect("reports")
