"""Checklist templates (Administration): the pages an administrator keeps them on. What may be done to a template,
and the rule that a published version is never changed, are in deployment/checklists.py."""
from __future__ import annotations

import json

from django.contrib import messages
from django.db.models import Count
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from artifacts.models import Artifact
from core.audit import audit
from core.models import Asset
from core.permissions import can, require_ability

from . import checklists
from .models import CATEGORIES, METHODS, SCENARIOS, SEVERITIES, Member, Template, TemplateRequirement, TemplateVersion

MAX_FILE = 2 * 1024 * 1024


def index(request):
    """Every template, with the version in force and how many systems are held to it. Everybody may read them: they say
    what a system is asked."""
    rows = []
    in_use = dict(Member.objects.filter(template_version__isnull=False).values_list("template_version__template_id").annotate(n=Count("id")))
    for template in Template.objects.all().prefetch_related("versions"):
        published = template.published
        rows.append({"template": template, "published": published, "draft": template.draft, "requirements": published.requirements.count() if published else 0,
                     "mandatory": published.requirements.filter(mandatory=True, required=True).count() if published else 0,
                     "automatic": published.requirements.exclude(method="manual").count() if published else 0, "systems": in_use.get(template.pk, 0),
                     "versions": template.versions.count()})
    return render(request, "deployment/templates.html", {"systems": [row for row in rows if row["template"].level == "system"],
                                                          "own": [row for row in rows if row["template"].level == "deployment"], "can_edit": can(request.user, "templates")})


def detail(request, pk: int, number: int | None = None):
    template = get_object_or_404(Template, pk=pk)
    versions = list(template.versions.order_by("-number"))
    if number is not None:
        version = get_object_or_404(TemplateVersion, template=template, number=number)
    else:
        version = template.draft if request.GET.get("draft") == "1" and template.draft is not None else (template.published or (versions[0] if versions else None))
    if version is not None and request.GET.get("format") == "json":
        audit(request, "export.template", f"{template.name} {version.label}")
        response = HttpResponse(json.dumps(checklists.export(version), indent=2, sort_keys=True), content_type="application/json")
        response["Content-Disposition"] = f'attachment; filename="{template.key}-v{version.number}.json"'
        return response
    rows = list(version.requirements.all()) if version is not None else []
    sections = [{"key": key, "label": label, "rows": [row for row in rows if row.category == key]} for key, label in CATEGORIES]
    held = dict(Member.objects.filter(template_version__template=template).values_list("template_version__number").annotate(n=Count("id")))
    return render(request, "deployment/template.html", {
        "template": template, "version": version, "versions": versions, "sections": [section for section in sections if section["rows"]], "count": len(rows),
        "held": held, "held_here": held.get(version.number, 0) if version is not None else 0, "can_edit": can(request.user, "templates"),
        "types": Asset.SystemType.choices, "scenarios": SCENARIOS, "previous": next((item for item in versions if version is not None and item.number < version.number), None),
    })


@require_ability("templates")
def new(request):
    values = {"name": "", "description": "", "level": "system", "system_types": [], "os_patterns": "", "priority": 60, "scenario": "any"}
    if request.method == "POST":
        values = {"name": request.POST.get("name", ""), "description": request.POST.get("description", ""), "level": request.POST.get("level", "system"),
                  "system_types": request.POST.getlist("system_types"), "os_patterns": request.POST.get("os_patterns", ""), "priority": request.POST.get("priority", "60"),
                  "scenario": request.POST.get("scenario", "any"), "enabled": True}
        try:
            draft = checklists.create(values, by=request.user.get_username())
        except checklists.Problem as exc:
            messages.error(request, str(exc))
        else:
            audit(request, "template.created", draft.template.name, key=draft.template.key)
            messages.success(request, f"{draft.template.name} made, with an empty draft. Add its requirements, then publish it: nothing is held to it before that.")
            return redirect(reverse("checklist_template", args=[draft.template.pk]) + "?draft=1")
    return render(request, "deployment/template_form.html", {"values": values, "types": Asset.SystemType.choices, "scenarios": SCENARIOS, "template": None})


@require_POST
@require_ability("templates")
def edit(request, pk: int):
    template = get_object_or_404(Template, pk=pk)
    values = {"name": request.POST.get("name", ""), "description": request.POST.get("description", ""), "system_types": request.POST.getlist("system_types"),
              "os_patterns": request.POST.get("os_patterns", ""), "priority": request.POST.get("priority", ""), "scenario": request.POST.get("scenario", template.scenario),
              "enabled": request.POST.get("enabled") == "on"}
    try:
        changed = checklists.update(template, values)
    except checklists.Problem as exc:
        messages.error(request, str(exc))
    else:
        if changed:
            audit(request, "template.edited", template.name, key=template.key, changed=changed)
            messages.success(request, f"{template.name}: {', '.join(name.replace('_', ' ') for name in changed)} saved. This decides which systems are held to it from now on; "
                                      "it changes nothing for a system that is on a checklist already.")
    return redirect("checklist_template", pk=template.pk)


@require_POST
@require_ability("templates")
def draft(request, pk: int):
    template = get_object_or_404(Template, pk=pk)
    found = checklists.draft_from(template, by=request.user.get_username())
    audit(request, "template.draft_opened", f"{template.name} {found.label}", key=template.key)
    messages.info(request, f"Draft {found.label} of {template.name} is open: a copy of the published version, to change. Nothing changes for any system until it is published, "
                           "and then only for systems added afterwards.")
    return redirect(reverse("checklist_template", args=[template.pk]) + "?draft=1")


@require_POST
@require_ability("templates")
def publish(request, pk: int):
    template = get_object_or_404(Template, pk=pk)
    found = template.draft
    if found is None:
        messages.error(request, "There is no draft to publish.")
        return redirect("checklist_template", pk=template.pk)
    try:
        checklists.publish(found, by=request.user.get_username(), notes=request.POST.get("notes", ""))
    except checklists.Problem as exc:
        messages.error(request, str(exc))
        return redirect(reverse("checklist_template", args=[template.pk]) + "?draft=1")
    audit(request, "template.published", f"{template.name} {found.label}", key=template.key, version=found.number, added=found.changes.get("added", []),
          removed=found.changes.get("removed", []), changed=sorted(found.changes.get("changed", {})), notes=found.notes[:400])
    messages.success(request, f"{template.name} {found.label} is published: systems added from now on are held to it. The systems that are on an earlier version stay on it "
                              "until somebody moves them, from each system's page.")
    return redirect("checklist_template", pk=template.pk)


@require_POST
@require_ability("templates")
def discard(request, pk: int):
    template = get_object_or_404(Template, pk=pk)
    found = template.draft
    if found is not None:
        name, label = template.name, found.label
        only = not template.versions.exclude(pk=found.pk).exists() and not template.builtin
        checklists.discard(found)
        audit(request, "template.draft_discarded", f"{name} {label}")
        messages.info(request, f"The draft {label} of {name} was discarded.")
        if only:
            return redirect("checklist_templates")
    return redirect("checklist_template", pk=template.pk)


def _requirement_values(post) -> dict:
    return {"key": post.get("key", ""), "title": post.get("title", ""), "description": post.get("description", ""), "category": post.get("category", ""),
            "severity": post.get("severity", ""), "method": post.get("method", ""), "params": post.get("params", ""), "required": post.get("required") == "on",
            "mandatory": post.get("mandatory") == "on", "evidence": post.get("evidence", ""), "evidence_kinds": post.getlist("evidence_kinds"),
            "baseline_ref": post.get("baseline_ref", ""), "allow_na": post.get("allow_na") == "on", "allow_exception": post.get("allow_exception") == "on",
            "system_types": post.getlist("system_types"), "scenario": post.get("scenario", "any"), "freshness_days": post.get("freshness_days", ""), "order": post.get("order", "")}


@require_ability("templates")
def requirement(request, pk: int, key: str = ""):
    """Add a requirement to the draft, or change one of it."""
    template = get_object_or_404(Template, pk=pk)
    found = template.draft
    if found is None:
        messages.error(request, "Open a draft first: a published version is not changed.")
        return redirect("checklist_template", pk=template.pk)
    row = found.requirements.filter(key=key).first() if key else None
    if key and row is None:
        messages.error(request, "The draft has no such requirement.")
        return redirect(reverse("checklist_template", args=[template.pk]) + "?draft=1")
    values = None
    if request.method == "POST":
        values = _requirement_values(request.POST)
        try:
            saved = checklists.save_requirement(found, values, key=key)
        except checklists.Problem as exc:
            messages.error(request, str(exc))
        else:
            audit(request, "template.requirement_saved", f"{template.name} {found.label}: {saved.key}", method=saved.method, mandatory=saved.mandatory)
            messages.success(request, f"“{saved.title}” saved in the draft.")
            return redirect(reverse("checklist_template", args=[template.pk]) + f"?draft=1#q-{saved.key}")
    if values is None:
        values = {name: getattr(row, name) for name in TemplateRequirement.COPIED} if row is not None else {
            "key": "", "title": "", "description": "", "category": "os", "severity": "medium", "method": "manual", "params": {}, "required": True, "mandatory": True,
            "evidence": "", "evidence_kinds": [], "baseline_ref": "", "allow_na": True, "allow_exception": True, "system_types": [], "scenario": "any",
            "freshness_days": None, "order": ""}
    shown = values.get("params")
    values["params_text"] = shown if isinstance(shown, str) else (json.dumps(shown, indent=2) if shown else "")
    return render(request, "deployment/requirement_form.html", {
        "template": template, "version": found, "row": row, "values": values, "categories": CATEGORIES, "severities": SEVERITIES, "methods": METHODS, "scenarios": SCENARIOS,
        "types": Asset.SystemType.choices, "kinds": Artifact.Kind.choices, "params": checklists.PARAMS,
        "methods_allowed": [item for item in METHODS if template.level == "system" or item[0] in ("manual", "record")],
    })


@require_POST
@require_ability("templates")
def requirement_remove(request, pk: int, key: str):
    template = get_object_or_404(Template, pk=pk)
    found = template.draft
    if found is None:
        messages.error(request, "Open a draft first: a published version is not changed.")
        return redirect("checklist_template", pk=template.pk)
    try:
        checklists.remove_requirement(found, key)
    except checklists.Problem as exc:
        messages.error(request, str(exc))
    else:
        audit(request, "template.requirement_removed", f"{template.name} {found.label}: {key}")
        messages.success(request, "Taken out of the draft.")
    return redirect(reverse("checklist_template", args=[template.pk]) + "?draft=1")


@require_POST
@require_ability("templates")
def load(request):
    """Read a template from a file another installation exported: as a draft, never as a published version."""
    upload = request.FILES.get("file")
    if upload is None:
        messages.error(request, "Choose the file.")
        return redirect("checklist_templates")
    if upload.size > MAX_FILE:
        messages.error(request, "The file is larger than 2 MB: a template is not.")
        return redirect("checklist_templates")
    try:
        document = json.loads(upload.read().decode("utf-8-sig"))
        found = checklists.load(document, by=request.user.get_username())
    except (ValueError, UnicodeDecodeError):
        messages.error(request, "The file is not a checklist template exported by RMF Ready (it is not JSON).")
        return redirect("checklist_templates")
    except checklists.Problem as exc:
        messages.error(request, str(exc))
        return redirect("checklist_templates")
    audit(request, "template.loaded", f"{found.template.name} {found.label}", file=upload.name[:200], requirements=found.requirements.count())
    messages.success(request, f"{found.template.name}: read as draft {found.label} with {found.requirements.count()} requirements. Look it over and publish it.")
    return redirect(reverse("checklist_template", args=[found.template.pk]) + "?draft=1")
