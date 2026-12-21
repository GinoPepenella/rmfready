from __future__ import annotations

from django import forms

from core.forms import DateInput, SystemForm
from core.models import System

from .models import Deployment


class DeploymentForm(forms.Form):
    """What a deployment is told when it is made. Which ATO it is of is the ATO the page is about (or, for a new ATO,
    the one that is made with it)."""

    # 5.4: a deployment is known by the number its Configuration Control Board gave it. A title is optional; with none,
    # the deployment is called by the number.
    name = forms.CharField(max_length=160, required=False, label="Title")
    reference = forms.CharField(max_length=120, required=False, label="CCB number")
    expected_systems = forms.IntegerField(min_value=1, max_value=2000, required=False, label="Systems expected",
                                          help_text="How many systems it brings in, where that is known. The inventory is then complete at that number and not before.")
    planned_for = forms.DateField(required=False, widget=DateInput(), label="Planned for")
    description = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 3}), label="Description")
    field_order = ["reference", "name", "expected_systems", "planned_for", "description"]

    def clean(self):
        data = super().clean()
        name, reference = (data.get("name") or "").strip(), (data.get("reference") or "").strip()
        if not name and not reference:
            self.add_error("reference", "Give the CCB number.")
        data["name"] = name or f"CCB {reference}"
        data["reference"] = reference
        return data


class NewAtoForm(SystemForm):
    """The ATO that a deployment of the second kind makes: a new boundary that joins an existing domain. It is the ATO's
    own record (core.System) and nothing else; its authorization is left as "not yet authorized", because making a
    record of a boundary authorizes nothing."""

    class Meta(SystemForm.Meta):
        fields = ["name", "acronym", "parent", "description", "system_type", "package_id", "revision", "baseline", "cat_c", "cat_i", "cat_a", "control_set", "issm", "isso"]
        labels = {"description": "Authorization boundary", "parent": "Domain it joins"}
        help_texts = {**SystemForm.Meta.help_texts,
                      "description": "What is inside the boundary and what is not: the systems, the networks, the people who administer it, and where it stops.",
                      "parent": "The existing ATO whose directory, endpoint management, log collection and scanner the new boundary will use."}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["parent"].required = True
        self.fields["parent"].empty_label = "Choose the domain…"
        self.fields["parent"].queryset = System.objects.filter(is_active=True).order_by("acronym")
        self.fields["description"].required = True
        self.fields["description"].widget.attrs["rows"] = 5

    def clean_description(self):
        text = (self.cleaned_data.get("description") or "").strip()
        if len(" ".join(text.split())) < 40:
            raise forms.ValidationError("Say what is inside the boundary and what is not: a sentence or two at the least.")
        return text


SCENARIOS = Deployment.Scenario
