from __future__ import annotations

from django import forms

from .models import ControlSet, System


class DateInput(forms.DateInput):
    input_type = "date"

    def __init__(self, **kwargs):
        super().__init__(format="%Y-%m-%d", **kwargs)


LEVEL_CHOICES = [("l", "Low"), ("m", "Moderate"), ("h", "High")]


def baseline_choices() -> list:
    """The control sets by who issues them (the groups of the list a person chooses from)."""
    labels = dict(System.Baseline.choices)
    return [(group, [(value, labels[value]) for value in values]) for group, values in System.BASELINE_GROUPS]


# The authorization of an ATO, and the controls it is held to once it is there: an ISSO is measured by both, so only an
# ISSM or an administrator changes them.
AUTHORIZATION_FIELDS = ("auth_status", "ato_date", "atd_date")
CONTROL_FIELDS = ("revision", "baseline", "cat_c", "cat_i", "cat_a", "control_set")


class SystemForm(forms.ModelForm):
    # The three levels of a CNSSI No. 1253 categorization, kept together in the ATO's `categorization`.
    cat_c = forms.ChoiceField(label="Confidentiality", choices=LEVEL_CHOICES, required=False, initial="m")
    cat_i = forms.ChoiceField(label="Integrity", choices=LEVEL_CHOICES, required=False, initial="l")
    cat_a = forms.ChoiceField(label="Availability", choices=LEVEL_CHOICES, required=False, initial="l")

    class Meta:
        model = System
        fields = ["name", "acronym", "package_id", "system_type", "description", "revision", "baseline", "cat_c", "cat_i", "cat_a", "control_set",
                  "auth_status", "ato_date", "atd_date", "assessment_date", "issm", "isso", "parent", "is_active"]
        widgets = {
            "description": forms.Textarea(attrs={"rows": 3}),
            "ato_date": DateInput(),
            "atd_date": DateInput(),
            "assessment_date": DateInput(),
        }
        help_texts = {
            "revision": "The revision of NIST SP 800-53 this ATO is assessed under. STIG evidence is read against that catalog: "
                        "DISA's CCI list names the control for each revision separately.",
            "baseline": "Which controls this ATO is expected to answer: NIST's baselines, a CNSSI No. 1253 categorization, the DCSA "
                        "sets, FedRAMP's and CMS's baselines as they publish them, or a list of your own (Controls → Control set "
                        "loads the list from eMASS or an agency's OSCAL profile).",
            "control_set": "For \"A control set from the library\": which one.",
            "is_active": "Inactive ATOs are kept but left out of the portfolio.",
        }

    def __init__(self, *args, decides: bool = True, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["baseline"].choices = baseline_choices()
        self.fields["control_set"].required = False
        self.fields["control_set"].empty_label = "(none)"
        self.fields["control_set"].queryset = ControlSet.objects.order_by("name")
        # An ATO sits inside another, never inside itself or inside one that sits inside it.
        below = set()
        if self.instance.pk:
            below, frontier = {self.instance.pk}, [self.instance.pk]
            while frontier:
                frontier = [pk for pk in System.objects.filter(parent_id__in=frontier).values_list("pk", flat=True) if pk not in below]
                below.update(frontier)
        self.fields["parent"].queryset = System.objects.exclude(pk__in=below).order_by("acronym")
        self.fields["parent"].required = False
        self.fields["parent"].empty_label = "(none: it stands by itself, or it is the domain)"
        for name, level in zip(("cat_c", "cat_i", "cat_a"), self.instance.levels):
            self.fields[name].initial = level
            self.fields[name].help_text = "For the CNSSI No. 1253 set."
            self.fields[name].widget.attrs["data-shows-for"] = "id_baseline:cnssi"
        self.fields["control_set"].widget.attrs["data-shows-for"] = "id_baseline:library"
        if not decides:
            # a disabled field keeps what is on file, whatever the browser sends
            for name in AUTHORIZATION_FIELDS + (CONTROL_FIELDS if self.instance.pk else ()):
                self.fields[name].disabled = True
                self.fields[name].help_text = "An ISSM or an administrator changes this."

    def clean(self):
        from controls import engine

        data = super().clean()
        if data.get("ato_date") and data.get("atd_date") and data["atd_date"] < data["ato_date"]:
            self.add_error("atd_date", "The termination date is before the authorization date.")
        baseline, revision = data.get("baseline"), data.get("revision") or self.instance.revision
        if baseline == System.Baseline.CUSTOM and not (self.instance.custom_controls or []):
            self.add_error("baseline", "No custom control list has been uploaded for this ATO yet. Save with another control set, "
                                       "then upload the list on Controls → Control set.")
        elif baseline and not engine.baseline_available(baseline, revision):
            self.add_error("baseline", f"{dict(System.Baseline.choices)[baseline]} is not available for Revision {revision}"
                                       + (": the CNSSI No. 1253 table on file is the 2022 one, for Revision 5." if baseline == System.Baseline.CNSSI
                                          else ": it was not published for that revision."))
        if baseline == System.Baseline.LIBRARY:
            chosen = data.get("control_set")
            if chosen is None:
                self.add_error("control_set", "Choose the library control set (Controls → Control set adds one).")
            elif chosen.revision != revision:
                self.add_error("control_set", f"{chosen.name} is a Revision {chosen.revision} set; this ATO is assessed under Revision {revision}.")
        else:
            data["control_set"] = None
        return data

    def save(self, commit=True):
        system = super().save(commit=False)
        if system.baseline == System.Baseline.CNSSI:
            system.categorization = "".join(self.cleaned_data.get(name) or default for name, default in (("cat_c", "m"), ("cat_i", "l"), ("cat_a", "l")))
        if commit:
            system.save()
        return system
