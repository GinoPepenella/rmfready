from __future__ import annotations

from django import forms

from .models import Source


class SourceForm(forms.ModelForm):
    """A watched folder of one ATO."""

    class Meta:
        model = Source
        fields = ["name", "path", "recursive", "schedule", "every_minutes", "enabled"]
        widgets = {
            "path": forms.TextInput(attrs={"data-path-input": "1", "spellcheck": "false", "autocomplete": "off",
                                           "placeholder": r"D:\Evidence   or   \\server\share\scans"}),
            "name": forms.TextInput(attrs={"placeholder": "ACAS scan share"}),
        }
        labels = {"every_minutes": "Every (minutes)", "enabled": "Watched (clear to pause it)"}
        help_texts = {
            "path": "A folder this computer can open: a drive, a share (\\\\server\\share\\folder, or smb://server/share/folder), "
                    "a mounted NFS export. It is read with your own access; nothing in it is changed.",
            "every_minutes": "Used when the schedule is “At an interval”. Not less than 5.",
        }

    def __init__(self, *args, system=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.system = system

    def clean_path(self):
        from core.paths import PathProblem, normalize

        from .folders import permitted

        try:
            location = normalize(self.cleaned_data["path"])
            permitted(location)
            return location.shown
        except PathProblem as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean_every_minutes(self):
        minutes = self.cleaned_data.get("every_minutes") or 60
        if minutes < 5:
            raise forms.ValidationError("Not less than 5 minutes.")
        return min(minutes, 60 * 24 * 30)

    def clean_name(self):
        name = (self.cleaned_data.get("name") or "").strip()
        clash = Source.objects.filter(system=self.system, name__iexact=name)
        if self.instance.pk:
            clash = clash.exclude(pk=self.instance.pk)
        if clash.exists():
            raise forms.ValidationError("Another watched folder of this ATO has that name.")
        return name
