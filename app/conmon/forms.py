from __future__ import annotations

from django import forms

from . import mapping as m
from .models import Connection, Feed
from .splunk import SplunkError, clean_url, is_token


class ConnectionForm(forms.ModelForm):
    """The Splunk that Qmulos runs on: its address, and a user name with its password (or a token on its own).
    The secret is typed, stored protected, and never shown again."""

    credential = forms.CharField(
        label="Password or token", required=False, strip=True,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password", "spellcheck": "false"}))

    class Meta:
        model = Connection
        fields = ["base_url", "username", "name", "ca_file", "timeout", "enabled"]
        widgets = {
            "base_url": forms.TextInput(attrs={"placeholder": "splunk.example.mil", "spellcheck": "false", "autocomplete": "off"}),
            "username": forms.TextInput(attrs={"placeholder": "leave empty to use a token", "spellcheck": "false", "autocomplete": "off"}),
            "name": forms.TextInput(attrs={"placeholder": "Splunk"}),
            "ca_file": forms.TextInput(attrs={"placeholder": "/etc/rmfready/ca/enclave-ca.pem", "spellcheck": "false"}),
        }
        labels = {"base_url": "Splunk address", "username": "User name", "enabled": "Read from it",
                  "timeout": "Give up after (seconds)", "name": "Name"}
        help_texts = {
            "base_url": "The server's name or IP address. An address copied from the browser works too: the port the data is read from is found.",
            "username": "", "name": "", "ca_file": "The authority that issued the server's certificate (PEM), when it is not a public one: put the file in certs/ beside deploy.sh, where the containers see it as /etc/rmfready/ca/.",
            "enabled": "Clear to pause every feed of it.",
        }

    field_order = ["base_url", "username", "credential", "name", "ca_file", "timeout", "enabled"]
    advanced = ("name", "ca_file", "timeout", "enabled")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["name"].required = False
        self.fields["credential"].help_text = "Leave empty to keep the one that is stored." if self.instance.pk and self.instance.secret else ""

    @property
    def main_fields(self):
        return [self[name] for name in self.field_order if name not in self.advanced]

    @property
    def advanced_fields(self):
        return [self[name] for name in self.advanced]

    @property
    def advanced_open(self) -> bool:
        return bool(self.instance.pk and self.instance.ca_file) or any(self[name].errors for name in self.advanced)

    def clean_base_url(self):
        try:
            return clean_url(self.cleaned_data["base_url"])
        except SplunkError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean_timeout(self):
        return max(5, min(self.cleaned_data.get("timeout") or 60, 600))

    def clean_ca_file(self):
        import os

        path = (self.cleaned_data.get("ca_file") or "").strip().strip('"')
        if path and not os.path.isfile(path):
            raise forms.ValidationError("There is no such file on this computer.")
        return path

    def clean(self):
        data = super().clean()
        new = data.get("credential")
        if not new and not (self.instance.pk and self.instance.secret):
            self.add_error("credential", "A password (or a token) is needed.")
        name = " ".join((data.get("name") or "").split()) or (self.instance.name if self.instance.pk else "")
        if not name:
            name, number = "Splunk", 2
            while Connection.objects.filter(name__iexact=name).exists():
                name, number = f"Splunk {number}", number + 1
        elif Connection.objects.filter(name__iexact=name).exclude(pk=self.instance.pk).exists():
            self.add_error("name", "There is already a connection of that name.")
        data["name"] = name[:120]
        return data

    def _post_clean(self):
        if "name" in self.cleaned_data:
            self.instance.name = self.cleaned_data["name"]
        super()._post_clean()

    def save(self, commit=True):
        from core import secrets

        connection = super().save(commit=False)
        connection.name = self.cleaned_data.get("name") or connection.name
        # a user name means its password; a secret on its own is a token, and so is one that is a token by its shape
        # whatever stands in the user name box (people paste a token there and leave the name in)
        connection.auth = Connection.Auth.BASIC if (connection.username or "").strip() else Connection.Auth.TOKEN
        new = self.cleaned_data.get("credential")
        if new:
            connection.secret = secrets.protect(new)
            if is_token(new):
                connection.auth = Connection.Auth.TOKEN
        if commit:
            connection.save()
        return connection


class FeedForm(forms.ModelForm):
    """One thing read again and again, and how its columns are read."""

    class Meta:
        model = Feed
        fields = ["name", "connection", "kind", "app", "source", "earliest", "role", "system", "file_pattern", "every_minutes", "max_rows", "enabled"]
        widgets = {"source": forms.Textarea(attrs={"rows": 3, "spellcheck": "false", "class": "mono"}),
                   "file_pattern": forms.TextInput(attrs={"placeholder": "*control*status*.csv", "spellcheck": "false"})}
        labels = {"role": "What it is", "system": "Belongs to the ATO", "every_minutes": "Read every (minutes)", "max_rows": "At most (rows)",
                  "enabled": "Read it (clear to pause it)", "connection": "Read from", "kind": "How"}
        help_texts = {
            "system": "For rows that do not name a system themselves. Leave empty when a column names the system (below).",
            "app": "The Splunk app a collection or a saved search belongs to, as Splunk names it (Q-Compliance).",
            "connection": "Empty for a feed that is fed by exported files.",
        }

    def __init__(self, *args, columns=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.columns = list(columns or [])
        self.fields["connection"].required = False
        self.fields["connection"].empty_label = "exported files (no connection)"
        self.fields["system"].empty_label = "the system each row names"
        role = (self.data.get("role") if self.is_bound else None) or (self.instance.role if self.instance.pk else Feed.Role.DATASET)
        self.parts = list(m.PARTS.get(role, {}))
        current = (self.instance.mapping or {}) if self.instance.pk else {}
        if self.columns:
            choices = [("", "—")] + [(c, c) for c in self.columns]
            for part in self.parts:
                self.fields[f"map_{part}"] = forms.ChoiceField(label=PART_LABEL.get(part, part.title()), choices=choices, required=False, initial=current.get(part, ""))
        else:
            for part in self.parts:
                self.fields[f"map_{part}"] = forms.CharField(label=PART_LABEL.get(part, part.title()), required=False, initial=current.get(part, ""),
                                                             widget=forms.TextInput(attrs={"spellcheck": "false", "placeholder": "column name"}))

    @property
    def mapping_fields(self):
        return [self[f"map_{part}"] for part in self.parts]

    @property
    def main_fields(self):
        return [self[name] for name in self._meta.fields]

    def clean_every_minutes(self):
        return max(5, min(self.cleaned_data.get("every_minutes") or 60, 60 * 24 * 7))

    def clean_max_rows(self):
        return max(1, min(self.cleaned_data.get("max_rows") or 50000, 500_000))

    def clean(self):
        data = super().clean()
        kind, connection = data.get("kind"), data.get("connection")
        if kind and kind != Feed.Kind.FILE and connection is None:
            self.add_error("connection", "Choose the connection it is read from.")
        if kind in (Feed.Kind.KVSTORE, Feed.Kind.SAVED) and not (data.get("app") and (data.get("source") or "").strip()):
            self.add_error("source", "Give the app and the name of the collection or saved search.")
        if kind == Feed.Kind.SEARCH and not (data.get("source") or "").strip():
            self.add_error("source", "Write the search.")
        return data

    def save(self, commit=True):
        feed = super().save(commit=False)
        feed.mapping = {part: self.cleaned_data[f"map_{part}"] for part in self.parts if self.cleaned_data.get(f"map_{part}")}
        if feed.kind == Feed.Kind.FILE:
            feed.connection = None
        if commit:
            feed.save()
        return feed


PART_LABEL = {"control": "Control", "status": "Status", "system": "System", "score": "Score", "assessed": "Assessed on", "title": "Title", "note": "Note",
              "host": "Host", "last": "Last record", "count": "Records", "source": "Source type", "name": "Alert", "severity": "Severity", "time": "Fired at"}
