from __future__ import annotations

from django import forms

from . import client
from .models import Server


class ServerForm(forms.ModelForm):
    """A connection to ePO. The password (or client secret) and the API key are never shown again once saved: left
    empty, the ones on file are kept."""

    password = forms.CharField(label="Password / client secret", required=False, strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}, render_value=False))
    key = forms.CharField(label="API key (SaaS)", required=False, strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}, render_value=False))

    class Meta:
        model = Server
        fields = ["name", "kind", "base_url", "username", "password", "key", "token_url", "scope", "ca_file", "timeout", "every_hours", "stale_days", "enabled"]
        widgets = {"kind": forms.RadioSelect}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        on_file = self.instance.pk is not None and self.instance.has_secret
        self.fields["password"].help_text = ("One is on file. Leave this empty to keep it." if on_file else
                                             "On-premises: the password of the ePO user. SaaS: the client secret.")
        self.fields["key"].help_text = "SaaS only: the x-api-key of the client." + (" One is on file; leave empty to keep it." if self.instance.pk and self.instance.api_key else "")
        for name in ("token_url", "scope", "key"):
            self.fields[name].widget.attrs["data-shows-for"] = "id_kind:cloud"
        self.fields["timeout"].help_text = "Seconds to wait for an answer."

    def clean_base_url(self):
        kind = self.data.get(self.add_prefix("kind")) or self.instance.kind
        try:
            return client.clean_url(self.cleaned_data.get("base_url", ""), 8443 if kind != "cloud" else None)
        except client.EpoError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean(self):
        data = super().clean()
        new = self.instance.pk is None
        if not data.get("username"):
            self.add_error("username", "Give the user name (on-premises) or the client ID (SaaS).")
        if not data.get("password") and (new or not self.instance.has_secret):
            self.add_error("password", "Give the password (on-premises) or the client secret (SaaS).")
        if data.get("kind") == Server.Kind.CLOUD and not data.get("key") and (new or not self.instance.api_key):
            self.add_error("key", "The Trellix API asks for the client's API key with every request.")
        return data

    def save(self, commit=True, by: str = ""):
        from core import secrets

        server = super().save(commit=False)
        if self.cleaned_data.get("password"):
            server.secret = secrets.protect(self.cleaned_data["password"])
        if self.cleaned_data.get("key"):
            server.api_key = secrets.protect(self.cleaned_data["key"])
        if not server.pk:
            server.created_by = by[:150]
        if commit:
            server.save()
        return server
