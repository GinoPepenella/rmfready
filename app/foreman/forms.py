from __future__ import annotations

from django import forms

from . import client
from .models import Server


class ServerForm(forms.ModelForm):
    """A connection to Foreman. The password (or token) is never shown again once saved: left empty, the one on file is kept."""

    password = forms.CharField(label="Password or personal access token", required=False, strip=False,
                               widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}, render_value=False))

    class Meta:
        model = Server
        fields = ["name", "base_url", "username", "password", "ca_file", "timeout", "checkin_days", "every_hours", "enabled"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        on_file = self.instance.pk is not None and self.instance.has_secret
        self.fields["password"].help_text = ("One is on file. Leave this empty to keep it." if on_file else
                                             "A personal access token (Foreman: your account, Personal Access Tokens) is better than a password: it can be revoked alone.")
        self.fields["timeout"].help_text = "Seconds to wait for an answer."

    def clean_base_url(self):
        try:
            return client.clean_url(self.cleaned_data.get("base_url", ""))
        except client.ForemanError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean(self):
        data = super().clean()
        if not data.get("password") and (self.instance.pk is None or not self.instance.has_secret):
            self.add_error("password", "Give the password or a personal access token of the Foreman user.")
        return data

    def save(self, commit=True, by: str = ""):
        from core import secrets

        server = super().save(commit=False)
        if self.cleaned_data.get("password"):
            server.secret = secrets.protect(self.cleaned_data["password"])
        if not server.pk:
            server.created_by = by[:150]
        if commit:
            server.save()
        return server
