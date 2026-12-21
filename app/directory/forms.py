from __future__ import annotations

from django import forms

from .models import Connection


class ConnectionForm(forms.ModelForm):
    """The directory read for accounts, groups and GPOs. The password is never shown again once saved: left empty, the
    one on file is kept."""

    password = forms.CharField(label="Password", required=False, strip=False,
                               widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}, render_value=False))

    class Meta:
        model = Connection
        fields = ["name", "uris", "base_dn", "bind_dn", "password", "start_tls", "ca_file", "timeout", "every_hours", "enabled"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        on_file = self.instance.pk is not None and self.instance.has_secret
        self.fields["password"].help_text = "One is on file. Leave this empty to keep it." if on_file else "The read-only account's password."
        self.fields["timeout"].help_text = "Seconds to wait for an answer."

    def clean_uris(self):
        uris = " ".join(self.cleaned_data.get("uris", "").replace(",", " ").split())
        for uri in uris.split():
            if not uri.lower().startswith(("ldaps://", "ldap://")):
                raise forms.ValidationError(f"{uri}: give each as ldaps://name or ldap://name.")
        return uris

    def clean_base_dn(self):
        dn = " ".join(self.cleaned_data.get("base_dn", "").split())
        if "dc=" not in dn.lower():
            raise forms.ValidationError("Give the domain as DC=example,DC=mil.")
        return dn

    def clean(self):
        data = super().clean()
        if not data.get("password") and (self.instance.pk is None or not self.instance.has_secret):
            self.add_error("password", "Give the read-only account's password.")
        uris = (data.get("uris") or "").split()
        if any(uri.lower().startswith("ldap://") for uri in uris) and not data.get("start_tls"):
            self.add_error("start_tls", "Plain ldap:// would send the password unencrypted: use ldaps:// or switch StartTLS on.")
        return data

    def save(self, commit=True, by: str = ""):
        from core import secrets

        connection = super().save(commit=False)
        if self.cleaned_data.get("password"):
            connection.secret = secrets.protect(self.cleaned_data["password"])
        if not connection.pk:
            connection.created_by = by[:150]
        if commit:
            connection.save()
        return connection
