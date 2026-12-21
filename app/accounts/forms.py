from __future__ import annotations

import math

from django import forms
from django.contrib.auth import authenticate, password_validation
from django.contrib.auth.forms import AuthenticationForm
from django.core.exceptions import ValidationError

from core.audit import audit

from . import ldap
from .models import DIRECTORY_ATTEMPTS, LoginThrottle, User, canonical_username


class LoginForm(AuthenticationForm):
    """Sign-in form with lockout after repeated failures."""

    def clean(self):
        username = self.cleaned_data.get("username")
        password = self.cleaned_data.get("password")
        if username is None or not password:
            return self.cleaned_data
        name = canonical_username(username)
        if not name:
            audit(self.request, "auth.login_failed", "(not a user name)")
            raise self.get_invalid_login_error()

        # (the same for every name while the directory is on: the number does not tell which names are local accounts)
        if not LoginThrottle.count_attempt(name, DIRECTORY_ATTEMPTS if ldap.get_config().enabled else None):
            wait = LoginThrottle.seconds_locked(name)
            audit(self.request, "auth.login_blocked", name, username=name)
            raise ValidationError(
                "Too many failed sign-in attempts. Try again in %(minutes)d minute(s).",
                code="locked",
                params={"minutes": max(1, math.ceil(wait / 60))},
            )

        self.user_cache = authenticate(self.request, username=username, password=password)
        if self.user_cache is None:
            audit(self.request, "auth.login_failed", name, username=name, lockout=LoginThrottle.seconds_locked(name) > 0)
            notice = getattr(self.request, "auth_notice", "")
            if notice:
                raise ValidationError(notice, code="notice")
            raise self.get_invalid_login_error()
        self.confirm_login_allowed(self.user_cache)
        LoginThrottle.reset(name)
        return self.cleaned_data


class LocalUserForm(forms.ModelForm):
    """Create / edit a local account from the administration page."""

    password = forms.CharField(
        label="Password",
        required=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        help_text="Leave blank to keep the current password.",
    )

    class Meta:
        model = User
        fields = ["username", "display_name", "email", "role", "is_active", "must_change_password"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_new = self.instance.pk is None
        if self.is_new:
            self.fields["password"].required = True
            self.fields["password"].help_text = password_validation.password_validators_help_text_html()
            self.fields["must_change_password"].initial = True
        else:
            self.fields["username"].disabled = True
            if self.instance.source == User.Source.LDAP:
                # Directory accounts: identity and role come from the directory on every sign-in.
                for name in ("password", "must_change_password", "role", "display_name", "email"):
                    self.fields[name].disabled = True
                self.fields["role"].help_text = "Synchronised from directory group membership at sign-in."

    def clean_username(self):
        name = (self.cleaned_data.get("username") or "").strip().lower()
        if "\\" in name or "@" in name or " " in name:
            raise ValidationError("User names cannot contain spaces, '@' or '\\'.")
        if self.is_new and not canonical_username(name):
            raise ValidationError("A user name is at most 64 letters (without accents), digits and signs such as . _ -")
        if self.is_new and User.objects.filter(username=name).exists():
            raise ValidationError("That user name is already in use.")
        return name

    def clean_password(self):
        password = self.cleaned_data.get("password")
        if password:
            candidate = self.instance if not self.is_new else User(username=self.cleaned_data.get("username", ""))
            password_validation.validate_password(password, candidate)
        return password

    def save(self, commit=True):
        user = super().save(commit=False)
        if self.is_new:
            user.source = User.Source.LOCAL
        password = self.cleaned_data.get("password")
        if password and user.source == User.Source.LOCAL:
            user.set_password(password)
        if commit:
            user.save()
        return user
