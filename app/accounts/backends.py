from __future__ import annotations

import logging

from django.contrib.auth.backends import ModelBackend

from core.audit import audit

from . import ldap
from .models import LoginThrottle, User, canonical_username

log = logging.getLogger(__name__)


class LocalBackend(ModelBackend):
    """Password accounts stored in RMF Ready (always available, even if AD is down)."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        if not username or not password:
            return None
        name = canonical_username(username)
        user = User.objects.filter(username=name).first()
        if user is None or user.source != User.Source.LOCAL:
            # Burn the same hashing time as a real check (no user enumeration by timing).
            User().set_password(password)
            return None
        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None


class LDAPBackend(ModelBackend):
    """Active Directory / LDAP accounts, provisioned on first successful sign-in."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        cfg = ldap.get_config()
        if not cfg.enabled or not username or not password:
            return None
        name = canonical_username(username)
        existing = User.objects.filter(username=name).first()
        if existing is not None and existing.source == User.Source.LOCAL:
            return None  # local accounts are never authenticated by the directory

        try:
            info = ldap.authenticate(cfg, name, password)
        except ldap.LdapError as exc:
            log.error("LDAP authentication unavailable: %s", exc)
            if request is not None:
                request.auth_notice = "The directory service is unavailable. Local accounts can still sign in."
            audit(request, "auth.ldap_unavailable", name, username=name, error=str(exc)[:300])
            return None
        if info is None:
            return None

        role = cfg.role_for(info.groups)
        if role is None:
            LoginThrottle.reset(name)           # the password was right: a missing group is no reason to wait
            if request is not None:
                request.auth_notice = "Your directory account is not in a group authorised to use this application."
            audit(request, "auth.ldap_not_authorised", name, username=name, dn=info.dn)
            if existing is not None and existing.is_active:
                existing.is_active = False
                existing.save(update_fields=["is_active"])
            return None

        user = existing or User(username=name, source=User.Source.LDAP)
        created = user.pk is None
        if created:
            user.set_unusable_password()
        previous_role = user.role
        user.source = User.Source.LDAP          # (an account that came in by single sign-on before is the directory's from now on)
        user.role = role
        user.ldap_dn = info.dn[:512]
        user.display_name = info.display_name[:200]
        user.email = info.email[:254]
        user.is_active = True
        user.must_change_password = False
        user.save()
        if created:
            audit(request, "user.provisioned", name, username=name, role=role, dn=info.dn)
        elif previous_role != role:
            audit(request, "user.role_synced", name, username=name, old=previous_role, new=role)
        return user
