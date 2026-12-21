from __future__ import annotations

import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone
from django.utils.http import urlencode

from core.audit import audit

SESSION_START_KEY = "session_started"


class SessionPolicyMiddleware:
    """Absolute session lifetime and forced password change for local accounts.

    The idle timeout itself is the sliding session cookie
    (SESSION_COOKIE_AGE + SESSION_SAVE_EVERY_REQUEST).
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            started = request.session.get(SESSION_START_KEY)
            now = int(time.time())
            if started is None:
                request.session[SESSION_START_KEY] = now
            elif now - started > settings.SESSION_ABSOLUTE_HOURS * 3600:
                audit(request, "auth.session_expired", user.get_username(), reason="absolute lifetime")
                logout(request)
                messages.info(request, "Your session reached its maximum lifetime. Please sign in again.")
                return redirect(f"{reverse('login')}?{urlencode({'next': request.path})}")

            if (
                user.is_local
                and not user.must_change_password
                and settings.PASSWORD_MAX_AGE_DAYS
                and user.password_changed_at is not None
                and (timezone.now() - user.password_changed_at).days >= settings.PASSWORD_MAX_AGE_DAYS
            ):
                user.must_change_password = True
                user.save(update_fields=["must_change_password"])
                messages.info(request, f"Your password is older than {settings.PASSWORD_MAX_AGE_DAYS} days and must be changed.")

            if user.must_change_password and user.is_local:
                allowed = {reverse("password_change"), reverse("logout")}
                if request.path not in allowed and not request.path.startswith("/static/"):
                    return redirect("password_change")
        return self.get_response(request)
