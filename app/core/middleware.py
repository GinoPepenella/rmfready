from __future__ import annotations

from django.conf import settings
from django.utils.functional import SimpleLazyObject

from .scope import resolve_scope


class SecurityHeadersMiddleware:
    """Content-Security-Policy and friends on every dynamic response.

    The UI ships no inline or third-party JavaScript, so `script-src 'self'`
    holds everywhere, including the Django admin.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        headers = response.headers
        headers.setdefault("Content-Security-Policy", settings.CONTENT_SECURITY_POLICY)
        headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        headers.setdefault("X-Content-Type-Options", "nosniff")
        # Posture data is sensitive: keep it out of browser and proxy caches.
        headers.setdefault("Cache-Control", "no-store")
        return response


class ScopeMiddleware:
    """Attach the selected system scope to the request (lazily)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.scope = SimpleLazyObject(lambda: resolve_scope(request))
        return self.get_response(request)
