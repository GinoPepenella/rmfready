from __future__ import annotations

from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.shortcuts import redirect
from django.urls import reverse_lazy

from core.audit import audit

from .forms import LoginForm


class LoginView(auth_views.LoginView):
    template_name = "accounts/login.html"
    authentication_form = LoginForm
    redirect_authenticated_user = True

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        from core import banners

        ctx["login_banner"] = banners.current()["consent"]
        return ctx


class LogoutView(auth_views.LogoutView):
    next_page = "login"


class PasswordChangeView(auth_views.PasswordChangeView):
    template_name = "accounts/password_change.html"
    success_url = reverse_lazy("overview")

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.is_local:
            messages.info(request, "Your password is managed by your directory (Active Directory) account.")
            return redirect("portfolio")
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        response = super().form_valid(form)
        user = self.request.user
        user.must_change_password = False
        user.save(update_fields=["must_change_password"])
        audit(self.request, "auth.password_changed", user.get_username())
        messages.success(self.request, "Password updated.")
        return response
