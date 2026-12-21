from django.apps import AppConfig


class AccountsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "accounts"

    def ready(self):
        from django.contrib.auth.signals import user_logged_in, user_logged_out

        from core.audit import audit

        def on_login(sender, request, user, **kwargs):
            audit(request, "auth.login", user.get_username(), source=user.source, role=user.role)

        def on_logout(sender, request, user, **kwargs):
            if user is not None:
                audit(request, "auth.logout", user.get_username(), username=user.get_username())

        user_logged_in.connect(on_login, dispatch_uid="rmfready_login_audit", weak=False)
        user_logged_out.connect(on_logout, dispatch_uid="rmfready_logout_audit", weak=False)
