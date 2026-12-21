from django.apps import AppConfig


class CollectConfig(AppConfig):
    name = "collect"
    verbose_name = "Pulling facts from the hosts"
    default_auto_field = "django.db.models.BigAutoField"
