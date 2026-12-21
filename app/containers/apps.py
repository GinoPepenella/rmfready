from django.apps import AppConfig


class ContainersConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "containers"
    verbose_name = "Containers"

    def ready(self):
        # Advanced search finds containers too
        from . import search

        search.register()
