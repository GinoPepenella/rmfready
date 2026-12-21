from django.db import migrations


class Migration(migrations.Migration):
    """5.9: images are no longer scanned."""

    dependencies = [("collect", "0009_hostfacts_hardware_id")]
    operations = [migrations.RemoveField(model_name="scope", name="trivy")]
