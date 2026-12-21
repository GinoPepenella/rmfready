from django.db import migrations, models


def carry(apps, schema_editor):
    """Keep the names of the containers that are on file, and the engines of each host once."""
    Reading, HostContainer = apps.get_model("containers", "Reading"), apps.get_model("containers", "HostContainer")
    for reading in Reading.objects.all().iterator():
        engines = {item["engine"]: item.get("version", "") for item in [*(reading.engines or []), *(reading.installed or [])] if item.get("engine")}
        reading.engines = [{"engine": engine, "version": version} for engine, version in sorted(engines.items())]
        reading.containers = [{"name": c.name.lstrip("/"), "engine": c.engine, "owner": c.owner}
                              for c in HostContainer.objects.filter(reading=reading).order_by("name") if c.name]
        reading.unread = []
        reading.save(update_fields=["engines", "containers", "unread"])


class Migration(migrations.Migration):
    """5.9: only the names of containers are kept. Image scans and what they found go."""

    dependencies = [("containers", "0002_hostimage_layers")]
    operations = [
        # (the rows of the old tables are also called "containers" from the reading: that name is freed first)
        migrations.AlterField("hostcontainer", "reading", models.ForeignKey(on_delete=models.CASCADE, related_name="+", to="containers.reading")),
        migrations.AddField("reading", "containers", models.JSONField(blank=True, default=list)),
        migrations.RunPython(carry, migrations.RunPython.noop, elidable=True),
        migrations.DeleteModel("ImageFinding"),
        migrations.DeleteModel("ImageReport"),
        migrations.DeleteModel("HostContainer"),
        migrations.DeleteModel("HostImage"),
        migrations.RemoveField("reading", "installed"),
    ]
