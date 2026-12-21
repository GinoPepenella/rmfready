# (5.7) An approval taken by override of the gate, with its justification and what was outstanding at that moment.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('deployment', '0002_requirement_answer'),
    ]

    operations = [
        migrations.AddField(
            model_name='approval',
            name='override',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='approval',
            name='override_reason',
            field=models.TextField(blank=True),
        ),
        migrations.AddField(
            model_name='approval',
            name='overridden',
            field=models.JSONField(blank=True, default=list),
        ),
    ]
