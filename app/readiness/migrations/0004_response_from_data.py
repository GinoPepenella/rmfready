# (5.7) An answer applied from the data, which follows the data until a person answers the item. The answers taken
# with the button of 5.6 and before were given on somebody's click: they stay that person's.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('readiness', '0003_remove_site_reference_sheet'),
    ]

    operations = [
        migrations.AddField(
            model_name='response',
            name='from_data',
            field=models.BooleanField(default=False),
        ),
    ]
