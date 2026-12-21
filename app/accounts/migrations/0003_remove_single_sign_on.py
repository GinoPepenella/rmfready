"""5.9: single sign-on is no longer part of RMF Ready.

An account that signed in that way becomes a local account. Its password stays unusable, so it cannot sign in until an
administrator sets a password for it (Administration → Users)."""
from django.db import migrations, models


def to_local(apps, schema_editor):
    User = apps.get_model("accounts", "User")
    User.objects.filter(source="oidc").update(source="local")


class Migration(migrations.Migration):

    dependencies = [
        ("accounts", "0002_user_oidc_sub_alter_user_role_alter_user_source"),
    ]

    operations = [
        migrations.RunPython(to_local, migrations.RunPython.noop),
        migrations.RemoveField(model_name="user", name="oidc_sub"),
        migrations.AlterField(
            model_name="user",
            name="source",
            field=models.CharField(choices=[("local", "Local account"), ("ldap", "Directory (LDAP / AD)")], default="local", max_length=10),
        ),
    ]
