# 5.7: "Use sudo" (on/off) becomes how a credential reaches root on a Linux host: none, sudo (the default), sudo su -,
# su - with root's password, or su to another account and then sudo. A credential that used sudo keeps sudo, and one
# that did not keeps none: nothing about a credential that is on file changes by itself.

from django.db import migrations, models


def carry_over(apps, schema_editor):
    Account = apps.get_model("collect", "Account")
    Account.objects.filter(sudo=True).update(elevation="sudo")
    Account.objects.filter(sudo=False).update(elevation="none")


def carry_back(apps, schema_editor):
    Account = apps.get_model("collect", "Account")
    Account.objects.exclude(elevation="none").update(sudo=True)
    Account.objects.filter(elevation="none").update(sudo=False)


class Migration(migrations.Migration):

    dependencies = [
        ('collect', '0005_scan_readings'),
    ]

    operations = [
        migrations.AddField(
            model_name='account',
            name='elevation',
            field=models.CharField(choices=[('none', 'None'), ('sudo', 'sudo'), ('sudo_su', 'sudo su -'), ('su', "su - (root's password)"),
                                            ('su_sudo', 'su to another account, then sudo')], default='sudo', max_length=8, verbose_name='Run as root with'),
        ),
        migrations.AddField(
            model_name='account',
            name='elevation_user',
            field=models.CharField(blank=True, help_text='Its password is asked by su, and then by sudo.', max_length=32, verbose_name='Account to su to'),
        ),
        migrations.AddField(
            model_name='account',
            name='elevation_secret',
            field=models.TextField(blank=True),
        ),
        migrations.AddField(
            model_name='account',
            name='elevation_changed_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.RunPython(carry_over, carry_back),
        migrations.RemoveField(
            model_name='account',
            name='sudo',
        ),
        migrations.AddField(
            model_name='pullhost',
            name='root',
            field=models.CharField(blank=True, max_length=300),
        ),
    ]
