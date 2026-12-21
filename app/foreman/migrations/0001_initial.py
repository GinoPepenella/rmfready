# (5.7) Foreman / Satellite: the connections, the hosts each lists, and its readings.

import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ('core', '0008_asset_deployment_record'),
    ]

    operations = [
        migrations.CreateModel(
            name='Server',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('name', models.CharField(default='Foreman', max_length=120, unique=True)),
                ('base_url', models.CharField(help_text="The address of Foreman's web interface, https://foreman.example.mil", max_length=300, verbose_name='Address')),
                ('username', models.CharField(help_text='A Foreman user with the Viewer role (read-only) over the organizations and locations of the hosts.', max_length=200, verbose_name='User name')),
                ('secret', models.TextField(blank=True)),
                ('verify_tls', models.BooleanField(default=True, verbose_name="Check the server's certificate")),
                ('ca_file', models.CharField(blank=True, help_text="The authority that issued Foreman's certificate (PEM), where this computer does not trust it already: on the Foreman server, /etc/pki/katello/certs/katello-server-ca.crt (Satellite) or the CA the installer was given.", max_length=500, verbose_name='Certificate authority file')),
                ('timeout', models.PositiveIntegerField(default=60)),
                ('enabled', models.BooleanField(default=True)),
                ('every_hours', models.PositiveIntegerField(default=0, help_text='0: only when asked.', verbose_name='Read again every (hours)')),
                ('checkin_days', models.PositiveIntegerField(default=7, help_text='A host that has not checked in to Foreman for longer than this is not taking its content from it.', verbose_name='Not checking in after (days)')),
                ('stand_in', models.BooleanField(default=False, verbose_name='Stand-in (loaded data; never contacted)')),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('created_by', models.CharField(blank=True, max_length=150)),
                ('checked_at', models.DateTimeField(blank=True, null=True)),
                ('synced_at', models.DateTimeField(blank=True, null=True)),
                ('next_run_at', models.DateTimeField(blank=True, null=True)),
                ('status', models.CharField(blank=True, max_length=8)),
                ('message', models.TextField(blank=True)),
                ('info', models.JSONField(blank=True, default=dict)),
            ],
            options={'verbose_name': 'Foreman server', 'ordering': ['name']},
        ),
        migrations.CreateModel(
            name='Host',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('foreman_id', models.PositiveBigIntegerField()),
                ('name', models.CharField(max_length=255)),
                ('host_key', models.CharField(db_index=True, max_length=255)),
                ('ip_address', models.CharField(blank=True, max_length=64)),
                ('mac_address', models.CharField(blank=True, max_length=64)),
                ('os', models.CharField(blank=True, max_length=160, verbose_name='Operating system')),
                ('organization', models.CharField(blank=True, max_length=160)),
                ('location', models.CharField(blank=True, max_length=160)),
                ('hostgroup', models.CharField(blank=True, max_length=300)),
                ('lifecycle_environment', models.CharField(blank=True, max_length=160)),
                ('content_view', models.CharField(blank=True, max_length=300)),
                ('content_source', models.CharField(blank=True, max_length=255)),
                ('registered', models.BooleanField(default=False)),
                ('registered_at', models.DateTimeField(blank=True, null=True)),
                ('last_checkin', models.DateTimeField(blank=True, null=True)),
                ('last_report', models.DateTimeField(blank=True, null=True)),
                ('subscription_status', models.CharField(blank=True, max_length=80)),
                ('global_status', models.CharField(blank=True, max_length=40)),
                ('errata', models.JSONField(blank=True, default=dict)),
                ('upgradable', models.PositiveIntegerField(blank=True, null=True)),
                ('raw', models.JSONField(blank=True, default=dict)),
                ('seen_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('gone', models.BooleanField(default=False)),
                ('matched_by', models.CharField(blank=True, max_length=10)),
                ('asset', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='foreman_hosts', to='core.asset')),
                ('server', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='hosts', to='foreman.server')),
                ('system', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='foreman_hosts', to='core.system')),
            ],
            options={'ordering': ['name']},
        ),
        migrations.AddConstraint(
            model_name='host',
            constraint=models.UniqueConstraint(fields=('server', 'foreman_id'), name='uniq_foreman_host'),
        ),
        migrations.CreateModel(
            name='Sync',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('started_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('finished_at', models.DateTimeField(blank=True, null=True)),
                ('status', models.CharField(blank=True, max_length=8)),
                ('hosts', models.PositiveIntegerField(default=0)),
                ('matched', models.PositiveIntegerField(default=0)),
                ('message', models.TextField(blank=True)),
                ('by', models.CharField(blank=True, max_length=150)),
                ('server', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='syncs', to='foreman.server')),
            ],
            options={'ordering': ['-id']},
        ),
    ]
