import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('threats_watcher', '0023_continuous_discovery')]
    operations = [
        migrations.CreateModel(name='ClusterWorker', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('name', models.CharField(max_length=80, unique=True)),
            ('owner', models.CharField(blank=True, max_length=120)),
            ('tailscale_ip', models.GenericIPAddressField(blank=True, null=True)),
            ('secret_hash', models.CharField(max_length=64, unique=True)),
            ('enabled', models.BooleanField(default=True)),
            ('is_local', models.BooleanField(default=False)),
            ('last_seen', models.DateTimeField(blank=True, null=True)),
            ('last_kind', models.CharField(blank=True, max_length=40)),
            ('current_task', models.PositiveBigIntegerField(blank=True, null=True)),
            ('completed', models.PositiveIntegerField(default=0)),
            ('failures', models.PositiveIntegerField(default=0)),
            ('info', models.JSONField(default=dict)),
        ]),
        migrations.CreateModel(name='ClusterTask', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('key', models.CharField(max_length=64, unique=True)),
            ('kind', models.CharField(db_index=True, max_length=40)),
            ('payload', models.JSONField(default=dict)),
            ('state', models.CharField(db_index=True, default='queued', max_length=20)),
            ('lease_token', models.CharField(blank=True, max_length=32)),
            ('lease_until', models.DateTimeField(blank=True, null=True)),
            ('available_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
            ('last_claimed', models.DateTimeField(blank=True, null=True)),
            ('last_completed', models.DateTimeField(blank=True, null=True)),
            ('completed', models.PositiveIntegerField(default=0)),
            ('failures', models.PositiveIntegerField(default=0)),
            ('summary', models.JSONField(default=dict)),
            ('worker', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, to='threats_watcher.clusterworker')),
        ]),
    ]
