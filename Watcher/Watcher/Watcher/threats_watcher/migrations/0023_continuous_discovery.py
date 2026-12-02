from django.db import migrations, models
import django.utils.timezone


class Migration(migrations.Migration):
    dependencies = [('threats_watcher', '0022_watcherconfiguration')]
    operations = [
        migrations.AddField(model_name='source', name='discovered_from', field=models.URLField(blank=True, max_length=750)),
        migrations.AddField(model_name='source', name='discovery_query', field=models.CharField(blank=True, max_length=200)),
        migrations.CreateModel(name='CollectorState', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('name', models.CharField(max_length=50, unique=True)),
            ('phase', models.CharField(default='starting', max_length=100)),
            ('cycles', models.PositiveIntegerField(default=0)),
            ('heartbeat', models.DateTimeField(default=django.utils.timezone.now)),
            ('last_completed', models.DateTimeField(blank=True, null=True)),
            ('stats', models.JSONField(default=dict)),
            ('error', models.CharField(blank=True, max_length=200)),
        ]),
        migrations.CreateModel(name='RSSDiscoverySite', fields=[
            ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ('url', models.URLField(max_length=750, unique=True)),
            ('query', models.CharField(blank=True, max_length=200)),
            ('checked_at', models.DateTimeField(blank=True, null=True)),
            ('feeds_found', models.PositiveIntegerField(default=0)),
            ('last_error', models.CharField(blank=True, max_length=100)),
        ]),
    ]
