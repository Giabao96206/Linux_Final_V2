import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('threats_watcher', '0024_cluster_workers')]
    operations = [migrations.CreateModel(name='ClusterObservation', fields=[
        ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
        ('event_id', models.UUIDField()),
        ('collected_at', models.DateTimeField()),
        ('received_at', models.DateTimeField(default=django.utils.timezone.now)),
        ('summary', models.JSONField(default=dict)),
        ('worker', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='threats_watcher.clusterworker')),
    ], options={'constraints': [models.UniqueConstraint(fields=('worker', 'event_id'), name='unique_worker_observation')]})]
