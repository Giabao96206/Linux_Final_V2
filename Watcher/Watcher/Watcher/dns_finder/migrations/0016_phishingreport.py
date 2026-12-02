from django.db import migrations, models
import django.utils.timezone


class Migration(migrations.Migration):
    dependencies = [('dns_finder', '0015_remove_dnstwisted_detection_status_alert_comments_and_more')]
    operations = [migrations.CreateModel(name='PhishingReport', fields=[
        ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
        ('domain_name', models.CharField(db_index=True, max_length=253)),
        ('reported_url', models.URLField(blank=True, max_length=1000)),
        ('source_name', models.CharField(max_length=80)),
        ('source_url', models.URLField(blank=True, max_length=750)),
        ('status', models.CharField(choices=[('pending', 'Pending'), ('suspected', 'Suspected'), ('confirmed', 'Confirmed'), ('resolved', 'Resolved'), ('false_positive', 'False Positive')], default='suspected', max_length=20)),
        ('notes', models.CharField(blank=True, max_length=300)),
        ('first_seen', models.DateTimeField(default=django.utils.timezone.now)),
        ('last_seen', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
        ('snapshot', models.CharField(blank=True, max_length=36)),
        ('currently_listed', models.BooleanField(default=True)),
    ], options={'ordering': ['-last_seen', '-id'], 'constraints': [models.UniqueConstraint(fields=('source_name', 'domain_name'), name='unique_phishing_source_domain')]})]
