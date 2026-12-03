from django.db import migrations, models


def mark_manual(apps, schema_editor):
    apps.get_model('dns_finder','PhishingReport').objects.filter(source_name='Manual').update(discovery_method='manual')


class Migration(migrations.Migration):
    dependencies=[('dns_finder','0016_phishingreport')]
    operations=[
        migrations.AddField(model_name='phishingreport',name='discovery_method',field=models.CharField(default='reported',max_length=20,db_index=True)),
        migrations.AddField(model_name='phishingreport',name='matched_domain',field=models.CharField(max_length=253,blank=True)),
        migrations.AddField(model_name='phishingreport',name='confidence',field=models.PositiveSmallIntegerField(default=0)),
        migrations.AddField(model_name='phishingreport',name='evidence',field=models.JSONField(default=dict)),
        migrations.RunPython(mark_manual,migrations.RunPython.noop),
    ]
