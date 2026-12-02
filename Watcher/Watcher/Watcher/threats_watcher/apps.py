from django.apps import AppConfig


class ThreatsWatcherConfig(AppConfig):
    name = 'threats_watcher'


    def ready(self):
        from django.db.models.signals import post_save
        from django.db import transaction
        from .models import MonitoredKeyword

        def keyword_created(sender, instance, created, raw=False, **kwargs):
            if not created or raw:
                return
            def enqueue():
                import logging
                from .cluster import enabled as cluster_enabled, seed_tasks
                if cluster_enabled():
                    seed_tasks(force=True)
                    return
                from .rss_scan import start_scan, QueueFull
                try:
                    start_scan(instance.pk)
                except QueueFull:
                    logging.getLogger('watcher.threats_watcher').info(
                        'RSS queue full; keyword %s will be scanned periodically', instance.pk)
            transaction.on_commit(enqueue)

        post_save.connect(keyword_created, sender=MonitoredKeyword,
                          dispatch_uid='rss_scan_new_keyword', weak=False)
