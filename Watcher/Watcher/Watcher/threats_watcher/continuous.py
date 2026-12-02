"""Continuous collection: immediately start the next cycle after work finishes.

Network/DB failures back off; a healthy cycle has no artificial interval.
Enabled only in the VM web server, never migration/test/management commands.
"""
import logging
import os
import threading
from django.db import close_old_connections, connections
from django.utils import timezone
from .models import CollectorState

logger = logging.getLogger('watcher.threats_watcher')
_lock = threading.Lock()
_started = False
_stop = threading.Event()


def enabled():
    return os.environ.get('WATCHER_CONTINUOUS', '0') == '1'


def state(name, **changes):
    changes['heartbeat'] = timezone.now()
    obj, _ = CollectorState.objects.update_or_create(name=name, defaults=changes)
    return obj


def rss_loop():
    from .discovery import discover
    from .rss_scan import start_scan, wait_scan, QueueFull
    from dns_finder.phishing_feed import pull_feeds
    failures = 0
    while not _stop.is_set():
        close_old_connections()
        try:
            current, _ = CollectorState.objects.get_or_create(name='rss')
            cycle = current.cycles
            state('rss', phase='phishing_feeds', error='')
            reports = pull_feeds()
            state('rss', phase='discovering_sources')
            discovery = discover(cycle)
            state('rss', phase='collecting_articles', stats={**discovery, **reports})
            try:
                job = start_scan()
            except QueueFull:
                _stop.wait(1)  # queue backpressure, not an idle gap between scans
                continue
            result = wait_scan(job['scan_id'])
            if result.get('state') != 'completed':
                raise RuntimeError('rss_cycle_failed')
            state('rss', phase='cycle_completed', cycles=cycle + 1, last_completed=timezone.now(),
                  stats={**discovery, **reports, **result}, error='')
            failures = 0
            # Immediately begin discovery and acquisition again; no cron/sleep here.
        except Exception as exc:
            logger.exception('Continuous RSS collector failed')
            failures += 1
            try:
                state('rss', phase='retry_after_error', error=type(exc).__name__)
            except Exception:
                pass
            _stop.wait(min(60, 2 ** min(failures, 6)))
        finally:
            connections.close_all()


def dns_loop():
    from dns_finder.models import DnsMonitored
    from dns_finder.scan_jobs import start_scan, wait_scan, ScanQueueFull
    while not _stop.is_set():
        close_old_connections()
        try:
            domains = list(DnsMonitored.objects.order_by('id'))
            if not domains:
                state('dns', phase='waiting_for_domains')
                _stop.wait(2)  # no target exists to scan
                continue
            current, _ = CollectorState.objects.get_or_create(name='dns')
            cycle = current.cycles
            for domain in domains:
                state('dns', phase='scanning_domain', stats={'domain': domain.domain_name}, error='')
                try:
                    job, _ = start_scan(domain)
                except ScanQueueFull:
                    _stop.wait(1)
                    continue
                result = wait_scan(domain.pk, job['scan_id'])
                state('dns', phase='domain_completed', stats=result)
            state('dns', cycles=cycle + 1, last_completed=timezone.now(), phase='cycle_completed')
        except Exception as exc:
            logger.exception('Continuous DNS collector failed')
            try:
                state('dns', phase='retry_after_error', error=type(exc).__name__)
            except Exception:
                pass
            _stop.wait(5)
        finally:
            connections.close_all()


def start():
    global _started
    if not enabled():
        return
    from .cluster import enabled as cluster_enabled
    if cluster_enabled():
        return  # HTTP workers claim all recurring tasks from the central database.
    with _lock:
        if _started:
            return
        _started = True
        for name, target in [('rss-continuous', rss_loop), ('dns-continuous', dns_loop)]:
            threading.Thread(target=target, name=name, daemon=True).start()
