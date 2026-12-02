"""Bounded background scans for the single-process Watcher web service.

Job progress lives in this process; findings remain in the database. Restarting
the service clears progress and stops unfinished scans.
"""
import logging
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

from django.db import close_old_connections, connections
from django.utils import timezone

from .models import DnsMonitored

logger = logging.getLogger('watcher.dns_finder')
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='dns-scan')
_lock = threading.Lock()
_jobs = {}
_finished = {}
ACTIVE_STATES = {'queued', 'running'}
MAX_PENDING = 4
MAX_HISTORY = 256


class ScanQueueFull(Exception):
    pass


def _update(domain_id, scan_id, **changes):
    with _lock:
        if _jobs.get(domain_id, {}).get('scan_id') == scan_id:
            _jobs[domain_id].update(changes)


def _run_scan(domain_id, scan_id):
    close_old_connections()
    _update(domain_id, scan_id, state='running', started_at=timezone.now().isoformat())
    try:
        from .core import check_dnstwist
        domain = DnsMonitored.objects.get(pk=domain_id)
        result = check_dnstwist(domain)
        _update(domain_id, scan_id, state='completed', **result)
    except subprocess.TimeoutExpired:
        logger.warning('DNS scan timed out for asset %s', domain_id)
        _update(domain_id, scan_id, state='failed', error='scan_timed_out')
    except DnsMonitored.DoesNotExist:
        _update(domain_id, scan_id, state='failed', error='domain_deleted')
    except Exception:
        logger.exception('Manual DNS scan failed for asset %s', domain_id)
        _update(domain_id, scan_id, state='failed', error='scan_failed')
    finally:
        _update(domain_id, scan_id, finished_at=timezone.now().isoformat())
        with _lock:
            event = _finished.get(scan_id)
            if event:
                event.set()
        connections.close_all()


def start_scan(domain):
    """Return (snapshot, created); duplicate clicks reuse an active job."""
    with _lock:
        existing = _jobs.get(domain.pk)
        if existing and existing['state'] in ACTIVE_STATES:
            return dict(existing), False
        if sum(job['state'] in ACTIVE_STATES for job in _jobs.values()) >= MAX_PENDING:
            raise ScanQueueFull()
        for domain_id in list(_jobs):
            if len(_jobs) < MAX_HISTORY:
                break
            if _jobs[domain_id]['state'] not in ACTIVE_STATES:
                _finished.pop(_jobs[domain_id]['scan_id'], None)
                del _jobs[domain_id]
        job = {
            'scan_id': str(uuid.uuid4()),
            'domain_id': domain.pk,
            'domain_name': domain.domain_name,
            'state': 'queued',
            'requested_at': timezone.now().isoformat(),
            'started_at': None,
            'finished_at': None,
            'new_alerts': None,
            'total_alerts': None,
            'error': None,
        }
        _jobs[domain.pk] = job
        _finished[job['scan_id']] = threading.Event()
        try:
            _executor.submit(_run_scan, domain.pk, job['scan_id'])
        except Exception:
            del _jobs[domain.pk]
            raise
        return dict(job), True


def get_scan(domain_id):
    with _lock:
        return dict(_jobs.get(domain_id, {'domain_id': domain_id, 'state': 'idle'}))


def get_scans(domain_ids):
    allowed = set(domain_ids)
    with _lock:
        return [dict(job) for domain_id, job in _jobs.items() if domain_id in allowed]


def wait_scan(domain_id, scan_id):
    with _lock:
        event = _finished.get(scan_id)
    if event:
        event.wait()
    return get_scan(domain_id)
