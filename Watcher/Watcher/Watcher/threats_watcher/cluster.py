"""Central SQL-backed leases for equally capable HTTP workers.

Only this server writes the findings. Lease tokens fence late/duplicate results.
"""
import hashlib
import os
import threading
import uuid
from datetime import timedelta
from urllib.parse import urlsplit, urlunsplit

from django.db import transaction, connection, close_old_connections
from django.db.models import Q, F
from django.utils import timezone
from .models import ClusterTask, ClusterWorker, Source, RSSDiscoverySite, MonitoredKeyword

KINDS = ('rss_search', 'rss_discover', 'rss_fetch', 'dns_twist', 'phishing_feed', 'phishing_hunt', 'cve_fetch', 'ransomware_live', 'ransomlook')
LEASE_SECONDS = 180
EXCLUDED_OWNERS = {'hn090520112'}
_lock = threading.Lock()
_last_seed = 0.0


def supported_kinds(worker):
    legacy = [kind for kind in KINDS if kind != 'phishing_hunt']
    return [kind for kind in worker.info.get('capabilities', legacy) if kind in KINDS]


def collection_interval(task):
    if task.kind == 'phishing_feed':
        from dns_finder.feed_catalog import feed_interval
        return feed_interval(task.payload['name'])
    return 1800 if task.kind in KINDS[-3:] else 0


def enabled():
    return os.environ.get('WATCHER_CLUSTER', '0') == '1'


def enqueue(kind, target, payload, priority=False):
    key = hashlib.sha256(f'{kind}:{target}'.encode()).hexdigest()
    task, created = ClusterTask.objects.get_or_create(key=key, defaults={'kind': kind, 'payload': payload})
    if not created and task.payload != payload:
        ClusterTask.objects.filter(pk=task.pk).update(payload=payload, state='queued', lease_token='', lease_until=None)
        task.refresh_from_db()
    if priority and not created and task.state != 'running':
        ClusterTask.objects.filter(pk=task.pk).update(available_at=timezone.now(), last_claimed=None)
    return task


def seed_tasks(force=False):
    import time
    global _last_seed
    with _lock:
        if not force and time.monotonic() - _last_seed < 10:
            return
        from .discovery import SEEDS, SEARCHES
        from dns_finder.models import DnsMonitored
        from dns_finder.phishing_feed import FEEDS
        for url in SEEDS:
            RSSDiscoverySite.objects.get_or_create(url=url)
        sources = list(Source.objects.only('pk', 'url'))
        for src in sources:
            enqueue('rss_fetch', src.pk, {'source_id': src.pk, 'url': src.url})
            p = urlsplit(src.url)
            if p.scheme in ('http', 'https') and p.netloc:
                RSSDiscoverySite.objects.get_or_create(url=urlunsplit((p.scheme, p.netloc, '/', '', '')))
        for page in RSSDiscoverySite.objects.only('pk', 'url'):
            enqueue('rss_discover', page.pk, {'site_id': page.pk, 'url': page.url})
        terms = list(SEARCHES) + [f'{name} news RSS feed' for name in MonitoredKeyword.objects.values_list('name', flat=True)]
        for term in terms:
            enqueue('rss_search', term, {'query': term})
        domains = list(DnsMonitored.objects.only('pk', 'domain_name'))
        for domain in domains:
            enqueue('dns_twist', domain.pk, {'domain_id': domain.pk, 'domain_name': domain.domain_name})
            for slot in range(4):
                enqueue('phishing_hunt', f'{domain.pk}:{slot}', {'domain_id': domain.pk, 'domain_name': domain.domain_name, 'slot': slot, 'min_worker_protocol': 2})
        # Connected workers must stop using targets removed by the operator.
        ClusterTask.objects.filter(kind='rss_fetch').exclude(payload__source_id__in=[s.pk for s in sources]).delete()
        ClusterTask.objects.filter(kind='dns_twist').exclude(payload__domain_id__in=[d.pk for d in domains]).delete()
        ClusterTask.objects.filter(kind='phishing_hunt').exclude(payload__domain_id__in=[d.pk for d in domains]).delete()
        ClusterTask.objects.filter(kind='rss_search').exclude(payload__query__in=terms).delete()
        for name, url in FEEDS:
            payload = {'name': name, 'url': url}
            if name not in ('OpenPhish', 'Phishing Army'):
                payload['min_worker_protocol'] = 2
            enqueue('phishing_feed', name, payload)
        from connectors.core import get_cyberwatch_cve_config, get_ransomware_live_config, get_ransomlook_config
        enqueue('cve_fetch', 'public', {'urls': {'cves': get_cyberwatch_cve_config()['cve_api_url']}})
        enqueue('ransomware_live', 'public', {'urls': {k: v for k, v in ((key.replace('_url', ''), value) for key, value in get_ransomware_live_config().items()) if k in ('groups', 'victims')}})
        enqueue('ransomlook', 'public', {'urls': {k: v for k, v in ((key.replace('_url', ''), value) for key, value in get_ransomlook_config().items()) if k in ('groups', 'recent', 'actors')}})
        _last_seed = time.monotonic()


def claim(worker):
    seed_tasks()
    now = timezone.now()
    with transaction.atomic():
        worker = ClusterWorker.objects.select_for_update().get(pk=worker.pk)
        if not worker.enabled or worker.owner in EXCLUDED_OWNERS:
            raise PermissionError('worker_disabled')
        # Two independent slots per machine; never give two clients the same lease.
        if ClusterTask.objects.filter(worker=worker, state='running', lease_until__gt=now).count() >= 2:
            return None
        start = (KINDS.index(worker.last_kind) + 1) % len(KINDS) if worker.last_kind in KINDS else 0
        for kind in KINDS[start:] + KINDS[:start]:
            if kind not in supported_kinds(worker):
                continue
            ready = ClusterTask.objects.filter(kind=kind, available_at__lte=now).filter(
                Q(state='queued') | Q(state='running', lease_until__lte=now))
            if worker.info.get('protocol', 1) < 2:
                ready = ready.filter(Q(payload__min_worker_protocol__isnull=True) | Q(payload__min_worker_protocol__lte=1))
            ready = ready.order_by(F('last_claimed').asc(nulls_first=True), 'id')
            kwargs = {'skip_locked': True} if connection.features.has_select_for_update_skip_locked else {}
            task = ready.select_for_update(**kwargs).first()
            if task is None:
                continue
            task.worker = worker
            task.state = 'running'
            task.lease_token = uuid.uuid4().hex
            task.lease_until = now + timedelta(seconds=LEASE_SECONDS)
            task.last_claimed = now
            task.save()
            worker.current_task = task.pk
            worker.last_kind = kind
            worker.last_seen = now
            worker.save(update_fields=['current_task', 'last_kind', 'last_seen'])
            return task
        worker.last_seen = now
        worker.current_task = None
        worker.save(update_fields=['last_seen', 'current_task'])
        return None


def job_payload(task):
    from .discovery import SEARCHES
    payload = dict(task.payload)
    if task.kind == 'rss_discover':
        payload['known_feeds'] = list(Source.objects.values_list('url', flat=True))
    if task.kind == 'phishing_feed':
        from .models import CollectorState
        state = CollectorState.objects.filter(name='phishing:' + payload['name']).first()
        previous = (state.stats if state else {}) or {}
        payload['conditional'] = {k: previous.get(k, '') for k in ('etag', 'last_modified', 'digest')}
    if task.kind == 'phishing_hunt':
        from common.models import LegitimateDomain
        from dns_finder.models import DnsMonitored
        payload['known_legitimate'] = list(LegitimateDomain.objects.values_list('domain_name', flat=True)) + list(DnsMonitored.objects.values_list('domain_name', flat=True))
    return {'id': task.pk, 'kind': task.kind, 'lease_token': task.lease_token,
            'lease_seconds': LEASE_SECONDS, 'payload': payload}


def heartbeat(worker, task_id=None, token=None, info=None):
    now = timezone.now()
    ClusterWorker.objects.filter(pk=worker.pk, enabled=True).update(last_seen=now, info=info or worker.info)
    if not task_id:
        return True
    return bool(ClusterTask.objects.filter(pk=task_id, worker=worker, lease_token=token, state='running',
                                          lease_until__gt=now).update(lease_until=now + timedelta(seconds=LEASE_SECONDS)))


def complete(worker, task_id, token, result=None, error='', retry_after=0):
    with transaction.atomic():
        # Match claim/sync lock order while old and new worker versions coexist.
        worker = ClusterWorker.objects.select_for_update().get(pk=worker.pk)
        task = ClusterTask.objects.select_for_update().filter(pk=task_id).first()
        if (not task or task.worker_id != worker.pk or task.lease_token != token
                or task.state != 'running' or not task.lease_until or task.lease_until <= timezone.now()):
            raise ValueError('stale_lease')
        if error:
            summary = {'error': str(error)[:160]}
            task.failures += 1
            task.available_at = timezone.now() + timedelta(seconds=max(collection_interval(task), min(60, 2 ** min(task.failures, 6)), min(86400, max(0, int(retry_after)))))
            ClusterWorker.objects.filter(pk=worker.pk).update(failures=F('failures') + 1)
        else:
            summary = save_result(task, {} if result is None else result)
            task.completed += 1
            task.last_completed = timezone.now()
            interval = collection_interval(task)
            task.available_at = timezone.now() + timedelta(seconds=interval)
            task.failures = 0
            ClusterWorker.objects.filter(pk=worker.pk).update(completed=F('completed') + 1)
        task.state = 'queued'
        task.lease_token = ''
        task.lease_until = None
        task.summary = summary
        task.save()
        ClusterWorker.objects.filter(pk=worker.pk).update(current_task=None, last_seen=timezone.now())
        return summary


def save_result(task, result, insert_only=False):
    from .discovery import validate_public_url
    from .rss_scan import match_entries
    from .models import CollectorState
    if not isinstance(result, dict):
        raise ValueError('invalid_result')
    payload = task.payload
    if task.kind == 'rss_fetch':
        source = Source.objects.filter(pk=payload['source_id']).first()
        if source is None:
            return {'skipped': 'source_deleted'}
        entries = result.get('entries', [])
        if not isinstance(entries, list) or len(entries) > 200 or any(not isinstance(e, dict) for e in entries):
            raise ValueError('invalid_entries')
        count = match_entries(entries)
        Source.objects.filter(pk=source.pk).update(last_checked=timezone.now(), last_status_code=200)
        return {'articles': len(entries), 'new_matches': count}
    if task.kind in ('rss_search', 'rss_discover'):
        pages, feeds = result.get('pages', []), result.get('feeds', [])
        if not isinstance(pages, list) or not isinstance(feeds, list) or len(pages) > 20 or len(feeds) > 16:
            raise ValueError('invalid_discovery_result')
        added = 0
        for url in pages:
            if not isinstance(url, str) or len(url) > 750:
                continue
            try: validate_public_url(url)
            except (ValueError, OSError): continue
            RSSDiscoverySite.objects.get_or_create(url=url, defaults={'query': payload.get('query', '')})
        for feed in feeds:
            if not isinstance(feed, dict):
                raise ValueError('invalid_discovery_result')
            url = feed.get('url', '')
            if not isinstance(url, str) or len(url) > 750:
                continue
            try: validate_public_url(url)
            except (ValueError, OSError): continue
            _, created = Source.objects.get_or_create(url=url, defaults={
                'discovered_from': payload.get('url', ''), 'discovery_query': 'Worker HTML RSS discovery',
                'last_checked': timezone.now(), 'last_status_code': 200})
            added += int(created)
        if payload.get('site_id'):
            RSSDiscoverySite.objects.filter(pk=payload['site_id']).update(checked_at=timezone.now(), feeds_found=F('feeds_found') + added, last_error='')
        return {'pages': len(pages), 'new_sources': added}
    if task.kind == 'dns_twist':
        from dns_finder.core import save_dnstwist_results
        from dns_finder.models import DnsMonitored
        target = DnsMonitored.objects.filter(pk=payload['domain_id']).first()
        if not target: return {'skipped': 'domain_deleted'}
        return save_dnstwist_results(target, result.get('domains', []))
    if task.kind == 'phishing_hunt':
        from dns_finder.models import DnsMonitored
        from dns_finder.hunting import save_candidates
        target = DnsMonitored.objects.filter(pk=payload['domain_id'], domain_name=payload['domain_name']).first()
        if not target: return {'skipped': 'domain_deleted'}
        summary = save_candidates(target.domain_name, result.get('candidates', []))
        summary['search_error'] = str(result.get('search_error', ''))[:100]
        summary['checked_dns'] = max(0, min(1000, int(result.get('checked_dns', 0))))
        return summary
    if task.kind == 'phishing_feed':
        from dns_finder.phishing_feed import save_reports
        prior = CollectorState.objects.filter(name='phishing:' + payload['name']).first()
        old = (prior.stats if prior else {}) or {}
        summary = {'new_reports': 0}
        if not result.get('not_modified'):
            text = result.get('text')
            if not isinstance(text, str) or len(text.encode()) > 32 * 1024 * 1024:
                raise ValueError('invalid_phishing_feed')
            import hashlib
            digest = hashlib.sha256(text.encode()).hexdigest()
            if digest != old.get('digest'):
                summary = save_reports(payload['name'], payload['url'], text)
            summary.update(digest=digest, etag=str(result.get('etag', ''))[:500],
                           last_modified=str(result.get('last_modified', ''))[:200])
        else:
            summary = dict(old, new_reports=0)
        CollectorState.objects.update_or_create(name='phishing:' + payload['name'], defaults={
            'phase': 'completed', 'heartbeat': timezone.now(), 'last_completed': timezone.now(),
            'stats': summary, 'error': ''})
        return summary
    if task.kind in ('cve_fetch', 'ransomware_live', 'ransomlook'):
        from cyber_watch.core import fetch_latest_cves, fetch_ransomware_data, fetch_ransomlook_data
        documents = result.get('documents')
        if not isinstance(documents, dict) or set(documents) != set(payload['urls']):
            raise ValueError('invalid_intelligence_result')
        handlers = {'cve_fetch': fetch_latest_cves, 'ransomware_live': fetch_ransomware_data, 'ransomlook': fetch_ransomlook_data}
        handlers[task.kind](documents=documents, insert_only=insert_only)
        return {'documents': len(documents)}
    raise ValueError('unsupported_task')


def request_rss_scan(keyword_id=None):
    seed_tasks(force=True)
    ids = list(ClusterTask.objects.filter(kind='rss_fetch').values_list('id', flat=True))
    ClusterTask.objects.filter(pk__in=ids, state='queued').update(last_claimed=None, available_at=timezone.now())
    from .models import CollectorState
    job = {'scan_id': uuid.uuid4().hex, 'keyword_id': keyword_id, 'state': 'queued',
           'requested_at': timezone.now().isoformat(), 'task_ids': ids}
    CollectorState.objects.update_or_create(name='cluster-rss:' + str(keyword_id), defaults={'phase': 'queued', 'stats': job, 'heartbeat': timezone.now()})
    return {k: v for k, v in job.items() if k != 'task_ids'}


def rss_statuses():
    from .models import CollectorState
    from django.utils.dateparse import parse_datetime
    jobs = []
    for state in CollectorState.objects.filter(name__startswith='cluster-rss:'):
        job = dict(state.stats)
        ids = job.pop('task_ids', [])
        if job.get('state') not in ('completed', 'failed'):
            requested = parse_datetime(job['requested_at'])
            tasks = list(ClusterTask.objects.filter(pk__in=ids))
            ok = [t for t in tasks if t.last_completed and t.last_completed >= requested]
            bad = [t for t in tasks if t not in ok and t.state == 'queued' and t.last_claimed and t.last_claimed >= requested and t.failures]
            job.update(state='running', sources_total=len(tasks), sources_checked=len(ok) + len(bad),
                       sources_ok=len(ok), sources_failed=len(bad),
                       new_articles=sum(t.summary.get('new_matches', 0) for t in ok), sources_added=0)
            if len(ok) + len(bad) == len(tasks):
                job.update(state='completed' if ok else 'failed', finished_at=timezone.now().isoformat())
                state.stats = dict(job, task_ids=ids)
                state.phase = job['state']; state.save(update_fields=['stats', 'phase'])
        jobs.append(job)
    return jobs
