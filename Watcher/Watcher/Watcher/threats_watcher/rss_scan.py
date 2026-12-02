"""Bounded RSS collection, independent of NER and paid AI services.

Progress is process-local (the VM runs one process); article links are durable.
"""
import logging
import time
import html
import re
import unicodedata
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime, timezone as dt_timezone
from urllib.parse import urlparse

import feedparser
import requests
from django.conf import settings
from django.db import close_old_connections, connections, transaction
from django.utils import timezone
from .models import MonitoredKeyword, PostUrl, Source

logger = logging.getLogger('watcher.threats_watcher')
CATALOG = (
    ('https://vnexpress.net/rss/so-hoa.rss', 'Vietnam', 'VN'),
    ('https://vnexpress.net/rss/phap-luat.rss', 'Vietnam', 'VN'),
    ('https://www.cert.ssi.gouv.fr/feed/', 'France', 'FR'),
    ('https://api.msrc.microsoft.com/update-guide/rss', 'United States', 'US'),
    ('https://blog.talosintelligence.com/rss/', 'United States', 'US'),
    ('https://feeds.feedburner.com/TheHackersNews', '', ''),
    ('https://www.bleepingcomputer.com/feed/', '', ''),
    ('https://www.securityweek.com/feed/', '', ''),
)
MAX_BYTES = 4 * 1024 * 1024
MAX_PENDING = 8
_lock = threading.Lock()
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='rss-scan')
_jobs = {}
_finished = {}


class QueueFull(Exception):
    pass


def fetch_feed(url, public_only=False):
    """Only accept an actual RSS/Atom document, with finite time and size."""
    from .discovery import public_get
    response_context = public_get(url) if public_only else requests.get(
        url, timeout=(5, 10), stream=True, headers={'User-Agent': 'Watcher RSS Monitor/1.0'})
    with response_context as response:
        response.raise_for_status()
        started = time.monotonic()
        data = bytearray()
        for chunk in response.iter_content(65536):
            if time.monotonic() - started > 30:
                raise ValueError('feed_timed_out')
            data.extend(chunk)
            if len(data) > MAX_BYTES:
                raise ValueError('feed_too_large')
        try:
            feed = feedparser.parse(bytes(data))
        except Exception as exc:
            # A malformed external document must not abort the remaining sources.
            raise ValueError('invalid_feed') from exc
        if not feed.get('version') or (feed.get('bozo', False) and not feed.get('entries')):
            raise ValueError('invalid_feed')
        return feed


def sync_sources():
    added, failed = 0, []
    for url, country, code in CATALOG:
        if Source.objects.filter(url=url).exists():
            continue
        try:
            fetch_feed(url)
            _, created = Source.objects.get_or_create(url=url, defaults={
                'country': country, 'country_code': code, 'confident': 1,
                'last_status_code': 200, 'last_checked': timezone.now(),
            })
            added += int(created)
        except (requests.RequestException, ValueError):
            failed.append(url)
            logger.warning('Could not validate catalog RSS source %s', url)
    return {'sources_added': added, 'catalog_failed': failed}


def match_entries(entries, keyword_ids=None):
    """Link each article once; row locks serialize with any concurrent matcher."""
    added = 0
    keywords = MonitoredKeyword.objects.all()
    if keyword_ids is not None:
        keywords = keywords.filter(pk__in=keyword_ids)
    keywords = list(keywords.values_list('id', 'name'))
    for entry in entries[:200]:
        link = entry.get('link', '')
        if not isinstance(link, str) or len(link) > 1000:
            continue
        try:
            if urlparse(link).scheme not in ('http', 'https'):
                continue
        except ValueError:
            continue
        content = entry.get('content') or []
        text = ' '.join(str(entry.get(k) or '') for k in ('title', 'summary', 'description'))
        text += ' ' + ' '.join(str(c.get('value', '')) for c in content if isinstance(c, dict))
        text = unicodedata.normalize('NFC', html.unescape(re.sub('<[^>]+>', ' ', text))).casefold()
        text = re.sub(r'\s+', ' ', text)
        for pk, name in keywords:
            needle = re.sub(r'\s+', ' ', unicodedata.normalize('NFC', name).casefold()).strip()
            if not needle or needle not in text:
                continue
            with transaction.atomic():
                mk = MonitoredKeyword.objects.select_for_update().filter(pk=pk).first()
                if mk is None or mk.posturls.filter(url=link).exists():
                    continue
                parsed = entry.get('published_parsed') or entry.get('updated_parsed')
                published = timezone.now()
                if parsed:
                    try:
                        published = datetime(*parsed[:6], tzinfo=dt_timezone.utc)
                    except (ValueError, TypeError, OverflowError):
                        pass
                if not settings.USE_TZ and timezone.is_aware(published):
                    published = timezone.make_naive(published, timezone.get_current_timezone())
                post = PostUrl.objects.filter(url=link).first()
                if post is None:
                    post = PostUrl.objects.create(url=link, created_at=published)
                mk.posturls.add(post)
                mk.occurrences = mk.posturls.count()
                mk.last_seen = timezone.now()
                mk.update_level()
                mk.save(update_fields=['occurrences', 'last_seen', 'level'])
                added += 1
    return added


def collect(keyword_id=None, progress=None):
    result = sync_sources()
    sources = iter(Source.objects.order_by('id'))
    result.update(sources_checked=0, sources_total=Source.objects.count(), sources_ok=0,
                  sources_failed=0, new_articles=0)
    # Four finite network requests at a time; database writes stay in this worker.
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix='rss-fetch') as pool:
        pending = {}
        def submit_next():
            source = next(sources, None)
            if source is not None:
                pending[pool.submit(fetch_feed, source.url)] = source
        for _ in range(4):
            submit_next()
        while pending:
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                source = pending.pop(future)
                code = 0
                try:
                    feed = future.result()
                    code = 200
                    result['new_articles'] += match_entries(feed.entries, [keyword_id] if keyword_id else None)
                    result['sources_ok'] += 1
                except (requests.RequestException, ValueError) as exc:
                    response = getattr(exc, 'response', None)
                    code = response.status_code if response is not None else 0
                    result['sources_failed'] += 1
                    logger.warning('RSS fetch failed for source %s (%s)', source.pk, type(exc).__name__)
                finally:
                    Source.objects.filter(pk=source.pk).update(last_status_code=code, last_checked=timezone.now())
                    result['sources_checked'] += 1
                if progress:
                    progress(result)
                submit_next()
    if not result['sources_ok']:
        raise ValueError('no_working_sources')
    return result


def _update(key, **changes):
    with _lock:
        _jobs[key].update(changes)


def _run(key):
    with _lock:
        scan_id = _jobs[key]['scan_id']
    close_old_connections()
    _update(key, state='running')
    changes = {}
    try:
        changes = {'state': 'completed', **collect(
            key if isinstance(key, int) else None, progress=lambda result: _update(key, **result))}
    except Exception:
        logger.exception('RSS scan failed')
        changes = {'state': 'failed', 'error': 'rss_scan_failed'}
    finally:
        # Publish terminal state and timestamp together so polling sees a complete result.
        _update(key, finished_at=timezone.now().isoformat(), **changes)
        with _lock:
            event = _finished.get(scan_id)
            if event:
                event.set()
        connections.close_all()


def start_scan(keyword_id=None):
    key = keyword_id if keyword_id is not None else 'all'
    with _lock:
        existing = _jobs.get(key)
        if existing and existing['state'] in ('queued', 'running'):
            return dict(existing)
        if sum(j['state'] in ('queued', 'running') for j in _jobs.values()) >= MAX_PENDING:
            raise QueueFull()
        for old in list(_jobs):
            if len(_jobs) < 256:
                break
            if _jobs[old]['state'] not in ('queued', 'running'):
                _finished.pop(_jobs[old]['scan_id'], None)
                del _jobs[old]
        job = {'scan_id': str(uuid.uuid4()), 'keyword_id': keyword_id, 'state': 'queued',
               'requested_at': timezone.now().isoformat()}
        _jobs[key] = job
        _finished[job['scan_id']] = threading.Event()
        try:
            _executor.submit(_run, key)
        except Exception:
            del _jobs[key]
            raise
        return dict(job)


def get_scans():
    with _lock:
        return [dict(job) for job in _jobs.values()]


def scheduled_scan():
    close_old_connections()
    try:
        start_scan()
    except QueueFull:
        logger.info('RSS queue full; periodic scan will retry next interval')
    finally:
        connections.close_all()


def wait_scan(scan_id):
    with _lock:
        event = _finished.get(scan_id)
    if event:
        event.wait()
    with _lock:
        return next((dict(j) for j in _jobs.values() if j['scan_id'] == scan_id), {'state': 'missing'})
