"""Import public reports. Only feed servers are contacted, never reported sites."""
import hashlib
import ipaddress
import re
import uuid
from urllib.parse import urlsplit

from django.db import connection
from django.utils import timezone
from threats_watcher.discovery import public_get, read_limited
from threats_watcher.models import CollectorState
from .models import PhishingReport

FEEDS = (
    ('OpenPhish', 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'),
    ('Phishing Army', 'https://phishing.army/download/phishing-army-domains.txt'),
)


def normalize_indicator(line):
    value = line.strip()
    if not value or value.startswith(('#', '!', ';')):
        return None
    is_url = value.startswith(('https://', 'http://'))
    try:
        host = urlsplit(value if is_url else 'https://' + value).hostname
        domain = (host or '').rstrip('.').encode('idna').decode('ascii').lower()
        if len(domain) > 253 or '.' not in domain or not all(
                re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in domain.split('.')):
            return None
        try:
            ipaddress.ip_address(domain)
            return None
        except ValueError:
            pass
    except (ValueError, UnicodeError):
        return None
    return domain, value if is_url and len(value) <= 1000 else ''


def save_reports(name, url, text):
    snapshot = str(uuid.uuid4())
    now = timezone.now()
    indicators = {}
    for line in text.splitlines():
        item = normalize_indicator(line)
        if item:
            indicators[item[0]] = item[1]
    if not indicators:
        raise ValueError('empty_or_invalid_phishing_feed')
    before = PhishingReport.objects.filter(source_name=name).count()
    kwargs = {'update_conflicts': True, 'update_fields': ['reported_url', 'last_seen', 'snapshot', 'currently_listed']}
    if connection.vendor != 'mysql':
        kwargs['unique_fields'] = ['source_name', 'domain_name']
    batch = []
    for domain, reported_url in indicators.items():
        batch.append(PhishingReport(domain_name=domain, reported_url=reported_url,
                                    source_name=name, source_url=url, first_seen=now, last_seen=now, snapshot=snapshot))
        if len(batch) == 1000:
            PhishingReport.objects.bulk_create(batch, batch_size=1000, **kwargs)
            batch.clear()
    if batch:
        PhishingReport.objects.bulk_create(batch, batch_size=1000, **kwargs)
    # A disappearance means no longer listed, not a verified resolution.
    PhishingReport.objects.filter(source_name=name).exclude(snapshot=snapshot).update(currently_listed=False)
    return {'reported_domains': len(indicators), 'new_reports': PhishingReport.objects.filter(source_name=name).count() - before}


def pull_feeds():
    stats = {'new_reports': 0, 'feeds_ok': 0, 'feeds_failed': 0}
    for name, url in FEEDS:
        state, _ = CollectorState.objects.get_or_create(name='phishing:' + name)
        prior = state.stats or {}
        headers = {'User-Agent': 'Watcher Threat Monitor/1.0'}
        if prior.get('etag'):
            headers['If-None-Match'] = prior['etag']
        if prior.get('last_modified'):
            headers['If-Modified-Since'] = prior['last_modified']
        try:
            with public_get(url, headers=headers) as response:
                if response.status_code == 304:
                    result = prior
                else:
                    response.raise_for_status()
                    body = read_limited(response, 32 * 1024 * 1024)
                    digest = hashlib.sha256(body).hexdigest()
                    if digest != prior.get('digest'):
                        result = save_reports(name, url, body.decode('utf-8-sig', errors='replace'))
                        stats['new_reports'] += result['new_reports']
                    else:
                        result = dict(prior, new_reports=0)
                    result.update(digest=digest, etag=response.headers.get('ETag', ''),
                                  last_modified=response.headers.get('Last-Modified', ''), source_url=url)
            state.stats = result
            state.error = ''
            state.phase = 'completed'
            state.last_completed = timezone.now()
            stats['feeds_ok'] += 1
        except Exception as exc:
            state.phase = 'source_error'
            state.error = type(exc).__name__
            stats['feeds_failed'] += 1
        state.heartbeat = timezone.now()
        state.cycles += 1
        state.save()
    stats['stored_reports'] = PhishingReport.objects.count()
    return stats
