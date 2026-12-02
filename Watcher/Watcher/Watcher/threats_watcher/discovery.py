"""Discover RSS links from public web pages, not just a fixed RSS catalog."""
import ipaddress
import socket
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from django.db.models import F
from django.utils import timezone
from .models import Source, RSSDiscoverySite, MonitoredKeyword

SEEDS = ('https://vnexpress.net/rss', 'https://www.vietnamplus.vn/rss.html',
         'https://thehackernews.com/', 'https://www.bleepingcomputer.com/',
         'https://www.securityweek.com/')
SEARCHES = ('cybersecurity news RSS feed', 'an toàn thông tin RSS', 'Vietnam news RSS feeds',
            'CERT security advisories RSS', 'technology news RSS feed')


def validate_public_url(url):
    parsed = urlsplit(url)
    if parsed.scheme not in ('https', 'http') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('invalid_public_url')
    if parsed.port not in (None, 80, 443):
        raise ValueError('invalid_public_port')
    addresses = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80), type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        raise ValueError('non_public_address')
    return url


def public_get(url, headers=None):
    """Validate every redirect, close intermediate responses, never follow private targets."""
    for _ in range(4):
        validate_public_url(url)
        response = requests.get(url, headers=headers, timeout=(5, 10), stream=True, allow_redirects=False)
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get('Location')
            response.close()
            if not location:
                raise ValueError('invalid_redirect')
            url = urljoin(url, location)
            continue
        return response
    raise ValueError('too_many_redirects')


def read_limited(response, limit):
    import time
    start = time.monotonic()
    data = bytearray()
    for chunk in response.iter_content(32768):
        data.extend(chunk)
        if len(data) > limit or time.monotonic() - start > 30:
            raise ValueError('response_limit')
    return bytes(data)


class FeedLinks(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.urls = set()

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        href = attr.get('href', '')
        kind = attr.get('type', '').lower()
        rel = attr.get('rel', '').lower().split()
        if (tag == 'link' and 'alternate' in rel and kind in ('application/rss+xml', 'application/atom+xml')) or (
                tag == 'a' and any(part in href.lower() for part in ('.rss', '/rss/', '/feed/', '/feed', 'atom.xml', 'rss.xml'))):
            url = urljoin(self.base, href).split('#')[0]
            if len(url) <= 750 and urlsplit(url).scheme in ('https', 'http'):
                self.urls.add(url)


def discover(cycle):
    from .rss_scan import fetch_feed
    from connectors.core import get_searxng_config
    stats = {'pages_checked': 0, 'sources_discovered': 0, 'search_error': ''}
    for url in SEEDS:
        RSSDiscoverySite.objects.get_or_create(url=url)
    # Existing sources provide an expanding set of publication homepages.
    for url in Source.objects.values_list('url', flat=True):
        p = urlsplit(url)
        home = urlunsplit((p.scheme, p.netloc, '/', '', ''))
        if home:
            RSSDiscoverySite.objects.get_or_create(url=home)
    terms = list(SEARCHES) + [f'{name} news RSS feed' for name in MonitoredKeyword.objects.values_list('name', flat=True)]
    query = terms[cycle % len(terms)]
    try:
        r = requests.get(get_searxng_config()['url'], params={'q': query, 'format': 'json'}, timeout=(5, 20))
        r.raise_for_status()
        for item in r.json().get('results', [])[:12]:
            url = str(item.get('url', '')).split('#')[0]
            if len(url) <= 750 and urlsplit(url).scheme in ('https', 'http'):
                RSSDiscoverySite.objects.get_or_create(url=url, defaults={'query': query})
    except (requests.RequestException, ValueError, KeyError):
        stats['search_error'] = 'search_unavailable'
    # Rotate the persisted frontier so the same first sites never monopolize discovery.
    sites = RSSDiscoverySite.objects.order_by(F('checked_at').asc(nulls_first=True), 'id')[:10]
    validation_budget = 8
    for site in sites:
        error, found = '', 0
        try:
            with public_get(site.url) as response:
                response.raise_for_status()
                body = read_limited(response, 1024 * 1024)
                parser = FeedLinks(response.url)
                parser.feed(body.decode(response.encoding or 'utf-8', errors='replace'))
            for url in sorted(parser.urls)[:16]:
                if validation_budget <= 0:
                    break
                if Source.objects.filter(url=url).exists():
                    continue
                validation_budget -= 1
                try:
                    fetch_feed(url, public_only=True)
                    _, created = Source.objects.get_or_create(url=url, defaults={
                        'discovered_from': site.url, 'discovery_query': site.query or 'HTML RSS discovery',
                        'last_checked': timezone.now(), 'last_status_code': 200})
                    found += int(created)
                except (requests.RequestException, ValueError, OSError):
                    continue
        except (requests.RequestException, ValueError, OSError):
            error = 'page_unavailable_or_invalid'
        site.checked_at = timezone.now()
        site.feeds_found += found
        site.last_error = error
        site.save(update_fields=['checked_at', 'feeds_found', 'last_error'])
        stats['pages_checked'] += 1
        stats['sources_discovered'] += found
    stats['frontier_sites'] = RSSDiscoverySite.objects.count()
    return stats
