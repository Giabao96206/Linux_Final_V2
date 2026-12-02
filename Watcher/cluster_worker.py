"""Stateless Watcher worker: all nodes run this identical program, without MySQL credentials."""
import hashlib
import ipaddress
import json
import logging
import os
import platform
import signal
import socket
import subprocess
import threading
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import feedparser
import requests

KINDS = ('rss_search', 'rss_discover', 'rss_fetch', 'dns_twist', 'phishing_feed', 'cve_fetch', 'ransomware_live', 'ransomlook')
log = logging.getLogger('watcher.worker')
STOP = threading.Event()


def public_get(url, headers=None):
    for _ in range(4):
        p = urlsplit(url)
        if p.scheme not in ('http', 'https') or not p.hostname or p.username or p.password or p.port not in (None, 80, 443):
            raise ValueError('invalid_public_url')
        addresses = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == 'https' else 80), type=socket.SOCK_STREAM)
        if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
            raise ValueError('private_target_rejected')
        response = requests.get(url, headers=headers, timeout=(5, 15), stream=True, allow_redirects=False)
        if response.is_redirect:
            location = response.headers.get('Location', '')
            response.close()
            url = urljoin(url, location)
            continue
        return response
    raise ValueError('too_many_redirects')


def read_bytes(response, limit):
    started = time.monotonic()
    data = bytearray()
    for chunk in response.iter_content(16384):
        data.extend(chunk)
        if len(data) > limit or time.monotonic() - started > 45:
            raise ValueError('response_limit')
    return bytes(data)


def read_feed(url):
    with public_get(url) as r:
        r.raise_for_status()
        f = feedparser.parse(read_bytes(r, 4 * 1024 * 1024))
    if not f.get('version') or (f.get('bozo') and not f.get('entries')):
        raise ValueError('invalid_rss')
    entries = []
    for e in f.get('entries', [])[:200]:
        item = {k: e[k] for k in ('title', 'link', 'summary', 'description', 'content', 'published_parsed', 'updated_parsed') if k in e}
        entries.append(item)
    return entries


class Links(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs); href = a.get('href', '')
        if (tag == 'link' and 'alternate' in a.get('rel', '').split() and a.get('type') in ('application/rss+xml', 'application/atom+xml')) or (
                tag == 'a' and any(x in href.lower() for x in ('/rss/', '/feed', '.rss', 'atom.xml', 'rss.xml'))):
            url = urljoin(self.base, href).split('#')[0]
            if len(url) <= 750 and urlsplit(url).scheme in ('http', 'https'):
                self.links.add(url)


def execute(job):
    p, kind = job['payload'], job['kind']
    if kind == 'rss_fetch':
        return {'entries': read_feed(p['url'])}
    if kind == 'rss_discover':
        with public_get(p['url']) as r:
            r.raise_for_status(); parser = Links(r.url)
            parser.feed(read_bytes(r, 1024 * 1024).decode(r.encoding or 'utf-8', errors='replace'))
        known = set(p.get('known_feeds', [])); found = []
        for url in sorted(parser.links - known)[:8]:
            try: read_feed(url); found.append({'url': url})
            except (ValueError, OSError, requests.RequestException): continue
        return {'feeds': found}
    if kind == 'rss_search':
        search_url = os.environ.get('WATCHER_SEARX_URL', 'http://searxng:8080/search')
        r = requests.get(search_url, params={'q': p['query'], 'format': 'json'}, timeout=(5, 30))
        r.raise_for_status()
        return {'pages': [str(x.get('url', '')) for x in r.json().get('results', [])[:12]]}
    if kind == 'dns_twist':
        output = subprocess.check_output(['dnstwist', '--registered', '--format=json',
            '--tld=/app/Watcher/dns_finder/data/abused_tlds.dict', '--', p['domain_name']], timeout=900)
        return {'domains': json.loads(output)}
    if kind == 'phishing_feed':
        c = p.get('conditional', {}); headers = {}
        if c.get('etag'): headers['If-None-Match'] = c['etag']
        if c.get('last_modified'): headers['If-Modified-Since'] = c['last_modified']
        with public_get(p['url'], headers=headers) as r:
            if r.status_code == 304: return {'not_modified': True}
            r.raise_for_status(); body = read_bytes(r, 32 * 1024 * 1024)
            text = body.decode('utf-8-sig', errors='replace')
            if hashlib.sha256(text.encode()).hexdigest() == c.get('digest'): return {'not_modified': True}
            return {'text': text, 'etag': r.headers.get('ETag', ''), 'last_modified': r.headers.get('Last-Modified', '')}
    if kind in ('cve_fetch', 'ransomware_live', 'ransomlook'):
        documents = {}
        for name, url in p['urls'].items():
            with public_get(url) as r:
                r.raise_for_status()
                document = json.loads(read_bytes(r, (64 if kind == 'cve_fetch' else 16) * 1024 * 1024))
            if kind == 'cve_fetch' and isinstance(document, list):
                # OSV's affected-version lists can be tens of MB. The central
                # CVE model only needs these fields for display and watch rules.
                fields = {'id', 'cveMetadata', 'aliases', 'title', 'summary', 'details',
                          'descriptions', 'containers', 'severity', 'cvss', 'Published',
                          'published', 'database_specific', 'references'}
                document = [{k: v for k, v in item.items() if k in fields}
                            for item in document if isinstance(item, dict)]
            documents[name] = document
        return {'documents': documents}
    raise ValueError('unsupported_job')


class Worker:
    def __init__(self):
        self.base = os.environ['WATCHER_SERVER_URL'].rstrip('/')
        self.secret = os.environ['WATCHER_WORKER_SECRET']
        self.session = requests.Session()
        self.session.headers.update({'Authorization': 'Worker ' + self.secret})
        self.info = {'hostname': socket.gethostname(), 'platform': platform.system(), 'capabilities': list(KINDS)}

    def post(self, path, payload, timeout=90):
        r = self.session.post(self.base + '/api/cluster/' + path + '/', json=payload, timeout=(10, timeout))
        if r.status_code == 409: return None
        r.raise_for_status()
        return r.json()

    def run(self):
        failures = 0
        while not STOP.is_set():
            try:
                data = self.post('claim', {'info': self.info})
                job = data.get('job') if data else None
                if not job:
                    STOP.wait(1); continue
                done = threading.Event(); result = {}; lost = threading.Event()
                def heartbeat():
                    while not done.wait(20):
                        try:
                            if self.post('heartbeat', {'id': job['id'], 'lease_token': job['lease_token'], 'info': self.info}, timeout=25) is None:
                                lost.set(); return
                        except requests.RequestException:
                            # The server lease fences results if a connection is lost too long.
                            continue
                thread = threading.Thread(target=heartbeat, daemon=True); thread.start()
                log.info('Running %s task %s', job['kind'], job['id'])
                try:
                    try: result = {'result': execute(job)}
                    except Exception as exc: result = {'error': type(exc).__name__}
                    if not lost.is_set():
                        accepted = self.post('complete', {'id': job['id'], 'lease_token': job['lease_token'], **result}, timeout=180)
                        if accepted is None:
                            log.warning('Expired lease: discarded %s task %s', job['kind'], job['id'])
                        elif result.get('error'):
                            log.warning('Failed %s task %s (%s)', job['kind'], job['id'], result['error'])
                        else:
                            log.info('Saved %s task %s: %s', job['kind'], job['id'], accepted.get('summary', {}))
                finally:
                    done.set(); thread.join(timeout=2)
                failures = 0  # immediately claim the next task
            except requests.RequestException as exc:
                failures += 1
                log.warning('Server connection unavailable (%s); retrying', type(exc).__name__)
                STOP.wait(min(60, 2 ** min(failures, 6)))


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    slots = max(1, min(2, int(os.environ.get('WATCHER_CONCURRENCY', '2'))))
    threads = [threading.Thread(target=lambda: Worker().run(), name=f'worker-slot-{i}', daemon=True) for i in range(slots)]
    for thread in threads: thread.start()
    while not STOP.wait(1):
        if not any(t.is_alive() for t in threads): break
    for thread in threads: thread.join(timeout=5)
