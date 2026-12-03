"""Watcher worker with a durable local catalog/outbox and automatic reconnection."""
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

KINDS = ('rss_search', 'rss_discover', 'rss_fetch', 'dns_twist', 'phishing_feed', 'phishing_hunt', 'cve_fetch', 'ransomware_live', 'ransomlook')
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


def read_bytes(response, limit, total_seconds=45):
    started = time.monotonic()
    data = bytearray()
    for chunk in response.iter_content(16384):
        data.extend(chunk)
        if len(data) > limit or time.monotonic() - started > total_seconds:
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
    if kind == 'phishing_hunt':
        from dns_finder.hunting import assess, queries, dns_candidates
        import dns.resolver
        protected=p['domain_name']; allow=p.get('known_legitimate',[])
        query=queries(protected,p.get('slot',0)); urls=[]; search_error=''
        try:
            r=requests.get(os.environ.get('WATCHER_SEARX_URL','http://searxng:8080/search'),params={'q':query,'format':'json'},timeout=(5,25))
            r.raise_for_status(); rows=r.json().get('results',[])
            for row in rows[:20]:
                if isinstance(row,dict) and isinstance(row.get('url'),str):
                    urls.append({'url':row['url'][:1000],'title':str(row.get('title',''))[:500],'method':'search','query':query})
        except (requests.RequestException,ValueError,AttributeError):search_error='search_unavailable'
        urls += [{'url':'https://'+host,'method':'dns'} for host in dns_candidates(protected,p.get('slot',0))]
        found=[];seen=set();checked=0
        resolver=dns.resolver.Resolver();resolver.lifetime=2;resolver.timeout=1
        for item in urls:
            candidate=assess(item['url'],protected,allow,item['method'],item.get('title',''),item['url'])
            if not candidate or candidate['domain'] in seen:continue
            seen.add(candidate['domain']);checked+=1;addresses=[]
            for record_type in ('A','AAAA'):
                try:addresses += [str(answer) for answer in resolver.resolve(candidate['domain'],record_type,lifetime=2)]
                except (dns.exception.DNSException,OSError):pass
            if addresses and all(ipaddress.ip_address(ip).is_global for ip in addresses):
                found.append(dict(item,domain=candidate['domain'],addresses=addresses[:10]))
        return {'candidates':found,'checked_dns':checked,'search_error':search_error}
    if kind == 'phishing_feed':
        c = p.get('conditional', {}); headers = {}
        if c.get('etag'): headers['If-None-Match'] = c['etag']
        if c.get('last_modified'): headers['If-Modified-Since'] = c['last_modified']
        headers['User-Agent']='Watcher-Threat-Monitor/2.0'
        with public_get(p['url'], headers=headers) as r:
            if r.status_code == 304: return {'not_modified': True}
            r.raise_for_status(); body = read_bytes(r, 32 * 1024 * 1024, total_seconds=600 if p['name']=='Phishing.Database' else 180)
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
        self.info = {'hostname': socket.gethostname(), 'platform': platform.system(), 'capabilities': list(KINDS), 'protocol': 2}

    def post(self, path, payload, timeout=90):
        r = self.session.post(self.base + '/api/cluster/' + path + '/', json=payload, timeout=(10, timeout))
        if r.status_code == 409: return None
        r.raise_for_status()
        return r.json()

    def run(self, store, wake, blocked):
        while not STOP.is_set():
            if blocked.is_set() or not store.ready():
                STOP.wait(2); continue
            job = None; leased = False
            try:
                data = self.post('claim', {'info': {**self.info, **store.stats()}}, timeout=10)
                job = data.get('job') if data else None
                if not job:
                    STOP.wait(1); continue
                selected = store.acquire(job)
                if not selected:
                    self.post('complete', {'id': job['id'], 'lease_token': job['lease_token'], 'error': 'local_job_busy'})
                    STOP.wait(1); continue
                key, _ = selected; leased = True
            except requests.HTTPError as exc:
                if exc.response is not None and exc.response.status_code in (401,403):
                    blocked.set(); STOP.wait(2); continue
                selected = store.acquire()
                if not selected: STOP.wait(2); continue
                key, job = selected
            except requests.RequestException:
                selected = store.acquire()
                if not selected: STOP.wait(2); continue
                key, job = selected
            done = threading.Event()
            def heartbeat(lease_job=job, finished=done):
                # A lost lease does not discard findings: the durable observation
                # endpoint imports them independently after reconnection.
                while not finished.wait(20):
                    try:
                        self.post('heartbeat', {'id':lease_job['id'],'lease_token':lease_job['lease_token']}, timeout=10)
                    except requests.RequestException: continue
            thread = threading.Thread(target=heartbeat, daemon=True) if leased else None
            if thread: thread.start()
            log.info('Running %s task %s (%s)', job['kind'], key[:10], 'central' if leased else 'offline cache')
            result = None; error = ''; retry_after = 0
            try:
                try: result = execute(job)
                except Exception as exc:
                    error = type(exc).__name__
                    response=getattr(exc,'response',None)
                    if response is not None and response.status_code in (429,503):
                        from dns_finder.feed_catalog import retry_delay
                        retry_after=retry_delay(response.headers.get('Retry-After'))
                # The transaction commits to disk before any result is sent.
                event = store.finish(key, job, result=result, error=error, collected_at=time.time(), retry_after=retry_after)
                if error:
                    log.warning('Failed %s (%s)', job['kind'], error)
                    if leased:
                        try: self.post('complete', {'id':job['id'],'lease_token':job['lease_token'],'error':error,'retry_after':retry_after})
                        except requests.RequestException: pass
                elif event: log.info('Queued locally %s observation %s', job['kind'], event)
                else:
                    # An unchanged result still closes its online lease. No new
                    # observation is needed because its previous one is durable.
                    if leased:
                        try: self.post('complete', {'id':job['id'],'lease_token':job['lease_token'],'result':result}, timeout=180)
                        except requests.RequestException: pass
                wake.set()
            finally:
                done.set()
                if thread: thread.join(timeout=2)

    def control(self, store, wake, blocked):
        catalog_at = 0
        while not STOP.is_set():
            try:
                if time.monotonic()-catalog_at>60:
                    data=self.post('catalog', {'info':{**self.info, **store.stats()}}, timeout=30)
                    store.catalog(data['jobs'],data['worker_id']);catalog_at=time.monotonic();blocked.clear()
                item=store.pending()
                if item:
                    event_id,body=item
                    try:
                        answer=self.post('sync',body,timeout=180)
                    except requests.HTTPError as exc:
                        if exc.response is not None and exc.response.status_code in (400,413,422):
                            store.reject(event_id, 'HTTP '+str(exc.response.status_code))
                            log.error('Observation %s retained for review (HTTP %s)',event_id,exc.response.status_code)
                            continue
                        raise
                    if answer and answer.get('accepted'):
                        store.ack(event_id)
                        log.info('Synced observation %s: %s',event_id,answer.get('summary',{}))
                    continue
                wake.wait(2);wake.clear()
            except requests.HTTPError as exc:
                if exc.response is not None and exc.response.status_code in (401,403):blocked.set()
                log.warning('Central API unavailable; keeping local results (%s)',type(exc).__name__)
                wake.wait(5);wake.clear();catalog_at=0
            except requests.RequestException as exc:
                log.warning('Central API unreachable; local collection continues (%s)',type(exc).__name__)
                wake.wait(5);wake.clear();catalog_at=0
            except ValueError as exc:
                blocked.set()
                log.error('Worker state/configuration mismatch: %s',str(exc))
                STOP.wait(30)


if __name__ == '__main__':
    os.umask(0o077)
    from worker_store import Store
    store = Store(); wake = threading.Event(); blocked = threading.Event()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    slots = max(1, min(2, int(os.environ.get('WATCHER_CONCURRENCY', '2'))))
    def thread_failed(args):
        log.critical('Worker thread failed; restarting with persistent state', exc_info=(args.exc_type,args.exc_value,args.exc_traceback))
        STOP.set()
    threading.excepthook = thread_failed
    threads = [threading.Thread(target=lambda: Worker().run(store, wake, blocked), name=f'worker-slot-{i}', daemon=True) for i in range(slots)]
    threads.append(threading.Thread(target=lambda: Worker().control(store, wake, blocked), name='worker-sync', daemon=True))
    for thread in threads: thread.start()
    while not STOP.wait(1):
        if not any(t.is_alive() for t in threads): break
    for thread in threads: thread.join(timeout=5)
