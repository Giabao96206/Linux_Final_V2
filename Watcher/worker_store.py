"""Persistent worker catalog and outbox. SQLite lives on a Docker volume."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
import uuid
from contextlib import contextmanager

KINDS = ('rss_search', 'rss_discover', 'rss_fetch', 'dns_twist', 'phishing_feed', 'phishing_hunt', 'cve_fetch', 'ransomware_live', 'ransomlook')


def identity(job):
    p = job['payload']
    target = p.get('url') or p.get('domain_name') or p.get('query') or json.dumps(p.get('urls', {}), sort_keys=True)
    if job['kind']=='phishing_hunt':target += ':'+str(p.get('slot',0))
    return hashlib.sha256((job['kind'] + ':' + target).encode()).hexdigest()


class Store:
    def __init__(self, path=None):
        self.path = Path(path or os.environ.get('WATCHER_STATE_PATH', '/var/lib/watcher-worker/queue.sqlite3'))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.parent.chmod(0o700)
        self.limit = int(os.environ.get('WATCHER_OUTBOX_MAX_MB', '1024')) * 1024 * 1024
        with self.db() as db:
            db.executescript('''
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS jobs (
                    key TEXT PRIMARY KEY, job TEXT NOT NULL, central INTEGER NOT NULL,
                    busy_until REAL DEFAULT 0, due REAL DEFAULT 0, last_run REAL DEFAULT 0,
                    digest TEXT DEFAULT '', failures INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS outbox (
                    id TEXT PRIMARY KEY, body BLOB NOT NULL, bytes INTEGER NOT NULL,
                    created REAL NOT NULL, state TEXT DEFAULT 'pending', error TEXT DEFAULT '');
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            ''')
            db.execute('UPDATE jobs SET busy_until=0')
        self.path.chmod(0o600)

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        try:
            with db: yield db
        finally: db.close()

    def put(self, db, job, central=False):
        clean = {'id': job.get('id'), 'kind': job['kind'], 'payload': dict(job['payload'])}
        clean['payload'].pop('known_feeds', None)
        clean['payload'].pop('conditional', None)
        key = identity(clean)
        db.execute('''INSERT INTO jobs(key,job,central) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET
                   job=CASE WHEN excluded.central THEN excluded.job ELSE jobs.job END,
                   central=MAX(jobs.central,excluded.central)''', (key, json.dumps(clean), int(central)))
        return key

    def catalog(self, jobs, worker_id):
        with self.db() as db:
            previous = db.execute("SELECT value FROM meta WHERE key='worker_id'").fetchone()
            if previous and previous[0] != str(worker_id):
                raise ValueError('state_volume_belongs_to_another_worker')
            db.execute("INSERT OR REPLACE INTO meta VALUES('worker_id',?)", (str(worker_id),))
            keys = [self.put(db, job, True) for job in jobs]
            # Do not keep scanning central targets removed by the operator.
            keep = set(keys)
            for row in db.execute('SELECT key FROM jobs WHERE central=1').fetchall():
                if row['key'] not in keep: db.execute('DELETE FROM jobs WHERE key=?', (row['key'],))
            db.execute("INSERT OR REPLACE INTO meta VALUES('catalog_at',?)", (str(time.time()),))

    def acquire(self, job=None):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            if self.full(db): return None
            if job:
                key = self.put(db, job, True)
                row = db.execute('SELECT * FROM jobs WHERE key=? AND busy_until<=?', (key, time.time())).fetchone()
            else:
                last = db.execute("SELECT value FROM meta WHERE key='last_kind'").fetchone()
                start = (KINDS.index(last[0]) + 1) % len(KINDS) if last and last[0] in KINDS else 0
                row = None
                for kind in KINDS[start:] + KINDS[:start]:
                    row = db.execute("SELECT * FROM jobs WHERE json_extract(job,'$.kind')=? AND due<=? AND busy_until<=? ORDER BY last_run,key LIMIT 1", (kind,time.time(),time.time())).fetchone()
                    if row: break
            if not row: return None
            selected = json.loads(row['job'])
            db.execute('UPDATE jobs SET busy_until=? WHERE key=?', (time.time()+1200, row['key']))
            db.execute("INSERT OR REPLACE INTO meta VALUES('last_kind',?)", (selected['kind'],))
            return row['key'], selected

    def full(self, db):
        return db.execute('SELECT COALESCE(SUM(bytes),0) FROM outbox').fetchone()[0] >= self.limit

    def ready(self):
        with self.db() as db: return not self.full(db)

    def finish(self, key, job, result=None, error='', collected_at=None, retry_after=0):
        """Commit result before any network acknowledgement. Return its event ID."""
        event_id = None
        with self.db() as db:
            row = db.execute('SELECT * FROM jobs WHERE key=?', (key,)).fetchone()
            if not row: return None
            failures = row['failures'] + 1 if error else 0
            interval = 1800 if job['kind'] in KINDS[-3:] else 0
            if job['kind']=='phishing_feed':
                from dns_finder.feed_catalog import feed_interval
                interval=feed_interval(job['payload']['name'])
            delay = max(interval,min(60,2 ** min(failures,6)),min(86400,max(0,int(retry_after)))) if error else interval
            if not error:
                payload = json.dumps(result, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
                digest = hashlib.sha256(payload.encode()).hexdigest()
                if digest != row['digest']:
                    event_id = str(uuid.uuid4())
                    body = {'event_id': event_id, 'job': dict(json.loads(row['job']), lease_token=job.get('lease_token','')), 'result': result,
                            'collected_at': collected_at or time.time()}
                    compressed = gzip.compress(json.dumps(body, ensure_ascii=False).encode())
                    db.execute('INSERT INTO outbox(id,body,bytes,created) VALUES(?,?,?,?)', (event_id,compressed,len(compressed),time.time()))
                    db.execute('UPDATE jobs SET digest=? WHERE key=?', (digest,key))
                self.expand(db, job, result)
            db.execute('UPDATE jobs SET busy_until=0,due=?,last_run=?,failures=? WHERE key=?', (time.time()+delay,time.time(),failures,key))
        return event_id

    def expand(self, db, job, result):
        from urllib.parse import urlsplit
        if job['kind'] not in ('rss_search','rss_discover'): return
        for url in result.get('pages', [])[:20]:
            if isinstance(url,str) and len(url)<=750 and urlsplit(url).scheme in ('http','https'):
                self.put(db, {'kind':'rss_discover','payload':{'url':url}})
        for feed in result.get('feeds', [])[:16]:
            url = feed.get('url','') if isinstance(feed,dict) else ''
            if len(url)<=750 and urlsplit(url).scheme in ('http','https'):
                self.put(db, {'kind':'rss_fetch','payload':{'url':url}})

    def pending(self):
        with self.db() as db:
            row=db.execute("SELECT id,body FROM outbox WHERE state='pending' ORDER BY created,id LIMIT 1").fetchone()
            return (row['id'],json.loads(gzip.decompress(row['body']))) if row else None

    def ack(self, event_id):
        with self.db() as db: db.execute('DELETE FROM outbox WHERE id=?',(event_id,))

    def reject(self, event_id, error):
        with self.db() as db: db.execute("UPDATE outbox SET state='rejected',error=? WHERE id=?",(str(error)[:160],event_id))

    def stats(self):
        with self.db() as db:
            return {'cached_tasks':db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0],
                    'pending_results':db.execute("SELECT COUNT(*) FROM outbox WHERE state='pending'").fetchone()[0],
                    'rejected_results':db.execute("SELECT COUNT(*) FROM outbox WHERE state='rejected'").fetchone()[0],
                    'outbox_bytes':db.execute('SELECT COALESCE(SUM(bytes),0) FROM outbox').fetchone()[0],
                    'outbox_full':self.full(db)}


if __name__ == '__main__':
    path = Path(os.environ.get('WATCHER_STATE_PATH', '/var/lib/watcher-worker/queue.sqlite3'))
    if not path.exists():raise SystemExit('Worker state has not been initialized.')
    db = sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True)
    try:
        print(json.dumps({'cached_tasks':db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0],
                          'outbox':dict(db.execute('SELECT state,COUNT(*) FROM outbox GROUP BY state').fetchall()),
                          'compressed_bytes':db.execute('SELECT COALESCE(SUM(bytes),0) FROM outbox').fetchone()[0]},indent=2))
    finally:db.close()
