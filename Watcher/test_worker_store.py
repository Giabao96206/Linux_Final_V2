import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'Watcher'/'Watcher'))
import concurrent.futures
import json
import tempfile
import unittest
from unittest.mock import patch
from worker_store import Store


def job(i=1, kind='rss_fetch'):
    return {'id':i,'kind':kind,'payload':{'source_id':i,'url':f'https://example.org/{i}/rss'}}


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'state'/'queue.sqlite3';self.s=Store(self.path)

    def test_results_survive_restart_and_ack_only_removes_one(self):
        self.s.catalog([job(),job(2)],7)
        for i in (1,2):
            key,j=self.s.acquire(job(i));self.s.finish(key,j,{'entries':[{'title':str(i)}]})
        restored=Store(self.path);self.assertEqual(restored.stats()['pending_results'],2)
        event,body=restored.pending();self.assertEqual(body['event_id'],event)
        restored.ack(event);self.assertEqual(restored.stats()['pending_results'],1)

    def test_outage_can_generate_new_work_from_discovery(self):
        self.s.catalog([job(kind='rss_search')],7)
        key,j=self.s.acquire();self.s.finish(key,j,{'pages':['https://example.org/new']})
        key,j=self.s.acquire();self.assertEqual(j['kind'],'rss_discover')
        self.s.finish(key,j,{'feeds':[{'url':'https://example.org/new/feed'}]})
        key,j=self.s.acquire();self.assertEqual(j['kind'],'rss_fetch')
        self.assertEqual(j['payload']['url'],'https://example.org/new/feed')

    def test_two_slots_never_claim_same_cached_job(self):
        self.s.catalog([job(),job(2)],7)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            found=list(pool.map(lambda _:self.s.acquire(),range(2)))
        self.assertEqual(len({v[0] for v in found}),2)
        self.assertIsNone(self.s.acquire())

    def test_unchanged_results_do_not_fill_disk(self):
        self.s.catalog([job()],7)
        for _ in range(4):
            key,j=self.s.acquire();self.s.finish(key,j,{'entries':[]})
        self.assertEqual(self.s.stats()['pending_results'],1)

    def test_lease_token_is_durable_for_online_ack(self):
        j=job();j['lease_token']='abc123'
        key,_=self.s.acquire(j);self.s.finish(key,j,{'entries':[]})
        self.assertEqual(self.s.pending()[1]['job']['lease_token'],'abc123')

    def test_error_retries_backoff_and_create_no_fake_result(self):
        key,j=self.s.acquire(job());self.s.finish(key,j,error='timeout')
        self.assertIsNone(self.s.acquire());self.assertIsNone(self.s.pending())

    def test_full_outbox_pauses_without_deleting_results(self):
        key,j=self.s.acquire(job());self.s.finish(key,j,{'entries':[]})
        self.s.limit=1
        self.assertFalse(self.s.ready());self.assertIsNone(self.s.acquire())
        self.assertEqual(self.s.stats()['pending_results'],1)

    def test_rejected_results_remain_on_disk_but_do_not_block_next(self):
        for i in (1,2):
            key,j=self.s.acquire(job(i));self.s.finish(key,j,{'entries':[]})
        first,_=self.s.pending();self.s.reject(first,'bad payload')
        self.assertNotEqual(self.s.pending()[0],first)
        self.assertEqual(self.s.stats()['rejected_results'],1)

    def test_wrong_machine_state_volume_is_rejected(self):
        self.s.catalog([job()],7)
        with self.assertRaisesRegex(ValueError,'another_worker'):self.s.catalog([job()],8)

    def test_catalog_deletion_stops_retired_central_job(self):
        self.s.catalog([job(),job(2)],7);self.s.catalog([job(2)],7)
        self.assertEqual(self.s.stats()['cached_tasks'],1)


class HuntStoreTests(unittest.TestCase):
    def test_slots_and_provider_cooldowns_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'state'/'queue.sqlite3';s=Store(path)
            jobs=[{'id':i+1,'kind':'phishing_hunt','payload':{'domain_name':'microsoft.com','slot':i}} for i in range(4)]
            s.catalog(jobs,1);self.assertEqual(s.stats()['cached_tasks'],4)
            provider={'id':5,'kind':'phishing_feed','payload':{'name':'PhishStats','url':'https://api.phishstats.info/api/phishing'}}
            key,j=s.acquire(provider);s.finish(key,j,error='HTTPError',retry_after=86400)
            restored=Store(path)
            with restored.db() as db:
                row=db.execute('SELECT due FROM jobs WHERE key=?',(key,)).fetchone()
                import time
                self.assertGreater(row['due'],time.time()+23*3600)


if __name__=='__main__':unittest.main()
