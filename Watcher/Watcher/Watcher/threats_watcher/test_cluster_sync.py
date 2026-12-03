import hashlib
import time
import uuid
from datetime import timedelta
from unittest.mock import patch
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APITestCase
from . import cluster
from .cluster import seed_tasks as build_catalog
from .cluster_sync import ingest
from .models import ClusterWorker,ClusterTask,ClusterObservation,Source,MonitoredKeyword,CollectorState


class SyncTests(TestCase):
    def setUp(self):
        self.node=ClusterWorker.objects.create(name='offline-test',secret_hash=hashlib.sha256(b'a'*64).hexdigest())
        self.source=Source.objects.create(url='https://example.org/rss')
        self.task=cluster.enqueue('rss_fetch',self.source.pk,{'source_id':self.source.pk,'url':self.source.url})
        self.event={'event_id':str(uuid.uuid4()),'collected_at':time.time(),
                    'job':{'id':self.task.pk,'kind':self.task.kind,'payload':self.task.payload},
                    'result':{'entries':[{'title':'Windows news','link':'https://example.org/article'}]}}
        self.seed=patch.object(cluster,'seed_tasks').start();self.addCleanup(patch.stopall)

    def test_retry_after_lost_ack_is_idempotent(self):
        mk=MonitoredKeyword.objects.create(name='Windows')
        a=ingest(self.node,self.event);b=ingest(self.node,self.event)
        self.assertFalse(a['duplicate']);self.assertTrue(b['duplicate'])
        self.assertEqual(ClusterObservation.objects.count(),1)
        self.node.refresh_from_db();self.assertEqual(self.node.completed,1)
        mk.refresh_from_db();self.assertEqual(mk.occurrences,1)

    def test_offline_observation_does_not_release_another_workers_lease(self):
        old=cluster.claim(self.node)
        ClusterTask.objects.filter(pk=old.pk).update(lease_until=timezone.now()-timedelta(seconds=1))
        other=ClusterWorker.objects.create(name='other',secret_hash='b'*64)
        new=cluster.claim(other)
        self.event['job']['lease_token']=old.lease_token
        ingest(self.node,self.event)
        new.refresh_from_db();self.assertEqual(new.state,'running');self.assertEqual(new.worker_id,other.pk)
        self.assertEqual(new.lease_token,cluster.ClusterTask.objects.get(pk=new.pk).lease_token)

    def test_online_sync_releases_matching_lease(self):
        leased=cluster.claim(self.node);self.event['job']['lease_token']=leased.lease_token
        ingest(self.node,self.event);leased.refresh_from_db()
        self.assertEqual(leased.state,'queued');self.assertEqual(leased.lease_token,'')

    def test_invalid_payload_rolls_back_receipt_and_counters(self):
        self.event['result']={'entries':['bad']}
        with self.assertRaises(ValueError):ingest(self.node,self.event)
        self.assertEqual(ClusterObservation.objects.count(),0)
        self.node.refresh_from_db();self.assertEqual(self.node.completed,0)

    def test_changed_task_definition_is_not_accepted(self):
        self.event['job']['payload']={'source_id':self.source.pk,'url':'https://other.example/rss'}
        with self.assertRaisesRegex(ValueError,'definition_changed'):ingest(self.node,self.event)

    def test_removed_source_is_not_resurrected(self):
        self.source.delete()
        self.assertEqual(ingest(self.node,self.event)['summary'],{'skipped':'target_removed'})
        self.assertEqual(Source.objects.count(),0)

    @patch('threats_watcher.discovery.validate_public_url')
    def test_new_feed_discovered_offline_can_be_imported(self,validate):
        self.event['job']={'kind':'rss_fetch','payload':{'url':'https://example.org/new/rss'}}
        ingest(self.node,self.event)
        self.assertTrue(Source.objects.filter(url='https://example.org/new/rss').exists())
        validate.assert_called_once()

    def test_older_intelligence_adds_missing_records_without_overwriting_newer(self):
        from cyber_watch.models import CVEAlert
        CVEAlert.objects.create(cve_id='CVE-2026-10000',description='newer description')
        task=cluster.enqueue('cve_fetch','public',{'urls':{'cves':'https://example.org/cves'}})
        task.last_completed=timezone.now();task.save()
        self.event.update(collected_at=time.time()-3600,job={'id':task.pk,'kind':task.kind,'payload':task.payload},
                          result={'documents':{'cves':[{'id':'CVE-2026-10000','title':'old description'},
                                                       {'id':'CVE-2026-10001','title':'historical discovery'}]}})
        answer=ingest(self.node,self.event)
        self.assertTrue(answer['summary']['historical'])
        self.assertEqual(CVEAlert.objects.get(cve_id='CVE-2026-10000').description,'newer description')
        self.assertTrue(CVEAlert.objects.filter(cve_id='CVE-2026-10001').exists())

    def test_catalog_seed_removes_retired_targets(self):
        retired=cluster.enqueue('rss_fetch',999999,{'source_id':999999,'url':'https://example.org/retired'})
        query=cluster.enqueue('rss_search','removed query',{'query':'removed query'})
        with patch('threats_watcher.discovery.SEEDS',()), patch('threats_watcher.discovery.SEARCHES',()):
            build_catalog(force=True)
        self.assertFalse(ClusterTask.objects.filter(pk=retired.pk).exists())
        self.assertFalse(ClusterTask.objects.filter(pk=query.pk).exists())
        self.assertTrue(ClusterTask.objects.filter(pk=self.task.pk).exists())

    def test_future_clock_is_rejected(self):
        self.event['collected_at']=time.time()+3600
        with self.assertRaisesRegex(ValueError,'clock_in_future'):ingest(self.node,self.event)

    def test_old_phishing_snapshot_adds_history_preserves_newer_state_and_triage(self):
        from dns_finder.models import PhishingReport
        from dns_finder.phishing_feed import save_reports
        task=cluster.enqueue('phishing_feed','test',{'name':'test','url':'https://example.org/feed'})
        save_reports('test','https://example.org/feed','https://current.example/login\nhttps://reviewed.example/')
        PhishingReport.objects.filter(domain_name='reviewed.example').update(notes='keep',status='false_positive')
        CollectorState.objects.create(name='phishing:test',last_completed=timezone.now())
        self.event.update(collected_at=time.time()-3600,job={'id':task.pk,'kind':task.kind,'payload':task.payload},
                          result={'text':'https://old.example/login\nhttps://reviewed.example/'})
        ingest(self.node,self.event)
        self.assertTrue(PhishingReport.objects.get(domain_name='current.example').currently_listed)
        old=PhishingReport.objects.get(domain_name='old.example');self.assertFalse(old.currently_listed)
        reviewed=PhishingReport.objects.get(domain_name='reviewed.example')
        self.assertEqual(reviewed.notes,'keep');self.assertEqual(reviewed.status,'false_positive')
        self.assertTrue(reviewed.currently_listed)


@patch.dict('os.environ',{'WATCHER_CLUSTER':'1'})
class SyncAPITests(APITestCase):
    def setUp(self):
        self.node=ClusterWorker.objects.create(name='api-offline',secret_hash=hashlib.sha256(b'a'*64).hexdigest())
        self.client.credentials(HTTP_AUTHORIZATION='Worker '+'a'*64)
        self.seed=patch.object(cluster,'seed_tasks').start();self.addCleanup(patch.stopall)

    def test_catalog_exposes_only_jobs_and_identity(self):
        task=cluster.enqueue('rss_search','q',{'query':'RSS news'})
        r=self.client.post('/api/cluster/catalog/',{'info':{'pending_results':4}},format='json')
        self.assertEqual(r.status_code,200);self.assertEqual(r.data['jobs'][0]['id'],task.pk)
        self.assertNotIn('secret',str(r.data));self.assertNotIn('lease_token',str(r.data))
        self.node.refresh_from_db();self.assertEqual(self.node.info['pending_results'],4)

    def test_invalid_observation_and_revoked_key(self):
        self.assertEqual(self.client.post('/api/cluster/sync/',{},format='json').status_code,400)
        self.node.enabled=False;self.node.save()
        self.assertEqual(self.client.post('/api/cluster/catalog/',{},format='json').status_code,403)
