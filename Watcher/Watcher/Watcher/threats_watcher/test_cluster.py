import hashlib
from datetime import timedelta
from unittest.mock import patch
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APITestCase
from .models import ClusterTask, ClusterWorker, Source, MonitoredKeyword
from . import cluster


def worker(name='w1', secret='a'*64, **extra):
    return ClusterWorker.objects.create(name=name, owner=name, secret_hash=hashlib.sha256(secret.encode()).hexdigest(), **extra)


class LeaseTests(TestCase):
    def setUp(self):
        self.node = worker()
        self.seed = patch.object(cluster, 'seed_tasks').start()
        self.addCleanup(patch.stopall)

    def test_distinct_jobs_and_two_slots_per_worker(self):
        for i in range(4):cluster.enqueue('rss_fetch', i, {'source_id': i})
        a=cluster.claim(self.node); b=cluster.claim(self.node)
        self.assertNotEqual(a.pk,b.pk)
        self.assertIsNone(cluster.claim(self.node))
        other=worker('w2','b'*64)
        self.assertNotIn(cluster.claim(other).pk,[a.pk,b.pk])

    def test_expired_lease_reassigned_and_old_result_rejected(self):
        original=cluster.enqueue('rss_fetch',1,{'source_id':1})
        old=cluster.claim(self.node)
        ClusterTask.objects.filter(pk=old.pk).update(lease_until=timezone.now()-timedelta(seconds=1))
        next_worker=worker('w2','b'*64);new=cluster.claim(next_worker)
        self.assertEqual(new.pk,original.pk)
        self.assertNotEqual(old.lease_token,new.lease_token)
        with self.assertRaisesRegex(ValueError,'stale_lease'):
            cluster.complete(self.node,old.pk,old.lease_token,{})

    def test_result_only_accepted_once(self):
        src=Source.objects.create(url='https://example.org/rss')
        mk=MonitoredKeyword.objects.create(name='Windows')
        cluster.enqueue('rss_fetch',src.pk,{'source_id':src.pk})
        task=cluster.claim(self.node)
        result={'entries':[{'title':'Windows news','link':'https://example.org/article'}]}
        summary=cluster.complete(self.node,task.pk,task.lease_token,result)
        self.assertEqual(summary['new_matches'],1)
        with self.assertRaisesRegex(ValueError,'stale_lease'):
            cluster.complete(self.node,task.pk,task.lease_token,result)
        mk.refresh_from_db();self.assertEqual(mk.occurrences,1)

    def test_heartbeat_renews_only_current_lease(self):
        cluster.enqueue('dns_twist',1,{'domain_id':1});task=cluster.claim(self.node)
        self.assertFalse(cluster.heartbeat(self.node,task.pk,'wrong'))
        self.assertTrue(cluster.heartbeat(self.node,task.pk,task.lease_token))

    def test_disabled_worker_cannot_claim(self):
        self.node.enabled=False;self.node.save()
        with self.assertRaises(PermissionError):cluster.claim(self.node)

    def test_all_nodes_rotate_across_task_kinds(self):
        cluster.enqueue('rss_fetch',1,{'source_id':1})
        cluster.enqueue('dns_twist',1,{'domain_id':1})
        first=cluster.claim(self.node)
        cluster.complete(self.node,first.pk,first.lease_token,error='source_timeout')
        second=cluster.claim(self.node)
        self.assertNotEqual(first.kind,second.kind)

    def test_task_enqueue_does_not_duplicate_or_reset_running_lease(self):
        a=cluster.enqueue('rss_fetch',1,{'source_id':1});running=cluster.claim(self.node)
        b=cluster.enqueue('rss_fetch',1,{'source_id':1},priority=True)
        self.assertEqual(a.pk,b.pk)
        self.assertEqual(b.lease_token,running.lease_token)
        self.assertEqual(ClusterTask.objects.count(),1)

    def test_error_retries_have_backoff(self):
        cluster.enqueue('rss_fetch',1,{'source_id':1});task=cluster.claim(self.node)
        cluster.complete(self.node,task.pk,task.lease_token,error='timeout')
        task.refresh_from_db();self.assertEqual(task.state,'queued')
        self.assertGreater(task.available_at,timezone.now())

    def test_worker_intelligence_keeps_the_lease_transaction_connection(self):
        from cyber_watch.core import fetch_latest_cves, fetch_ransomware_data, fetch_ransomlook_data
        with patch('cyber_watch.core.close_old_connections') as close:
            fetch_latest_cves(documents={'cves': []})
            fetch_ransomware_data(documents={'groups': [], 'victims': []})
            fetch_ransomlook_data(documents={'groups': [], 'recent': [], 'actors': []})
        close.assert_not_called()
        self.assertTrue(ClusterWorker.objects.filter(pk=self.node.pk).exists())


@patch.dict('os.environ',{'WATCHER_CLUSTER':'1'})
class WorkerAPITests(APITestCase):
    def setUp(self):
        self.secret='a'*64;self.node=worker(secret=self.secret)
        self.client.credentials(HTTP_AUTHORIZATION='Worker '+self.secret)
        self.seed=patch.object(cluster,'seed_tasks').start();self.addCleanup(patch.stopall)

    def test_wrong_secret_rejected(self):
        self.client.credentials(HTTP_AUTHORIZATION='Worker '+'b'*64)
        self.assertEqual(self.client.post('/api/cluster/claim/',{},format='json').status_code,401)

    def test_claim_and_complete(self):
        src=Source.objects.create(url='https://example.org/rss')
        cluster.enqueue('rss_fetch',src.pk,{'source_id':src.pk})
        r=self.client.post('/api/cluster/claim/',{'info':{}},format='json')
        self.assertEqual(r.status_code,200)
        job=r.data['job'];self.assertNotIn('secret',job)
        payload={'id':job['id'],'lease_token':job['lease_token'],'result':{'entries':[]}}
        self.assertEqual(self.client.post('/api/cluster/complete/',payload,format='json').status_code,200)
        self.assertEqual(self.client.post('/api/cluster/complete/',payload,format='json').status_code,409)

    def test_revoked_and_excluded_workers_rejected(self):
        self.node.enabled=False;self.node.save()
        self.assertEqual(self.client.post('/api/cluster/claim/',{},format='json').status_code,403)
        self.node.enabled=True;self.node.owner='hn090520112';self.node.save()
        self.assertEqual(self.client.post('/api/cluster/claim/',{},format='json').status_code,403)

    def test_worker_key_cannot_access_user_profile(self):
        self.assertEqual(self.client.get('/api/auth/profile').status_code,401)

    def test_status_never_exposes_secret_hash(self):
        user=User.objects.create_user('viewer')
        self.client.force_authenticate(user)
        r=self.client.get('/api/cluster-status/')
        self.assertEqual(r.status_code,200)
        self.assertNotIn('secret',str(r.data))
        self.assertNotIn(self.node.secret_hash,str(r.data))

    def test_malformed_result_rejected(self):
        cluster.enqueue('rss_fetch',99,{'source_id':99});task=cluster.claim(self.node)
        r=self.client.post('/api/cluster/complete/',{'id':task.pk,'lease_token':task.lease_token,'result':['bad']},format='json')
        self.assertEqual(r.status_code,400)
