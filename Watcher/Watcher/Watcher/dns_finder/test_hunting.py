import hashlib,json
from datetime import timedelta
from unittest.mock import patch
from django.test import TestCase,SimpleTestCase
from django.utils import timezone
from .feed_catalog import FEED_CATALOG,decode_feed,retry_delay
from .hunting import assess,dns_candidates,queries,save_candidates
from .phishing_feed import save_reports
from .models import PhishingReport,DnsMonitored
from common.models import LegitimateDomain
from threats_watcher import cluster
from threats_watcher.cluster_sync import catalog,ingest
from threats_watcher.models import ClusterWorker,ClusterTask


class HeuristicTests(SimpleTestCase):
    def test_official_domains_subdomains_and_allowlisted_aliases_are_excluded(self):
        for host in ['microsoft.com','login.microsoft.com','account.microsoftonline.com']:
            self.assertIsNone(assess(host,'microsoft.com',['MICROSOFTONLINE.COM']))
        self.assertIsNone(assess('microsoft.evil.test','microsoft.com',['*.evil.test']))
        self.assertIsNone(assess('www.microsoft.com','login.microsoft.com'))
        self.assertIsNone(assess('unrelated.example.org','corp-asset.example'))
        self.assertIsNone(assess('apple-orchard.example','apple.com'))

    def test_brand_in_deceptive_subdomain_is_retained_as_suspicion(self):
        evidence=assess('microsoft.login-verify.evil.test','microsoft.com',method='search',title='Login')
        self.assertIn('brand_as_subdomain',evidence['reasons'])
        self.assertLessEqual(evidence['confidence'],90)
        self.assertEqual(evidence['matched_domain'],'microsoft.com')

    def test_unrelated_news_articles_and_ips_are_not_findings(self):
        for value in ['https://news.example/story/microsoft-login','8.8.8.8',None,'bad']:
            self.assertIsNone(assess(value,'microsoft.com'))
        self.assertIsNone(assess('fpt-careers.test','fpt.com.vn'))
        self.assertIsNotNone(assess('fpt-login.test','fpt.com.vn'))

    def test_dns_partitions_rotate_without_duplicates(self):
        partitions=[set(dns_candidates('microsoft.com',slot)) for slot in range(4)]
        self.assertEqual(sum(map(len,partitions)),len(set.union(*partitions)))
        self.assertIn('-site:microsoft.com',queries('microsoft.com',0))

    def test_registry_and_retry_after(self):
        self.assertEqual(len(FEED_CATALOG),6)
        self.assertEqual(len({f['name'] for f in FEED_CATALOG}),6)
        self.assertEqual(retry_delay('3600'),3600)
        self.assertEqual(retry_delay('9999999'),86400)
        self.assertEqual(retry_delay('bad'),0)
        self.assertEqual(decode_feed('PhishStats',json.dumps([{'url':'https://a.example/login'},{'url':'https://b.example/'}])), 'https://a.example/login\nhttps://b.example/')
        with self.assertRaises(ValueError):decode_feed('PhishStats','{"error":"rate limited"}')


class EvidenceTests(TestCase):
    def setUp(self):self.asset=DnsMonitored.objects.create(domain_name='microsoft.com')

    def test_partial_provider_windows_do_not_retract_earlier_reports_or_triage(self):
        save_reports('PhishStats','https://api.phishstats.info/api/phishing',json.dumps([{'url':'https://a.example/login'}]))
        PhishingReport.objects.update(notes='analyst note',status='false_positive')
        save_reports('PhishStats','https://api.phishstats.info/api/phishing',json.dumps([{'url':'https://b.example/login'}]))
        old=PhishingReport.objects.get(domain_name='a.example')
        self.assertTrue(old.currently_listed);self.assertEqual(old.notes,'analyst note');self.assertEqual(old.status,'false_positive')

    def test_independent_evidence_is_deduplicated_without_auto_confirmation(self):
        candidate={'domain':'microsoft-login.example','method':'search','addresses':['8.8.8.8'],'url':'https://microsoft-login.example/login','title':'Verify account','query':'microsoft login','confidence':100}
        first=save_candidates(self.asset.domain_name,[candidate]);self.assertEqual(first['new_reports'],1)
        report=PhishingReport.objects.get();self.assertEqual(report.status,'suspected');self.assertLess(report.confidence,100)
        report.notes='keep review';report.status='false_positive';report.save()
        self.assertEqual(save_candidates(self.asset.domain_name,[candidate])['new_reports'],0)
        report.refresh_from_db();self.assertEqual(report.notes,'keep review');self.assertEqual(report.status,'false_positive')

    def test_private_addresses_and_newly_allowlisted_domains_are_ignored(self):
        candidate={'domain':'microsoft-login.example','method':'dns','addresses':['127.0.0.1']}
        self.assertEqual(save_candidates(self.asset.domain_name,[candidate])['candidates'],0)
        candidate['addresses']=['8.8.8.8'];LegitimateDomain.objects.create(domain_name='microsoft-login.example')
        self.assertEqual(save_candidates(self.asset.domain_name,[candidate])['candidates'],0)
        self.assertEqual(PhishingReport.objects.count(),0)

    def test_certificate_evidence_requires_the_certificate_path(self):
        with self.assertRaises(ValueError):save_candidates(self.asset.domain_name,[{'domain':'microsoft-login.example','method':'certificate'}])
        save_candidates(self.asset.domain_name,[{'domain':'microsoft-login.example'}],method='certificate')
        self.assertEqual(PhishingReport.objects.get().discovery_method,'certificate')


class ProtocolTests(TestCase):
    def setUp(self):
        self.node=ClusterWorker.objects.create(name='legacy',secret_hash=hashlib.sha256(b'a'*64).hexdigest())
        self.asset=DnsMonitored.objects.create(domain_name='microsoft.com')
        self.patch=patch.object(cluster,'seed_tasks');self.patch.start();self.addCleanup(self.patch.stop)
        self.hunt=cluster.enqueue('phishing_hunt','test',{'domain_id':self.asset.pk,'domain_name':self.asset.domain_name,'slot':0,'min_worker_protocol':2})
        self.api=cluster.enqueue('phishing_feed','api',{'name':'PhishStats','url':'https://api.phishstats.info/api/phishing','min_worker_protocol':2})

    def test_old_workers_never_receive_unsupported_jobs(self):
        self.assertIsNone(cluster.claim(self.node));self.assertEqual(catalog(self.node)['jobs'],[])

    def test_upgraded_worker_gets_independent_hunt_and_cached_allowlist(self):
        self.node.info={'protocol':2,'capabilities':list(cluster.KINDS)};self.node.save()
        result=catalog(self.node)
        h=next(j for j in result['jobs'] if j['kind']=='phishing_hunt')
        self.assertIn('microsoft.com',h['payload']['known_legitimate'])
        self.assertIsNotNone(cluster.claim(self.node))

    def test_provider_retry_after_is_honored_by_central_queue(self):
        self.node.info={'protocol':2,'capabilities':['phishing_feed']};self.node.save()
        task=cluster.claim(self.node)
        cluster.complete(self.node,task.pk,task.lease_token,error='rate limited',retry_after=86400)
        task.refresh_from_db();self.assertGreater(task.available_at,timezone.now()+timedelta(hours=23))
