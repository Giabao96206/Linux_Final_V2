from django.contrib.auth.models import User
from rest_framework.test import APITestCase
from .models import MonitoredKeyword,Source,PostUrl
from dns_finder.models import DnsMonitored,DnsTwisted


class CompactBotAPITests(APITestCase):
    def setUp(self):
        self.user=User.objects.create_user('bot-reader')
        self.client.force_authenticate(self.user)

    def test_keyword_compact_is_paginated_and_excludes_article_payloads(self):
        for i in range(8):MonitoredKeyword.objects.create(name='keyword '+str(i))
        r=self.client.get('/api/threats_watcher/monitored-keywords/compact/?page_size=3')
        self.assertEqual(r.status_code,200);self.assertEqual(r.data['count'],8)
        self.assertEqual(len(r.data['results']),3);self.assertTrue(r.data['next'])
        self.assertNotIn('posturls',r.data['results'][0])

    def test_compact_keyword_lookup_is_exact_and_case_insensitive(self):
        MonitoredKeyword.objects.create(name='Microsoft')
        MonitoredKeyword.objects.create(name='Microsoft Windows')
        r=self.client.get('/api/threats_watcher/monitored-keywords/compact/?name=microsoft')
        self.assertEqual(r.data['count'],1);self.assertEqual(r.data['results'][0]['name'],'Microsoft')

    def test_source_compact_and_authentication(self):
        Source.objects.create(url='https://example.org/feed')
        r=self.client.get('/api/threats_watcher/source/compact/')
        self.assertEqual(r.status_code,200);self.assertEqual(r.data['count'],1)
        self.client.force_authenticate(None)
        self.assertIn(self.client.get('/api/threats_watcher/source/compact/').status_code,(401,403))

    def test_domain_results_do_not_depend_on_global_first_page(self):
        a=DnsMonitored.objects.create(domain_name='example.org');b=DnsMonitored.objects.create(domain_name='example.net')
        DnsTwisted.objects.create(domain_name='lookalike.example',dns_monitored=a)
        DnsTwisted.objects.create(domain_name='different.example',dns_monitored=b)
        r=self.client.get('/api/dns_finder/dns_twisted/?dns_monitored='+str(a.pk))
        self.assertEqual(r.status_code,200);self.assertEqual(r.data['count'],1)
        self.assertEqual(r.data['results'][0]['dns_monitored']['id'],a.pk)
        self.assertEqual(self.client.get('/api/dns_finder/dns_twisted/?dns_monitored=bad').status_code,400)
