from unittest.mock import patch, MagicMock
from django.test import TestCase, SimpleTestCase
from django.contrib.auth.models import User, Permission
from rest_framework.test import APITestCase
from .discovery import FeedLinks, validate_public_url, public_get, discover
from .models import Source, RSSDiscoverySite
from . import continuous
from dns_finder.models import PhishingReport
from dns_finder.phishing_feed import normalize_indicator, save_reports


class DiscoveryTests(SimpleTestCase):
    def test_extracts_real_rss_and_atom_links_not_scripts(self):
        p = FeedLinks('https://example.org/news/')
        p.feed('<link rel="alternate" type="application/rss+xml" href="/feed"><link rel="alternate" type="application/atom+xml" href="atom.xml"><a href="/rss/security.xml">RSS</a><a href="javascript:alert(1)">bad</a>')
        self.assertEqual(p.urls, {'https://example.org/feed', 'https://example.org/news/atom.xml', 'https://example.org/rss/security.xml'})

    @patch('socket.getaddrinfo', return_value=[(2,1,6,'',('127.0.0.1',80))])
    def test_private_targets_rejected(self, resolve):
        with self.assertRaisesRegex(ValueError, 'non_public'):
            validate_public_url('http://example.org/')

    def test_credentials_and_unusual_ports_rejected(self):
        for url in ('file:///etc/passwd', 'http://user:pass@example.org', 'https://example.org:9002'):
            with self.assertRaises(ValueError):
                validate_public_url(url)

    @patch('threats_watcher.discovery.validate_public_url')
    @patch('threats_watcher.discovery.requests.get')
    def test_redirect_targets_validated(self, get, validate):
        first = MagicMock(status_code=302, headers={'Location': 'http://127.0.0.1/'})
        get.return_value = first
        validate.side_effect = [None, ValueError('non_public_address')]
        with self.assertRaises(ValueError):
            public_get('https://example.org/')
        first.close.assert_called_once()
        get.assert_called_once()


class DiscoveryPersistenceTests(TestCase):
    @patch('threats_watcher.rss_scan.fetch_feed')
    @patch('threats_watcher.discovery.public_get')
    @patch('threats_watcher.discovery.requests.get')
    def test_valid_discovery_saved_with_origin_and_no_duplicates(self, search, public, fetch):
        search.return_value.json.return_value = {'results': []}
        response = public.return_value.__enter__.return_value
        response.url = 'https://example.org/'
        response.encoding = 'utf-8'
        response.iter_content.return_value = [b'<link rel="alternate" type="application/rss+xml" href="/feed">']
        with patch('threats_watcher.discovery.SEEDS', ('https://example.org/',)):
            result = discover(0)
            self.assertEqual(result['sources_discovered'], 1)
            self.assertEqual(discover(1)['sources_discovered'], 0)
        src = Source.objects.get()
        self.assertEqual(src.discovered_from, 'https://example.org/')
        self.assertTrue(RSSDiscoverySite.objects.get(url='https://example.org/').checked_at)


class ReportTests(TestCase):
    def test_domain_parsing_does_not_promote_parent_domains(self):
        self.assertEqual(normalize_indicator('https://tenant.example.org/login')[0], 'tenant.example.org')
        for value in ('# comment', '127.0.0.1', 'invalid', 'https://[invalid', '*.example.org'):
            self.assertIsNone(normalize_indicator(value))

    def test_import_is_idempotent_and_preserves_triage(self):
        feed = 'https://one.example.org/login\nhttps://one.example.org/another\ntwo.example.org\n# ignore'
        self.assertEqual(save_reports('Test', 'https://source.example/feed', feed)['new_reports'], 2)
        row = PhishingReport.objects.get(domain_name='one.example.org')
        row.status = 'false_positive'; row.notes = 'Reviewed'; row.save()
        self.assertEqual(save_reports('Test', 'https://source.example/feed', feed)['new_reports'], 0)
        row.refresh_from_db()
        self.assertEqual(row.status, 'false_positive')
        self.assertEqual(row.notes, 'Reviewed')
        self.assertEqual(PhishingReport.objects.count(), 2)

    def test_disappearing_domain_keeps_history_without_resolving_status(self):
        save_reports('Test', 'https://source.example/feed', 'one.example.org\ntwo.example.org')
        save_reports('Test', 'https://source.example/feed', 'two.example.org')
        row = PhishingReport.objects.get(domain_name='one.example.org')
        self.assertFalse(row.currently_listed)
        self.assertEqual(row.status, 'suspected')

    def test_empty_feed_does_not_clear_existing_snapshot(self):
        save_reports('Test', 'https://source.example/feed', 'one.example.org')
        with self.assertRaises(ValueError):
            save_reports('Test', 'https://source.example/feed', '<html>blocked</html>')
        self.assertTrue(PhishingReport.objects.get().currently_listed)


class ContinuousLoopTests(TestCase):
    @patch('threats_watcher.continuous.connections.close_all')
    @patch('threats_watcher.continuous.close_old_connections')
    @patch('dns_finder.phishing_feed.pull_feeds', return_value={})
    @patch('threats_watcher.discovery.discover', return_value={})
    @patch('threats_watcher.rss_scan.start_scan', return_value={'scan_id': 'id'})
    @patch('threats_watcher.rss_scan.wait_scan', return_value={'state': 'completed'})
    def test_two_successful_cycles_have_no_idle_wait(self, wait_scan, start, discover_mock, pull, close, close_all):
        with patch.object(continuous, '_stop') as stop:
            stop.is_set.side_effect = [False, False, True]
            continuous.rss_loop()
            self.assertEqual(start.call_count, 2)
            stop.wait.assert_not_called()


class ReportAPITests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='operator')
        self.client.force_authenticate(self.user)

    def test_writes_require_model_permission(self):
        url = '/api/dns_finder/phishing-reports/'
        self.assertEqual(self.client.post(url, {'domain_name': 'example.org'}).status_code, 403)
        self.user.user_permissions.add(Permission.objects.get(codename='add_phishingreport'))
        self.client.force_authenticate(User.objects.get(pk=self.user.pk))
        r = self.client.post(url, {'domain_name': 'example.org', 'source_name': 'Forged source', 'status': 'suspected'})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.data['source_name'], 'Manual')
        self.assertEqual(self.client.post(url, {'domain_name': 'example.org'}).status_code, 400)

    def test_paginated_search_and_source_filter(self):
        save_reports('Test', 'https://source.example/feed', 'one.example.org\ntwo.example.org')
        r = self.client.get('/api/dns_finder/phishing-reports/?search=one&source=Test&page_size=1')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data['count'], 1)
        self.assertEqual(r.data['results'][0]['domain_name'], 'one.example.org')

    def test_anonymous_denied(self):
        self.client.force_authenticate(None)
        self.assertIn(self.client.get('/api/dns_finder/phishing-reports/').status_code, (401, 403))


class LiveSchedulingTests(SimpleTestCase):
    @patch.dict('os.environ', {'WATCHER_CONTINUOUS': '1'})
    @patch('dns_finder.core.BackgroundScheduler')
    def test_continuous_dns_has_no_periodic_dnstwist_job_and_starts_stream_now(self, scheduler):
        from dns_finder.core import start_scheduler
        start_scheduler()
        jobs = scheduler.return_value.add_job.call_args_list
        self.assertNotIn('main_dns_twist', [c.args[0].__name__ for c in jobs])
        cert = next(c for c in jobs if c.args[0].__name__ == 'main_certificate_transparency')
        self.assertEqual(cert.args[1], 'date')
