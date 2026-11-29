import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth.models import Permission, User
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APITestCase

from common.models import LegitimateDomain
from . import scan_jobs
from .core import check_dnstwist
from .models import Alert, DnsMonitored, DnsTwisted


class ScanQueueTests(SimpleTestCase):
    def setUp(self):
        scan_jobs._jobs.clear()
        self.submit = patch.object(scan_jobs._executor, 'submit').start()
        self.addCleanup(patch.stopall)
        self.addCleanup(scan_jobs._jobs.clear)
        self.domain = SimpleNamespace(pk=1, domain_name='example.com')

    def test_duplicate_click_reuses_active_job(self):
        job, created = scan_jobs.start_scan(self.domain)
        duplicate, created_again = scan_jobs.start_scan(self.domain)
        self.assertTrue(created)
        self.assertFalse(created_again)
        self.assertEqual(job['scan_id'], duplicate['scan_id'])
        self.submit.assert_called_once()

    def test_queue_is_bounded_and_snapshots_are_isolated(self):
        for pk in range(scan_jobs.MAX_PENDING):
            scan_jobs.start_scan(SimpleNamespace(pk=pk, domain_name=f'example{pk}.com'))
        with self.assertRaises(scan_jobs.ScanQueueFull):
            scan_jobs.start_scan(SimpleNamespace(pk=99, domain_name='example99.com'))
        snapshot = scan_jobs.get_scan(0)
        snapshot['state'] = 'completed'
        self.assertEqual(scan_jobs.get_scan(0)['state'], 'queued')
        self.assertEqual(len(scan_jobs.get_scans([0])), 1)

    @patch('dns_finder.scan_jobs.connections.close_all')
    @patch('dns_finder.scan_jobs.close_old_connections')
    @patch('dns_finder.scan_jobs.DnsMonitored.objects.get')
    @patch('dns_finder.core.check_dnstwist')
    def test_worker_reports_results_and_closes_database(self, engine, get_domain, close_old, close_all):
        get_domain.return_value = self.domain
        engine.return_value = {'new_alerts': 2, 'total_alerts': 5}
        job, _ = scan_jobs.start_scan(self.domain)
        scan_jobs._run_scan(1, job['scan_id'])
        result = scan_jobs.get_scan(1)
        self.assertEqual((result['state'], result['new_alerts'], result['total_alerts']), ('completed', 2, 5))
        self.assertIsNotNone(result['finished_at'])
        close_all.assert_called_once()
        # A completed asset can be scanned again.
        next_job, created = scan_jobs.start_scan(self.domain)
        self.assertTrue(created)
        self.assertNotEqual(next_job['scan_id'], job['scan_id'])

    @patch('dns_finder.scan_jobs.connections.close_all')
    @patch('dns_finder.scan_jobs.close_old_connections')
    @patch('dns_finder.scan_jobs.DnsMonitored.objects.get')
    @patch('dns_finder.core.check_dnstwist', side_effect=subprocess.TimeoutExpired('dnstwist', 900))
    def test_timeout_is_terminal_and_safe_to_display(self, engine, get_domain, close_old, close_all):
        job, _ = scan_jobs.start_scan(self.domain)
        with self.assertLogs('watcher.dns_finder', level='WARNING'):
            scan_jobs._run_scan(1, job['scan_id'])
        result = scan_jobs.get_scan(1)
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(result['error'], 'scan_timed_out')
        self.assertIsNotNone(result['finished_at'])


class ScanAPITests(APITestCase):
    def setUp(self):
        scan_jobs._jobs.clear()
        self.submit = patch.object(scan_jobs._executor, 'submit').start()
        self.addCleanup(patch.stopall)
        self.addCleanup(scan_jobs._jobs.clear)
        self.user = User.objects.create_superuser('scanner', 'scan@example.com', 'test-password')
        self.client.force_authenticate(self.user)
        self.domain = DnsMonitored.objects.create(domain_name='example.com')
        self.url = f'/api/dns_finder/dns_monitored/{self.domain.pk}/scan/'

    def test_start_poll_and_duplicate_request(self):
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.data['state'], 'queued')
        duplicate = self.client.post(self.url)
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(response.data['scan_id'], duplicate.data['scan_id'])
        self.assertEqual(self.client.get(self.url).data['scan_id'], response.data['scan_id'])
        summary = self.client.get('/api/dns_finder/dns_monitored/scan-statuses/')
        self.assertEqual(summary.data['scans'][0]['domain_name'], 'example.com')
        self.submit.assert_called_once()

    def test_read_only_user_can_poll_but_cannot_start(self):
        user = User.objects.create_user('viewer', password='test-password')
        user.user_permissions.add(Permission.objects.get(codename='view_dnsmonitored'))
        self.client.force_authenticate(user)
        self.assertEqual(self.client.get(self.url).status_code, 200)
        self.assertEqual(self.client.post(self.url).status_code, 403)
        self.submit.assert_not_called()

    def test_anonymous_and_missing_domain_do_not_start_scans(self):
        self.assertEqual(self.client.post('/api/dns_finder/dns_monitored/999999/scan/').status_code, 404)
        self.client.force_authenticate(None)
        self.assertIn(self.client.post(self.url).status_code, (401, 403))
        self.submit.assert_not_called()

    def test_full_queue_returns_retryable_error(self):
        for index in range(scan_jobs.MAX_PENDING):
            scan_jobs.start_scan(SimpleNamespace(pk=1000 + index, domain_name=f'example{index}.com'))
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.data['code'], 'scan_queue_full')


class ScanEngineTests(TestCase):
    @patch('dns_finder.core.send_dns_finder_notifications')
    @patch('dns_finder.core.subprocess.check_output')
    def test_real_json_filters_and_repeated_scans_do_not_duplicate_findings(self, command, notify):
        domain = DnsMonitored.objects.create(domain_name='example.com')
        LegitimateDomain.objects.create(domain_name='allowed.example.net')
        command.return_value = json.dumps([
            {'domain': 'example.com', 'dns_a': ['192.0.2.1']},
            {'domain': 'examp1e.com', 'fuzzer': 'homoglyph', 'dns_a': ['192.0.2.2']},
            {'domain': 'allowed.example.net', 'dns_a': ['192.0.2.3']},
            {'domain': 'unresolved.example.net', 'dns_a': ['!ServFail']},
            {'domain': 'empty.example.net', 'dns_a': []},
        ]).encode()
        self.assertEqual(check_dnstwist(domain), {'new_alerts': 1, 'total_alerts': 1})
        self.assertEqual(check_dnstwist(domain), {'new_alerts': 0, 'total_alerts': 1})
        self.assertEqual(Alert.objects.get().source, Alert.SOURCE_DNSTWIST)
        self.assertEqual(Alert.objects.get().status, Alert.STATUS_PENDING)
        args, kwargs = command.call_args
        self.assertNotIn('--output', ' '.join(args[0]))
        self.assertEqual(args[0][-2:], ['--', 'example.com'])
        self.assertEqual(kwargs['timeout'], 900)
        notify.assert_called_once()

    @patch('dns_finder.core.subprocess.check_output', return_value=b'not json')
    def test_invalid_output_fails_without_creating_alerts(self, command):
        domain = DnsMonitored.objects.create(domain_name='example.com')
        with self.assertRaises(ValueError):
            check_dnstwist(domain)
        self.assertFalse(Alert.objects.exists())

    @patch('dns_finder.core.Alert.objects.create', side_effect=RuntimeError('database error'))
    @patch('dns_finder.core.subprocess.check_output', return_value=b'[{"domain":"examp1e.com","dns_a":["192.0.2.2"]}]')
    def test_alert_failure_rolls_back_the_detected_domain(self, command, create_alert):
        domain = DnsMonitored.objects.create(domain_name='example.com')
        with self.assertRaises(RuntimeError):
            check_dnstwist(domain)
        self.assertFalse(DnsTwisted.objects.exists())
