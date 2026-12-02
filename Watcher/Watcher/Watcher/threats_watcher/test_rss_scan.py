from types import SimpleNamespace
from unittest.mock import patch, MagicMock

from django.contrib.auth.models import User, Permission
from django.test import TestCase, SimpleTestCase, override_settings
from rest_framework.test import APITestCase
from .models import MonitoredKeyword, Source
from . import rss_scan


class MatchingTests(TestCase):
    def test_matches_vietnamese_casefold_and_html_without_double_count(self):
        keyword = MonitoredKeyword.objects.create(name='Lừa đảo')
        entries = [{'title': 'Cảnh báo LỪA ĐẢO', 'link': 'https://example.org/1'},
                   {'summary': '<b>Lừa</b> đảo qua mạng', 'link': 'https://example.org/2'},
                   {'title': 'Lừa đảo', 'link': 'javascript:alert(1)'}]
        self.assertEqual(rss_scan.match_entries(entries), 2)
        self.assertEqual(rss_scan.match_entries(entries), 0)
        keyword.refresh_from_db()
        self.assertEqual(keyword.occurrences, 2)
        self.assertEqual(keyword.posturls.count(), 2)

    def test_selected_keyword_only_and_level_escalation(self):
        one = MonitoredKeyword.objects.create(name='Windows')
        other = MonitoredKeyword.objects.create(name='Microsoft')
        entries = [{'title': 'Microsoft Windows', 'link': f'https://example.org/{i}'} for i in range(3)]
        self.assertEqual(rss_scan.match_entries(entries, [one.pk]), 3)
        one.refresh_from_db()
        other.refresh_from_db()
        self.assertEqual(one.level, 'hot')
        self.assertEqual(other.occurrences, 0)

    @override_settings(USE_TZ=False, TIME_ZONE='Asia/Ho_Chi_Minh')
    def test_rss_publication_date_compatible_with_naive_mysql_datetime(self):
        keyword = MonitoredKeyword.objects.create(name='Windows')
        entries = [{'title': 'Windows', 'link': 'https://example.org/dated',
                    'published_parsed': (2026, 12, 1, 8, 0, 0, 1, 335, 0)}]
        self.assertEqual(rss_scan.match_entries(entries, [keyword.pk]), 1)
        post = keyword.posturls.get()
        self.assertEqual(post.created_at.hour, 15)
        self.assertIsNone(post.created_at.tzinfo)

    def test_malformed_article_url_does_not_stop_other_articles(self):
        keyword = MonitoredKeyword.objects.create(name='Windows')
        entries = [{'title': 'Windows', 'link': 'https://[invalid/'},
                   {'title': 'Windows', 'link': 'https://example.org/valid'}]
        self.assertEqual(rss_scan.match_entries(entries, [keyword.pk]), 1)

    @patch.object(rss_scan, 'fetch_feed')
    def test_catalog_skips_existing_and_invalid_and_is_idempotent(self, fetch):
        catalog = (('https://good.example/rss', 'Vietnam', 'VN'), ('https://bad.example/rss', '', ''))
        def read(url):
            if 'bad' in url:
                raise ValueError('invalid_feed')
            return SimpleNamespace(entries=[])
        fetch.side_effect = read
        with patch.object(rss_scan, 'CATALOG', catalog):
            self.assertEqual(rss_scan.sync_sources()['sources_added'], 1)
            self.assertEqual(rss_scan.sync_sources()['sources_added'], 0)
        self.assertEqual(Source.objects.count(), 1)
        self.assertEqual(Source.objects.get().country_code, 'VN')

    @patch.object(rss_scan, 'fetch_feed')
    @patch.object(rss_scan, 'sync_sources', return_value={'sources_added': 0, 'catalog_failed': []})
    def test_failed_source_does_not_stop_collection(self, sync, fetch):
        Source.objects.create(url='https://bad.example/rss')
        good = Source.objects.create(url='https://good.example/rss')
        keyword = MonitoredKeyword.objects.create(name='Windows')
        def read(url):
            if 'bad' in url:
                raise ValueError('invalid_feed')
            return SimpleNamespace(entries=[{'title': 'Windows', 'link': 'https://example.org/post'}])
        fetch.side_effect = read
        result = rss_scan.collect(keyword.pk)
        self.assertEqual(result['sources_failed'], 1)
        self.assertEqual(result['sources_ok'] + result['sources_failed'], result['sources_checked'])
        self.assertEqual(result['new_articles'], 1)
        good.refresh_from_db()
        self.assertEqual(good.last_status_code, 200)

    @patch.object(rss_scan, 'start_scan')
    def test_new_keyword_queued_only_after_transaction_commits(self, start):
        with self.captureOnCommitCallbacks(execute=True):
            keyword = MonitoredKeyword.objects.create(name='new keyword')
            start.assert_not_called()
        start.assert_called_once_with(keyword.pk)


class FetchTests(SimpleTestCase):
    @patch.object(rss_scan.requests, 'get')
    def test_html_response_is_not_an_rss_source(self, get):
        response = get.return_value.__enter__.return_value
        response.iter_content.return_value = [b'<html><title>Login</title></html>']
        with self.assertRaisesRegex(ValueError, 'invalid_feed'):
            rss_scan.fetch_feed('https://example.org/rss')

    @patch.object(rss_scan.requests, 'get')
    def test_valid_atom_accepted(self, get):
        response = get.return_value.__enter__.return_value
        response.iter_content.return_value = [b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title><entry><title>Windows</title><id>1</id></entry></feed>']
        self.assertEqual(len(rss_scan.fetch_feed('https://example.org/rss').entries), 1)

    @patch.object(rss_scan.feedparser, 'parse', return_value={'entries': [], 'bozo': True})
    @patch.object(rss_scan.requests, 'get')
    def test_feed_missing_version_is_rejected_without_attribute_error(self, get, parse):
        get.return_value.__enter__.return_value.iter_content.return_value = [b'invalid feed']
        with self.assertRaisesRegex(ValueError, 'invalid_feed'):
            rss_scan.fetch_feed('https://example.org/rss')

    @patch.object(rss_scan.feedparser, 'parse', side_effect=AttributeError('broken document'))
    @patch.object(rss_scan.requests, 'get')
    def test_parser_exception_is_reported_as_bad_source(self, get, parse):
        get.return_value.__enter__.return_value.iter_content.return_value = [b'invalid feed']
        with self.assertRaisesRegex(ValueError, 'invalid_feed'):
            rss_scan.fetch_feed('https://example.org/rss')

    @patch.object(rss_scan.requests, 'get')
    def test_large_feed_rejected(self, get):
        response = get.return_value.__enter__.return_value
        response.iter_content.return_value = [b'x' * 20]
        with patch.object(rss_scan, 'MAX_BYTES', 10), self.assertRaisesRegex(ValueError, 'feed_too_large'):
            rss_scan.fetch_feed('https://example.org/rss')


class QueueTests(SimpleTestCase):
    def setUp(self):
        rss_scan._jobs.clear()
        self.addCleanup(rss_scan._jobs.clear)
        self.submit = patch.object(rss_scan._executor, 'submit').start()
        self.addCleanup(patch.stopall)

    def test_deduplicates_clicks_and_bounds_queue(self):
        first = rss_scan.start_scan(1)
        self.assertEqual(first['scan_id'], rss_scan.start_scan(1)['scan_id'])
        self.submit.assert_called_once()
        for pk in range(2, rss_scan.MAX_PENDING + 1):
            rss_scan.start_scan(pk)
        with self.assertRaises(rss_scan.QueueFull):
            rss_scan.start_scan(99)

    @patch.object(rss_scan, 'collect', return_value={'new_articles': 2})
    def test_worker_records_result(self, collect):
        rss_scan.start_scan(1)
        rss_scan._run(1)
        self.assertEqual(rss_scan.get_scans()[0]['state'], 'completed')
        self.assertEqual(rss_scan.get_scans()[0]['new_articles'], 2)

    @patch.object(rss_scan, 'collect', side_effect=ValueError('no_working_sources'))
    def test_worker_reports_failure(self, collect):
        rss_scan.start_scan(1)
        rss_scan._run(1)
        self.assertEqual(rss_scan.get_scans()[0]['state'], 'failed')


class PermissionTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='reader')
        self.keyword = MonitoredKeyword.objects.create(name='Windows')
        self.client.force_authenticate(self.user)

    @patch.object(rss_scan, 'start_scan', return_value={'state': 'queued'})
    def test_keyword_scan_needs_change_permission_not_add_permission(self, start):
        url = f'/api/threats_watcher/monitored-keywords/{self.keyword.pk}/scan-now/'
        self.assertEqual(self.client.post(url).status_code, 403)
        self.user.user_permissions.add(Permission.objects.get(codename='change_monitoredkeyword'))
        self.user = User.objects.get(pk=self.user.pk)
        self.client.force_authenticate(self.user)
        self.assertEqual(self.client.post(url).status_code, 202)
        start.assert_called_once_with(self.keyword.pk)

    @patch.object(rss_scan, 'start_scan', return_value={'state': 'queued'})
    def test_source_refresh_needs_add_source_permission(self, start):
        url = '/api/threats_watcher/source/refresh-rss/'
        self.assertEqual(self.client.post(url).status_code, 403)
        self.user.user_permissions.add(Permission.objects.get(codename='add_source'))
        self.client.force_authenticate(User.objects.get(pk=self.user.pk))
        self.assertEqual(self.client.post(url).status_code, 202)

    def test_anonymous_cannot_read_scan_status(self):
        self.client.force_authenticate(None)
        self.assertIn(self.client.get('/api/threats_watcher/monitored-keywords/scan-status/').status_code, (401, 403))
