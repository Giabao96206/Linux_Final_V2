import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from datetime import datetime
import requests
from telegram_bot import Bot,State,WatcherAPI,APIError,KEYWORDS,DOMAINS,SOURCES,CONTROL
from telegram_text import plain_text,text_pages,validation_message

OWNER=101


class FakeTelegram:
    def __init__(self):self.calls=[]
    def call(self,method,data):self.calls.append((method,data));return {}


class FakeWatcher:
    def __init__(self):self.calls=[];self.reply={}
    def get(self,path):
        self.calls.append(('GET',path))
        if path in self.reply:return self.reply[path]
        if '/compact/' in path:return {'results':[{'id':1,'name':'Microsoft','url':'https://example.org/rss','occurrences':3}],'next':None}
        if path.endswith('/1/'):
            return {'id':1,'name':'Microsoft','domain_name':'example.org','occurrences':1,'posturls':['https://example.org/a,b,2026-12-04 10:00:00']}
        if 'continuous-status' in path:return {'rss_sources':5,'enabled':True}
        if 'statistics' in path:return {'totalDnsMonitored':2,'totalAlerts':3}
        if 'cluster-status' in path:return {'workers':[]}
        if path.endswith('/scan/') or path.endswith('/scan-status/'):return self.reply.get('scans',[])
        return {'results':[],'next':None}
    def rows(self,path):
        data=self.get(path);return data.get('results',[]) if isinstance(data,dict) else data
    def post(self,path,data=None):
        self.calls.append(('POST',path,data));return {'id':4,'scan_id':'scan-1',**(data or {})}
    def patch(self,path,data):self.calls.append(('PATCH',path,data));return {'id':1,**data}
    def delete(self,path):self.calls.append(('DELETE',path));return {}


def message(n,text,user=OWNER,private=True):
    return {'update_id':n,'message':{'from':{'id':user},'chat':{'id':user if private else -1,'type':'private' if private else 'group'},'text':text}}


def callback(n,action,user=OWNER,private=True):
    return {'update_id':n,'callback_query':{'id':'cb'+str(n),'from':{'id':user},'data':action,
         'message':{'chat':{'id':user if private else -1,'type':'private' if private else 'group'}}}}


class BotTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'state.sqlite3';self.state=State(self.path)
        self.api=FakeWatcher();self.tg=FakeTelegram();self.bot=Bot(self.api,self.tg,self.state,{OWNER})
    def tearDown(self):self.state.db.close()
    def payloads(self):return [json.loads(r[0]) for r in self.state.db.execute('SELECT payload FROM outbound ORDER BY rowid')]

    def test_only_human_allowlist_in_private_chat_can_control(self):
        self.bot.process(message(1,'/status',user=202));self.bot.process(callback(2,'status',private=False))
        self.assertEqual(self.api.calls,[])
        self.assertEqual(self.payloads(),[])

    def test_id_works_without_control_rights(self):
        self.bot.process(message(1,'/id',user=202));self.assertIn('202',self.payloads()[0]['text'])
        self.assertEqual(self.api.calls,[])

    def test_start_menu_all_callbacks_fit_telegram_limit(self):
        self.bot.process(message(1,'/start'))
        keyboard=self.payloads()[0]['reply_markup']['inline_keyboard']
        actions=[b['callback_data'] for row in keyboard for b in row if 'callback_data' in b]
        self.assertTrue(set(CONTROL)<=set(actions))
        for action in actions:self.assertLessEqual(len(action.encode()),64)

    def test_add_keyword_then_replay_does_not_add_twice(self):
        self.bot.process(callback(1,'keywords:add'));self.bot.process(message(2,'Windows'))
        self.bot.process(message(2,'Windows'))
        posts=[c for c in self.api.calls if c[0]=='POST'];self.assertEqual(len(posts),1)
        self.assertEqual(posts[0][2],{'name':'Windows'})

    def test_edit_uses_patch(self):
        self.bot.process(callback(1,'domains:edit:1'));self.bot.process(message(2,'example.net'))
        self.assertIn(('PATCH',DOMAINS+'1/',{'domain_name':'example.net'}),self.api.calls)

    def test_delete_requires_confirmation_and_cancel_invalidates_it(self):
        self.bot.process(callback(1,'domains:delete:1'))
        pending=self.state.get('delete:'+str(OWNER));self.assertFalse(any(c[0]=='DELETE' for c in self.api.calls))
        self.bot.process(message(2,'/cancel'));self.bot.process(callback(3,'confirm:'+pending['nonce']))
        self.assertFalse(any(c[0]=='DELETE' for c in self.api.calls))

    def test_confirmed_delete_is_applied_once(self):
        self.bot.process(callback(1,'domains:delete:1'));nonce=self.state.get('delete:'+str(OWNER))['nonce']
        self.bot.process(callback(2,'confirm:'+nonce));self.bot.process(callback(2,'confirm:'+nonce))
        self.assertEqual(sum(c[0]=='DELETE' for c in self.api.calls),1)

    def test_scan_is_queued_and_active_request_is_not_duplicated(self):
        self.bot.process(callback(1,'keywords:scan:1'));self.bot.process(callback(2,'keywords:scan:1'))
        self.assertEqual(sum(c[0]=='POST' for c in self.api.calls),1)
        self.assertEqual(self.state.db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0],1)

    def test_continuous_dns_can_complete_previous_requested_pass_while_running(self):
        self.state.add_job(OWNER,'dns',1,{'scan_id':'x'},requested=time.time()-10)
        self.api.reply[DOMAINS+'1/scan/']={'state':'running','finished_at':datetime.now().isoformat(),'domain_name':'example.org','new_alerts':1}
        self.bot.check_jobs();self.assertIn('example.org',self.payloads()[0]['text'])
        self.bot.check_jobs();self.assertEqual(len(self.payloads()),1)

    def test_old_completed_dns_is_not_a_new_completion(self):
        self.state.add_job(OWNER,'dns',1,{'scan_id':'x'})
        self.api.reply[DOMAINS+'1/scan/']={'state':'completed','finished_at':'2000-01-01T00:00:00','domain_name':'example.org'}
        self.bot.check_jobs();self.assertEqual(self.payloads(),[])

    def test_rss_request_can_follow_newer_coalesced_scan(self):
        self.state.add_job(OWNER,'rss',1,{'scan_id':'old'},requested=time.time()-10)
        self.api.reply[KEYWORDS+'scan-status/']=[{'scan_id':'new','keyword_id':1,'requested_at':datetime.now().isoformat(),'state':'completed'}]
        self.bot.check_jobs();self.assertEqual(len(self.payloads()),1)

    def test_urls_with_commas_remain_whole_in_keyword_results(self):
        self.bot.process(callback(1,'keywords:results:1'))
        self.assertTrue(any(b.get('url')=='https://example.org/a,b' for row in self.payloads()[0]['reply_markup']['inline_keyboard'] for b in row))
        self.assertNotIn('https://example.org/a,b',self.payloads()[0]['text'])

    def test_domain_results_are_filtered_at_api(self):
        self.bot.process(callback(1,'domains:results:1'))
        self.assertTrue(any('dns_monitored=1' in c[1] for c in self.api.calls))

    def test_keywords_and_sources_use_compact_pagination(self):
        for i,kind in enumerate(('keywords','sources'),1):self.bot.process(callback(i,kind))
        self.assertTrue(all('/compact/' in c[1] for c in self.api.calls))

    def test_pending_messages_survive_process_restart(self):
        self.bot.process(message(1,'/menu'));other=State(self.path)
        self.assertTrue(other.seen(1));self.assertEqual(other.db.execute('SELECT COUNT(*) FROM outbound WHERE sent=0').fetchone()[0],1);other.db.close()

    def test_no_html_parse_mode_and_long_text_is_split(self):
        self.state.emit('test',OWNER,'<script> & '*1000)
        self.assertGreater(len(self.payloads()),1)
        for p in self.payloads():self.assertNotIn('parse_mode',p);self.assertLessEqual(len(p['text']),3500)

    def test_accidental_token_in_chat_is_not_a_keyword(self):
        self.bot.process(callback(1,'keywords:add'));self.bot.process(message(2,'123456:'+('a'*35)))
        self.assertFalse(any(c[0]=='POST' for c in self.api.calls))

    def test_malformed_callback_and_expired_prompt_are_safe(self):
        self.bot.process(callback(1,'keywords:scan'))
        self.state.set('pending:'+str(OWNER),{'kind':'keywords','expires':0})
        self.bot.process(message(2,'hello'));self.assertEqual(self.api.calls,[])

    def test_blocked_chat_does_not_block_other_outbound_messages(self):
        self.state.emit('a',1,'blocked');self.state.emit('b',OWNER,'ok')
        class T:
            calls=[]
            def call(self,method,data):
                if data['chat_id']==1:raise APIError('telegram_api_403')
                self.calls.append(data)
        t=T();self.state.flush(t);self.assertEqual(len(t.calls),1)
        self.assertEqual(self.state.db.execute('SELECT sent FROM outbound WHERE key=?',('a:0',)).fetchone()[0],-1)

    def test_rich_summary_becomes_one_readable_page_with_navigation(self):
        self.api.reply['/api/threats_watcher/summary/?keyword=Microsoft']=[{'summary_text':"<p class='mb-2' style='color:red'>Hello &amp; useful context.</p><div><strong>Tools:</strong> Vinci RAT</div>"+('<p>More context.</p>'*500)}]
        self.bot.process(callback(1,'summary:1'))
        first=self.payloads()[0]
        self.assertEqual(len(self.payloads()),1)
        self.assertNotIn('<p',first['text']);self.assertNotIn('style=',first['text'])
        self.assertIn('Hello & useful context.',first['text']);self.assertIn('Tools:',first['text'])
        self.assertLessEqual(len(first['text'].encode('utf-16-le'))//2,3500)
        actions=[b.get('callback_data') for row in first['reply_markup']['inline_keyboard'] for b in row]
        self.assertIn('summary:1:1',actions)

    def test_summary_next_page_remains_plain_and_bounded(self):
        self.api.reply['/api/threats_watcher/summary/?keyword=Microsoft']=[{'summary_text':'<p>Paragraph</p>'*600}]
        self.bot.process(callback(1,'summary:1:1'))
        payload=self.payloads()[0];self.assertIn('Trang 2/',payload['text'])
        self.assertNotRegex(payload['text'],r'</?[a-zA-Z][^>]*>')

    def test_html_conversion_preserves_lists_and_ignores_scripts_and_css(self):
        text=plain_text('<style>.hide{color:red}</style><h2>Heading</h2><p>A &amp; B</p><ul><li>One</li><li>Two</li></ul><script>steal()</script><table><tr><td>Key</td><td>Value</td></tr></table>')
        for wanted in ['Heading','A & B','• One','• Two','Key | Value']:self.assertIn(wanted,text)
        for unwanted in ['<h2>','color:red','steal()']:self.assertNotIn(unwanted,text)
        self.assertEqual(plain_text('&amp;lt;p&amp;gt;Hello&amp;lt;/p&amp;gt;'),'Hello')

    def test_utf16_chunks_do_not_break_emojis(self):
        text='😀'*4000
        pages=text_pages(text,2400)
        self.assertEqual(''.join(pages),text)
        for page in pages:self.assertLessEqual(len(page.encode('utf-16-le'))//2,2400)

    def test_validation_is_human_text_not_raw_json(self):
        text=validation_message({'name':['This field must be unique.']})
        self.assertIn('đã có',text);self.assertNotIn('{',text)

    def test_alert_statuses_are_vietnamese(self):
        self.api.reply['/api/dns_finder/alert/?page_size=8']={'results':[{'id':8,'status':'pending','dns_twisted':{'domain_name':'lookalike.example'}}]}
        self.bot.process(callback(1,'alerts'))
        self.assertIn('Chờ xem xét',self.payloads()[0]['text']);self.assertNotIn('pending',self.payloads()[0]['text'])

    def test_old_queued_html_is_cleaned_before_delivery(self):
        self.state.emit('old',OWNER,"<p class='x'>Readable</p>")
        self.state.flush(self.tg)
        self.assertEqual(self.tg.calls[0][1]['text'],'Readable')

    def test_network_error_does_not_reveal_auth_or_url(self):
        client=WatcherAPI('http://watcher:9002','secret-token')
        with patch.object(client.session,'request',side_effect=requests.ConnectionError('http://example/secret-token')):
            with self.assertRaises(APIError) as exc:client.get('/api/test/')
        self.assertNotIn('secret-token',str(exc.exception))


if __name__=='__main__':unittest.main(verbosity=2)
