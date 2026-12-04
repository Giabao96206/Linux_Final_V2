"""Private Telegram menus for Watcher. Uses existing API permissions and scan queues."""
import argparse
import json
import logging
import os
from pathlib import Path
import re
import signal
import sqlite3
import threading
import time
import uuid
from urllib.parse import urlsplit, urlencode
from datetime import datetime

import requests
from telegram_text import plain_text, text_pages, date_label, article_info, STATUS, SEVERITY, validation_message

log = logging.getLogger('watcher.telegram')
STOP = threading.Event()
KEYWORDS = '/api/threats_watcher/monitored-keywords/'
DOMAINS = '/api/dns_finder/dns_monitored/'
SOURCES = '/api/threats_watcher/source/'
SITES = '/api/site_monitoring/site/'
ALERTS = '/api/dns_finder/alert/'
PHISHING = '/api/dns_finder/phishing-reports/'
LEAKS = '/api/data_leak/keyword/'
TOKEN_PATTERN = re.compile(r'\b\d{5,}:[A-Za-z0-9_-]{20,}\b')
CONTROL = {
    'keywords': (KEYWORDS, 'TỪ KHÓA RSS', 'name'),
    'domains': (DOMAINS, 'TÊN MIỀN BẢO VỆ', 'domain_name'),
    'sources': (SOURCES, 'NGUỒN RSS', 'url'),
    'sites': (SITES, 'WEBSITE THEO DÕI', 'domain_name'),
    'leaks': (LEAKS, 'TỪ KHÓA RÒ RỈ', 'name'),
    'legitimate': ('/api/common/legitimate_domains/', 'TÊN MIỀN HỢP LỆ', 'domain_name'),
    'banned': ('/api/threats_watcher/bannedword/', 'TỪ LOẠI TRỪ', 'name'),
}


def epoch(value):
    try: return datetime.fromisoformat(str(value).replace('Z', '+00:00')).timestamp()
    except (ValueError, TypeError, OverflowError): return 0



class APIError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class WatcherAPI:
    def __init__(self, base, token):
        parts = urlsplit(base)
        if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
            raise ValueError('WATCHER_SERVER_URL không hợp lệ')
        self.base = base.rstrip('/')
        self.session = requests.Session()
        self.session.headers['Authorization'] = 'Token ' + token

    def call(self, method, path, data=None):
        if not path.startswith('/api/'): raise ValueError('API path required')
        try:
            r = self.session.request(method, self.base + path, json=data, timeout=(5, 40), allow_redirects=False)
        except requests.RequestException:
            raise APIError('Máy chủ đang tạm không phản hồi. Tôi chưa xác nhận được yêu cầu đã được nhận; bạn có thể xem trạng thái rồi thử lại sau.') from None
        if method=='DELETE' and r.status_code==404: return {}
        if r.status_code==204: return {}
        if r.status_code >= 400 or r.is_redirect:
            if r.status_code == 400:
                try: detail = validation_message(r.json())[:700]
                except ValueError: detail = ''
                raise APIError('Mình chưa lưu được thông tin này.\n' + TOKEN_PATTERN.sub('[đã ẩn]', detail),status=400)
            raise APIError({401:'Bot chưa kết nối được tài khoản dịch vụ. Hãy báo chủ máy kiểm tra cấu hình.',403:'Tài khoản dịch vụ chưa có quyền thực hiện thao tác này.',404:'Không tìm thấy mục này; có thể mục đã được xóa.',429:'Hàng đợi đang bận. Bạn chờ một lát rồi thử lại nhé.'}.get(r.status_code,'Hệ thống đang gặp trục trặc. Bạn thử lại sau một lát nhé.'),status=r.status_code)
        try: return r.json()
        except ValueError: raise APIError('Watcher trả dữ liệu không hợp lệ.') from None

    def get(self, path): return self.call('GET', path)
    def post(self, path, data=None): return self.call('POST', path, data or {})
    def patch(self, path, data): return self.call('PATCH', path, data)
    def delete(self, path): return self.call('DELETE', path)

    def rows(self, path):
        data = self.get(path)
        return data.get('results', []) if isinstance(data, dict) else data


class TelegramAPI:
    def __init__(self, token):
        self.base = 'https://api.telegram.org/bot' + token + '/'
        self.session = requests.Session()

    def call(self, method, data):
        try:
            r = self.session.post(self.base + method, json=data, timeout=(5, 40))
            reply = r.json()
        except (requests.RequestException, ValueError):
            # requests exceptions can contain the entire URL, including the token.
            raise APIError('telegram_network_error') from None
        if not r.ok or not reply.get('ok'):
            code = reply.get('error_code', r.status_code)
            raise APIError('telegram_api_' + str(code))
        return reply.get('result')


class State:
    def __init__(self, path):
        path = Path(path);path.parent.mkdir(parents=True, exist_ok=True);path.parent.chmod(0o700)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''PRAGMA journal_mode=WAL;
          CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY,value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS updates(id INTEGER PRIMARY KEY,actor INTEGER,action TEXT);
          CREATE TABLE IF NOT EXISTS outbound(key TEXT PRIMARY KEY,payload TEXT NOT NULL,sent INTEGER DEFAULT 0);
          CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,chat INTEGER,kind TEXT,target INTEGER,
             scan_id TEXT,requested REAL,created REAL,done INTEGER DEFAULT 0);
        ''');self.db.commit();path.chmod(0o600)

    def get(self, key, default=None):
        r = self.db.execute('SELECT value FROM kv WHERE key=?',(key,)).fetchone()
        return json.loads(r[0]) if r else default

    def set(self, key, value):
        with self.db:self.db.execute('INSERT OR REPLACE INTO kv VALUES(?,?)',(key,json.dumps(value)))

    def seen(self, update): return bool(self.db.execute('SELECT 1 FROM updates WHERE id=?',(update,)).fetchone())

    def mark(self, update, actor, action):
        with self.db:self.db.execute('INSERT OR IGNORE INTO updates VALUES(?,?,?)',(update,actor,action[:80]))
        self.set('offset',update+1)

    def emit(self, key, chat, text, keyboard=None):
        # Plain text, no parse_mode; user input cannot inject Telegram HTML/Markdown.
        parts = text_pages(str(text),3500)
        with self.db:
            for i,part in enumerate(parts):
                payload={'chat_id':chat,'text':part,'link_preview_options':{'is_disabled':True}}
                if keyboard and i==len(parts)-1:payload['reply_markup']={'inline_keyboard':keyboard}
                self.db.execute('INSERT OR IGNORE INTO outbound(key,payload) VALUES(?,?)',(f'{key}:{i}',json.dumps(payload)))

    def flush(self, tg):
        rows=self.db.execute('SELECT * FROM outbound WHERE sent=0 ORDER BY rowid LIMIT 5').fetchall()
        for row in rows:
            try:
                payload=json.loads(row['payload'])
                # Clean web HTML already queued by an older bot version.
                if re.search(r'</(?:p|div|table|span|ul|ol|h[1-6])>|<(?:p|div|span)\s+(?:class|style)=',payload['text'],re.I):
                    payload['text']=plain_text(payload['text'])
                tg.call('sendMessage',payload)
            except APIError as exc:
                if str(exc) in ('telegram_api_400','telegram_api_403'):
                    with self.db:self.db.execute('UPDATE outbound SET sent=-1 WHERE key=?',(row['key'],))
                    continue
                raise
            with self.db:self.db.execute('UPDATE outbound SET sent=1 WHERE key=?',(row['key'],))
        # Keep update IDs, but age out sent message bodies to bound disk use.
        with self.db:self.db.execute('DELETE FROM outbound WHERE sent=1 AND rowid < (SELECT COALESCE(MAX(rowid),0)-500 FROM outbound)')

    def add_job(self, chat, kind, target, reply, requested=None):
        active=self.db.execute('SELECT id FROM jobs WHERE chat=? AND kind=? AND target=? AND done=0',(chat,kind,target)).fetchone()
        if active:return active[0]
        ident=uuid.uuid4().hex
        with self.db:self.db.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,0)',(ident,chat,kind,target,str(reply.get('scan_id','')),requested or time.time(),time.time()))
        return ident


def button(text, action): return {'text':text,'callback_data':action}
BACK = [[button('🏠 Menu chính','menu')]]


def defang(value):
    return str(value or '—').replace('https://','hxxps://').replace('http://','hxxp://').replace('.','[.]')


class Bot:
    def __init__(self, watcher, telegram, state, allowed, web_url=''):
        self.api,self.tg,self.state,self.allowed,self.web = watcher,telegram,state,set(allowed),web_url

    def menu(self):
        result=[[button('📰 Từ khóa RSS','keywords'),button('🌐 Tên miền bảo vệ','domains')],
                [button('📡 Nguồn RSS','sources'),button('⚠️ Miền phishing','phishing')],
                [button('🕸 Website theo dõi','sites'),button('🔎 Từ khóa rò rỉ','leaks')],
                [button('🔔 Cảnh báo','alerts'),button('🖥 Worker','workers')],
                [button('✅ Miền hợp lệ','legitimate'),button('🚫 Từ loại trừ','banned')],
                [button('🛡 CVE mới','cves'),button('🔒 Ransomware','ransomware')],
                [button('📊 Tổng quan','status'),button('❓ Hướng dẫn','help')]]
        if self.web:result.append([{'text':'🌍 Mở giao diện web','url':self.web}])
        return result

    def say(self, update, chat, text, keyboard=BACK):
        self.state.emit('update:'+str(update),chat,text,keyboard)

    def prompt(self, update, chat, kind, text, target=None):
        self.state.set('pending:'+str(chat),{'kind':kind,'target':target,'expires':time.time()+600})
        self.say(update,chat,text+'\nGửi /cancel để hủy.',[[button('Hủy','menu')]])

    def process(self, update):
        uid=update.get('update_id')
        if not isinstance(uid,int) or self.state.seen(uid):return
        cb=update.get('callback_query') or {}
        msg=cb.get('message') or update.get('message') or {}
        actor=cb.get('from') or msg.get('from') or {}
        chat=msg.get('chat') or {};ident=actor.get('id');chat_id=chat.get('id')
        private=chat.get('type')=='private' and ident==chat_id and isinstance(ident,int) and ident>0
        text=str(msg.get('text','')).strip();action=str(cb.get('data',''))
        if cb:
            try:self.tg.call('answerCallbackQuery',{'callback_query_id':cb['id']})
            except APIError:pass
        if not private:
            self.state.mark(uid,ident or 0,'ignored_non_private');return
        cmd=text.split()[0].split('@')[0] if text.startswith('/') else ''
        if cmd=='/id' and not cb:
            self.say(uid,chat_id,f'Telegram User ID của bạn: {ident}\nĐây là ID để điền TELEGRAM_ALLOWED_USER_IDS.',None)
            self.state.mark(uid,ident,'id');return
        if ident not in self.allowed:
            if cmd in ('/start','/menu'):
                self.say(uid,chat_id,f'Chưa được cấp quyền điều khiển Watcher.\nGửi /id và đưa User ID cho chủ máy.',None)
            self.state.mark(uid,ident,'denied');return
        try:
            if TOKEN_PATTERN.search(text):
                self.say(uid,chat_id,'Không gửi token vào cuộc trò chuyện. Điền token trực tiếp trong .env.telegram.')
            elif cb or cmd:
                self.state.set('pending:'+str(chat_id),None)
                if not action.startswith('confirm:'):self.state.set('delete:'+str(chat_id),None)
                action=action or {'/start':'menu','/menu':'menu','/cancel':'menu','/status':'status','/keywords':'keywords','/domains':'domains','/help':'help'}.get(cmd,'help')
                self.dispatch(uid,chat_id,action)
            else:
                pending=self.state.get('pending:'+str(chat_id))
                if pending and pending['expires']>time.time():
                    self.enter(uid,chat_id,pending['kind'],text,pending.get('target'))
                else:self.say(uid,chat_id,'Dùng /menu để chọn chức năng.',self.menu())
        except APIError as exc:
            self.say(uid,chat_id,str(exc)+'\nBạn có thể thử lại từ /menu.')
        except (ValueError,TypeError,KeyError,IndexError):
            self.say(uid,chat_id,'Mình chưa hiểu lựa chọn này hoặc nút đã hết hạn. Bạn gửi /menu để chọn lại nhé.')
        self.state.mark(uid,ident,action or 'input')

    def listing(self, uid, chat, kind, page=0):
        path,title,field=CONTROL[kind]
        compact=kind in ('keywords','sources')
        endpoint=path+('compact/' if compact else '')
        data=self.api.get(endpoint+'?'+urlencode({'page':page+1,'page_size':6}))
        rows=data.get('results',[]) if isinstance(data,dict) else data
        if not isinstance(data,dict):rows=rows[page*6:(page+1)*6]
        lines=[title];keyboard=[]
        for number,row in enumerate(rows,1):
            pk=int(row['id']);label=str(row.get(field,'—'));short=label[:30]
            shown=defang(label) if kind in ('sites',) else label
            lines.append(f'{page*6+number}. {shown[:180]}'+(f" · {row.get('occurrences',0)} bài" if kind=='keywords' else ''))
            if kind in ('keywords','domains'):
                keyboard.append([button('🔍 Quét '+short,kind+':scan:'+str(pk)),button('📄 Xem '+short,kind+':results:'+str(pk))])
            if kind=='keywords':keyboard.append([button('🧠 Tóm tắt '+short,'summary:'+str(pk))])
            keyboard.append([button('✏️ Sửa '+short,kind+':edit:'+str(pk)),button('🗑 Xóa '+short,kind+':delete:'+str(pk))])
        if not rows:lines.append('Chưa có dữ liệu.')
        nav=[]
        if page:nav.append(button('◀ Trước',kind+':page:'+str(page-1)))
        more=bool(data.get('next')) if isinstance(data,dict) else len(data)>(page+1)*6
        if more:nav.append(button('Sau ▶',kind+':page:'+str(page+1)))
        if nav:keyboard.append(nav)
        keyboard.append([button('➕ Thêm',kind+':add')])
        if kind in ('keywords','sources'):keyboard.append([button('🔍 Quét toàn bộ RSS','rss:all')])
        if kind=='sites':keyboard.append([button('📄 Cảnh báo website','site_alerts')])
        if kind=='leaks':keyboard.append([button('📄 Dấu hiệu rò rỉ','leak_alerts')])
        self.say(uid,chat,'\n'.join(lines),keyboard+BACK)

    def dispatch(self, uid, chat, action):
        bits=action.split(':');kind=bits[0]
        if kind in CONTROL:
            if len(bits)==1:return self.listing(uid,chat,kind)
            if bits[1]=='page':return self.listing(uid,chat,kind,max(0,min(100000,int(bits[2]))))
            if bits[1]=='add':
                hint={'keywords':'Nhập một từ khóa, ví dụ: Microsoft','domains':'Nhập tên miền cần bảo vệ, ví dụ: example.com',
                      'sources':'Nhập URL RSS công khai, ví dụ: https://example.com/feed',
                      'sites':'Nhập tên miền website cần theo dõi. Chỉ thêm website bạn muốn đưa vào hệ thống giám sát.',
                      'leaks':'Nhập từ khóa tìm dấu hiệu rò rỉ, ví dụ tên tổ chức hoặc địa chỉ email.',
                      'legitimate':'Nhập tên miền hợp lệ cần đưa vào danh sách tin cậy.',
                      'banned':'Nhập một từ cần loại trừ.'}[kind]
                return self.prompt(uid,chat,kind,hint)
            pk=int(bits[2])
            if pk<=0:raise ValueError('invalid id')
            if bits[1]=='scan' and kind in ('keywords','domains'):return self.scan(uid,chat,kind,pk)
            if bits[1]=='results' and kind in ('keywords','domains'):return self.results(uid,chat,kind,pk,max(0,int(bits[3])) if len(bits)>3 else 0)
            path,title,field=CONTROL[kind]
            if bits[1]=='edit':
                obj=self.api.get(path+str(pk)+'/')
                return self.prompt(uid,chat,kind,'Nhập giá trị mới thay cho: '+str(obj.get(field,'')),pk)
            if bits[1]=='delete':
                obj=self.api.get(path+str(pk)+'/');nonce=uuid.uuid4().hex[:12]
                self.state.set('delete:'+str(chat),{'kind':kind,'pk':pk,'nonce':nonce,'expires':time.time()+300})
                return self.say(uid,chat,'Xác nhận xóa '+str(obj.get(field,pk))+'? Dữ liệu liên quan có thể bị xóa theo.',[[button('Xác nhận xóa','confirm:'+nonce),button('Hủy','menu')]])
        if kind=='confirm':
            pending=self.state.get('delete:'+str(chat))
            if not pending or pending['expires']<time.time() or pending['nonce']!=bits[1]:raise ValueError('expired confirmation')
            self.api.delete(CONTROL[pending['kind']][0]+str(pending['pk'])+'/')
            self.state.set('delete:'+str(chat),None)
            return self.say(uid,chat,'✅ Đã xóa mục bạn chọn. Bạn muốn làm gì tiếp theo?')
        if action=='menu':return self.say(uid,chat,'👋 Watcher đang sẵn sàng.\nBạn muốn theo dõi từ khóa, kiểm tra tên miền hay xem cảnh báo? Chọn một mục bên dưới.',self.menu())
        if kind=='summary':
            pk=int(bits[1]);page=max(0,int(bits[2])) if len(bits)>2 else 0
            obj=self.api.get(KEYWORDS+str(pk)+'/')
            rows=self.api.rows('/api/threats_watcher/summary/?'+urlencode({'keyword':obj['name']}))
            if not rows:
                return self.say(uid,chat,'🧠 '+obj['name']+' chưa có bản tóm tắt được lưu. Bạn vẫn có thể xem các bài liên quan.',[[button('📰 Xem bài liên quan','keywords:results:'+str(pk))]]+BACK)
            summary=rows[0];pages=text_pages(plain_text(summary.get('summary_text','')),2400);page=min(page,len(pages)-1)
            text='🧠 Tóm tắt · '+obj['name']+'\nCập nhật: '+date_label(summary.get('updated_at') or summary.get('created_at'))+'\n\n'+pages[page]
            keys=[];nav=[]
            if page:nav.append(button('⬅ Trang trước',f'summary:{pk}:{page-1}'))
            if page+1<len(pages):nav.append(button('Trang tiếp ➡',f'summary:{pk}:{page+1}'))
            if nav:keys.append(nav);text+='\n\nTrang '+str(page+1)+'/'+str(len(pages))
            keys.append([button('📰 Bài liên quan','keywords:results:'+str(pk))])
            return self.say(uid,chat,text,keys+BACK)
        if action=='rss:all':return self.scan(uid,chat,'rss',0)
        if action=='workers':
            data=self.api.get('/api/cluster-status/');lines=['CÁC MÁY WORKER']
            for w in data.get('workers',[]):
                lines.append(f"{w['name']}: {'đang kết nối' if w.get('online') else 'chưa kết nối'} · {w.get('completed',0)} việc · {w.get('local_queue',{}).get('pending_results',0)} kết quả chờ (báo gần nhất)")
            return self.say(uid,chat,'\n'.join(lines))
        if action=='status':
            data=self.api.get(SOURCES+'continuous-status/');dns=self.api.get(DOMAINS+'statistics/')
            return self.say(uid,chat,f"TỔNG QUAN\nNguồn RSS: {data.get('rss_sources',0)}\nNguồn tự tìm: {data.get('discovered_sources',0)}\nTên miền bảo vệ: {dns.get('totalDnsMonitored',0)}\nCảnh báo tên miền: {dns.get('totalAlerts',0)}\nThu thập liên tục: {'bật' if data.get('enabled') else 'tắt'}")
        if action=='alerts:toggle':
            enabled=not self.state.get('alerts:'+str(chat),False)
            rows=self.api.rows(ALERTS+'?page_size=20')
            self.state.set('alert_cursor:'+str(chat),max((int(r['id']) for r in rows),default=0))
            self.state.set('alerts:'+str(chat),enabled)
            return self.say(uid,chat,'Nhận cảnh báo mới: '+('BẬT từ thời điểm hiện tại' if enabled else 'TẮT'))
        if action in ('cves','ransomware','site_alerts','leak_alerts'):
            paths={'cves':'/api/cyber_watch/cves/?page_size=6',
                   'ransomware':'/api/cyber_watch/ransomware/victims/?page_size=6',
                   'site_alerts':'/api/site_monitoring/alert/?page_size=6',
                   'leak_alerts':'/api/data_leak/alert/?page_size=6'}
            rows=self.api.rows(paths[action]);lines=[{'cves':'CVE MỚI','ransomware':'RANSOMWARE','site_alerts':'CẢNH BÁO WEBSITE','leak_alerts':'DẤU HIỆU RÒ RỈ'}[action]]
            for r in rows[:6]:
                if action=='cves':lines.append(str(r.get('cve_id',''))+' · '+SEVERITY.get(str(r.get('severity','')).upper(),'Chưa đánh giá')+'\n'+plain_text(r.get('description',''))[:350])
                elif action=='ransomware':
                    group=r.get('group') or {};group=group.get('name','chưa rõ') if isinstance(group,dict) else 'chưa rõ'
                    lines.append('\n'+plain_text(r.get('victim_name','Chưa rõ tên'))+'\nNhóm: '+str(group)+' · Quốc gia: '+str(r.get('country') or 'chưa rõ'))
                elif action=='site_alerts':
                    site=r.get('site') or {};name=site.get('domain_name','Chưa rõ website') if isinstance(site,dict) else 'Chưa rõ website'
                    change=plain_text(r.get('type','Có thay đổi cần xem xét'))
                    changes={'Web content change detected':'Nội dung trang đã thay đổi','IP address change detected':'Địa chỉ IP đã thay đổi','IP address changes detected':'Các địa chỉ IP đã thay đổi','Mail record detected':'Bản ghi thư điện tử đã thay đổi'}
                    lines.append('\n'+defang(name)+'\n'+changes.get(change,change)+'\nGhi nhận: '+date_label(r.get('created_at')))
                else:
                    keyword=r.get('keyword') or {};name=keyword.get('name','Chưa rõ từ khóa') if isinstance(keyword,dict) else 'Chưa rõ từ khóa'
                    lines.append('\nTừ khóa: '+str(name)+'\nNguồn: '+defang(r.get('url'))+'\nGhi nhận: '+date_label(r.get('created_at')))
            if not rows:lines.append('Chưa có dữ liệu.')
            return self.say(uid,chat,'\n'.join(lines))
        if action in ('phish:add','phish:search'):
            return self.prompt(uid,chat,action,'Nhập một tên miền nghi giả mạo.' if action=='phish:add' else 'Nhập một phần tên miền muốn tìm.')
        if action=='phishing':
            rows=self.api.rows(PHISHING+'?page_size=8')
            return self.say(uid,chat,'MIỀN BỊ BÁO CÁO PHISHING\n'+'\n'.join(defang(r.get('domain_name'))+' · '+str(r.get('source_name','')) for r in rows[:8]),[[button('➕ Thêm miền nghi giả','phish:add'),button('🔎 Tìm miền','phish:search')]]+BACK)
        if action=='alerts':
            rows=self.api.rows(ALERTS+'?page_size=8')
            lines=['CẢNH BÁO TÊN MIỀN MỚI NHẤT']
            for r in rows[:8]:lines.append('#'+str(r['id'])+' · '+defang((r.get('dns_twisted') or {}).get('domain_name'))+' · '+STATUS.get(r.get('status'),'Chưa phân loại'))
            return self.say(uid,chat,'\n'.join(lines),[[button('🔔 Bật/tắt nhận cảnh báo mới','alerts:toggle')]]+BACK)
        return self.say(uid,chat,'💬 Dùng Watcher ngay trong cuộc trò chuyện\n\n1. Chọn Từ khóa RSS hoặc Tên miền bảo vệ.\n2. Thêm mục cần theo dõi, rồi nhấn Quét.\n3. Tôi sẽ báo khi xử lý xong; bạn nhấn Xem kết quả để đọc tại đây.\n\nNội dung dài có nút Trang trước / Trang tiếp. Trong danh sách bài viết, nhấn Mở bài để đọc nguồn.\n\n/start hoặc /menu: chọn chức năng\n/cancel: hủy nhập\n/id: xem User ID của mình\n\nCần máy chủ hoạt động để dùng các chức năng này. Mục Mở web dành cho biểu đồ và cấu hình nâng cao.',self.menu())

    def enter(self, uid, chat, kind, text, target=None):
        if not text or len(text)>750:raise ValueError('invalid input')
        if kind=='phish:add':
            obj=self.api.post(PHISHING,{'domain_name':text})
            self.state.set('pending:'+str(chat),None)
            return self.say(uid,chat,'Đã thêm báo cáo thủ công: '+defang(obj.get('domain_name')))
        if kind=='phish:search':
            rows=self.api.rows(PHISHING+'?'+urlencode({'search':text,'page_size':10}))
            self.state.set('pending:'+str(chat),None)
            return self.say(uid,chat,'KẾT QUẢ PHISHING\n'+('\n'.join(defang(r.get('domain_name'))+' · '+str(r.get('source_name','')) for r in rows) or 'Chưa tìm thấy.'))
        path,title,field=CONTROL[kind]
        if target:obj=self.api.patch(path+str(target)+'/',{field:text});existing=False
        else:
            lookup=path+('compact/?'+urlencode({field:text}) if kind in ('keywords','sources') else '')
            rows=self.api.rows(lookup)
            existing=next((r for r in rows if str(r.get(field,'')).casefold()==text.casefold()),None)
            obj=existing or self.api.post(path,{field:text})
        self.state.set('pending:'+str(chat),None)
        key=int(obj['id']);keyboard=[[button('📋 Danh sách',kind)]]
        if kind in ('keywords','domains'):keyboard.insert(0,[button('🔍 Quét ngay',kind+':scan:'+str(key)),button('📄 Kết quả',kind+':results:'+str(key))])
        verb='Đã sửa' if target else 'Đã có' if existing else 'Đã thêm'
        self.say(uid,chat,f"✅ {verb.lower()}: {obj.get(field,text)}\nChọn bước tiếp theo bên dưới.",keyboard+BACK)

    def scan(self, uid, chat, kind, pk):
        jobkind='dns' if kind=='domains' else 'rss'
        active=self.state.db.execute('SELECT id FROM jobs WHERE chat=? AND kind=? AND target=? AND done=0',(chat,jobkind,pk)).fetchone()
        if active:return self.say(uid,chat,'Lượt quét này đã được yêu cầu. Bot sẽ báo khi kết thúc.')
        requested=time.time()
        if kind=='domains':reply=self.api.post(DOMAINS+str(pk)+'/scan/')
        elif kind=='keywords':reply=self.api.post(KEYWORDS+str(pk)+'/scan-now/')
        else:reply=self.api.post(KEYWORDS+'scan-all/')
        self.state.add_job(chat,jobkind,pk,reply,requested=requested)
        self.say(uid,chat,'⏳ Đã nhận yêu cầu quét.\nCác máy đang tham gia sẽ xử lý và tôi sẽ báo khi xong. Trong lúc chờ, bạn vẫn có thể chọn chức năng khác.')

    def results(self, uid, chat, kind, pk, page=0):
        keys=[];nav=[]
        if kind=='keywords':
            obj=self.api.get(KEYWORDS+str(pk)+'/')
            articles=[a for a in (article_info(raw) for raw in obj.get('posturls',[])) if a]
            total=len(articles);pages=max(1,(total+4)//5);page=min(page,pages-1)
            subset=articles[page*5:(page+1)*5]
            lines=['📰 Bài liên quan · '+obj['name'],f"Đã ghi nhận {obj.get('occurrences',total)} bài khớp từ khóa."]
            for i,a in enumerate(subset,1):
                lines.append(f"\n{page*5+i}. {a['title']}\n{a['domain']} · {a['date']}")
                keys.append([{'text':f"📖 Mở bài {page*5+i} · {a['domain'][:32]}",'url':a['url']}])
            if not subset:lines.append('Chưa có bài khớp. Bạn có thể thêm nguồn RSS hoặc yêu cầu quét lại.')
        else:
            obj=self.api.get(DOMAINS+str(pk)+'/')
            data=self.api.get('/api/dns_finder/dns_twisted/?'+urlencode({'page_size':6,'page':page+1,'dns_monitored':pk}))
            rows=data.get('results',[]) if isinstance(data,dict) else data
            total=data.get('count',len(rows)) if isinstance(data,dict) else len(rows);pages=max(1,(total+5)//6)
            lines=['🔎 Tên miền tương tự · '+obj['domain_name'],f'Đã ghi nhận {total} tên miền cần xem xét.']
            for i,r in enumerate(rows,1):lines.append(f"{page*6+i}. {defang(r.get('domain_name'))}")
            if not rows:lines.append('Chưa ghi nhận tên miền tương tự. Kết quả quét không khẳng định tên miền đó an toàn tuyệt đối.')
            else:lines.append('\nTên giống nhau chưa đủ để kết luận giả mạo. Hãy xem xét từng cảnh báo.')
        if page:nav.append(button('⬅ Trang trước',f'{kind}:results:{pk}:{page-1}'))
        if page+1<pages:nav.append(button('Trang tiếp ➡',f'{kind}:results:{pk}:{page+1}'))
        if nav:keys.append(nav)
        keys.append([button('🔄 Quét lại',kind+':scan:'+str(pk)),button('📋 Danh sách',kind)])
        if pages>1:lines.append(f'\nTrang {page+1}/{pages}')
        self.say(uid,chat,'\n'.join(lines),keys+BACK)

    def check_jobs(self):
        for row in self.state.db.execute('SELECT * FROM jobs WHERE done=0 ORDER BY created LIMIT 10').fetchall():
            if row['chat'] not in self.allowed:continue
            if time.time()-row['created']>86400:
                state='timeout';info='Lượt quét chưa hoàn tất sau 24 giờ. Xem trạng thái worker và thử lại.'
            elif row['kind']=='dns':
                try:data=self.api.get(DOMAINS+str(row['target'])+'/scan/')
                except APIError as exc:
                    if exc.status!=404:raise
                    self.state.emit('scan:'+row['id'],row['chat'],'Mục tên miền đã bị xóa; ngừng theo dõi lượt quét này.',BACK)
                    with self.state.db:self.state.db.execute('UPDATE jobs SET done=1 WHERE id=?',(row['id'],))
                    continue
                state=data.get('state');info='Quét tên miền: '+str(data.get('domain_name',''))+'\nCảnh báo mới: '+str(data.get('new_alerts',0))+'\nTổng cảnh báo: '+str(data.get('total_alerts',0))
                if epoch(data.get('finished_at'))>=row['requested']:state='completed'
                elif state=='completed':continue
                elif state=='failed' and epoch(data.get('requested_at'))<row['requested']:continue
            else:
                jobs=self.api.get(KEYWORDS+'scan-status/')
                data=next((j for j in jobs if str(j.get('scan_id'))==row['scan_id']),None)
                if not data:
                    target=row['target'] or None
                    data=next((j for j in jobs if j.get('keyword_id')==target and epoch(j.get('requested_at'))>=row['requested']),None)
                if not data:continue
                state=data.get('state');info=f"Quét RSS: {dict(completed='hoàn tất', failed='thất bại').get(state,state)}\nNguồn đã kiểm tra: {data.get('sources_checked',0)}/{data.get('sources_total',0)}\nBài khớp mới: {data.get('new_articles',0)}"
            if state in ('completed','failed','timeout'):
                controls=[[button('📄 Xem kết quả',('domains' if row['kind']=='dns' else 'keywords')+':results:'+str(row['target']))]] if row['target'] else [[button('📋 Từ khóa RSS','keywords')]]
                self.state.emit('scan:'+row['id'],row['chat'],info,controls+BACK)
                with self.state.db:self.state.db.execute('UPDATE jobs SET done=1 WHERE id=?',(row['id'],))

    def check_alerts(self):
        chats=[chat for chat in self.allowed if self.state.get('alerts:'+str(chat),False)]
        if not chats:return
        rows=self.api.rows(ALERTS+'?page_size=20')
        for chat in chats:
            cursor=self.state.get('alert_cursor:'+str(chat),0)
            fresh=[r for r in rows if int(r['id'])>cursor]
            if not fresh:continue
            maximum=max(int(r['id']) for r in fresh)
            text='CẢNH BÁO TÊN MIỀN MỚI\n'+'\n'.join('#'+str(r['id'])+' · '+defang((r.get('dns_twisted') or {}).get('domain_name')) for r in fresh[:8])
            if len(fresh)>8:text+='\nXem các mục còn lại trong menu Cảnh báo hoặc trên web.'
            self.state.emit('alert:'+str(chat)+':'+str(maximum),chat,text,BACK)
            self.state.set('alert_cursor:'+str(chat),maximum)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--check-config',action='store_true');args=parser.parse_args()
    token=(os.environ.get('TELEGRAM_BOT_TOKEN') or os.environ.get('BOT_TELE_TOKEN') or os.environ.get('BOT_TELE_TELE') or '').strip()
    raw=os.environ.get('TELEGRAM_ALLOWED_USER_IDS','').strip()
    try:allowed={int(v.strip()) for v in raw.split(',') if v.strip()};assert all(v>0 for v in allowed)
    except (ValueError,AssertionError):raise SystemExit('TELEGRAM_ALLOWED_USER_IDS phải là User ID số dương, phân cách bằng dấu phẩy.')
    if not re.fullmatch(r'\d{5,}:[A-Za-z0-9_-]{20,}',token):raise SystemExit('Điền TELEGRAM_BOT_TOKEN trong .env.telegram trước.')
    api_token=os.environ.get('WATCHER_BOT_API_TOKEN','').strip()
    if not api_token:raise SystemExit('Chạy python3 scripts/setup_telegram.py để cấp API token dịch vụ.')
    if args.check_config:
        print('Token đã có; người được phép:',len(allowed));print('Danh sách rỗng: chỉ /id khả dụng.' if not allowed else 'Cấu hình hợp lệ.');return
    os.umask(0o077);logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    signal.signal(signal.SIGTERM,lambda *_:STOP.set());signal.signal(signal.SIGINT,lambda *_:STOP.set())
    state=State(os.environ.get('TELEGRAM_STATE_PATH','/var/lib/watcher-telegram/state.sqlite3'))
    tg=TelegramAPI(token);bot=Bot(WatcherAPI(os.environ.get('WATCHER_SERVER_URL','http://watcher:9002'),api_token),tg,state,allowed,os.environ.get('WATCHER_WEB_URL',''))
    if not allowed:log.info('Discovery mode: only /id; configure allowed HUMAN user IDs to enable controls')
    last_jobs=0;registered=False
    while not STOP.is_set():
        try:
            if not registered:
                me=tg.call('getMe',{})
                if me.get('id') in allowed:raise APIError('Allowed IDs contain the BOT ID; use the human ID from /id')
                log.info('Telegram bot ready @%s; authorized human accounts: %s',me.get('username',''),len(allowed))
                tg.call('setMyCommands',{'commands':[{'command':c,'description':d} for c,d in [('start','Mở menu Watcher'),('menu','Menu chức năng'),('id','Xem Telegram User ID'),('status','Tổng quan hệ thống'),('cancel','Hủy nhập')]]});registered=True
            state.flush(tg)
            if time.monotonic()-last_jobs>10:
                try:bot.check_jobs();bot.check_alerts()
                except APIError:log.warning('Watcher API temporarily unavailable; scan notifications retained')
                last_jobs=time.monotonic()
            updates=tg.call('getUpdates',{'offset':state.get('offset',0),'timeout':5,'allowed_updates':['message','callback_query']})
            for update in updates:bot.process(update)
        except APIError as exc:
            log.warning('%s',str(exc));STOP.wait(5)
        except Exception as exc:
            # Never print request bodies, response URLs or exception chains containing secrets.
            log.error('Bot operation failed (%s); pending state retained',type(exc).__name__);STOP.wait(5)
    state.db.close()


if __name__=='__main__':main()
