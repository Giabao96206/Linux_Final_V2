#!/usr/bin/env python3
"""Provision a restricted Watcher API identity. Never print either bot credential."""
import argparse
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser()
p.add_argument('--allow', help='Explicit HUMAN Telegram User IDs, comma separated')
p.add_argument('--rotate', action='store_true', help='Revoke only this managed service account API tokens')
args = p.parse_args()
path = root / '.env.telegram'
cfg = {}
if path.exists():
    for line in path.read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key,value=line.split('=',1);cfg[key.strip()]=value.strip().strip('\"\'')
token=next((cfg.get(k,'') for k in ('TELEGRAM_BOT_TOKEN','BOT_TELE_TOKEN','BOT_TELE_TELE') if cfg.get(k)), '')
if not token:raise SystemExit('Điền BOT_TELE_TOKEN hoặc TELEGRAM_BOT_TOKEN trong Watcher/.env.telegram trước.')
if args.allow is not None:
    values=[v.strip() for v in args.allow.split(',') if v.strip()]
    if not all(v.isdigit() and int(v)>0 for v in values):raise SystemExit('--allow cần User ID số dương.')
    cfg['TELEGRAM_ALLOWED_USER_IDS']=','.join(values)
# No owner is inferred from a bot ID, username, or the first person who messages it.
cfg.setdefault('TELEGRAM_ALLOWED_USER_IDS','')
if not cfg.get('WATCHER_BOT_API_TOKEN') or args.rotate:
    code='''import os,json
os.environ['WATCHER_CONTINUOUS']='0';os.environ.setdefault('DJANGO_SETTINGS_MODULE','watcher.settings')
from unittest.mock import patch
with patch('apscheduler.schedulers.background.BackgroundScheduler.start'):
 import django;django.setup()
from django.contrib.auth.models import User,Permission
from django.contrib.auth.hashers import make_password
from knox.models import AuthToken
u,created=User.objects.get_or_create(username='_watcher_telegram_service',defaults={'first_name':'Watcher Telegram bot','password':make_password(None)})
if u.is_staff or u.is_superuser or u.first_name!='Watcher Telegram bot' or u.has_usable_password():
 raise RuntimeError('Existing identity is not the managed Telegram service')
models={'threats_watcher':['monitoredkeyword','source','bannedword'],'dns_finder':['dnsmonitored','phishingreport'],
        'site_monitoring':['site'],'data_leak':['keyword'],'common':['legitimatedomain']}
ids=[]
for app,names in models.items():
 for model in names:
  ids.extend(Permission.objects.filter(content_type__app_label=app,codename__in=[a+'_'+model for a in ('view','add','change','delete')]).values_list('id',flat=True))
for app,names in {'dns_finder':['alert','dnstwisted'],'data_leak':['alert'],'site_monitoring':['alert'],
                  'cyber_watch':['cvealert','ransomwaregroup','ransomwarevictim'],'threats_watcher':['summary']}.items():
 ids.extend(Permission.objects.filter(content_type__app_label=app,codename__in=['view_'+m for m in names]).values_list('id',flat=True))
u.user_permissions.set(ids)
AuthToken.objects.filter(user=u).delete()
obj,key=AuthToken.objects.create(u,expiry=None)
print(json.dumps({'token':key}),flush=True)
os._exit(0)
'''
    reply=subprocess.run(['docker','compose','--env-file','.env.vm','-f','compose.vm.yml','exec','-T','watcher','python','-'],input=code,text=True,capture_output=True,cwd=root)
    if reply.returncode:raise SystemExit('Không cấp được API token. Kiểm tra Docker/migration; thông tin đăng nhập không được in ra.')
    try:cfg['WATCHER_BOT_API_TOKEN']=json.loads(reply.stdout)['token']
    except (ValueError,KeyError):raise SystemExit('Không đọc được kết quả cấp API token.')
cfg['TELEGRAM_BOT_TOKEN']=token
for key in ('BOT_TELE_TOKEN','BOT_TELE_TELE'):cfg.pop(key,None)
cfg.setdefault('WATCHER_SERVER_URL','http://watcher:9002')
cfg.setdefault('WATCHER_WEB_URL','http://100.125.161.12:9002/')
content='\n'.join(k+'='+v for k,v in cfg.items())+'\n'
tmp=path.with_name('.env.telegram.tmp')
fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
with os.fdopen(fd,'w') as f:f.write(content)
tmp.chmod(0o600);tmp.replace(path);path.chmod(0o600)
print('Đã cấu hình .env.telegram và tài khoản API dịch vụ; token không được hiển thị.')
print('Số tài khoản Telegram được cấp quyền:',len([v for v in cfg['TELEGRAM_ALLOWED_USER_IDS'].split(',') if v]))
if not cfg['TELEGRAM_ALLOWED_USER_IDS']:print('Danh sách rỗng: bot chỉ phục vụ /id cho đến khi chủ máy cấp quyền.')
