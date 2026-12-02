#!/usr/bin/env python3
"""Run on the central machine; enrollment files are private and never committed."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('--owner', default='tranvangiabao96206')
parser.add_argument('--exclude', default='hn090520112')
parser.add_argument('--expected-machines', type=int, default=5)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
status = json.loads(subprocess.check_output(['tailscale', 'status', '--json']))
users = status.get('User', {})
def owner(node):
    return str(users.get(str(node.get('UserID')), {}).get('LoginName', '')).split('@')[0]
main = status['Self']
if owner(main) != args.owner:
    raise SystemExit('Run this command on the designated central owner machine.')
peers = [p for p in status.get('Peer', {}).values() if owner(p) != args.exclude]
nodes = [main] + peers
if len(nodes) != args.expected_machines:
    raise SystemExit(f'Expected {args.expected_machines} approved machines; found {len(nodes)}. Check the Tailscale roster before enrollment.')
server_ip = next(ip for ip in main['TailscaleIPs'] if ':' not in ip)
private = root / '.worker-secrets'; private.mkdir(mode=0o700, exist_ok=True); private.chmod(0o700)
config = []
for node in nodes:
    ip = next(ip for ip in node['TailscaleIPs'] if ':' not in ip)
    name = node['DNSName'].split('.')[0]
    config.append({'name': name, 'owner': owner(node), 'ip': ip, 'local': node['ID'] == main['ID']})
# Django executes inside the central container. Only secret hashes are stored there.
program = '''import os,json,secrets,hashlib
os.environ['WATCHER_CONTINUOUS']='0';os.environ.setdefault('DJANGO_SETTINGS_MODULE','watcher.settings')
import django;django.setup()
from threats_watcher.models import ClusterWorker
items=json.loads(CONFIG)
result=[]
for item in items:
    secret=secrets.token_hex(32)
    ClusterWorker.objects.update_or_create(name=item['name'], defaults={'owner':item['owner'],'tailscale_ip':item['ip'],'is_local':item['local'],'enabled':True,'secret_hash':hashlib.sha256(secret.encode()).hexdigest()})
    result.append(dict(item,secret=secret))
ClusterWorker.objects.filter(owner=EXCLUDED).update(enabled=False)
print(json.dumps(result))
'''
program = 'CONFIG=' + repr(json.dumps(config)) + '\nEXCLUDED=' + repr(args.exclude) + '\n' + program
cmd = ['docker','compose','--env-file','.env.vm','-f','compose.vm.yml','exec','-T','watcher','python','-']
reply = subprocess.run(cmd, input=program, text=True, capture_output=True, cwd=root)
if reply.returncode:
    raise SystemExit('Enrollment failed. Run migrations first and check Docker access. No secrets were printed.')
result = json.loads(reply.stdout)
for item in result:
    url = 'http://watcher:9002' if item['local'] else f'http://{server_ip}:9002'
    text = f'WATCHER_SERVER_URL={url}\nWATCHER_WORKER_SECRET={item["secret"]}\nWATCHER_CONCURRENCY=2\n'
    path = private / (item['name'] + '.env')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd,'w') as f:f.write(text)
    path.chmod(0o600)
    if item['local']:
        shutil.copyfile(path, root / '.env.worker-central'); (root / '.env.worker-central').chmod(0o600)
    print(f'{item["name"]}: private configuration written; '+('central + worker' if item['local'] else 'waiting for client to start'))
roster = [{k:v for k,v in item.items() if k!='secret'} for item in result]
(private/'roster.json').write_text(json.dumps(roster,ensure_ascii=False,indent=2)+'\n');(private/'roster.json').chmod(0o600)
# Preserve every existing environment value, only add the Tailscale IP to allowed hosts.
env = root/'.env.vm'
lines = env.read_text().splitlines(); updated=False
for i,line in enumerate(lines):
    if line.startswith('ALLOWED_HOSTS='):
        hosts=line.split('=',1)[1].split(',')
        for hostname in (server_ip, 'watcher'):
            if hostname not in hosts:hosts.append(hostname)
        lines[i]='ALLOWED_HOSTS='+','.join(hosts);updated=True
if not updated:lines.append('ALLOWED_HOSTS=localhost,127.0.0.1,watcher,'+server_ip)
env.write_text('\n'.join(lines)+'\n');env.chmod(0o600)
print('Send each machine only its own .env file privately. Do not put .worker-secrets on GitHub.')
