import hashlib
import secrets
from django.core.management.base import BaseCommand, CommandError
from threats_watcher.models import ClusterWorker
from threats_watcher.cluster import EXCLUDED_OWNERS


class Command(BaseCommand):
    help = 'Create/rotate a per-machine worker secret, or revoke a worker.'

    def add_arguments(self, parser):
        parser.add_argument('--name', required=True)
        parser.add_argument('--owner', default='')
        parser.add_argument('--ip', default=None)
        parser.add_argument('--local', action='store_true')
        parser.add_argument('--revoke', action='store_true')

    def handle(self, *args, **options):
        if options['owner'].split('@')[0] in EXCLUDED_OWNERS:
            raise CommandError('This account is excluded from the Watcher worker group.')
        if options['revoke']:
            ClusterWorker.objects.filter(name=options['name']).update(enabled=False)
            self.stdout.write('revoked')
            return
        secret = secrets.token_hex(32)
        ClusterWorker.objects.update_or_create(name=options['name'], defaults={
            'owner': options['owner'].split('@')[0], 'tailscale_ip': options['ip'],
            'is_local': options['local'], 'enabled': True,
            'secret_hash': hashlib.sha256(secret.encode()).hexdigest()})
        self.stdout.write(secret)
