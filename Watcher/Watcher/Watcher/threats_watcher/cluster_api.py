import hashlib
import hmac
from datetime import timedelta

from django.db.models import Count
from django.utils import timezone
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied, ValidationError
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import ClusterWorker, ClusterTask
from . import cluster


class WorkerAuthentication(BaseAuthentication):
    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if len(parts) != 2 or parts[0] != b'Worker':
            raise AuthenticationFailed('Worker secret required.')
        try:
            secret = parts[1].decode('ascii')
        except UnicodeError:
            raise AuthenticationFailed('Invalid worker secret.')
        if len(secret) != 64:
            raise AuthenticationFailed('Invalid worker secret.')
        hashed = hashlib.sha256(secret.encode()).hexdigest()
        worker = ClusterWorker.objects.filter(secret_hash=hashed).first()
        if not worker or not hmac.compare_digest(worker.secret_hash, hashed):
            raise AuthenticationFailed('Invalid worker secret.')
        if not worker.enabled or worker.owner in cluster.EXCLUDED_OWNERS:
            raise PermissionDenied('Worker disabled.')
        return worker, None

    def authenticate_header(self, request):
        return 'Worker'


class AllowedWorker(BasePermission):
    def has_permission(self, request, view):
        return isinstance(request.user, ClusterWorker) and request.user.enabled


def worker_metadata(info):
    if not isinstance(info,dict):raise ValidationError('Invalid worker info.')
    legacy=[kind for kind in cluster.KINDS if kind!='phishing_hunt']
    capabilities=info.get('capabilities',legacy)
    if not isinstance(capabilities,list):raise ValidationError('Invalid worker capabilities.')
    try:
        stats={key:max(0,min(2**50,int(info.get(key,0)))) for key in ('cached_tasks','pending_results','rejected_results','outbox_bytes')}
        protocol=2 if int(info.get('protocol',1))>=2 else 1
    except (ValueError,TypeError,OverflowError):raise ValidationError('Invalid worker counters.')
    return {'hostname':str(info.get('hostname',''))[:120], 'platform':str(info.get('platform',''))[:50],
            'protocol':protocol,'capabilities':[kind for kind in capabilities if kind in cluster.KINDS],**stats}


class WorkerEndpoint(APIView):
    authentication_classes = [WorkerAuthentication]
    permission_classes = [AllowedWorker]

    def post(self, request, operation):
        if not cluster.enabled():
            return Response({'error': 'cluster_not_enabled'}, status=503)
        if int(request.META.get('CONTENT_LENGTH') or 0) > 40 * 1024 * 1024:
            return Response({'error': 'result_too_large'}, status=413)
        data = request.data
        if not isinstance(data, dict):
            raise ValidationError('JSON object required.')
        worker = request.user
        if operation in ('catalog', 'sync'):
            from .cluster_sync import catalog, ingest
            if operation == 'catalog':
                info = data.get('info', {})
                if not isinstance(info, dict):
                    raise ValidationError('Invalid worker info.')
                worker.info=worker_metadata(info)
                ClusterWorker.objects.filter(pk=worker.pk).update(info=worker.info)
                return Response(catalog(worker))
            try:
                return Response(ingest(worker, data))
            except (ValueError, TypeError, KeyError, OSError) as exc:
                return Response({'error': str(exc)[:160]}, status=400)
        if operation == 'claim':
            info = data.get('info', {})
            if not isinstance(info, dict):
                raise ValidationError('Invalid worker info.')
            worker.info=worker_metadata(info)
            ClusterWorker.objects.filter(pk=worker.pk).update(last_seen=timezone.now(),info=worker.info)
            task = cluster.claim(worker)
            return Response({'job': cluster.job_payload(task) if task else None})
        try:
            task_id = int(data.get('id'))
        except (TypeError, ValueError):
            raise ValidationError('Task ID required.')
        token = data.get('lease_token', '')
        if operation == 'heartbeat':
            ok = cluster.heartbeat(worker, task_id, token)
            return Response({'valid': ok}, status=200 if ok else 409)
        if operation == 'complete':
            try:
                summary = cluster.complete(worker, task_id, token, data.get('result'), data.get('error', ''), data.get('retry_after', 0))
            except ValueError as exc:
                return Response({'error': str(exc)}, status=409 if str(exc) == 'stale_lease' else 400)
            return Response({'accepted': True, 'summary': summary})
        return Response(status=404)


class ClusterStatus(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        now = timezone.now()
        workers = []
        for worker in ClusterWorker.objects.all().order_by('-is_local', 'name'):
            if worker.owner in cluster.EXCLUDED_OWNERS:
                continue
            workers.append({'name': worker.name, 'owner': worker.owner, 'tailscale_ip': worker.tailscale_ip,
                            'enabled': worker.enabled, 'is_local': worker.is_local,
                            'online': bool(worker.last_seen and worker.last_seen > now - timedelta(seconds=90)),
                            'last_seen': worker.last_seen, 'kind': worker.last_kind, 'task': worker.current_task,
                            'completed': worker.completed, 'failures': worker.failures,
                            'local_queue': {key: worker.info.get(key, 0) for key in ('cached_tasks', 'pending_results', 'rejected_results', 'outbox_bytes')},
                            'capabilities': cluster.supported_kinds(worker), 'protocol': worker.info.get('protocol',1)})
        return Response({'enabled': cluster.enabled(), 'workers': workers,
                         'tasks': list(ClusterTask.objects.values('kind', 'state').annotate(total=Count('id'))),
                         'completed': ClusterTask.objects.filter(completed__gt=0).count()})
