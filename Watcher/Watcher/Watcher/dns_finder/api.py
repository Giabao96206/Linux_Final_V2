import logging
from .models import DnsMonitored, DnsTwisted, Alert, KeywordMonitored

logger = logging.getLogger('watcher.dns_finder')
from rest_framework import viewsets, permissions, status
from rest_framework.views import APIView
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.pagination import PageNumberPagination
from django.db.models import Prefetch
from django.utils import timezone
from datetime import timedelta
from .serializers import AlertSerializer, DnsMonitoredSerializer, DnsTwistedSerializer, \
    MISPSerializer, KeywordMonitoredSerializer
from .threats import get_unified_threats
from common.bulk import BulkActionMixin, BulkCreateMixin, normalize_domain
from .scan_jobs import start_scan, get_scan, get_scans, ScanQueueFull


# Pagination
class StandardResultsSetPagination(PageNumberPagination):
    page_size = 100
    page_size_query_param = 'page_size'
    max_page_size = 1000


# DnsMonitored Viewset
class DnsMonitoredViewSet(BulkCreateMixin, BulkActionMixin, viewsets.ModelViewSet):
    bulk_field = 'domain_name'
    bulk_normalizer = staticmethod(normalize_domain)
    permission_classes = [
        permissions.DjangoModelPermissions
    ]
    serializer_class = DnsMonitoredSerializer
    pagination_class = StandardResultsSetPagination

    @action(detail=True, methods=['get', 'post'], permission_classes=[permissions.IsAuthenticated], url_path='scan')
    def scan(self, request, pk=None):
        required = 'change' if request.method == 'POST' else 'view'
        if not request.user.has_perm(f'dns_finder.{required}_dnsmonitored'):
            return Response({'code': 'scan_permission_denied'}, status=status.HTTP_403_FORBIDDEN)
        domain = self.get_object()
        from threats_watcher.cluster import enabled as cluster_enabled, enqueue
        if cluster_enabled():
            task = enqueue('dns_twist', domain.pk, {'domain_id': domain.pk, 'domain_name': domain.domain_name}, priority=request.method == 'POST')
            return Response(_cluster_dns_snapshot(task), status=202 if request.method == 'POST' else 200)
        if request.method == 'GET':
            return Response(get_scan(domain.pk))
        try:
            job, created = start_scan(domain)
        except ScanQueueFull:
            return Response({'code': 'scan_queue_full'}, status=status.HTTP_429_TOO_MANY_REQUESTS)
        return Response(job, status=status.HTTP_202_ACCEPTED if created else status.HTTP_200_OK)

    @action(detail=False, methods=['get'], permission_classes=[permissions.IsAuthenticated], url_path='scan-statuses')
    def scan_statuses(self, request):
        if not request.user.has_perm('dns_finder.view_dnsmonitored'):
            return Response({'code': 'scan_permission_denied'}, status=status.HTTP_403_FORBIDDEN)
        from threats_watcher.cluster import enabled as cluster_enabled
        if cluster_enabled():
            from threats_watcher.models import ClusterTask
            return Response({'scans': [_cluster_dns_snapshot(t) for t in ClusterTask.objects.filter(kind='dns_twist')]})
        return Response({'scans': get_scans(DnsMonitored.objects.values_list('pk', flat=True))})

    def get_queryset(self):
        from timeline.models import TimelineEvent
        return DnsMonitored.objects.all().order_by('-created_at').prefetch_related(
            Prefetch(
                'timeline_events',
                queryset=TimelineEvent.objects.select_related('user__profile').order_by('-timestamp'),
                to_attr='_timeline_events',
            )
        )

    @action(detail=False, methods=['get'], permission_classes=[permissions.IsAuthenticated], url_path='statistics')
    def get_statistics(self, request):
        """Return statistics for the DNS Threats Monitored module."""
        try:
            today = timezone.now().date()
            week_ago = timezone.now() - timedelta(days=7)
            return Response({
                'totalAlerts':      Alert.objects.count(),
                'newToday':         Alert.objects.filter(created_at__date=today).count(),
                'newThisWeek':      Alert.objects.filter(created_at__gte=week_ago).count(),
                'totalDnsMonitored': DnsMonitored.objects.count(),
                'totalKeywords':    KeywordMonitored.objects.count(),
                'totalDanglingSubdomains': Alert.objects.filter(source=Alert.SOURCE_SUBDOMAIN_TAKEOVER).count(),
                'totalDanglingConfirmed':  Alert.objects.filter(
                    source=Alert.SOURCE_SUBDOMAIN_TAKEOVER, status=Alert.STATUS_CONFIRMED
                ).count(),
                'totalDanglingSuspected':  Alert.objects.filter(
                    source=Alert.SOURCE_SUBDOMAIN_TAKEOVER, status=Alert.STATUS_SUSPECTED
                ).count(),
            }, status=status.HTTP_200_OK)
        except Exception:
            logger.exception("Error computing DNS Threats Monitored statistics")
            return Response({'error': 'An internal error occurred.'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    @action(detail=True, methods=['get'], permission_classes=[permissions.IsAuthenticated], url_path='dangling_subdomains')
    def get_dangling_subdomains(self, request, pk=None):
        """Return every dangling-subdomain-detection DnsTwisted row tracked
        for this Corporate DNS asset (rows with a subdomain_takeover Alert)."""
        dns_monitored = self.get_object()
        subdomains = DnsTwisted.objects.filter(
            dns_monitored=dns_monitored, alert__source=Alert.SOURCE_SUBDOMAIN_TAKEOVER
        ).order_by('-created_at')
        serializer = DnsTwistedSerializer(subdomains, many=True)
        return Response(serializer.data)


# KeywordMonitored Viewset
class KeywordMonitoredViewSet(BulkCreateMixin, BulkActionMixin, viewsets.ModelViewSet):
    bulk_field = 'name'
    permission_classes = [
        permissions.DjangoModelPermissions
    ]
    serializer_class = KeywordMonitoredSerializer
    pagination_class = StandardResultsSetPagination

    def get_queryset(self):
        from timeline.models import TimelineEvent
        return KeywordMonitored.objects.all().order_by('-created_at').prefetch_related(
            Prefetch(
                'timeline_events',
                queryset=TimelineEvent.objects.select_related('user__profile').order_by('-timestamp'),
                to_attr='_timeline_events',
            )
        )


# DnsTwisted Viewset
class DnsTwistedViewSet(viewsets.ModelViewSet):
    permission_classes = [
        permissions.DjangoModelPermissions
    ]
    serializer_class = DnsTwistedSerializer
    pagination_class = StandardResultsSetPagination
    
    def get_queryset(self):
        rows = DnsTwisted.objects.select_related(
            'dns_monitored',
            'keyword_monitored'
        ).order_by('-created_at')
        target = self.request.query_params.get('dns_monitored')
        if target:
            from rest_framework.exceptions import ValidationError
            if not target.isdigit() or int(target) <= 0:
                raise ValidationError({'dns_monitored': 'A positive numeric ID is required.'})
            rows = rows.filter(dns_monitored_id=int(target))
        return rows


# Alert Viewset
class AlertViewSet(BulkActionMixin, viewsets.ModelViewSet):
    bulk_update_fields = ('status',)

    def bulk_label(self, obj):
        return obj.dns_twisted.domain_name

    permission_classes = [
        permissions.DjangoModelPermissions
    ]    
    serializer_class = AlertSerializer
    pagination_class = StandardResultsSetPagination
    
    def get_queryset(self):
        return Alert.objects.select_related(
            'dns_twisted',
            'dns_twisted__dns_monitored',
            'dns_twisted__keyword_monitored'
        ).order_by('-created_at')


class ExportPermission(permissions.DjangoModelPermissions):
    """
    Check for export permission.
    """

    def has_permission(self, request, view):
        has_permission = False
        # If User have permission to add website, then user have permission to export it
        if request.user.has_perm('site_monitoring.add_site'):
            has_permission = True
        return has_permission


# MISP Viewset
class MISPViewSet(viewsets.ModelViewSet):
    permission_classes = [
        ExportPermission
    ]
    serializer_class = MISPSerializer


# Unified DNS Threats Monitored view (all 3 sources via a single Alert queryset)
class ThreatsMonitoredView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        items = get_unified_threats(request.query_params)
        paginator = StandardResultsSetPagination()
        page = paginator.paginate_queryset(items, request, view=self)
        return paginator.get_paginated_response(page)


class PhishingReportViewSet(viewsets.ModelViewSet):
    from .serializers import PhishingReportSerializer
    serializer_class = PhishingReportSerializer
    permission_classes = [permissions.DjangoModelPermissions]
    pagination_class = StandardResultsSetPagination
    http_method_names = ['get', 'post', 'patch', 'head', 'options']

    def get_queryset(self):
        from .models import PhishingReport
        queryset = PhishingReport.objects.all()
        params = self.request.query_params
        if params.get('search'):
            queryset = queryset.filter(domain_name__icontains=params['search'][:253])
        if params.get('source'):
            queryset = queryset.filter(source_name=params['source'])
        if params.get('status'):
            queryset = queryset.filter(status=params['status'])
        if params.get('method'):
            queryset = queryset.filter(discovery_method=params['method'])
        if params.get('listed') in ('true', 'false'):
            queryset = queryset.filter(currently_listed=params['listed'] == 'true')
        return queryset

    @action(detail=False, methods=['get'])
    def statistics(self, request):
        from .models import PhishingReport
        from django.db.models import Count
        from .feed_catalog import FEED_CATALOG
        from threats_watcher.models import ClusterTask, CollectorState
        providers=[]
        for feed in FEED_CATALOG:
            task=ClusterTask.objects.filter(kind='phishing_feed',payload__name=feed['name']).first()
            state=CollectorState.objects.filter(name='phishing:'+feed['name']).first()
            providers.append({'name':feed['name'],'url':feed['url'],'interval':feed['interval'],
                              'snapshot':feed['snapshot'],'last_completed':state.last_completed if state else None,
                              'failures':task.failures if task else 0,
                              'error':(task.summary.get('error','') if task else '') or (state.error if state else '')})
        return Response({'total': PhishingReport.objects.count(),
                         'sources': list(PhishingReport.objects.values('source_name').annotate(total=Count('id'))),
                         'methods':list(PhishingReport.objects.values('discovery_method').annotate(total=Count('id'))),
                         'providers':providers,
                         'hunts':list(ClusterTask.objects.filter(kind='phishing_hunt').values('state').annotate(total=Count('id')))})


def _cluster_dns_snapshot(task):
    if task.state == 'running': state = 'running'
    elif task.last_completed and (not task.last_claimed or task.last_completed >= task.last_claimed): state = 'completed'
    elif task.failures: state = 'failed'
    else: state = 'queued'
    return {'scan_id': task.lease_token or str(task.pk), 'domain_id': task.payload.get('domain_id'),
            'domain_name': task.payload.get('domain_name'), 'state': state,
            'requested_at': task.last_claimed.isoformat() if task.last_claimed else None,
            'finished_at': task.last_completed.isoformat() if task.last_completed else None,
            'new_alerts': task.summary.get('new_alerts'), 'total_alerts': task.summary.get('total_alerts'),
            'error': 'scan_failed' if state == 'failed' else None}


class DomainCheckView(APIView):
    """Read-only check; no target HTTP requests or changes to monitoring lists."""
    from rest_framework.throttling import UserRateThrottle

    class CheckThrottle(UserRateThrottle):
        scope = 'domain_check'
        rate = '10/min'

    permission_classes = [permissions.IsAuthenticated]
    throttle_classes = [CheckThrottle]

    def post(self, request):
        if not (request.user.has_perm('dns_finder.view_dnsmonitored')
                and request.user.has_perm('dns_finder.view_phishingreport')
                and request.user.has_perm('common.view_legitimatedomain')):
            return Response({'code': 'domain_check_permission_denied'}, status=403)
        if not isinstance(request.data, dict):
            return Response({'code': 'invalid_domain'}, status=400)
        from .domain_check import check_domain
        domain = request.data.get('domain', '')
        reference = request.data.get('reference_domain', '')
        if not isinstance(reference, str):
            return Response({'code': 'invalid_reference_domain'}, status=400)
        try:
            return Response(check_domain(domain, reference.strip()))
        except ValueError:
            return Response({'code': 'invalid_domain'}, status=400)
