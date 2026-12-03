"""Idempotent observations from workers which can collect without a live lease."""
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace
from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from . import cluster
from .models import ClusterObservation, ClusterTask, ClusterWorker, Source, RSSDiscoverySite, CollectorState


def catalog(worker):
    cluster.seed_tasks()
    ClusterWorker.objects.filter(pk=worker.pk).update(last_seen=timezone.now())
    jobs=[]
    from common.models import LegitimateDomain
    from dns_finder.models import DnsMonitored
    allow=list(LegitimateDomain.objects.values_list('domain_name',flat=True))+list(DnsMonitored.objects.values_list('domain_name',flat=True))
    for task in ClusterTask.objects.filter(kind__in=cluster.supported_kinds(worker)).values('id','kind','payload'):
        if task['payload'].get('min_worker_protocol',1)>worker.info.get('protocol',1):continue
        if task['kind']=='phishing_hunt':task['payload']=dict(task['payload'],known_legitimate=allow)
        jobs.append(task)
    return {'worker_id': worker.pk, 'jobs': jobs}


def resolve_job(job):
    if not isinstance(job,dict) or job.get('kind') not in cluster.KINDS or not isinstance(job.get('payload'),dict):
        raise ValueError('invalid_job')
    kind,p=job['kind'],job['payload']
    if job.get('id') is not None:
        task=ClusterTask.objects.select_for_update().filter(pk=job['id']).first()
        if not task: return None
        if task.kind!=kind or any(p.get(k)!=v for k,v in task.payload.items()):
            raise ValueError('task_definition_changed')
        if kind=='rss_fetch' and not Source.objects.filter(pk=p['source_id'],url=p['url']).exists():return None
        if kind in ('dns_twist','phishing_hunt'):
            from dns_finder.models import DnsMonitored
            if not DnsMonitored.objects.filter(pk=p['domain_id'],domain_name=p['domain_name']).exists():return None
        return task
    # Newly discovered public pages/feeds can be followed while offline.
    if kind not in ('rss_fetch','rss_discover'):
        raise ValueError('unknown_task')
    url=p.get('url','')
    if not isinstance(url,str) or len(url)>750:raise ValueError('invalid_url')
    from .discovery import validate_public_url
    validate_public_url(url)
    if kind=='rss_fetch':
        obj,_=Source.objects.get_or_create(url=url,defaults={'discovery_query':'Offline worker discovery','discovered_from':url})
        payload={'url':url,'source_id':obj.pk}
    else:
        obj,_=RSSDiscoverySite.objects.get_or_create(url=url)
        payload={'url':url,'site_id':obj.pk}
    # Save against an unsaved task; the next catalog seed creates its queue entry.
    return SimpleNamespace(kind=kind,payload=payload,last_completed=None,pk=None)


def historical_phishing(payload,result,collected):
    from dns_finder.models import PhishingReport
    from dns_finder.phishing_feed import normalize_indicator
    from dns_finder.feed_catalog import decode_feed
    text=result.get('text','')
    if not isinstance(text,str) or len(text.encode())>32*1024*1024:raise ValueError('invalid_phishing_feed')
    text=decode_feed(payload['name'],text)
    rows={}
    for line in text.splitlines():
        item=normalize_indicator(line)
        if item:rows[item[0]]=item[1]
    before=PhishingReport.objects.filter(source_name=payload['name']).count()
    PhishingReport.objects.bulk_create([
        PhishingReport(domain_name=host,reported_url=url,source_name=payload['name'],source_url=payload['url'],
                       first_seen=collected,last_seen=collected,currently_listed=False)
        for host,url in rows.items()],ignore_conflicts=True,batch_size=1000)
    return {'historical':True,'new_reports':PhishingReport.objects.filter(source_name=payload['name']).count()-before}


def ingest(worker,data):
    try:
        event=uuid.UUID(str(data['event_id']))
        collected=datetime.fromtimestamp(float(data['collected_at']),tz=timezone.get_current_timezone())
        if not settings.USE_TZ:collected=collected.replace(tzinfo=None)
    except (KeyError,ValueError,TypeError,OverflowError,OSError):raise ValueError('invalid_observation')
    if collected>timezone.now()+timedelta(minutes=5):raise ValueError('worker_clock_in_future')
    result=data.get('result')
    if not isinstance(result,dict):raise ValueError('invalid_result')
    with transaction.atomic():
        # Serialize retries from a machine, including an ACK lost after commit.
        worker=ClusterWorker.objects.select_for_update().get(pk=worker.pk)
        if not worker.enabled or worker.owner in cluster.EXCLUDED_OWNERS:raise ValueError('worker_disabled')
        old=ClusterObservation.objects.filter(worker=worker,event_id=event).first()
        if old:return {'accepted':True,'duplicate':True,'summary':old.summary}
        task=resolve_job(data.get('job'))
        if task is None:summary={'skipped':'target_removed'}
        elif task.kind=='phishing_feed':
            state=CollectorState.objects.select_for_update().filter(name='phishing:'+task.payload['name']).first()
            if state and state.last_completed and state.last_completed>collected:
                summary=historical_phishing(task.payload,result,collected)
            else:
                summary=cluster.save_result(task,result)
                CollectorState.objects.filter(name='phishing:'+task.payload['name']).update(last_completed=collected)
        elif task.kind in cluster.KINDS[-3:] and task.last_completed and task.last_completed>collected:
            summary=cluster.save_result(task,result,insert_only=True)
            summary['historical']=True
        else:summary=cluster.save_result(task,result)
        ClusterObservation.objects.create(worker=worker,event_id=event,collected_at=collected,summary=summary)
        if task and task.pk:
            # Only release this worker's matching lease, never another worker's.
            if task.worker_id==worker.pk and task.lease_token==data['job'].get('lease_token') and task.state=='running':
                task.state='queued';task.lease_token='';task.lease_until=None
                task.available_at=timezone.now()+timedelta(seconds=cluster.collection_interval(task))
            task.completed+=1
            task.failures=0
            task.summary=summary
            if not task.last_completed or task.last_completed<collected:task.last_completed=collected
            task.save()
        ClusterWorker.objects.filter(pk=worker.pk).update(last_seen=timezone.now(),completed=F('completed')+1)
        return {'accepted':True,'duplicate':False,'summary':summary}
