"""Heuristics for independent discovery; a match is never proof of phishing."""
import ipaddress
import re
from functools import lru_cache
from urllib.parse import urlsplit
import tldextract

_extract=tldextract.TLDExtract(suffix_list_urls=(),include_psl_private_domains=True)
INTENT=('login','signin','verify','secure','account','support','wallet','bank','bonus','gift','reward','dangnhap','xacminh','khuyenmai','trungthuong')


def hostname(value):
    if not isinstance(value,str):return None
    try:
        name=(urlsplit(value if '://' in value else 'https://'+value).hostname or '').strip('.').lower().removeprefix('*.')
        name=name.encode('idna').decode('ascii')
        if len(name)>253 or '.' not in name or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p) for p in name.split('.')):return None
        try:ipaddress.ip_address(name);return None
        except ValueError:return name
    except (ValueError,UnicodeError):return None


@lru_cache(maxsize=4096)
def brand(domain):
    parts=_extract(domain)
    labels=domain.split('.')
    return (parts.domain if parts.suffix else labels[-2] if len(labels)>1 else labels[0]).lower()


def legitimate(host, domains):
    return any(host==d or host.endswith('.'+d) for d in (value.lower().strip('.').removeprefix('*.') for value in domains if isinstance(value,str) and value))


def assess(candidate, protected, allowlist=(), method='search', title='', url=''):
    host=hostname(candidate);root=hostname(protected)
    if not host or not root:return None
    parts=_extract(root)
    registered=f'{parts.domain}.{parts.suffix}' if parts.suffix else root
    if legitimate(host,[root,registered,*allowlist]):return None
    token=brand(root).replace('-','')
    if len(token)<3:return None
    labels=host.split('.')
    intent=any(word in host.replace('-','') for word in INTENT)
    # Substring alone for a very short brand is noisy; require an intent signal.
    exact=any(token in label.replace('-','') for label in labels[:-1])
    if not exact or (len(token)<4 and not intent):return None
    # Generic words such as "apple" inside an unrelated company name are weak
    # evidence. Require a whole hostname label or an account/reward signal.
    if not intent and token not in labels:return None
    reasons=['brand_in_external_hostname']
    score=35
    if token in labels:reasons.append('brand_as_subdomain');score+=15
    if intent:reasons.append('account_or_reward_keyword');score+=20
    if method=='dns':reasons.append('public_dns_resolves');score+=10
    if method=='certificate':reasons.append('certificate_observed');score+=10
    if method=='search' and any(word in (title+' '+url).lower() for word in INTENT):
        reasons.append('search_result_intent');score+=10
    return {'domain':host,'matched_domain':root,'method':method,'confidence':min(score,90),'reasons':reasons}


def queries(domain, slot):
    token=brand(domain)
    patterns=('"{brand}" "đăng nhập"','"{brand}" "xác minh"','"{brand}" login account','"{brand}" "khuyến mãi"')
    return patterns[slot%len(patterns)].format(brand=token)+' -site:'+domain


def dns_candidates(domain, slot):
    token=brand(domain)
    modifiers=('login','secure','verify','account','support','wallet','bonus','gift')
    suffixes=('com','net','top','site','xyz','online','vn','com.vn')
    # Rotate four bounded partitions. dnstwist supplies edit-distance variants.
    result=[]
    for i,modifier in enumerate(modifiers):
        for j,suffix in enumerate(suffixes):
            if (i*len(suffixes)+j)%4==slot%4:
                result.append(f'{token}-{modifier}.{suffix}')
    return result


def save_candidates(protected, candidates, method=None):
    from django.db.models import F
    from django.utils import timezone
    from common.models import LegitimateDomain
    from .models import DnsMonitored,PhishingReport
    if not isinstance(candidates,list) or len(candidates)>80:raise ValueError('invalid_hunt_results')
    allow=list(LegitimateDomain.objects.values_list('domain_name',flat=True))+list(DnsMonitored.objects.values_list('domain_name',flat=True))
    new=0;accepted=0
    for candidate in candidates:
        if not isinstance(candidate,dict):raise ValueError('invalid_hunt_candidate')
        how=method or candidate.get('method','search')
        if how not in (('certificate',) if method=='certificate' else ('search','dns')):raise ValueError('invalid_detection_method')
        evidence=assess(candidate.get('domain',''),protected,allow,how,str(candidate.get('title',''))[:500],str(candidate.get('url',''))[:1000])
        if not evidence:continue
        source={'search':'Watcher Search','dns':'Watcher DNS','certificate':'Watcher Certificate'}[how]
        addresses=candidate.get('addresses',[])
        if how!='certificate':
            if not isinstance(addresses,list) or not addresses:continue
            try:
                if any(not ipaddress.ip_address(ip).is_global for ip in addresses):continue
            except (ValueError,TypeError):continue
        evidence['addresses']=addresses[:10]
        evidence['query']=str(candidate.get('query',''))[:300]
        obj,created=PhishingReport.objects.get_or_create(source_name=source,domain_name=evidence['domain'],defaults={
            'discovery_method':how,'matched_domain':protected,'confidence':evidence['confidence'],'evidence':evidence,
            'reported_url':str(candidate.get('url',''))[:1000] if str(candidate.get('url','')).startswith(('http://','https://')) else ''})
        if not created:
            # Preserve human classification and notes; refresh only evidence.
            PhishingReport.objects.filter(pk=obj.pk).update(last_seen=timezone.now(),evidence=evidence,confidence=evidence['confidence'])
        new+=int(created);accepted+=1
    return {'candidates':accepted,'new_reports':new}
