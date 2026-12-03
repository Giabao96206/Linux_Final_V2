"""Public phishing/scam sources. Pure Python so workers can share this registry."""
import json
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

FEED_CATALOG = (
    {'name':'OpenPhish','url':'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt','format':'text','interval':43200,'snapshot':True},
    {'name':'Phishing Army','url':'https://phishing.army/download/phishing-army-domains.txt','format':'text','interval':3600,'snapshot':True},
    {'name':'Phishing.Database','url':'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt','format':'text','interval':21600,'snapshot':True},
    {'name':'CERT Polska','url':'https://hole.cert.pl/domains/v2/domains.txt','format':'text','interval':300,'snapshot':True},
    {'name':'Phishunt','url':'https://phishunt.io/feed.json','format':'json_urls','interval':3600,'snapshot':True},
    # Public API quota is 50/IP/day. Four attempts/day/worker leaves headroom
    # even when all five offline workers share the same public IP.
    {'name':'PhishStats','url':'https://api.phishstats.info/api/phishing?_sort=-id&_p=0&_size=100','format':'json_urls','interval':21600,'snapshot':False},
)
BY_NAME = {feed['name']: feed for feed in FEED_CATALOG}


def decode_feed(name, text):
    spec=BY_NAME.get(name,{})
    if spec.get('format')=='json_urls':
        rows=json.loads(text)
        if not isinstance(rows,list):raise ValueError('invalid_provider_json')
        if any(not isinstance(row,dict) for row in rows):raise ValueError('invalid_provider_json')
        return '\n'.join(row['url'] for row in rows if isinstance(row.get('url'),str))
    return text


def feed_interval(name):
    return BY_NAME.get(name,{}).get('interval',300)


def retry_delay(value):
    if not value:return 0
    try:return min(86400,max(0,int(value)))
    except (ValueError,TypeError):
        try:
            date=parsedate_to_datetime(str(value))
            if date.tzinfo is None:date=date.replace(tzinfo=timezone.utc)
            return min(86400,max(0,int((date-datetime.now(timezone.utc)).total_seconds())))
        except (ValueError,TypeError,OverflowError):return 0
