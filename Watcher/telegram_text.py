"""Render stored web content as readable, plain Telegram messages."""
from html import unescape
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit, unquote
from datetime import datetime


class _Text(HTMLParser):
    BLOCKS={'p','div','section','article','header','footer','blockquote','pre','h1','h2','h3','h4','h5','h6','ul','ol','tr'}
    IGNORE={'script','style','noscript','svg'}
    def __init__(self):
        super().__init__(convert_charrefs=True);self.parts=[];self.hidden=0
    def handle_starttag(self,tag,attrs):
        if tag in self.IGNORE:self.hidden+=1;return
        if self.hidden:return
        if tag in self.BLOCKS or tag in ('br','hr'):self.parts.append('\n')
        if tag=='li':self.parts.append('\n• ')
        if tag in ('td','th'):self.parts.append(' | ')
    def handle_endtag(self,tag):
        if tag in self.IGNORE:
            self.hidden=max(0,self.hidden-1);return
        if not self.hidden and (tag in self.BLOCKS or tag=='li'):self.parts.append('\n')
    def handle_data(self,data):
        if not self.hidden:self.parts.append(data)


def plain_text(value):
    text=str(value or '')
    # Stored summaries may be escaped once or twice before reaching the bot.
    for _ in range(2):
        decoded=unescape(text)
        if decoded==text:break
        text=decoded
    parser=_Text()
    try:parser.feed(text);parser.close();text=''.join(parser.parts)
    except Exception:text=re.sub(r'<[^>]*>','',text)
    text=text.replace('\xa0',' ')
    text=re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]','',text)
    lines=[]
    for raw in text.splitlines():
        line=re.sub(r'[ \t]+',' ',raw).strip().strip('|').strip()
        if line:lines.append(line)
        elif lines and lines[-1]!='':lines.append('')
    return re.sub(r'\n{3,}','\n\n','\n'.join(lines)).strip()


def text_pages(text, limit=2400):
    """Respect Telegram's UTF-16 character budget without cutting a URL in half."""
    def size(value):return len(value.encode('utf-16-le'))//2
    if not text:return ['Chưa có nội dung.']
    pages=[];current=''
    for line in text.splitlines(keepends=True):
        if size(current+line)<=limit:current+=line;continue
        if current:pages.append(current.rstrip());current=''
        # Split unusually long lines on whitespace; hard split only a single
        # over-limit token, preserving whole code points including emojis.
        for word in re.findall(r'\S+\s*',line):
            if size(current+word)<=limit:current+=word;continue
            if current:pages.append(current.rstrip());current=''
            if size(word)<=limit:current=word;continue
            for char in word:
                if size(current+char)>limit:pages.append(current.rstrip());current=''
                current+=char
    if current.strip():pages.append(current.rstrip())
    return pages or ['Chưa có nội dung.']


def date_label(value):
    if not value:return 'chưa rõ thời gian'
    try:
        parsed=datetime.fromisoformat(str(value).replace('Z','+00:00'))
        if parsed.tzinfo is not None:parsed=parsed.astimezone()
        return parsed.strftime('%d/%m/%Y %H:%M')
    except (ValueError,TypeError):return 'chưa rõ thời gian'


def article_info(raw):
    if not isinstance(raw,str):return None
    url,sep,date=raw.rpartition(',')
    if not sep:url,date=raw,''
    try:
        parsed=urlsplit(url)
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password:return None
    except ValueError:return None
    slug=unquote(parsed.path.rstrip('/').split('/')[-1])
    slug=re.sub(r'\.(html?|aspx?)$','',slug,flags=re.I)
    title=re.sub(r'[-_]+',' ',slug).strip()
    if not title or re.fullmatch(r'[A-Za-z0-9]{12,}',title):title='Bài viết trên '+parsed.hostname
    return {'url':url,'domain':parsed.hostname,'title':plain_text(title)[:140],'date':date_label(date)}


STATUS={'pending':'Chờ xem xét','suspected':'Nghi ngờ','confirmed':'Đã xác nhận','resolved':'Đã xử lý','false_positive':'Báo nhầm'}
SEVERITY={'CRITICAL':'Nghiêm trọng','HIGH':'Cao','MEDIUM':'Trung bình','LOW':'Thấp','NONE':'Chưa đánh giá'}


def validation_message(data):
    fields={'name':'Tên','domain_name':'Tên miền','url':'Địa chỉ RSS','non_field_errors':'Dữ liệu','detail':'Thông báo'}
    def clean(value):
        if isinstance(value,(list,tuple)):return '; '.join(clean(v) for v in value)
        if isinstance(value,dict):return '; '.join(clean(v) for v in value.values())
        text=plain_text(value)
        lower=text.lower()
        if 'unique' in lower or 'already exists' in lower:return 'Mục này đã có trong danh sách.'
        if 'required' in lower:return 'Bạn chưa nhập giá trị.'
        if 'valid url' in lower:return 'Đường dẫn chưa hợp lệ; hãy nhập đủ https:// hoặc http://.'
        if 'domain name is not valid' in lower or 'invalid domain' in lower:return 'Tên miền chưa hợp lệ.'
        match=re.search(r'no more than (\d+) characters',lower)
        if match:return 'Tối đa '+match[1]+' ký tự.'
        return text
    if isinstance(data,dict):return '\n'.join(fields.get(k,'Thông tin')+': '+clean(v) for k,v in data.items())
    return clean(data)
