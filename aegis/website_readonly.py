"""Read-only health probe for the single TrinTech public website."""
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPRedirectHandler

SITE_URL="https://trintechdigitaldefense.github.io/"
ALLOWED_HOST="trintechdigitaldefense.github.io"
MAX_BYTES=2*1024*1024

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None

class _PageInfo(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title=False
        self.title=[]
        self.links=0
    def handle_starttag(self,tag,attrs):
        if tag.lower()=="title": self.in_title=True
        if tag.lower()=="a": self.links+=1
    def handle_endtag(self,tag):
        if tag.lower()=="title": self.in_title=False
    def handle_data(self,data):
        if self.in_title: self.title.append(data)

def check_website():
    request=Request(SITE_URL,headers={"User-Agent":"TrinTech-AEGIS-HealthCheck/1.0","Accept":"text/html"},method="GET")
    started=time.monotonic()
    try:
        with build_opener(_NoRedirect()).open(request,timeout=10) as response:
            final_url=response.geturl()
            if urlsplit(final_url).hostname!=ALLOWED_HOST:
                return {"status":"blocked_redirect","url_host":urlsplit(final_url).hostname,"checked_at":datetime.now(timezone.utc).isoformat()}
            content_type=response.headers.get("Content-Type","")
            if "text/html" not in content_type.lower():
                return {"status":"unexpected_content_type","content_type":content_type,"checked_at":datetime.now(timezone.utc).isoformat()}
            body=response.read(MAX_BYTES+1)
            if len(body)>MAX_BYTES:
                return {"status":"response_too_large","checked_at":datetime.now(timezone.utc).isoformat()}
            info=_PageInfo()
            info.feed(body.decode("utf-8",errors="replace"))
            return {"status":"online" if response.status==200 else "http_error",
              "http_status":response.status,"title":" ".join(" ".join(info.title).split())[:200],
              "links_found":info.links,"bytes_read":len(body),
              "response_ms":round((time.monotonic()-started)*1000),
              "checked_at":datetime.now(timezone.utc).isoformat()}
    except HTTPError as exc:
        return {"status":"redirect_blocked" if 300<=exc.code<400 else "http_error",
          "http_status":exc.code,"response_ms":round((time.monotonic()-started)*1000),
          "checked_at":datetime.now(timezone.utc).isoformat()}
    except Exception as exc:
        return {"status":"unavailable","error_type":type(exc).__name__,
          "response_ms":round((time.monotonic()-started)*1000),
          "checked_at":datetime.now(timezone.utc).isoformat()}
