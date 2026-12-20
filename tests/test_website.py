from io import BytesIO
from email.message import Message
from aegis import website_readonly

class FakeResponse:
    status=200
    def __init__(self,url,body=b"<html><title>TrinTech</title><a href='/services'>Services</a></html>"):
        self._url=url;self._body=body;self.headers=Message();self.headers["Content-Type"]="text/html; charset=utf-8"
    def __enter__(self):return self
    def __exit__(self,*args):return False
    def geturl(self):return self._url
    def read(self,n=-1):return self._body[:n]

def test_website_probe_reports_only_allowlisted_site(monkeypatch):
    monkeypatch.setattr(website_readonly,"urlopen",lambda request,timeout:FakeResponse(website_readonly.SITE_URL))
    result=website_readonly.check_website()
    assert result["status"]=="online"
    assert result["title"]=="TrinTech"
    assert result["links_found"]==1

def test_website_probe_blocks_external_redirect(monkeypatch):
    monkeypatch.setattr(website_readonly,"urlopen",lambda request,timeout:FakeResponse("https://example.com/"))
    result=website_readonly.check_website()
    assert result["status"]=="blocked_redirect"

def test_website_status_api_uses_fixed_health_probe(monkeypatch):
    from fastapi.testclient import TestClient
    from aegis import main
    client=TestClient(main.app,headers={"Authorization":"Bearer test-key"})
    monkeypatch.setattr(main,"check_website",lambda:{"status":"online","http_status":200,"response_ms":12})
    result=client.get("/api/v1/website/status")
    assert result.status_code==200
    assert result.json()["status"]=="online"
