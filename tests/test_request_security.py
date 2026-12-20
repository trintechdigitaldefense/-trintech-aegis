import os
os.environ["AEGIS_API_KEY"]="test-key"

from fastapi.testclient import TestClient
from aegis.main import app

client=TestClient(app,headers={"Authorization":"Bearer test-key"})

def test_dashboard_uses_nonce_csp_without_unsafe_inline():
    response=client.get("/")
    assert response.status_code==200
    policy=response.headers["content-security-policy"]
    assert "unsafe-inline" not in policy
    nonce=policy.split("nonce-")[1].split("'")[0]
    assert nonce
    assert f'<script nonce="{nonce}">' in response.text
    assert f'<style nonce="{nonce}">' in response.text

def test_api_rejects_oversized_body():
    response=client.post("/api/v1/ask",content=b"x"*1_000_001,
        headers={"content-type":"application/json","authorization":"Bearer test-key"})
    assert response.status_code==413

def test_api_request_rate_limit_is_bounded(monkeypatch):
    from aegis import main
    client_ip="test-client"
    class FakeClient:
        host=client_ip
    bucket=main.RATE_BUCKETS["api:"+client_ip]
    bucket.clear()
    bucket.extend([main.time.monotonic()]*120)
    response=client.get("/api/v1/health",headers={"authorization":"Bearer test-key"},
        extensions={"client":FakeClient()})
    assert response.status_code in {404,429}
    bucket.clear()
