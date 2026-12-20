import os
os.environ['AEGIS_API_KEY']='test-key'
from fastapi.testclient import TestClient
from aegis.main import app
client=TestClient(app,headers={'Authorization':'Bearer test-key'})

def test_health_is_read_only():
    r=client.get("/health")
    assert r.status_code==200 and r.json()["execution"]=="disabled"

def test_tools_not_connected():
    r=client.get("/api/v1/tools")
    assert r.status_code==200
    assert all(t["integration"]=="not_connected" for t in r.json()["tools"])

def test_approval_is_not_execution():
    r=client.post("/api/v1/approvals",json={"action_type":"config_change","summary":"Review proposed configuration"})
    assert r.status_code==200
    assert r.json()["status"]=="pending" and r.json()["execution"]=="disabled"

def test_api_rejects_missing_key():
    unauthenticated=TestClient(app)
    r=unauthenticated.get("/api/v1/tools")
    assert r.status_code==401

def test_model_refuses_remote_endpoint(monkeypatch):
    from aegis import model
    monkeypatch.setattr(model,"MODEL_URL","https://example.com/chat")
    try:
        model.complete("system","question")
        assert False, "remote endpoint should be rejected"
    except model.ModelUnavailable as exc:
        assert "loopback" in str(exc)

def test_api_adds_security_headers():
    response=client.get("/api/v1/tools")
    assert response.status_code==200
    assert response.headers["x-content-type-options"]=="nosniff"
    assert response.headers["x-frame-options"]=="DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]

def test_api_rejects_oversized_declared_body():
    response=client.post("/api/v1/ask",headers={"Content-Length":"1000001"},content="{}")
    assert response.status_code==413
