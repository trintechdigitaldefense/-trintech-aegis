import json, shutil, pytest
from aegis import evidence, secure_backup
from fastapi.testclient import TestClient
from aegis.main import app
client=TestClient(app,headers={"Authorization":"Bearer test-key"})

@pytest.mark.skipif(not shutil.which("openssl"),reason="OpenSSL CLI unavailable")
def test_evidence_api_upload_list_and_decrypt(tmp_path,monkeypatch):
    monkeypatch.setattr(evidence,"ROOT",tmp_path)
    monkeypatch.setattr(evidence,"EVIDENCE_DIR",tmp_path/"reports"/"evidence")
    monkeypatch.setattr(secure_backup,"ROOT",tmp_path)
    monkeypatch.setattr(secure_backup,"BACKUP_DIR",tmp_path/"backups")
    password="TrinTech-API-Evidence-2026!"
    raw=json.dumps({"assets":[],"findings":[]}).encode()
    mismatch=client.post("/api/v1/evidence",data={
      "source_tool":"CamGuard","version":"0.7.0","engagement_reference":"ENG-API-1",
      "authorization_reference":"AUTH-API-1","scope_summary":"Authorized sample CCTV assessment",
      "password":password,"password_confirm":"Different-Password-2026!"
    },files={"file":("sample.json",raw,"application/json")})
    assert mismatch.status_code==422
    response=client.post("/api/v1/evidence",data={
      "source_tool":"CamGuard","version":"0.7.0","engagement_reference":"ENG-API-1",
      "authorization_reference":"AUTH-API-1","scope_summary":"Authorized sample CCTV assessment",
      "password":password,"password_confirm":password
    },files={"file":("sample.json",raw,"application/json")})
    assert response.status_code==200,response.text
    evidence_id=response.json()["id"]
    listed=client.get("/api/v1/evidence")
    assert listed.status_code==200
    assert any(x["id"]==evidence_id for x in listed.json()["evidence"])
    opened=client.post("/api/v1/evidence/"+evidence_id+"/decrypt",json={"password":password})
    assert opened.status_code==200
    assert opened.content==raw
    wrong=client.post("/api/v1/evidence/"+evidence_id+"/decrypt",json={"password":"Wrong-Password-For-Evidence-123"})
    assert wrong.status_code==422
