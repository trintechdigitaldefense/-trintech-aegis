import json, shutil, pytest
from aegis import evidence, secure_backup, forensics
from fastapi.testclient import TestClient
from aegis.main import app
client=TestClient(app,headers={"Authorization":"Bearer test-key"})

@pytest.mark.skipif(not shutil.which("openssl"),reason="OpenSSL CLI unavailable")
def test_evidence_api_upload_list_and_decrypt(tmp_path,monkeypatch):
    monkeypatch.setattr(evidence,"ROOT",tmp_path)
    monkeypatch.setattr(evidence,"EVIDENCE_DIR",tmp_path/"reports"/"evidence")
    monkeypatch.setattr(secure_backup,"ROOT",tmp_path)
    monkeypatch.setattr(secure_backup,"BACKUP_DIR",tmp_path/"backups")
    password="TrinTech"+"-API-Evidence-2026!"
    raw=json.dumps({"tool":"TrinTech CamGuard","version":"0.7.0","assessment_id":"api-test","scope":{"cidr":"192.168.1.0/24","addresses_considered":254},"assets":[],"service_observations":[],"findings":[],"limitations":["No authentication was attempted."]}).encode()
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
    case_response=client.post("/api/v1/cases",json={
      "title":"Evidence custody report test","category":"cyber_threat",
      "summary":"Test case for custody history inclusion."
    })
    assert case_response.status_code==201,case_response.text
    case_id=case_response.json()["case_id"]
    linked=client.post(f"/api/v1/cases/{case_id}/evidence/{evidence_id}")
    assert linked.status_code==200,linked.text
    report_response=client.post(f"/api/v1/cases/{case_id}/reports")
    assert report_response.status_code==201,report_response.text
    report_evidence=report_response.json()["content"]["evidence"][0]
    assert report_evidence["evidence_id"]==evidence_id
    assert report_evidence["custody_history"][0]["event_type"]=="imported"
    custody=client.get("/api/v1/evidence/"+evidence_id+"/custody")
    assert custody.status_code==200,custody.text
    assert custody.json()["events"][0]["event_type"]=="imported"
    assert custody.json()["events"][0]["actor"]=="bootstrap-api-key"
    reviewed=client.post("/api/v1/evidence/"+evidence_id+"/custody",json={
      "event_type":"reviewed","note":"Analyst reviewed the submitted source file."
    })
    assert reviewed.status_code==201,reviewed.text
    integrity=client.post("/api/v1/evidence/"+evidence_id+"/integrity-check",json={"password":password})
    assert integrity.status_code==200,integrity.text
    assert integrity.json()["verified"] is True
    assert client.get("/api/v1/evidence/custody/integrity").json()["verified"] is True
    listed=client.get("/api/v1/evidence")
    assert listed.status_code==200
    assert any(x["id"]==evidence_id for x in listed.json()["evidence"])
    opened=client.post("/api/v1/evidence/"+evidence_id+"/decrypt",json={"password":password})
    assert opened.status_code==200
    assert opened.content==raw
    analyzed=client.post("/api/v1/evidence/"+evidence_id+"/analyze",json={"password":password})
    assert analyzed.status_code==200,analyzed.text
    assert analyzed.json()["summary"]["parser"]=="camguard-json-v1"
    assert analyzed.json()["ai_ingestion"] is False
    wrong=client.post("/api/v1/evidence/"+evidence_id+"/decrypt",json={"password":"Wrong-Password-For-Evidence-123"})
    assert wrong.status_code==422

    # A custody-ledger failure must roll back the evidence metadata and remove the orphaned file.
    before_ids={item["id"] for item in evidence.list_evidence()}
    monkeypatch.setattr(forensics,"append_custody_event",
      lambda *args,**kwargs: (_ for _ in ()).throw(RuntimeError("injected custody failure")))
    with pytest.raises(RuntimeError):
        evidence.import_evidence("CamGuard","0.7.0","ENG-ATOMIC-1","AUTH-ATOMIC-1",
          "Authorized synthetic atomicity test","atomic.json","application/json",raw,password,
          actor="bootstrap-api-key")
    after_ids={item["id"] for item in evidence.list_evidence()}
    assert after_ids==before_ids
    assert len(list(evidence.EVIDENCE_DIR.glob("*.aegis.enc")))==1
