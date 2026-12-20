import json, os, shutil, stat, pytest
from aegis import evidence, secure_backup

@pytest.mark.skipif(not shutil.which("openssl"),reason="OpenSSL CLI unavailable")
def test_evidence_import_is_encrypted_and_provenance_checked(tmp_path,monkeypatch):
    monkeypatch.setattr(evidence,"ROOT",tmp_path)
    monkeypatch.setattr(evidence,"EVIDENCE_DIR",tmp_path/"reports"/"evidence")
    monkeypatch.setattr(secure_backup,"ROOT",tmp_path)
    monkeypatch.setattr(secure_backup,"BACKUP_DIR",tmp_path/"backups")
    password="TrinTech"+"-Evidence-Vault-2026!"
    raw=json.dumps({"assets":[],"findings":[]}).encode()
    result=evidence.import_evidence("CamGuard","0.7.0","ENG-TEST-01","AUTH-TEST-01",
      "Authorized CCTV inventory sample","camguard-report.json","application/json",raw,password)
    assert result["encrypted"] is True and result["auto_ingested"] is False
    stored=next((tmp_path/"reports"/"evidence").glob("*.aegis.enc"))
    assert stat.S_IMODE(stored.stat().st_mode)==0o600
    record=next(x for x in evidence.list_evidence() if x["id"]==result["id"])
    assert record["sha256"]==result["sha256"]
    opened=evidence.decrypt_evidence(result["id"],password)
    assert opened["content"]==raw
    assert opened["metadata"]["authorization_reference"]=="AUTH-TEST-01"
    with pytest.raises(evidence.EvidenceError):
        evidence.decrypt_evidence(result["id"],"Wrong-Evidence-Vault-Password")

def test_evidence_rejects_invalid_report_types_and_json():
    with pytest.raises(evidence.EvidenceError):
        evidence.import_evidence("CamGuard","0.7.0","E","A","Scope","bad.exe","",b"data","LongEnough-Password-123")
    with pytest.raises(evidence.EvidenceError):
        evidence.import_evidence("CamGuard","0.7.0","E","A","Scope","bad.json","",b"not-json","LongEnough-Password-123")
