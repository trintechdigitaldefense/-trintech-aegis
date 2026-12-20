import os
from datetime import datetime, timedelta, timezone
from aegis import retention, workspace

def test_retention_preview_does_not_delete_and_apply_requires_confirmation(tmp_path,monkeypatch):
    database=tmp_path/"database.sqlite3"
    monkeypatch.setattr(workspace,"DATABASE",database)
    monkeypatch.setattr(retention,"DATABASE",database)
    monkeypatch.setattr(retention,"ROOT",tmp_path)
    monkeypatch.setattr(retention,"EVIDENCE_DIR",tmp_path/"reports"/"evidence")
    monkeypatch.setenv("AEGIS_CHAT_RETENTION_DAYS","30")
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_DAYS","0")
    monkeypatch.setenv("AEGIS_BACKUP_RETENTION_DAYS","0")
    old=(datetime.now(timezone.utc)-timedelta(days=45)).isoformat()
    with workspace.connect() as db:
        db.execute("INSERT INTO chat_messages(conversation_id,created_at,role,content) VALUES(?,?,?,?)",
            ("old-conversation",old,"user","synthetic old test data"))
    preview=retention.preview_retention()
    assert preview["eligible"]["chat_messages"]==1
    with workspace.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM chat_messages").fetchone()[0]==1
    try:
        retention.apply_retention(confirm=False)
        assert False,"confirmation should be required"
    except ValueError:
        pass
    result=retention.apply_retention(confirm=True)
    assert result["deleted"]["chat_messages"]==1
    assert result["secure_erasure"]=="not_guaranteed_on_flash_storage"
    with workspace.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM chat_messages").fetchone()[0]==0

def test_retention_disabled_by_default(monkeypatch,tmp_path):
    monkeypatch.setattr(workspace,"DATABASE",tmp_path/"db.sqlite3")
    monkeypatch.setattr(retention,"ROOT",tmp_path)
    monkeypatch.setattr(retention,"DATABASE",tmp_path/"db.sqlite3")
    monkeypatch.setattr(retention,"EVIDENCE_DIR",tmp_path/"reports"/"evidence")
    for key in ("AEGIS_CHAT_RETENTION_DAYS","AEGIS_EVIDENCE_RETENTION_DAYS","AEGIS_BACKUP_RETENTION_DAYS"):
        monkeypatch.delenv(key,raising=False)
    preview=retention.preview_retention()
    assert preview["eligible"]=={"chat_messages":0,"evidence_records":0,"encrypted_backups":0}
    assert len(preview["disabled"])==3
