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

def test_retention_removes_expired_evidence_and_keeps_three_backups(tmp_path,monkeypatch):
    import os
    database=tmp_path/"database.sqlite3"
    evidence_dir=tmp_path/"reports"/"evidence"
    backup_dir=tmp_path/"backups"
    monkeypatch.setattr(workspace,"DATABASE",database)
    monkeypatch.setattr(retention,"DATABASE",database)
    monkeypatch.setattr(retention,"ROOT",tmp_path)
    monkeypatch.setattr(retention,"EVIDENCE_DIR",evidence_dir)
    monkeypatch.setenv("AEGIS_CHAT_RETENTION_DAYS","0")
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_DAYS","30")
    monkeypatch.setenv("AEGIS_BACKUP_RETENTION_DAYS","30")
    old=(datetime.now(timezone.utc)-timedelta(days=45)).isoformat()
    evidence_dir.mkdir(parents=True)
    with workspace.connect() as db:
        db.execute("INSERT INTO evidence_records(id,imported_at,source_tool,sha256,size_bytes,stored_name) VALUES(?,?,?,?,?,?)",
            ("evidence-old",old,"CamGuard","a"*64,4,"evidence-old.aegis.enc"))
    evidence_file=evidence_dir/"evidence-old.aegis.enc"
    evidence_file.write_bytes(b"test")
    backup_dir.mkdir()
    old_stamp=(datetime.now(timezone.utc)-timedelta(days=45)).timestamp()
    for index in range(5):
        path=backup_dir/f"backup-{index}.aegis.enc"
        path.write_bytes(b"encrypted-test")
        os.utime(path,(old_stamp+index,old_stamp+index))
    preview=retention.preview_retention()
    assert preview["eligible"]["evidence_records"]==1
    assert preview["eligible"]["encrypted_backups"]==2
    result=retention.apply_retention(confirm=True)
    assert result["deleted"]["evidence_records"]==1
    assert result["deleted"]["encrypted_backups"]==2
    assert not evidence_file.exists()
    assert len(list(backup_dir.glob("*.aegis.enc")))==3



def test_evidence_retention_restores_staged_file_when_database_delete_fails(tmp_path,monkeypatch):
    from contextlib import contextmanager
    database=tmp_path/"database.sqlite3"
    evidence_dir=tmp_path/"reports"/"evidence"
    monkeypatch.setattr(workspace,"DATABASE",database)
    monkeypatch.setattr(retention,"DATABASE",database)
    monkeypatch.setattr(retention,"ROOT",tmp_path)
    monkeypatch.setattr(retention,"EVIDENCE_DIR",evidence_dir)
    monkeypatch.setenv("AEGIS_CHAT_RETENTION_DAYS","0")
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_DAYS","30")
    monkeypatch.setenv("AEGIS_BACKUP_RETENTION_DAYS","0")
    old=(datetime.now(timezone.utc)-timedelta(days=45)).isoformat()
    evidence_dir.mkdir(parents=True)
    evidence_file=evidence_dir/"evidence-rollback.aegis.enc"
    evidence_file.write_bytes(b"encrypted synthetic test artifact")
    with workspace.connect() as db:
        db.execute("INSERT INTO evidence_records(id,imported_at,source_tool,sha256,size_bytes,stored_name) VALUES(?,?,?,?,?,?)",
            ("evidence-rollback",old,"CamGuard","b"*64,32,evidence_file.name))

    real_connect=retention.connect

    @contextmanager
    def fail_evidence_delete():
        with real_connect() as db:
            class FailingConnection:
                def execute(self,sql,parameters=()):
                    if sql.lstrip().upper().startswith("DELETE FROM EVIDENCE_RECORDS"):
                        raise RuntimeError("simulated database delete failure")
                    return db.execute(sql,parameters)
            yield FailingConnection()

    monkeypatch.setattr(retention,"connect",fail_evidence_delete)
    try:
        retention.apply_retention(confirm=True)
        assert False,"database failure should abort evidence retention"
    except RuntimeError as exc:
        assert "simulated database delete failure" in str(exc)

    assert evidence_file.is_file()
    assert evidence_file.read_bytes()==b"encrypted synthetic test artifact"
    with workspace.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM evidence_records WHERE id=?",
            ("evidence-rollback",)).fetchone()[0]==1


def test_evidence_retention_keeps_post_commit_cleanup_failure_in_quarantine(tmp_path,monkeypatch):
    database=tmp_path/"database.sqlite3"
    evidence_dir=tmp_path/"reports"/"evidence"
    monkeypatch.setattr(workspace,"DATABASE",database)
    monkeypatch.setattr(retention,"DATABASE",database)
    monkeypatch.setattr(retention,"ROOT",tmp_path)
    monkeypatch.setattr(retention,"EVIDENCE_DIR",evidence_dir)
    monkeypatch.setenv("AEGIS_CHAT_RETENTION_DAYS","0")
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_DAYS","30")
    monkeypatch.setenv("AEGIS_BACKUP_RETENTION_DAYS","0")
    old=(datetime.now(timezone.utc)-timedelta(days=45)).isoformat()
    evidence_dir.mkdir(parents=True)
    evidence_file=evidence_dir/"evidence-cleanup-failure.aegis.enc"
    evidence_file.write_bytes(b"encrypted synthetic cleanup artifact")
    with workspace.connect() as db:
        db.execute("INSERT INTO evidence_records(id,imported_at,source_tool,sha256,size_bytes,stored_name) VALUES(?,?,?,?,?,?)",
            ("evidence-cleanup-failure",old,"CamGuard","c"*64,36,evidence_file.name))

    real_unlink=retention.Path.unlink
    failed={"value":False}

    def fail_first_quarantine_unlink(path,*args,**kwargs):
        if path.parent.name==".retention-quarantine" and not failed["value"]:
            failed["value"]=True
            raise OSError("simulated post-commit cleanup failure")
        return real_unlink(path,*args,**kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(retention.Path,"unlink",fail_first_quarantine_unlink)
        try:
            retention.apply_retention(confirm=True)
            assert False,"post-commit cleanup failure should be reported"
        except OSError as exc:
            assert "post-commit cleanup failure" in str(exc)

    quarantine=evidence_dir/".retention-quarantine"
    staged=quarantine/evidence_file.name
    assert staged.is_file()
    assert not evidence_file.exists()
    with workspace.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM evidence_records WHERE id=?",
            ("evidence-cleanup-failure",)).fetchone()[0]==0

    # The next run reconciles the committed deletion and removes the orphan.
    retention.apply_retention(confirm=True)
    assert not staged.exists()


def test_retention_recovers_staged_file_when_database_row_still_exists(tmp_path,monkeypatch):
    database=tmp_path/"database.sqlite3"
    evidence_dir=tmp_path/"reports"/"evidence"
    quarantine=evidence_dir/".retention-quarantine"
    monkeypatch.setattr(workspace,"DATABASE",database)
    monkeypatch.setattr(retention,"DATABASE",database)
    monkeypatch.setattr(retention,"ROOT",tmp_path)
    monkeypatch.setattr(retention,"EVIDENCE_DIR",evidence_dir)
    monkeypatch.setenv("AEGIS_CHAT_RETENTION_DAYS","0")
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_DAYS","30")
    monkeypatch.setenv("AEGIS_BACKUP_RETENTION_DAYS","0")

    evidence_dir.mkdir(parents=True)
    quarantine.mkdir(mode=0o700)
    staged=quarantine/"evidence-interrupted.aegis.enc"
    staged.write_bytes(b"encrypted synthetic interrupted-stage artifact")
    imported_at=datetime.now(timezone.utc).isoformat()
    with workspace.connect() as db:
        db.execute("INSERT INTO evidence_records(id,imported_at,source_tool,sha256,size_bytes,stored_name) VALUES(?,?,?,?,?,?)",
            ("evidence-interrupted",imported_at,"CamGuard","d"*64,48,staged.name))

    result=retention.apply_retention(confirm=True)
    restored=evidence_dir/staged.name
    assert result["deleted"]["evidence_records"]==0
    assert restored.is_file()
    assert restored.read_bytes()==b"encrypted synthetic interrupted-stage artifact"
    assert not staged.exists()
    with workspace.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM evidence_records WHERE id=?",
            ("evidence-interrupted",)).fetchone()[0]==1


def test_retention_refuses_to_delete_record_when_evidence_file_is_missing(tmp_path,monkeypatch):
    database=tmp_path/"database.sqlite3"
    evidence_dir=tmp_path/"reports"/"evidence"
    monkeypatch.setattr(workspace,"DATABASE",database)
    monkeypatch.setattr(retention,"DATABASE",database)
    monkeypatch.setattr(retention,"ROOT",tmp_path)
    monkeypatch.setattr(retention,"EVIDENCE_DIR",evidence_dir)
    monkeypatch.setenv("AEGIS_CHAT_RETENTION_DAYS","0")
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_DAYS","30")
    monkeypatch.setenv("AEGIS_BACKUP_RETENTION_DAYS","0")
    evidence_dir.mkdir(parents=True)
    old=(datetime.now(timezone.utc)-timedelta(days=45)).isoformat()
    with workspace.connect() as db:
        db.execute("INSERT INTO evidence_records(id,imported_at,source_tool,sha256,size_bytes,stored_name) VALUES(?,?,?,?,?,?)",
            ("evidence-missing",old,"CamGuard","e"*64,64,"evidence-missing.aegis.enc"))

    try:
        retention.apply_retention(confirm=True)
        assert False,"missing evidence must stop retention"
    except FileNotFoundError as exc:
        assert "evidence-missing" in str(exc)

    with workspace.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM evidence_records WHERE id=?",
            ("evidence-missing",)).fetchone()[0]==1
