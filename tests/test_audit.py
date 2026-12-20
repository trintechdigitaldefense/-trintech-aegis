import sqlite3
from aegis import audit

def test_audit_hash_chain_detects_tampering(tmp_path,monkeypatch):
    db_path=tmp_path/"audit.sqlite3"
    monkeypatch.setattr(audit,"DATABASE",db_path)
    audit.record("first",{"action":"created"})
    audit.record("second",{"action":"reviewed"})
    assert audit.verify_chain()["verified"] is True
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE audit_events SET details_json=? WHERE id=1",('{"action":"altered"}',))
    result=audit.verify_chain()
    assert result["verified"] is False
    assert result["first_invalid_event"]==1

def test_audit_chain_migrates_legacy_events(tmp_path,monkeypatch):
    db_path=tmp_path/"legacy.sqlite3"
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT,created_at TEXT NOT NULL,event_type TEXT NOT NULL,details_json TEXT NOT NULL)")
        db.execute("INSERT INTO audit_events(created_at,event_type,details_json) VALUES(?,?,?)",("2026-12-20T00:00:00+00:00","legacy","{}"))
    monkeypatch.setattr(audit,"DATABASE",db_path)
    assert audit.verify_chain()["verified"] is True
    assert audit.verify_chain()["events_checked"]==1

def test_large_audit_details_remain_valid_json(tmp_path,monkeypatch):
    monkeypatch.setattr(audit,"DATABASE",tmp_path/"large.sqlite3")
    audit.record("large_event",{"payload":"x"*10000})
    rows=audit.recent(1)
    assert rows[0]["details"]["truncated"] is True
    assert audit.verify_chain()["verified"] is True

def test_missing_audit_migration_marker_does_not_rebuild_chain(tmp_path,monkeypatch):
    db_path=tmp_path/"marker.sqlite3"
    monkeypatch.setattr(audit,"DATABASE",db_path)
    audit.record("first",{"value":"original"})
    with sqlite3.connect(db_path) as db:
        db.execute("DELETE FROM audit_meta WHERE key='hash_chain_version'")
        db.execute("UPDATE audit_events SET details_json='{}' WHERE id=1")
    result=audit.verify_chain()
    assert result["verified"] is False
    assert result["first_invalid_event"]==1


def test_concurrent_audit_writers_preserve_one_hash_chain(tmp_path,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setattr(audit,"DATABASE",tmp_path/"concurrent.sqlite3")
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda index: audit.record("parallel",{"index":index}),range(24)))
    result=audit.verify_chain()
    assert result["verified"] is True
    assert result["events_checked"]==24
