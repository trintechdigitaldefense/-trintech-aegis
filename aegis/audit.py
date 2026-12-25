"""SQLite audit trail with a tamper-evident SHA-256 hash chain."""
import hashlib, json, threading
from datetime import datetime, timezone
from .config import DATABASE
from .database import connect as open_database

ZERO_HASH="0"*64

# Serialize schema creation and legacy migration during in-process cold starts.
# BEGIN IMMEDIATE also serializes initialization across separate processes.
_SCHEMA_LOCK = threading.Lock()

def _connect():
    with _SCHEMA_LOCK:
        db = open_database(DATABASE)
        try:
            # Acquire the SQLite write reservation before inspecting or changing
            # schema metadata. Without this, simultaneous cold starts can both
            # observe a missing marker and race to insert the unique key.
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS audit_events(
              id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
              event_type TEXT NOT NULL, details_json TEXT NOT NULL,
              prev_hash TEXT NOT NULL DEFAULT '', event_hash TEXT NOT NULL DEFAULT '')""")
            columns={row["name"] for row in db.execute("PRAGMA table_info(audit_events)")}
            migrated=False
            if "prev_hash" not in columns:
                db.execute("ALTER TABLE audit_events ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
                migrated=True
            if "event_hash" not in columns:
                db.execute("ALTER TABLE audit_events ADD COLUMN event_hash TEXT NOT NULL DEFAULT ''")
                migrated=True
            db.execute("CREATE TABLE IF NOT EXISTS audit_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            version=db.execute("SELECT value FROM audit_meta WHERE key='hash_chain_version'").fetchone()
            if version is None:
                if migrated:
                    _backfill_if_needed(db)
                db.execute("INSERT INTO audit_meta(key,value) VALUES('hash_chain_version','1')")
            db.commit()
            return db
        except Exception:
            db.rollback()
            db.close()
            raise

def _hash_event(row_id,created_at,event_type,details_json,prev_hash):
    payload="\0".join((str(row_id),created_at,event_type,details_json,prev_hash)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()

def _backfill_if_needed(db):
    rows=db.execute("SELECT id,created_at,event_type,details_json,prev_hash,event_hash FROM audit_events ORDER BY id").fetchall()
    if not rows or all(row["event_hash"] for row in rows):
        return
    previous=ZERO_HASH
    for row in rows:
        digest=_hash_event(row["id"],row["created_at"],row["event_type"],row["details_json"],previous)
        db.execute("UPDATE audit_events SET prev_hash=?,event_hash=? WHERE id=?",(previous,digest,row["id"]))
        previous=digest

def record(event_type,details):
    with _connect() as db:
        # Serialize writers before reading the chain tip, otherwise concurrent
        # operators can append events with the same previous hash.
        db.commit()
        db.execute("BEGIN IMMEDIATE")
        previous=db.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash=previous["event_hash"] if previous and previous["event_hash"] else ZERO_HASH
        created=datetime.now(timezone.utc).isoformat()
        serialized=json.dumps(details,ensure_ascii=False,sort_keys=True)
        details_json=serialized if len(serialized)<=4000 else json.dumps(
          {"truncated":True,"preview":serialized[:3500]},ensure_ascii=False,sort_keys=True)
        cur=db.execute("INSERT INTO audit_events(created_at,event_type,details_json,prev_hash,event_hash) VALUES(?,?,?,?,?)",
          (created,event_type[:100],details_json,prev_hash,""))
        event_id=cur.lastrowid
        digest=_hash_event(event_id,created,event_type[:100],details_json,prev_hash)
        db.execute("UPDATE audit_events SET event_hash=? WHERE id=?",(digest,event_id))

def recent(limit=50):
    limit=max(1,min(int(limit),100))
    if not DATABASE.exists():
        return []
    with _connect() as db:
        rows=db.execute("SELECT id,created_at,event_type,details_json,prev_hash,event_hash FROM audit_events ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
    return [{"id":r["id"],"created_at":r["created_at"],"event_type":r["event_type"],
      "details":json.loads(r["details_json"]),"prev_hash":r["prev_hash"],"event_hash":r["event_hash"]} for r in rows]

def verify_chain():
    if not DATABASE.exists():
        return {"verified":True,"events_checked":0,"first_invalid_event":None}
    with _connect() as db:
        rows=db.execute("SELECT id,created_at,event_type,details_json,prev_hash,event_hash FROM audit_events ORDER BY id").fetchall()
    previous=ZERO_HASH
    for index,row in enumerate(rows,1):
        expected=_hash_event(row["id"],row["created_at"],row["event_type"],row["details_json"],previous)
        if row["prev_hash"]!=previous or row["event_hash"]!=expected:
            return {"verified":False,"events_checked":index-1,"first_invalid_event":row["id"]}
        previous=expected
    return {"verified":True,"events_checked":len(rows),"first_invalid_event":None}


def record_on_connection(db, event_type, details):
    """Append an audit event using the caller's transaction and connection.

    The caller must hold a write transaction. Schema setup and event insertion
    therefore commit or roll back with the protected state mutation.
    """
    db.execute("CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, event_type TEXT NOT NULL, details_json TEXT NOT NULL, prev_hash TEXT NOT NULL DEFAULT '', event_hash TEXT NOT NULL DEFAULT '')")
    columns = {row["name"] for row in db.execute("PRAGMA table_info(audit_events)")}
    migrated = False
    if "prev_hash" not in columns:
        db.execute("ALTER TABLE audit_events ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
        migrated = True
    if "event_hash" not in columns:
        db.execute("ALTER TABLE audit_events ADD COLUMN event_hash TEXT NOT NULL DEFAULT ''")
        migrated = True
    db.execute("CREATE TABLE IF NOT EXISTS audit_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
    version = db.execute("SELECT value FROM audit_meta WHERE key='hash_chain_version'").fetchone()
    if version is None:
        if migrated:
            _backfill_if_needed(db)
        db.execute("INSERT INTO audit_meta(key,value) VALUES('hash_chain_version','1')")
    previous = db.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = previous["event_hash"] if previous and previous["event_hash"] else ZERO_HASH
    created = datetime.now(timezone.utc).isoformat()
    serialized = json.dumps(details, ensure_ascii=False, sort_keys=True)
    details_json = serialized if len(serialized) <= 4000 else json.dumps({"truncated": True, "preview": serialized[:3500]}, ensure_ascii=False, sort_keys=True)
    event_type = event_type[:100]
    cur = db.execute("INSERT INTO audit_events(created_at,event_type,details_json,prev_hash,event_hash) VALUES(?,?,?,?,?)", (created,event_type,details_json,prev_hash,""))
    digest = _hash_event(cur.lastrowid, created, event_type, details_json, prev_hash)
    db.execute("UPDATE audit_events SET event_hash=? WHERE id=?", (digest,cur.lastrowid))
    return cur.lastrowid
