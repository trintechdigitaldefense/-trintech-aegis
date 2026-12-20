"""Persistent local workspace for AEGIS. No client data is stored by default."""
import json, sqlite3, uuid, os
from datetime import datetime, timezone
from .config import DATABASE

def connect():
    DATABASE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try: os.chmod(DATABASE.parent,0o700)
    except OSError: pass
    db=sqlite3.connect(DATABASE)
    try: os.chmod(DATABASE,0o600)
    except OSError: pass
    db.row_factory=sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS memories(
      id TEXT PRIMARY KEY, created_at TEXT NOT NULL, category TEXT NOT NULL,
      content TEXT NOT NULL, source TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS tasks(
      id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL,
      priority TEXT NOT NULL, status TEXT NOT NULL, requires_human INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE IF NOT EXISTS approvals(
      id TEXT PRIMARY KEY, created_at TEXT NOT NULL, action_type TEXT NOT NULL,
      summary TEXT NOT NULL, status TEXT NOT NULL, reviewer_note TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS chat_messages(
      id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT NOT NULL,
      created_at TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_chat_conversation ON chat_messages(conversation_id,id);
    CREATE TABLE IF NOT EXISTS business_leads(
      id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      organization TEXT NOT NULL, service_interest TEXT NOT NULL, stage TEXT NOT NULL,
      next_follow_up TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', source TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS business_proposals(
      id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      lead_id TEXT, title TEXT NOT NULL, service TEXT NOT NULL, amount_ttd REAL NOT NULL,
      status TEXT NOT NULL, draft_text TEXT NOT NULL DEFAULT '',
      FOREIGN KEY(lead_id) REFERENCES business_leads(id));
    CREATE TABLE IF NOT EXISTS content_drafts(
      id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      platform TEXT NOT NULL, campaign TEXT NOT NULL, title TEXT NOT NULL,
      content TEXT NOT NULL, status TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS evidence_records(
      id TEXT PRIMARY KEY, imported_at TEXT NOT NULL, source_tool TEXT NOT NULL,
      sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL, stored_name TEXT NOT NULL);
    """)
    return db

def now():
    return datetime.now(timezone.utc).isoformat()

def add_memory(category, content, source="operator", approved=False):
    mid=str(uuid.uuid4())
    with connect() as db:
        db.execute("INSERT INTO memories VALUES(?,?,?,?,?,?)",
          (mid,now(),category[:40],content[:4000],source[:80],int(approved)))
    return {"id":mid,"category":category,"approved":bool(approved)}

def memories(limit=50):
    with connect() as db:
        rows=db.execute("SELECT id,created_at,category,content,source,approved FROM memories ORDER BY created_at DESC LIMIT ?",(max(1,min(limit,100)),)).fetchall()
    return [dict(r) for r in rows]

def add_task(title, description, category="general", priority="normal"):
    tid=str(uuid.uuid4()); stamp=now()
    with connect() as db:
        db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,1)",
          (tid,stamp,stamp,title[:120],description[:2000],category[:40],priority,"proposed"))
    return {"id":tid,"title":title,"status":"proposed","requires_human":True}

def tasks(limit=50):
    with connect() as db:
        rows=db.execute("SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?",(max(1,min(limit,100)),)).fetchall()
    return [dict(r) for r in rows]

def set_task_status(task_id,status):
    if status not in {"proposed","approved","in_progress","blocked","completed","cancelled"}:
        raise ValueError("Invalid task status")
    with connect() as db:
        cur=db.execute("UPDATE tasks SET status=?,updated_at=? WHERE id=?",(status,now(),task_id))
        if not cur.rowcount: return None
        row=db.execute("SELECT * FROM tasks WHERE id=?",(task_id,)).fetchone()
    return dict(row)

def review_memory(memory_id, approved):
    with connect() as db:
        cur=db.execute("UPDATE memories SET approved=? WHERE id=?",(int(bool(approved)),memory_id))
        if not cur.rowcount: return None
        row=db.execute("SELECT id,created_at,category,content,source,approved FROM memories WHERE id=?",(memory_id,)).fetchone()
    return dict(row)

def add_chat_message(conversation_id, role, content):
    if role not in {"user","assistant"}:
        raise ValueError("Invalid chat role")
    with connect() as db:
        db.execute("INSERT INTO chat_messages(conversation_id,created_at,role,content) VALUES(?,?,?,?)",
          (conversation_id,now(),role,content[:12000]))

def chat_history(conversation_id, limit=8):
    with connect() as db:
        rows=db.execute("SELECT role,content FROM chat_messages WHERE conversation_id=? ORDER BY id DESC LIMIT ?",
          (conversation_id,max(1,min(limit,20)))).fetchall()
    return [dict(row) for row in reversed(rows)]

def delete_conversation(conversation_id):
    with connect() as db:
        cur=db.execute("DELETE FROM chat_messages WHERE conversation_id=?",(conversation_id,))
        return cur.rowcount
