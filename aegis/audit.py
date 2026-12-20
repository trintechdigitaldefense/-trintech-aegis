import json, sqlite3, os
from datetime import datetime, timezone
from .config import DATABASE

def record(event_type, details):
    DATABASE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try: os.chmod(DATABASE.parent,0o700)
    except OSError: pass
    with sqlite3.connect(DATABASE) as db:
        try: os.chmod(DATABASE,0o600)
        except OSError: pass
        db.execute("""CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
            event_type TEXT NOT NULL, details_json TEXT NOT NULL)""")
        db.execute("INSERT INTO audit_events(created_at,event_type,details_json) VALUES(?,?,?)",
            (datetime.now(timezone.utc).isoformat(), event_type,
             json.dumps(details, ensure_ascii=False)[:4000]))

def recent(limit=50):
    limit=max(1,min(int(limit),100))
    if not DATABASE.exists():
        return []
    with sqlite3.connect(DATABASE) as db:
        try: os.chmod(DATABASE,0o600)
        except OSError: pass
        rows=db.execute("SELECT id,created_at,event_type,details_json FROM audit_events ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
    return [{"id":r[0],"created_at":r[1],"event_type":r[2],"details":json.loads(r[3])} for r in rows]
