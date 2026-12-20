import sqlite3, uuid
from datetime import datetime, timezone
from .config import DATABASE

def _init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS approval_requests (
      id TEXT PRIMARY KEY, created_at TEXT NOT NULL, action_type TEXT NOT NULL,
      summary TEXT NOT NULL, status TEXT NOT NULL, reviewer_note TEXT DEFAULT '')""")

def create_request(action_type, summary):
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    request_id=str(uuid.uuid4())
    with sqlite3.connect(DATABASE) as db:
        _init(db)
        db.execute("INSERT INTO approval_requests(id,created_at,action_type,summary,status) VALUES(?,?,?,?,?)",
          (request_id,datetime.now(timezone.utc).isoformat(),action_type[:80],summary[:1000],"pending"))
    return {"id":request_id,"status":"pending","execution":"disabled"}

def list_requests(limit=50):
    with sqlite3.connect(DATABASE) as db:
        db.row_factory=sqlite3.Row
        _init(db)
        rows=db.execute("SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT ?",(max(1,min(int(limit),100)),)).fetchall()
    return [dict(row) for row in rows]

def review_request(request_id,status,note=""):
    if status not in {"approved_for_separate_human_execution","rejected"}:
        raise ValueError("Invalid review status")
    with sqlite3.connect(DATABASE) as db:
        _init(db)
        cur=db.execute("UPDATE approval_requests SET status=?,reviewer_note=? WHERE id=? AND status='pending'",
          (status,note[:1000],request_id))
        if not cur.rowcount: return None
        db.row_factory=sqlite3.Row
        row=db.execute("SELECT * FROM approval_requests WHERE id=?",(request_id,)).fetchone()
    result=dict(row)
    result["execution"]="disabled"
    return result
