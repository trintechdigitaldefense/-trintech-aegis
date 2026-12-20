import sqlite3, uuid
from datetime import datetime, timezone
from .config import DATABASE

def create_request(action_type, summary):
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    request_id=str(uuid.uuid4())
    with sqlite3.connect(DATABASE) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS approval_requests (
            id TEXT PRIMARY KEY, created_at TEXT NOT NULL, action_type TEXT NOT NULL,
            summary TEXT NOT NULL, status TEXT NOT NULL)""")
        db.execute("INSERT INTO approval_requests VALUES(?,?,?,?,?)",
            (request_id,datetime.now(timezone.utc).isoformat(),action_type[:80],summary[:1000],"pending"))
    return {"id":request_id,"status":"pending","execution":"disabled"}
