"""Evidence custody ledger bound to the existing encrypted evidence vault.

This module stores metadata-only custody events in the SQLCipher workspace.
It never copies evidence bytes or creates a second evidence store.
"""
import hashlib
import json
import secrets
import re
from datetime import datetime, timezone

from .workspace import connect, now

ZERO_HASH = "0" * 64
EVENT_TYPES = {"imported", "reviewed", "transferred", "integrity_verified", "derivative_created", "report_drafted", "report_approved", "report_released"}


class ForensicsError(ValueError):
    pass


def _ensure_schema():
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS evidence_custody_events(
          event_id TEXT PRIMARY KEY,
          evidence_id TEXT NOT NULL,
          case_id TEXT,
          event_type TEXT NOT NULL,
          occurred_at TEXT NOT NULL,
          actor TEXT NOT NULL,
          note TEXT NOT NULL DEFAULT '',
          prev_hash TEXT NOT NULL,
          event_hash TEXT NOT NULL,
          FOREIGN KEY(evidence_id) REFERENCES evidence_records(id)
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_custody_evidence ON evidence_custody_events(evidence_id, occurred_at)")


def _event_hash(event_id, evidence_id, case_id, event_type, occurred_at, actor, note, prev_hash):
    fields = (event_id, evidence_id, case_id or "", event_type, occurred_at, actor, note, prev_hash)
    return hashlib.sha256("\0".join(fields).encode("utf-8")).hexdigest()


def append_custody_event(evidence_id, event_type, actor="authenticated_operator", note="", case_id=None, db=None):
    """Append a hash-chained event, optionally inside a caller-owned transaction."""
    if event_type not in EVENT_TYPES:
        raise ForensicsError("Unsupported custody event type.")
    if not isinstance(note, str) or len(note) > 1000:
        raise ForensicsError("Custody note must be 1000 characters or fewer.")
    if not isinstance(actor,str) or not re.fullmatch(r"(?:authenticated_operator|bootstrap-api-key|legacy-unknown|OP-[A-F0-9]{12}|system:[a-z_]+)",actor):
        raise ForensicsError("Custody actor must be an authenticated operator identifier.")
    if db is None:
        _ensure_schema()
    event_id = "CUS-" + secrets.token_hex(8).upper()
    occurred_at = now()
    owned = db is None
    if owned:
        with connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            _insert_custody_event(connection, event_id, evidence_id, event_type, occurred_at, actor, note, case_id)
    else:
        _insert_custody_event(db, event_id, evidence_id, event_type, occurred_at, actor, note, case_id)
    return {"event_id":event_id,"evidence_id":evidence_id,"case_id":case_id,
      "event_type":event_type,"occurred_at":occurred_at,"actor":actor,"note":note}


def _insert_custody_event(db, event_id, evidence_id, event_type, occurred_at, actor, note, case_id):
    if not db.execute("SELECT 1 FROM evidence_records WHERE id=?", (evidence_id,)).fetchone():
        raise ForensicsError("Evidence record not found.")
    if case_id and not db.execute("SELECT 1 FROM threat_cases WHERE case_id=?", (case_id,)).fetchone():
        raise ForensicsError("Case record not found.")
    tip = db.execute("SELECT event_hash FROM evidence_custody_events ORDER BY rowid DESC LIMIT 1").fetchone()
    prev_hash = tip["event_hash"] if tip else ZERO_HASH
    digest = _event_hash(event_id, evidence_id, case_id, event_type, occurred_at, actor, note, prev_hash)
    db.execute("""INSERT INTO evidence_custody_events
      (event_id,evidence_id,case_id,event_type,occurred_at,actor,note,prev_hash,event_hash)
      VALUES(?,?,?,?,?,?,?,?,?)""",
      (event_id,evidence_id,case_id,event_type,occurred_at,actor,note,prev_hash,digest))


def get_custody_events(evidence_id):
    _ensure_schema()
    with connect() as db:
        rows = db.execute("""SELECT event_id,evidence_id,case_id,event_type,occurred_at,actor,note,prev_hash,event_hash
          FROM evidence_custody_events WHERE evidence_id=? ORDER BY rowid""", (evidence_id,)).fetchall()
    return [dict(row) for row in rows]


def verify_custody_chain(db=None):
    """Verify the complete custody chain, optionally within a caller transaction."""
    if db is None:
        _ensure_schema()
        with connect() as connection:
            rows = connection.execute("""SELECT event_id,evidence_id,case_id,event_type,occurred_at,actor,note,prev_hash,event_hash
              FROM evidence_custody_events ORDER BY rowid""").fetchall()
    else:
        rows = db.execute("""SELECT event_id,evidence_id,case_id,event_type,occurred_at,actor,note,prev_hash,event_hash
          FROM evidence_custody_events ORDER BY rowid""").fetchall()
    previous = ZERO_HASH
    for index, row in enumerate(rows, 1):
        expected = _event_hash(row["event_id"], row["evidence_id"], row["case_id"], row["event_type"],
                               row["occurred_at"], row["actor"], row["note"], previous)
        if row["prev_hash"] != previous or row["event_hash"] != expected:
            return {"verified": False, "events_checked": index - 1, "first_invalid_event": row["event_id"]}
        previous = expected
    return {"verified": True, "events_checked": len(rows), "first_invalid_event": None}
