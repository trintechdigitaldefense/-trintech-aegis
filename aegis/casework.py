"""Encrypted local case-management persistence for AEGIS.

Case records are stored through the existing SQLCipher-only workspace boundary.
This module correlates technical indicators, never private-person identities.
"""
import json
import secrets
from datetime import datetime, timezone

from .workspace import connect, now
from .threat_intel import CaseStatus, Confidence, IndicatorType, normalize_indicator


def _case_id():
    return "TTD-" + secrets.token_hex(4).upper()


def _short_id(prefix):
    return prefix + "-" + secrets.token_hex(4).upper()


def _ensure_schema():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS threat_cases(
          case_id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          title TEXT NOT NULL,
          category TEXT NOT NULL,
          summary TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL,
          confidence TEXT,
          confidence_rationale TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS threat_indicators(
          indicator_id TEXT PRIMARY KEY,
          case_id TEXT NOT NULL,
          indicator_type TEXT NOT NULL,
          normalized_value TEXT NOT NULL,
          display_value TEXT NOT NULL,
          source_description TEXT NOT NULL,
          observed_at TEXT,
          confidence TEXT NOT NULL,
          analyst_reviewed INTEGER NOT NULL DEFAULT 0,
          handling_note TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          FOREIGN KEY(case_id) REFERENCES threat_cases(case_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_threat_indicator_match
          ON threat_indicators(indicator_type, normalized_value);
        CREATE TABLE IF NOT EXISTS threat_timeline(
          event_id TEXT PRIMARY KEY,
          case_id TEXT NOT NULL,
          occurred_at TEXT NOT NULL,
          recorded_at TEXT NOT NULL,
          description TEXT NOT NULL,
          source_status TEXT NOT NULL,
          evidence_ids_json TEXT NOT NULL DEFAULT '[]',
          FOREIGN KEY(case_id) REFERENCES threat_cases(case_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_threat_timeline_case
          ON threat_timeline(case_id, occurred_at);
        CREATE TABLE IF NOT EXISTS threat_case_evidence(
          case_id TEXT NOT NULL,
          evidence_id TEXT NOT NULL,
          linked_at TEXT NOT NULL,
          PRIMARY KEY(case_id,evidence_id),
          FOREIGN KEY(case_id) REFERENCES threat_cases(case_id) ON DELETE CASCADE
        );
        """)


def create_case(title, category, summary=""):
    _ensure_schema()
    case_id = _case_id()
    stamp = now()
    with connect() as db:
        db.execute(
            """INSERT INTO threat_cases
            (case_id,created_at,updated_at,title,category,summary,status,confidence,confidence_rationale)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (case_id, stamp, stamp, title.strip(), category, summary.strip(),
             CaseStatus.NEW.value, None, ""),
        )
    return get_case(case_id)


def list_cases(limit=50, status=None):
    _ensure_schema()
    limit = max(1, min(int(limit), 100))
    with connect() as db:
        if status:
            rows = db.execute(
                "SELECT * FROM threat_cases WHERE status=? ORDER BY created_at DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM threat_cases ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
    return [dict(row) for row in rows]


def get_case(case_id):
    _ensure_schema()
    with connect() as db:
        row = db.execute("SELECT * FROM threat_cases WHERE case_id=?", (case_id,)).fetchone()
    return dict(row) if row else None


def update_case(case_id, status=None, confidence=None, confidence_rationale=None):
    _ensure_schema()
    current = get_case(case_id)
    if current is None:
        return None
    next_status = status or current["status"]
    next_confidence = confidence if confidence is not None else current["confidence"]
    next_rationale = confidence_rationale if confidence_rationale is not None else current["confidence_rationale"]
    with connect() as db:
        db.execute(
            """UPDATE threat_cases SET status=?,confidence=?,confidence_rationale=?,updated_at=?
            WHERE case_id=?""",
            (next_status, next_confidence, next_rationale, now(), case_id),
        )
    return get_case(case_id)


def add_indicator(case_id, indicator_type, value, source_description,
                  observed_at=None, confidence=Confidence.LOW.value, handling_note=""):
    _ensure_schema()
    if get_case(case_id) is None:
        return None
    kind = IndicatorType(indicator_type)
    canonical = normalize_indicator(kind, value)
    indicator_id = _short_id("IOC")
    stamp = now()
    with connect() as db:
        db.execute(
            """INSERT INTO threat_indicators
            (indicator_id,case_id,indicator_type,normalized_value,display_value,
             source_description,observed_at,confidence,analyst_reviewed,handling_note,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (indicator_id, case_id, kind.value, canonical, value.strip(),
             source_description.strip(), observed_at, confidence, 0, handling_note.strip(), stamp),
        )
    return get_indicator(indicator_id)


def get_indicator(indicator_id):
    _ensure_schema()
    with connect() as db:
        row = db.execute(
            """SELECT indicator_id,case_id,indicator_type,display_value AS value,
            source_description,observed_at,confidence,analyst_reviewed,handling_note,created_at
            FROM threat_indicators WHERE indicator_id=?""", (indicator_id,)
        ).fetchone()
    if not row:
        return None
    result = dict(row)
    result["analyst_reviewed"] = bool(result["analyst_reviewed"])
    return result


def list_indicators(case_id):
    _ensure_schema()
    with connect() as db:
        rows = db.execute(
            """SELECT indicator_id,case_id,indicator_type,display_value AS value,
            source_description,observed_at,confidence,analyst_reviewed,handling_note,created_at
            FROM threat_indicators WHERE case_id=? ORDER BY created_at DESC""", (case_id,)
        ).fetchall()
    results = [dict(row) for row in rows]
    for result in results:
        result["analyst_reviewed"] = bool(result["analyst_reviewed"])
    return results


def add_timeline_event(case_id, description, source_status, occurred_at=None, evidence_ids=None):
    _ensure_schema()
    if get_case(case_id) is None:
        return None
    event_id = _short_id("EVT")
    recorded_at = now()
    occurred = occurred_at or recorded_at
    evidence_ids = evidence_ids or []
    with connect() as db:
        for evidence_id in evidence_ids:
            exists = db.execute("SELECT 1 FROM evidence_records WHERE id=?", (evidence_id,)).fetchone()
            if not exists:
                raise ValueError("Evidence reference does not exist in the AEGIS evidence vault.")
        db.execute(
            """INSERT INTO threat_timeline
            (event_id,case_id,occurred_at,recorded_at,description,source_status,evidence_ids_json)
            VALUES(?,?,?,?,?,?,?)""",
            (event_id, case_id, occurred, recorded_at, description.strip(), source_status,
             json.dumps(evidence_ids)),
        )
        for evidence_id in evidence_ids:
            db.execute(
                "INSERT OR IGNORE INTO threat_case_evidence(case_id,evidence_id,linked_at) VALUES(?,?,?)",
                (case_id, evidence_id, recorded_at),
            )
    return get_timeline_event(event_id)


def get_timeline_event(event_id):
    _ensure_schema()
    with connect() as db:
        row = db.execute("SELECT * FROM threat_timeline WHERE event_id=?", (event_id,)).fetchone()
    if not row:
        return None
    result = dict(row)
    result["evidence_ids"] = json.loads(result.pop("evidence_ids_json"))
    return result


def list_timeline(case_id):
    _ensure_schema()
    with connect() as db:
        rows = db.execute(
            "SELECT event_id FROM threat_timeline WHERE case_id=? ORDER BY occurred_at,recorded_at",
            (case_id,),
        ).fetchall()
    return [get_timeline_event(row["event_id"]) for row in rows]


def link_evidence(case_id, evidence_id):
    _ensure_schema()
    with connect() as db:
        if not db.execute("SELECT 1 FROM threat_cases WHERE case_id=?", (case_id,)).fetchone():
            return None
        if not db.execute("SELECT 1 FROM evidence_records WHERE id=?", (evidence_id,)).fetchone():
            raise ValueError("Evidence reference does not exist in the AEGIS evidence vault.")
        db.execute(
            "INSERT OR IGNORE INTO threat_case_evidence(case_id,evidence_id,linked_at) VALUES(?,?,?)",
            (case_id, evidence_id, now()),
        )
    return list_case_evidence(case_id)


def list_case_evidence(case_id):
    _ensure_schema()
    with connect() as db:
        rows = db.execute(
            """SELECT e.id,e.imported_at,e.source_tool,e.sha256,e.size_bytes,ce.linked_at
            FROM threat_case_evidence ce JOIN evidence_records e ON e.id=ce.evidence_id
            WHERE ce.case_id=? ORDER BY ce.linked_at DESC""", (case_id,)
        ).fetchall()
    return [dict(row) for row in rows]


def correlation_candidates(case_id):
    """Exact technical matches only; exclude personal contact indicators."""
    _ensure_schema()
    allowed = {
        IndicatorType.URL.value, IndicatorType.DOMAIN.value, IndicatorType.IP.value,
        IndicatorType.FILE_HASH.value, IndicatorType.CERTIFICATE_FINGERPRINT.value,
    }
    with connect() as db:
        rows = db.execute(
            """SELECT a.indicator_id AS source_indicator_id,a.indicator_type,
            b.indicator_id AS matched_indicator_id,b.case_id AS matched_case_id,
            b.normalized_value
            FROM threat_indicators a JOIN threat_indicators b
              ON a.indicator_type=b.indicator_type AND a.normalized_value=b.normalized_value
            WHERE a.case_id=? AND b.case_id<>a.case_id
            ORDER BY a.indicator_id,b.case_id""", (case_id,)
        ).fetchall()
    return [
        {k: row[k] for k in ("source_indicator_id","indicator_type","matched_indicator_id","matched_case_id")}
        for row in rows if row["indicator_type"] in allowed
    ]


def review_indicator(indicator_id):
    _ensure_schema()
    with connect() as db:
        cur = db.execute(
            "UPDATE threat_indicators SET analyst_reviewed=1 WHERE indicator_id=?",
            (indicator_id,),
        )
        if not cur.rowcount:
            return None
    return get_indicator(indicator_id)
