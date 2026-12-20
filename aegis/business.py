"""Local TrinTech business workspace. Deliberately excludes personal contact details."""
import uuid, re
from datetime import date
from .workspace import connect, now

LEAD_STAGES={"new","contacted","qualified","proposal_in_progress","won","lost"}
PROPOSAL_STATES={"draft","needs_review","approved_for_manual_sending","sent_manually","accepted","declined","withdrawn"}
CONTENT_STATES={"draft","needs_review","approved_for_manual_publishing","published_manually","archived"}

def create_lead(organization, service_interest, stage="new", next_follow_up="", notes="", source="operator"):
    if stage not in LEAD_STAGES: raise ValueError("Invalid lead stage")
    _validate_follow_up(next_follow_up)
    _reject_contact_details(notes)
    lid=str(uuid.uuid4()); stamp=now()
    with connect() as db:
        db.execute("INSERT INTO business_leads(id,created_at,updated_at,organization,service_interest,stage,next_follow_up,notes,source) VALUES(?,?,?,?,?,?,?,?,?)",
          (lid,stamp,stamp,organization[:160],service_interest[:160],stage,next_follow_up[:40],notes[:2000],source[:80]))
    return get_lead(lid)

def get_lead(lid):
    with connect() as db:
        row=db.execute("SELECT * FROM business_leads WHERE id=?",(lid,)).fetchone()
    return dict(row) if row else None

def list_leads(limit=100):
    with connect() as db:
        rows=db.execute("SELECT * FROM business_leads ORDER BY updated_at DESC LIMIT ?",(max(1,min(int(limit),200)),)).fetchall()
    return [dict(r) for r in rows]

def update_lead(lid, stage, next_follow_up="", notes=""):
    if stage not in LEAD_STAGES: raise ValueError("Invalid lead stage")
    _validate_follow_up(next_follow_up)
    _reject_contact_details(notes)
    with connect() as db:
        cur=db.execute("UPDATE business_leads SET stage=?,next_follow_up=?,notes=?,updated_at=? WHERE id=?",
          (stage,next_follow_up[:40],notes[:2000],now(),lid))
    return get_lead(lid) if cur.rowcount else None

def create_proposal(title, service, amount_ttd, lead_id=None, draft_text=""):
    if amount_ttd < 0 or amount_ttd > 10000000: raise ValueError("Amount is outside the supported range")
    pid=str(uuid.uuid4()); stamp=now()
    with connect() as db:
        if lead_id and not db.execute("SELECT 1 FROM business_leads WHERE id=?",(lead_id,)).fetchone():
            raise ValueError("Lead does not exist")
        db.execute("INSERT INTO business_proposals(id,created_at,updated_at,lead_id,title,service,amount_ttd,status,draft_text) VALUES(?,?,?,?,?,?,?,?,?)",
          (pid,stamp,stamp,lead_id,title[:160],service[:160],amount_ttd,"draft",draft_text[:8000]))
    return get_proposal(pid)

def get_proposal(pid):
    with connect() as db:
        row=db.execute("SELECT * FROM business_proposals WHERE id=?",(pid,)).fetchone()
    return dict(row) if row else None

def list_proposals(limit=100):
    with connect() as db:
        rows=db.execute("SELECT * FROM business_proposals ORDER BY updated_at DESC LIMIT ?",(max(1,min(int(limit),200)),)).fetchall()
    return [dict(r) for r in rows]

def update_proposal(pid,status,draft_text=None):
    if status not in PROPOSAL_STATES: raise ValueError("Invalid proposal status")
    with connect() as db:
        if draft_text is None:
            cur=db.execute("UPDATE business_proposals SET status=?,updated_at=? WHERE id=?",(status,now(),pid))
        else:
            cur=db.execute("UPDATE business_proposals SET status=?,draft_text=?,updated_at=? WHERE id=?",(status,draft_text[:8000],now(),pid))
    return get_proposal(pid) if cur.rowcount else None

def create_content(platform,campaign,title,content):
    cid=str(uuid.uuid4()); stamp=now()
    with connect() as db:
        db.execute("INSERT INTO content_drafts(id,created_at,updated_at,platform,campaign,title,content,status) VALUES(?,?,?,?,?,?,?,?)",
          (cid,stamp,stamp,platform[:40],campaign[:120],title[:160],content[:8000],"draft"))
    return get_content(cid)

def get_content(cid):
    with connect() as db:
        row=db.execute("SELECT * FROM content_drafts WHERE id=?",(cid,)).fetchone()
    return dict(row) if row else None

def list_content(limit=100):
    with connect() as db:
        rows=db.execute("SELECT * FROM content_drafts ORDER BY updated_at DESC LIMIT ?",(max(1,min(int(limit),200)),)).fetchall()
    return [dict(r) for r in rows]

def update_content(cid,status,content=None):
    if status not in CONTENT_STATES: raise ValueError("Invalid content status")
    with connect() as db:
        if content is None:
            cur=db.execute("UPDATE content_drafts SET status=?,updated_at=? WHERE id=?",(status,now(),cid))
        else:
            cur=db.execute("UPDATE content_drafts SET status=?,content=?,updated_at=? WHERE id=?",(status,content[:8000],now(),cid))
    return get_content(cid) if cur.rowcount else None

def _validate_follow_up(value):
    if value:
        try: date.fromisoformat(value)
        except ValueError: raise ValueError("Follow-up date must use YYYY-MM-DD")

def summary():
    today=date.today().isoformat()
    with connect() as db:
        lead_count=db.execute("SELECT COUNT(*) FROM business_leads").fetchone()[0]
        open_leads=db.execute("SELECT COUNT(*) FROM business_leads WHERE stage NOT IN ('won','lost')").fetchone()[0]
        due=db.execute("SELECT COUNT(*) FROM business_leads WHERE next_follow_up<>'' AND next_follow_up<=? AND stage NOT IN ('won','lost')",(today,)).fetchone()[0]
        proposal_count=db.execute("SELECT COUNT(*) FROM business_proposals").fetchone()[0]
        draft_count=db.execute("SELECT COUNT(*) FROM content_drafts WHERE status IN ('draft','needs_review')").fetchone()[0]
    return {"leads_total":lead_count,"leads_open":open_leads,"follow_ups_due":due,
      "proposals_total":proposal_count,"content_drafts_pending":draft_count,"as_of":today}

def _reject_contact_details(value):
    if re.search(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}",value,re.I):
        raise ValueError("Do not store personal email addresses in this prototype.")
    if re.search(r"(?<!\\d)(?:\\+?1[\\s-]?)?(?:868[\\s-]?)?\\d{3}[\\s-]?\\d{4}(?!\\d)",value):
        raise ValueError("Do not store personal phone numbers in this prototype.")
