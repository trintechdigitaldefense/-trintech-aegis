import os
os.environ['AEGIS_API_KEY']='test-key'
from fastapi.testclient import TestClient
from aegis.main import app
client=TestClient(app,headers={'Authorization':'Bearer test-key'})

def test_memory_is_unapproved_by_default():
    r=client.post("/api/v1/memory",json={"category":"preference","content":"Use concise operational reports"})
    assert r.status_code==200
    assert r.json()["status"]=="pending_operator_review"

def test_task_is_proposed_not_executed():
    r=client.post("/api/v1/tasks",json={"title":"Review alert workflow","description":"Draft a documented escalation workflow"})
    assert r.status_code==200
    assert r.json()["status"]=="proposed"
    assert r.json()["requires_human"] is True

def test_authorization_checklist_fails_closed():
    r=client.post("/api/v1/authorization/readiness",json={})
    assert r.status_code==200
    assert r.json()["ready_for_human_review"] is False
    assert len(r.json()["missing"])==8

def test_dashboard_is_served():
    r=client.get("/")
    assert r.status_code==200
    assert "TrinTech Digital Defense" in r.text

def test_github_integration_is_optional_and_read_only():
    from aegis.github_readonly import configured
    assert configured() is False
    r=client.get("/api/v1/github/status")
    assert r.status_code==200
    assert r.json()["writes_enabled"] is False

def test_conversation_history_is_persisted():
    from aegis.workspace import add_chat_message, chat_history
    import uuid
    conversation_id=str(uuid.uuid4())
    add_chat_message(conversation_id,"user","What is our audit focus?")
    add_chat_message(conversation_id,"assistant","FortifyOne is the primary audit engine.")
    history=chat_history(conversation_id)
    assert [m["role"] for m in history]==["user","assistant"]
    assert "FortifyOne" in history[1]["content"]

def test_memory_requires_explicit_review_before_use():
    created=client.post("/api/v1/memory",json={"category":"policy","content":"Never execute client scans without approval"})
    memory_id=created.json()["id"]
    reviewed=client.patch("/api/v1/memory/"+memory_id,json={"status":"approved"})
    assert reviewed.status_code==200
    assert reviewed.json()["approved"]==1

def test_approval_review_never_executes():
    created=client.post("/api/v1/approvals",json={"action_type":"deployment","summary":"Review a proposed deployment"})
    request_id=created.json()["id"]
    reviewed=client.patch("/api/v1/approvals/"+request_id,json={"status":"approved_for_separate_human_execution","note":"Reviewed"})
    assert reviewed.status_code==200
    assert reviewed.json()["execution"]=="disabled"

def test_conversation_can_be_retrieved_and_deleted():
    from aegis.workspace import add_chat_message
    import uuid
    cid=str(uuid.uuid4())
    add_chat_message(cid,"user","Delete this local test conversation")
    fetched=client.get("/api/v1/conversations/"+cid)
    assert fetched.status_code==200 and len(fetched.json()["messages"])==1
    deleted=client.delete("/api/v1/conversations/"+cid)
    assert deleted.status_code==200 and deleted.json()["messages_deleted"]==1

def test_business_lead_proposal_and_content_are_draft_only():
    lead=client.post("/api/v1/business/leads",json={
      "organization":"Example SMB Ltd","service_interest":"Client network audit",
      "stage":"qualified","next_follow_up":"2026-12-22","notes":"Discuss authorized audit scope"
    })
    assert lead.status_code==200
    lead_id=lead.json()["id"]
    assert lead.json()["stage"]=="qualified"
    proposal=client.post("/api/v1/business/proposals",json={
      "title":"Network audit proposal","service":"Client network audit",
      "amount_ttd":750,"lead_id":lead_id,"draft_text":"Draft only"
    })
    assert proposal.status_code==200
    assert proposal.json()["status"]=="draft"
    content=client.post("/api/v1/business/content",json={
      "platform":"LinkedIn","campaign":"SMB awareness",
      "title":"Cyber hygiene tips","content":"Draft social content"
    })
    assert content.status_code==200
    assert content.json()["status"]=="draft"

def test_business_proposal_rejects_unknown_lead():
    proposal=client.post("/api/v1/business/proposals",json={
      "title":"Bad link","service":"Audit","amount_ttd":100,"lead_id":"missing"
    })
    assert proposal.status_code==422

def test_business_records_do_not_accept_contact_fields():
    lead=client.post("/api/v1/business/leads",json={
      "organization":"Privacy Test Ltd","service_interest":"Audit","email":"person@example.com"
    })
    assert lead.status_code==200
    assert "email" not in lead.json()

def test_business_follow_up_date_must_be_iso_format():
    bad=client.post("/api/v1/business/leads",json={
      "organization":"Bad Date Ltd","service_interest":"Audit","next_follow_up":"next Tuesday"
    })
    assert bad.status_code==422
    good=client.post("/api/v1/business/leads",json={
      "organization":"Date Check Ltd","service_interest":"Audit","next_follow_up":"2026-12-25"
    })
    assert good.status_code==200

def test_business_summary_reports_pipeline_counts():
    r=client.get("/api/v1/business/summary")
    assert r.status_code==200
    data=r.json()
    assert {"leads_total","leads_open","follow_ups_due","proposals_total","content_drafts_pending","as_of"} <= set(data)

def test_local_database_uses_private_permissions(tmp_path,monkeypatch):
    import stat
    from aegis import workspace
    dbdir=tmp_path/"private-db"
    monkeypatch.setattr(workspace,"DATABASE",dbdir/"agent.sqlite3")
    with workspace.connect() as db:
        db.execute("SELECT 1")
    assert stat.S_IMODE((dbdir/"agent.sqlite3").stat().st_mode)==0o600
    assert stat.S_IMODE(dbdir.stat().st_mode)==0o700

def test_local_operational_briefing_is_record_based():
    r=client.get("/api/v1/briefing")
    assert r.status_code==200
    data=r.json()
    assert data["tasks"]["total"]>=0
    assert data["approvals_pending"]>=0
    assert "No external tool telemetry" in data["note"]

def test_business_lead_notes_reject_contact_details():
    email=client.post("/api/v1/business/leads",json={
      "organization":"Privacy Email Ltd","service_interest":"Audit","notes":"Contact person: user@example.com"
    })
    assert email.status_code==422
    phone=client.post("/api/v1/business/leads",json={
      "organization":"Privacy Phone Ltd","service_interest":"Audit","notes":"Call 868-555-1234"
    })
    assert phone.status_code==422

def test_plaintext_workspace_rejects_client_sensitive_values():
    ask=client.post("/api/v1/ask",json={"question":"Review router 192.168.1.1"})
    assert ask.status_code==422
    memory=client.post("/api/v1/memory",json={"category":"note","content":"api_key=sample-secret"})
    assert memory.status_code==422
    task=client.post("/api/v1/tasks",json={"title":"Review target","description":"Check 10.0.0.0/24"})
    assert task.status_code==422
    proposal=client.post("/api/v1/business/proposals",json={
      "title":"Network audit","service":"Audit","amount_ttd":750,
      "draft_text":"Client network: 192.168.10.0/24"
    })
    assert proposal.status_code==422
