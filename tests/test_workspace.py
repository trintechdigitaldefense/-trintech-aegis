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
