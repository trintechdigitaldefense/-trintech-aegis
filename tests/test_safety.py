import os
os.environ['AEGIS_API_KEY']='test-key'
from fastapi.testclient import TestClient
from aegis.main import app
client=TestClient(app,headers={'Authorization':'Bearer test-key'})

def test_health_is_read_only():
    r=client.get("/health")
    assert r.status_code==200 and r.json()["execution"]=="disabled"

def test_tools_not_connected():
    r=client.get("/api/v1/tools")
    assert r.status_code==200
    assert all(t["integration"]=="not_connected" for t in r.json()["tools"])

def test_approval_is_not_execution():
    r=client.post("/api/v1/approvals",json={"action_type":"config_change","summary":"Review proposed configuration"})
    assert r.status_code==200
    assert r.json()["status"]=="pending" and r.json()["execution"]=="disabled"

def test_api_rejects_missing_key():
    unauthenticated=TestClient(app)
    r=unauthenticated.get("/api/v1/tools")
    assert r.status_code==401

def test_model_refuses_remote_endpoint(monkeypatch):
    from aegis import model
    monkeypatch.setattr(model,"MODEL_URL","https://example.com/chat")
    try:
        model.complete("system","question")
        assert False, "remote endpoint should be rejected"
    except model.ModelUnavailable as exc:
        assert "loopback" in str(exc)

def test_api_adds_security_headers():
    response=client.get("/api/v1/tools")
    assert response.status_code==200
    assert response.headers["x-content-type-options"]=="nosniff"
    assert response.headers["x-frame-options"]=="DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]

def test_api_rejects_oversized_declared_body():
    response=client.post("/api/v1/ask",headers={"Content-Length":"1000001"},content="{}")
    assert response.status_code==413

def test_github_pull_request_adapter_is_read_only_and_allowlisted(monkeypatch):
    from aegis import github_readonly
    monkeypatch.setattr(github_readonly,"_get",lambda path:[{
      "number":4,"title":"Add safe integration","state":"open","draft":True,
      "merged_at":None,"updated_at":"2026-12-20T00:00:00Z","html_url":"https://github.com/example/repo/pull/4",
      "base":{"ref":"main"},"head":{"ref":"feature"}
    }])
    result=github_readonly.pull_requests("-trintech-aegis",5)
    assert result[0]["number"]==4 and result[0]["draft"] is True
    try:
        github_readonly.pull_requests("../outside",5)
        assert False,"non-allowlisted repository should be rejected"
    except ValueError:
        pass

def test_local_assistant_rate_limit(monkeypatch):
    from aegis import main
    main.RATE_BUCKETS.clear()
    monkeypatch.setattr(main,"complete",lambda *args: (_ for _ in ()).throw(main.ModelUnavailable("test unavailable")))
    for _ in range(8):
        response=client.post("/api/v1/ask",json={"question":"Check local business policy"})
        assert response.status_code==503
    limited=client.post("/api/v1/ask",json={"question":"One more request"})
    assert limited.status_code==429
    main.RATE_BUCKETS.clear()

def test_local_model_context_is_bounded(monkeypatch):
    import uuid
    from aegis import main
    main.RATE_BUCKETS.clear()
    captured={}
    monkeypatch.setattr(main,"retrieve",lambda q:[{"document":f"doc-{i}","content":"policy "+"x"*3000} for i in range(5)])
    monkeypatch.setattr(main,"memories",lambda limit:[{"approved":1,"content":"policy "+"m"*4000} for _ in range(10)])
    def fake_complete(system,prompt):
        captured["prompt"]=prompt
        return "Bounded test response"
    monkeypatch.setattr(main,"complete",fake_complete)
    response=client.post("/api/v1/ask",json={"question":"policy review","conversation_id":str(uuid.uuid4())})
    assert response.status_code==200
    assert response.json()["documents_used"]==["doc-0","doc-1"]
    assert response.json()["approved_memories_used"]==2
    assert len(captured["prompt"])<7000
    main.RATE_BUCKETS.clear()

def test_knowledge_index_hides_private_and_symlinked_paths(tmp_path,monkeypatch):
    from aegis import main
    knowledge=tmp_path/"knowledge"
    knowledge.mkdir()
    (knowledge/"public.md").write_text("Public policy",encoding="utf-8")
    (knowledge/".hidden").mkdir()
    (knowledge/".hidden"/"secret.md").write_text("Hidden",encoding="utf-8")
    (knowledge/"private").mkdir()
    (knowledge/"private"/"client.md").write_text("Private",encoding="utf-8")
    outside=tmp_path/"outside.md"
    outside.write_text("External",encoding="utf-8")
    (knowledge/"linked.md").symlink_to(outside)
    monkeypatch.setattr(main,"KNOWLEDGE_DIR",knowledge)
    result=client.get("/api/v1/knowledge").json()["documents"]
    assert result==["public.md"]

def test_system_status_reports_model_and_execution_state(monkeypatch):
    from aegis import main
    monkeypatch.setattr(main,"model_health_check",lambda:True)
    result=client.get("/api/v1/system/status")
    assert result.status_code==200
    assert result.json()["model_server"]=="ready"
    assert result.json()["execution"]=="disabled"

def test_model_health_probe_is_loopback_only(monkeypatch):
    from aegis import model
    monkeypatch.setattr(model,"MODEL_URL","https://example.net/v1/chat/completions")
    assert model.health_check() is False
    monkeypatch.setattr(model,"MODEL_URL","http://127.0.0.1:8080/v1/chat/completions")
    class Healthy:
        status=200
        def __enter__(self): return self
        def __exit__(self,*args): return False
    class Opener:
        def open(self,request,timeout): return Healthy()
    monkeypatch.setattr(model,"build_opener",lambda handler:Opener())
    assert model.health_check() is True

def test_model_endpoint_redirects_are_rejected(monkeypatch):
    from urllib.error import HTTPError
    from aegis import model
    monkeypatch.setattr(model,"MODEL_URL","http://127.0.0.1:8080/v1/chat/completions")
    class Redirect:
        def open(self,request,timeout):
            raise HTTPError("https://example.net/steal",307,"Redirect",{},None)
    monkeypatch.setattr(model,"build_opener",lambda handler:Redirect())
    assert model.health_check() is False
    try:
        model.complete("system","private prompt")
        assert False,"redirect must not be followed"
    except model.ModelUnavailable:
        pass

def test_github_authenticated_requests_do_not_follow_redirects(monkeypatch):
    from urllib.error import HTTPError
    from aegis import github_readonly
    monkeypatch.setattr(github_readonly,"GITHUB_TOKEN","test-token")
    class Redirect:
        def open(self,request,timeout):
            assert request.full_url.startswith("https://api.github.com/")
            raise HTTPError("https://example.net/collect",302,"Redirect",{},None)
    monkeypatch.setattr(github_readonly,"build_opener",lambda handler:Redirect())
    try:
        github_readonly._get("/repos/trintechdigitaldefense/-trintech-aegis")
        assert False,"GitHub redirects must not be followed"
    except github_readonly.GitHubUnavailable:
        pass
