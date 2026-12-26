import secrets
import pytest

from fastapi.testclient import TestClient

from aegis.main import app

bootstrap = TestClient(app, headers={"Authorization": "Bearer test-key"})

@pytest.fixture(autouse=True)
def reset_login_rate_limit():
    from aegis.main import RATE_BUCKETS
    RATE_BUCKETS.clear()


def test_operator_login_me_and_logout_revoke_session():
    username = "operator-" + secrets.token_hex(4)
    password = "example-Strong-AEGIS-Password-" + secrets.token_hex(8)
    created = bootstrap.post("/api/v1/operators", json={
        "username": username, "password": password, "role": "analyst"
    })
    assert created.status_code == 201, created.text
    assert created.json()["role"] == "analyst"

    bad = bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": "incorrect-password"
    })
    assert bad.status_code == 401

    login = bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": password
    })
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    operator = TestClient(app, headers={"Authorization": "Bearer " + token})
    me = operator.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["operator"]["username"] == username
    assert me.json()["operator"]["role"] == "analyst"

    logout = operator.post("/api/v1/auth/logout")
    assert logout.status_code == 200
    assert operator.get("/api/v1/auth/me").status_code == 401


def test_operator_provisioning_requires_bootstrap_or_admin():
    username = "not-admin-" + secrets.token_hex(4)
    password = "example-Strong-AEGIS-Password-" + secrets.token_hex(8)
    denied = TestClient(app).post("/api/v1/operators", json={
        "username": username, "password": password, "role": "reviewer"
    })
    assert denied.status_code == 401


def test_password_rotation_revokes_existing_sessions():
    username="rotate-"+secrets.token_hex(4)
    current="example-Current-AEGIS-Password-"+secrets.token_hex(8)
    replacement="example-New-AEGIS-Password-"+secrets.token_hex(8)
    created=bootstrap.post("/api/v1/operators",json={
      "username":username,"password":current,"role":"analyst"
    })
    assert created.status_code==201,created.text
    login=bootstrap.post("/api/v1/auth/login",json={"username":username,"password":current})
    assert login.status_code==200
    token=login.json()["access_token"]
    operator=TestClient(app,headers={"Authorization":"Bearer "+token})
    changed=operator.post("/api/v1/auth/password",json={
      "current_password":current,"new_password":replacement
    })
    assert changed.status_code==200,changed.text
    assert changed.json()["sessions_revoked"] is True
    assert operator.get("/api/v1/auth/me").status_code==401
    assert bootstrap.post("/api/v1/auth/login",json={
      "username":username,"password":current
    }).status_code==401
    fresh=bootstrap.post("/api/v1/auth/login",json={
      "username":username,"password":replacement
    })
    assert fresh.status_code==200


def _login_operator(username, password):
    login=bootstrap.post("/api/v1/auth/login",json={"username":username,"password":password})
    assert login.status_code==200,login.text
    return TestClient(app,headers={"Authorization":"Bearer "+login.json()["access_token"]})


def test_only_admin_can_provision_operators():
    analyst_name="role-analyst-"+secrets.token_hex(4)
    analyst_password="example-Strong-AEGIS-Password-"+secrets.token_hex(8)
    created=bootstrap.post("/api/v1/operators",json={
      "username":analyst_name,"password":analyst_password,"role":"analyst"
    })
    assert created.status_code==201
    analyst=_login_operator(analyst_name,analyst_password)
    denied=analyst.post("/api/v1/operators",json={
      "username":"blocked-"+secrets.token_hex(4),
      "password":"example-Strong-AEGIS-Password-"+secrets.token_hex(8),
      "role":"reviewer"
    })
    assert denied.status_code==403

    admin_name="role-admin-"+secrets.token_hex(4)
    admin_password="example-Strong-AEGIS-Password-"+secrets.token_hex(8)
    admin_created=bootstrap.post("/api/v1/operators",json={
      "username":admin_name,"password":admin_password,"role":"admin"
    })
    assert admin_created.status_code==201
    admin=_login_operator(admin_name,admin_password)
    allowed=admin.post("/api/v1/operators",json={
      "username":"provisioned-"+secrets.token_hex(4),
      "password":"example-Strong-AEGIS-Password-"+secrets.token_hex(8),
      "role":"reviewer"
    })
    assert allowed.status_code==201,allowed.text


def test_only_admin_can_apply_retention(monkeypatch):
    username="retention-analyst-"+secrets.token_hex(4)
    password="example-Strong-AEGIS-Password-"+secrets.token_hex(8)
    assert bootstrap.post("/api/v1/operators",json={
      "username":username,"password":password,"role":"analyst"
    }).status_code==201
    analyst=_login_operator(username,password)
    called=[]
    monkeypatch.setattr("aegis.main.apply_retention",lambda confirm: called.append(confirm))
    denied=analyst.post("/api/v1/maintenance/retention",json={"apply":True,"confirm":True})
    assert denied.status_code==403
    assert called==[]


def test_system_status_reports_sqlcipher_verification_state():
    response=bootstrap.get("/api/v1/system/status")
    assert response.status_code==200
    data=response.json()
    assert data["database_encryption"] in {"enabled","unverified"}
    assert isinstance(data["database_encryption_verified"],bool)
    assert data["client_sensitive_data_allowed"] is False



def _admin_client():
    username="control-admin-"+secrets.token_hex(4)
    password="example-Admin-Password-"+secrets.token_hex(8)
    created=bootstrap.post("/api/v1/operators",json={
      "username":username,"password":password,"role":"admin"
    })
    assert created.status_code==201,created.text
    return _login_operator(username,password)


def test_admin_can_suspend_reactivate_and_revoke_operator_sessions():
    admin=_admin_client()
    username="suspend-target-"+secrets.token_hex(4)
    password="example-Operator-Password-"+secrets.token_hex(8)
    created=bootstrap.post("/api/v1/operators",json={
      "username":username,"password":password,"role":"analyst"
    })
    assert created.status_code==201
    operator_id=created.json()["operator_id"]
    old_session=_login_operator(username,password)
    assert old_session.get("/api/v1/auth/me").status_code==200

    suspended=admin.patch(f"/api/v1/operators/{operator_id}/status",json={"active":False})
    assert suspended.status_code==200,suspended.text
    assert suspended.json()["sessions_revoked"] is True
    assert old_session.get("/api/v1/auth/me").status_code==401
    assert bootstrap.post("/api/v1/auth/login",json={"username":username,"password":password}).status_code==401

    reactivated=admin.patch(f"/api/v1/operators/{operator_id}/status",json={"active":True})
    assert reactivated.status_code==200
    fresh=bootstrap.post("/api/v1/auth/login",json={"username":username,"password":password})
    assert fresh.status_code==200


def test_admin_password_recovery_revokes_all_sessions(monkeypatch):
    admin=_admin_client()
    actor_id=admin.get("/api/v1/auth/me").json()["operator"]["operator_id"]
    username="recover-target-"+secrets.token_hex(4)
    old_password="example-Old-Operator-Password-"+secrets.token_hex(8)
    new_password="example-Recovered-Operator-Password-"+secrets.token_hex(8)
    created=bootstrap.post("/api/v1/operators",json={
      "username":username,"password":old_password,"role":"analyst"
    })
    assert created.status_code==201
    operator_id=created.json()["operator_id"]
    existing=_login_operator(username,old_password)
    audit_events=[]
    original_record = __import__("aegis.identity", fromlist=["record_on_connection"]).record_on_connection
    def capture_record(db, event, details):
        audit_events.append((event, details))
        return original_record(db, event, details)
    monkeypatch.setattr("aegis.identity.record_on_connection", capture_record)
    recovered=admin.post("/api/v1/operators/"+operator_id+"/recover",json={"new_password":new_password})
    assert recovered.status_code==200,recovered.text
    assert audit_events==[("operator_password_recovered",{
      "actor_id":actor_id,"operator_id":operator_id,"sessions_revoked":True
    })]
    assert recovered.json()["sessions_revoked"] is True
    assert existing.get("/api/v1/auth/me").status_code==401
    assert bootstrap.post("/api/v1/auth/login",json={"username":username,"password":old_password}).status_code==401
    assert bootstrap.post("/api/v1/auth/login",json={"username":username,"password":new_password}).status_code==200


def test_operator_controls_are_admin_only_and_protect_last_admin():
    admin=_admin_client()
    admin_id=admin.get("/api/v1/auth/me").json()["operator"]["operator_id"]
    self_suspend=admin.patch(f"/api/v1/operators/{admin_id}/status",json={"active":False})
    assert self_suspend.status_code==409
    bootstrap_denied=bootstrap.patch(f"/api/v1/operators/{admin_id}/status",json={"active":False})
    assert bootstrap_denied.status_code==403

    another_admin=bootstrap.post("/api/v1/operators",json={
      "username":"second-admin-"+secrets.token_hex(4),
      "password":"example-Second-Admin-Password-"+secrets.token_hex(8),
      "role":"admin"
    })
    assert another_admin.status_code==201
    suspended=admin.patch(f"/api/v1/operators/{admin_id}/status",json={"active":False})
    assert suspended.status_code==409



def test_health_endpoint_does_not_label_unverified_encryption_as_disabled(monkeypatch):
    monkeypatch.setattr("aegis.main.encryption_verified", lambda: False)
    response = bootstrap.get("/health")
    assert response.status_code == 200
    assert response.json()["database_encryption"] == "unverified"

    monkeypatch.setattr("aegis.main.encryption_verified", lambda: True)
    verified = bootstrap.get("/health")
    assert verified.status_code == 200
    assert verified.json()["database_encryption"] == "sqlcipher_verified"


def test_bootstrap_key_rotation_invalidates_configured_key_and_stores_only_hash(monkeypatch):
    admin=_admin_client()
    rotated=admin.post("/api/v1/bootstrap/rotate")
    assert rotated.status_code==200,rotated.text
    payload=rotated.json()
    assert payload["rotated"] is True
    assert payload["display_once"] is True
    new_key=payload["api_key"]
    assert new_key.startswith("aegis_")
    # The database-backed rotated key must remain usable without the old env fallback.
    monkeypatch.setattr("aegis.main.API_KEY","")
    old_client=TestClient(app,headers={"Authorization":"Bearer test-key"})
    assert old_client.get("/api/v1/auth/me").status_code==401
    new_client=TestClient(app,headers={"Authorization":"Bearer "+new_key})
    assert new_client.get("/api/v1/operators").status_code != 401
    from aegis.workspace import connect
    import hashlib
    with connect() as db:
        row=db.execute("SELECT key_hash FROM aegis_bootstrap_key WHERE id=1").fetchone()
    assert row is not None
    assert row["key_hash"]==hashlib.sha256(new_key.encode()).hexdigest()
    assert row["key_hash"] != new_key
    # Restore the configured bootstrap credential for the remaining tests.
    with connect() as db:
        db.execute("DELETE FROM aegis_bootstrap_key WHERE id=1")


def test_bootstrap_rotation_requires_individual_admin_session():
    denied=bootstrap.post("/api/v1/bootstrap/rotate")
    assert denied.status_code==403


def test_operator_creation_rolls_back_when_audit_append_fails(monkeypatch):
    username="atomic-create-"+secrets.token_hex(4)
    password="example-Atomic-Password-"+secrets.token_hex(8)
    def fail_audit(*args,**kwargs):
        raise RuntimeError("simulated audit storage failure")
    monkeypatch.setattr("aegis.identity.record_on_connection",fail_audit)
    response=bootstrap.post("/api/v1/operators",json={
        "username":username,"password":password,"role":"analyst"
    })
    assert response.status_code==409
    assert bootstrap.post("/api/v1/auth/login",json={
        "username":username,"password":password
    }).status_code==401


def test_operator_recovery_rolls_back_when_audit_append_fails(monkeypatch):
    admin=_admin_client()
    username="atomic-recover-"+secrets.token_hex(4)
    old_password="example-Old-Atomic-Password-"+secrets.token_hex(8)
    new_password="example-New-Atomic-Password-"+secrets.token_hex(8)
    created=bootstrap.post("/api/v1/operators",json={
        "username":username,"password":old_password,"role":"analyst"
    })
    assert created.status_code==201
    operator_id=created.json()["operator_id"]
    def fail_audit(*args,**kwargs):
        raise RuntimeError("simulated audit storage failure")
    monkeypatch.setattr("aegis.identity.record_on_connection",fail_audit)
    admin_no_raise=TestClient(app,headers=admin.headers,raise_server_exceptions=False)
    recovered=admin_no_raise.post("/api/v1/operators/"+operator_id+"/recover",json={
        "new_password":new_password
    })
    assert recovered.status_code==500
    assert bootstrap.post("/api/v1/auth/login",json={
        "username":username,"password":old_password
    }).status_code==200
    assert bootstrap.post("/api/v1/auth/login",json={
        "username":username,"password":new_password
    }).status_code==401


def test_operator_suspension_rolls_back_when_audit_append_fails(monkeypatch):
    admin=_admin_client()
    username="atomic-status-"+secrets.token_hex(4)
    password="example-Atomic-Status-Password-"+secrets.token_hex(8)
    created=bootstrap.post("/api/v1/operators",json={
        "username":username,"password":password,"role":"analyst"
    })
    assert created.status_code==201
    operator_id=created.json()["operator_id"]
    def fail_audit(*args,**kwargs):
        raise RuntimeError("simulated audit storage failure")
    monkeypatch.setattr("aegis.identity.record_on_connection",fail_audit)
    admin_no_raise=TestClient(app,headers=admin.headers,raise_server_exceptions=False)
    changed=admin_no_raise.patch("/api/v1/operators/"+operator_id+"/status",json={"active":False})
    assert changed.status_code==500
    assert bootstrap.post("/api/v1/auth/login",json={
        "username":username,"password":password
    }).status_code==200



def test_analyst_cannot_approve_or_release_forensic_reports():
    username = "analyst-boundary-" + secrets.token_hex(4)
    password = "example-Analyst-Boundary-Password-" + secrets.token_hex(8)
    created = bootstrap.post("/api/v1/operators", json={
        "username": username, "password": password, "role": "analyst"
    })
    assert created.status_code == 201
    analyst = _login_operator(username, password)
    report_id = "RPT-" + secrets.token_hex(6).upper()

    approval = analyst.post(
        f"/api/v1/reports/{report_id}/approve",
        json={"rationale": "Independent review rationale for access-boundary test."},
    )
    release = analyst.get(f"/api/v1/reports/{report_id}/pdf")
    assert approval.status_code == 403
    assert release.status_code == 403


def test_reviewer_can_reach_review_routes_but_cannot_administer_operators():
    username = "reviewer-boundary-" + secrets.token_hex(4)
    password = "example-Reviewer-Boundary-Password-" + secrets.token_hex(8)
    created = bootstrap.post("/api/v1/operators", json={
        "username": username, "password": password, "role": "reviewer"
    })
    assert created.status_code == 201
    reviewer = _login_operator(username, password)
    report_id = "RPT-" + secrets.token_hex(6).upper()

    approval = reviewer.post(
        f"/api/v1/reports/{report_id}/approve",
        json={"rationale": "Independent review rationale for access-boundary test."},
    )
    release = reviewer.get(f"/api/v1/reports/{report_id}/pdf")
    assert approval.status_code != 403
    assert release.status_code != 403

    provision = reviewer.post("/api/v1/operators", json={
        "username": "reviewer-created-" + secrets.token_hex(4),
        "password": "example-Reviewer-Cannot-Admin-Password-" + secrets.token_hex(8),
        "role": "analyst",
    })
    assert provision.status_code == 403


def test_login_rate_limit_rejects_sixth_attempt_in_one_minute():
    payload = {
        "username": "unknown-" + secrets.token_hex(4),
        "password": "incorrect-password",
    }
    responses = [
        bootstrap.post("/api/v1/auth/login", json=payload)
        for _ in range(5)
    ]
    assert all(response.status_code == 401 for response in responses)

    limited = bootstrap.post("/api/v1/auth/login", json=payload)
    assert limited.status_code == 429
    assert "Login attempt limit" in limited.json()["detail"]


def test_login_failure_does_not_disclose_account_existence():
    username = "enumeration-" + secrets.token_hex(4)
    password = "example-Enumeration-Password-" + secrets.token_hex(8)
    created = bootstrap.post("/api/v1/operators", json={
        "username": username, "password": password, "role": "analyst"
    })
    assert created.status_code == 201

    wrong_password = bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": "incorrect-password"
    })
    unknown_user = bootstrap.post("/api/v1/auth/login", json={
        "username": "missing-" + secrets.token_hex(4),
        "password": "incorrect-password",
    })
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json()["detail"] == unknown_user.json()["detail"]



def test_expired_operator_session_is_rejected():
    from datetime import datetime, timedelta, timezone
    import hashlib
    from aegis.workspace import connect

    username = "expired-session-" + secrets.token_hex(4)
    password = "example-Expired-Session-Password-" + secrets.token_hex(8)
    created = bootstrap.post("/api/v1/operators", json={
        "username": username, "password": password, "role": "analyst"
    })
    assert created.status_code == 201
    login = bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": password
    })
    assert login.status_code == 200
    token = login.json()["access_token"]
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()

    expired_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with connect() as db:
        db.execute(
            "UPDATE aegis_sessions SET expires_at=? WHERE token_hash=?",
            (expired_at, token_hash),
        )

    operator = TestClient(app, headers={"Authorization": "Bearer " + token})
    assert operator.get("/api/v1/auth/me").status_code == 401


def test_wrong_current_password_does_not_change_password_or_revoke_session():
    username = "wrong-current-" + secrets.token_hex(4)
    password = "example-Current-Password-" + secrets.token_hex(8)
    replacement = "example-Replacement-Password-" + secrets.token_hex(8)
    created = bootstrap.post("/api/v1/operators", json={
        "username": username, "password": password, "role": "analyst"
    })
    assert created.status_code == 201
    operator = _login_operator(username, password)

    denied = operator.post("/api/v1/auth/password", json={
        "current_password": "incorrect-current-password",
        "new_password": replacement,
    })
    assert denied.status_code == 422
    assert operator.get("/api/v1/auth/me").status_code == 200
    assert bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": password
    }).status_code == 200
    assert bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": replacement
    }).status_code == 401



def test_password_change_rolls_back_when_audit_append_fails(monkeypatch):
    username = "atomic-password-change-" + secrets.token_hex(4)
    old_password = "example-Old-Password-Change-" + secrets.token_hex(8)
    new_password = "example-New-Password-Change-" + secrets.token_hex(8)
    created = bootstrap.post("/api/v1/operators", json={
        "username": username, "password": old_password, "role": "analyst"
    })
    assert created.status_code == 201
    operator = _login_operator(username, old_password)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("simulated audit storage failure")

    monkeypatch.setattr("aegis.identity.record_on_connection", fail_audit)
    no_raise = TestClient(app, headers=operator.headers, raise_server_exceptions=False)
    changed = no_raise.post("/api/v1/auth/password", json={
        "current_password": old_password, "new_password": new_password
    })
    assert changed.status_code == 500
    assert operator.get("/api/v1/auth/me").status_code == 200
    assert bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": old_password
    }).status_code == 200
    assert bootstrap.post("/api/v1/auth/login", json={
        "username": username, "password": new_password
    }).status_code == 401


def test_bootstrap_rotation_rolls_back_when_audit_append_fails(monkeypatch):
    admin = _admin_client()

    def fail_audit(*args, **kwargs):
        raise RuntimeError("simulated audit storage failure")

    monkeypatch.setattr("aegis.identity.record_on_connection", fail_audit)
    no_raise = TestClient(app, headers=admin.headers, raise_server_exceptions=False)
    rotated = no_raise.post("/api/v1/bootstrap/rotate")
    assert rotated.status_code == 500

    from aegis.workspace import connect
    with connect() as db:
        row = db.execute(
            "SELECT key_hash FROM aegis_bootstrap_key WHERE id=1"
        ).fetchone()
    assert row is None
    assert bootstrap.get("/api/v1/auth/me").status_code == 200
    assert admin.get("/api/v1/auth/me").status_code == 200



def test_bootstrap_rotation_uses_explicit_disposable_database(monkeypatch, tmp_path):
    from aegis import identity
    from aegis import workspace

    selected_database = tmp_path / "isolated.sqlite3"
    default_database = tmp_path / "must-not-be-created.sqlite3"
    monkeypatch.setattr(workspace, "DATABASE", default_database)

    result = identity.rotate_bootstrap_key(
        "local-break-glass",
        database_path=selected_database,
    )

    assert result["rotated"] is True
    assert result["display_once"] is True
    assert result["api_key"].startswith("aegis_")
    assert selected_database.exists()
    assert not default_database.exists()

    with workspace.connect(selected_database) as db:
        row = db.execute(
            "SELECT key_hash FROM aegis_bootstrap_key WHERE id=1"
        ).fetchone()
        event = db.execute(
            "SELECT event_type FROM audit_events WHERE event_type='bootstrap_api_key_rotated'"
        ).fetchone()

    import hashlib
    assert row["key_hash"] == hashlib.sha256(result["api_key"].encode()).hexdigest()
    assert event is not None


def test_bootstrap_rotation_audit_failure_rolls_back_disposable_database(monkeypatch, tmp_path):
    from aegis import identity
    from aegis import workspace

    selected_database = tmp_path / "isolated-audit-failure.sqlite3"
    default_database = tmp_path / "must-not-be-created-on-failure.sqlite3"
    monkeypatch.setattr(workspace, "DATABASE", default_database)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("simulated audit failure")

    monkeypatch.setattr(identity, "record_on_connection", fail_audit)

    with pytest.raises(RuntimeError, match="simulated audit failure"):
        identity.rotate_bootstrap_key(
            "local-break-glass",
            database_path=selected_database,
        )

    assert selected_database.exists()
    assert not default_database.exists()

    with workspace.connect(selected_database) as db:
        table = db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='aegis_bootstrap_key'"
        ).fetchone()
        if table is not None:
            row = db.execute(
                "SELECT key_hash FROM aegis_bootstrap_key WHERE id=1"
            ).fetchone()
            assert row is None

    # The failed transaction may roll back the table creation itself.
    assert table is None
