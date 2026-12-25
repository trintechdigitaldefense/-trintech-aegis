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
