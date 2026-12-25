import secrets

from fastapi.testclient import TestClient

from aegis.main import app

bootstrap = TestClient(app, headers={"Authorization": "Bearer test-key"})


def test_operator_login_me_and_logout_revoke_session():
    username = "operator-" + secrets.token_hex(4)
    password = "Strong-AEGIS-Password-" + secrets.token_hex(8)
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
    password = "Strong-AEGIS-Password-" + secrets.token_hex(8)
    denied = TestClient(app).post("/api/v1/operators", json={
        "username": username, "password": password, "role": "reviewer"
    })
    assert denied.status_code == 401


def test_password_rotation_revokes_existing_sessions():
    username="rotate-"+secrets.token_hex(4)
    current="Current-AEGIS-Password-"+secrets.token_hex(8)
    replacement="New-AEGIS-Password-"+secrets.token_hex(8)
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
