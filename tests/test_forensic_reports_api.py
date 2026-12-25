import secrets
from fastapi.testclient import TestClient

from aegis.main import app

client=TestClient(app,headers={"Authorization":"Bearer test-key"})


def test_forensic_report_requires_approval_and_releases_pdf():
    case=client.post("/api/v1/cases",json={
      "title":"Approved report workflow","category":"phishing",
      "summary":"Reporter supplied a suspicious message; details remain unverified."
    })
    assert case.status_code==201,case.text
    case_id=case.json()["case_id"]
    timeline=client.post(f"/api/v1/cases/{case_id}/timeline",json={
      "description":"Reporter stated that a payment request was received.",
      "source_status":"reported"
    })
    assert timeline.status_code==201,timeline.text

    created=client.post(f"/api/v1/cases/{case_id}/reports")
    assert created.status_code==201,created.text
    report=created.json()
    report_id=report["report_id"]
    assert report["status"]=="draft"
    assert "not independently verified" in report["content"]["report_notes"][1]

    blocked=client.get(f"/api/v1/reports/{report_id}/pdf")
    assert blocked.status_code==409

    invalid=client.post(f"/api/v1/reports/{report_id}/approve",json={"rationale":"ok"})
    assert invalid.status_code==422

    # The bootstrap key may create operators but cannot approve its own report.
    same_operator=client.post(f"/api/v1/reports/{report_id}/approve",json={
      "rationale":"Reviewed report scope, source labels, evidence manifest and limitations."
    })
    assert same_operator.status_code==403

    username="reviewer-"+secrets.token_hex(4)
    password="Reviewer-Strong-Password-"+secrets.token_hex(8)
    provisioned=client.post("/api/v1/operators",json={
      "username":username,"password":password,"role":"reviewer"
    })
    assert provisioned.status_code==201,provisioned.text
    login=client.post("/api/v1/auth/login",json={"username":username,"password":password})
    assert login.status_code==200,login.text
    reviewer_client=TestClient(app,headers={"Authorization":"Bearer "+login.json()["access_token"]})
    approved=reviewer_client.post(f"/api/v1/reports/{report_id}/approve",json={
      "rationale":"Reviewed report scope, source labels, evidence manifest and limitations."
    })
    assert approved.status_code==200,approved.text
    assert approved.json()["status"]=="approved"

    released=reviewer_client.get(f"/api/v1/reports/{report_id}/pdf")
    assert released.status_code==200,released.text
    assert released.headers["content-type"]=="application/pdf"
    assert released.content.startswith(b"%PDF-")
    assert len(released.headers["x-content-sha256"])==64
    repeated=reviewer_client.get(f"/api/v1/reports/{report_id}/pdf")
    assert repeated.status_code==200,repeated.text
    assert repeated.content==released.content
    assert repeated.headers["x-content-sha256"]==released.headers["x-content-sha256"]

    listed=client.get(f"/api/v1/cases/{case_id}/reports")
    assert listed.status_code==200
    assert listed.json()["reports"][0]["status"]=="released"


def test_forensic_report_routes_require_api_key():
    unauth=TestClient(app)
    assert unauth.post("/api/v1/cases/TTD-00000000/reports").status_code==401
    assert unauth.get("/api/v1/reports/RPT-AAAAAAAAAAAA/pdf").status_code==401
