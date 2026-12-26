import secrets
import hashlib
import pytest
from fastapi.testclient import TestClient

from aegis.main import app
from aegis import casework, forensic_reports, forensics
from aegis.workspace import connect, now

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
    assert "does not decrypt or re-hash original evidence bytes" in report["content"]["report_notes"][2]

    # Bootstrap credentials are not reviewer identities, even for an unapproved report.
    blocked=client.get(f"/api/v1/reports/{report_id}/pdf")
    assert blocked.status_code==403

    invalid=client.post(f"/api/v1/reports/{report_id}/approve",json={"rationale":"ok"})
    assert invalid.status_code==403

    # The bootstrap key may create operators but cannot approve its own report.
    same_operator=client.post(f"/api/v1/reports/{report_id}/approve",json={
      "rationale":"Reviewed report scope, source labels, evidence manifest and limitations."
    })
    assert same_operator.status_code==403

    username="reviewer-"+secrets.token_hex(4)
    password="example-Reviewer-Strong-Password-"+secrets.token_hex(8)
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



def _operator_client(username, role):
    password="example-AEGIS-Operator-Password-"+secrets.token_hex(8)
    provisioned=client.post("/api/v1/operators",json={
      "username":username,"password":password,"role":role
    })
    assert provisioned.status_code==201,provisioned.text
    login=client.post("/api/v1/auth/login",json={"username":username,"password":password})
    assert login.status_code==200,login.text
    return TestClient(app,headers={"Authorization":"Bearer "+login.json()["access_token"]})


def test_report_approval_requires_distinct_reviewer_identity():
    author=_operator_client("author-"+secrets.token_hex(4),"reviewer")
    case=author.post("/api/v1/cases",json={
      "title":"Independent review identity test","category":"cyber_threat",
      "summary":"Synthetic test case only."
    })
    assert case.status_code==201,case.text
    case_id=case.json()["case_id"]
    draft=author.post(f"/api/v1/cases/{case_id}/reports")
    assert draft.status_code==201,draft.text
    report_id=draft.json()["report_id"]
    bootstrap_denied=client.post(f"/api/v1/reports/{report_id}/approve",json={
      "rationale":"Bootstrap credentials must not satisfy independent reviewer identity."
    })
    assert bootstrap_denied.status_code==403
    same=author.post(f"/api/v1/reports/{report_id}/approve",json={
      "rationale":"Attempted self approval for regression testing."
    })
    assert same.status_code==409,same.text

    reviewer=_operator_client("reviewer-"+secrets.token_hex(4),"reviewer")
    approved=reviewer.post(f"/api/v1/reports/{report_id}/approve",json={
      "rationale":"Independent reviewer checked the synthetic report and limitations."
    })
    assert approved.status_code==200,approved.text
    assert approved.json()["approver"] != approved.json()["creator_id"]


def test_analyst_cannot_approve_or_release_reports():
    analyst=_operator_client("analyst-"+secrets.token_hex(4),"analyst")
    case=client.post("/api/v1/cases",json={
      "title":"Analyst permission boundary test","category":"cyber_threat",
      "summary":"Synthetic test case only."
    })
    assert case.status_code==201,case.text
    report=client.post(f"/api/v1/cases/{case.json()['case_id']}/reports")
    assert report.status_code==201,report.text
    report_id=report.json()["report_id"]
    denied=analyst.post(f"/api/v1/reports/{report_id}/approve",json={
      "rationale":"Analyst role should not approve this report."
    })
    assert denied.status_code==403
    denied_release=analyst.get(f"/api/v1/reports/{report_id}/pdf")
    assert denied_release.status_code==403


def _insert_synthetic_evidence(case_id, label):
    evidence_id="EVD-"+secrets.token_hex(8).upper()
    with connect() as db:
        db.execute(
            "INSERT INTO evidence_records(id,imported_at,source_tool,sha256,size_bytes,stored_name) VALUES(?,?,?,?,?,?)",
            (evidence_id,now(),"synthetic-test",hashlib.sha256(label.encode()).hexdigest(),len(label),label+".enc")
        )
    assert casework.link_evidence(case_id,evidence_id) is not None
    return evidence_id


def test_report_approval_rejects_evidence_added_after_draft():
    case=casework.create_case("Manifest snapshot approval test","cyber_threat","Synthetic regression test.")
    _insert_synthetic_evidence(case["case_id"],"first")
    draft=forensic_reports.create_draft(case["case_id"],creator_id="OP-AAAAAAAAAAAA")
    _insert_synthetic_evidence(case["case_id"],"added-after-draft")
    with pytest.raises(forensic_reports.ReportError,match="manifest changed"):
        forensic_reports.approve_report(
            draft["report_id"],"OP-BBBBBBBBBBBB",
            "Independent review of synthetic report manifest and source limitations."
        )


def test_report_release_rejects_evidence_added_after_approval():
    case=casework.create_case("Manifest snapshot release test","cyber_threat","Synthetic regression test.")
    draft=forensic_reports.create_draft(case["case_id"],creator_id="OP-CCCCCCCCCCCC")
    approved=forensic_reports.approve_report(
        draft["report_id"],"OP-DDDDDDDDDDDD",
        "Independent review of synthetic report manifest and source limitations."
    )
    assert approved["status"]=="approved"
    _insert_synthetic_evidence(case["case_id"],"added-after-approval")
    with pytest.raises(forensic_reports.ReportError,match="manifest changed"):
        forensic_reports.release_report(draft["report_id"],actor="OP-DDDDDDDDDDDD")


def test_report_approval_rejects_new_evidence_custody_event():
    case=casework.create_case("Custody snapshot approval test","cyber_threat","Synthetic regression test.")
    evidence_id=_insert_synthetic_evidence(case["case_id"],"custody-approval")
    draft=forensic_reports.create_draft(case["case_id"],creator_id="OP-EEEEEEEEEEEE")
    forensics.append_custody_event(
        evidence_id,"reviewed",actor="OP-FFFFFFFFFFFF",case_id=case["case_id"],
        note="Synthetic review event added after report drafting."
    )
    with pytest.raises(forensic_reports.ReportError,match="custody history changed"):
        forensic_reports.approve_report(
            draft["report_id"],"OP-111111111111",
            "Independent review of synthetic report manifest and source limitations."
        )


def test_report_release_rejects_new_evidence_custody_event_after_approval():
    case=casework.create_case("Custody snapshot release test","cyber_threat","Synthetic regression test.")
    evidence_id=_insert_synthetic_evidence(case["case_id"],"custody-release")
    draft=forensic_reports.create_draft(case["case_id"],creator_id="OP-222222222222")
    approved=forensic_reports.approve_report(
        draft["report_id"],"OP-333333333333",
        "Independent review of synthetic report manifest and source limitations."
    )
    assert approved["status"]=="approved"
    forensics.append_custody_event(
        evidence_id,"integrity_verified",actor="OP-444444444444",case_id=case["case_id"],
        note="Synthetic integrity event added after report approval."
    )
    with pytest.raises(forensic_reports.ReportError,match="custody history changed"):
        forensic_reports.release_report(draft["report_id"],actor="OP-333333333333")


def test_released_report_archive_remains_retrievable_after_later_custody_events():
    case=casework.create_case("Released archive stability test","cyber_threat","Synthetic regression test.")
    evidence_id=_insert_synthetic_evidence(case["case_id"],"archive-stability")
    draft=forensic_reports.create_draft(case["case_id"],creator_id="OP-555555555555")
    forensic_reports.approve_report(
        draft["report_id"],"OP-666666666666",
        "Independent review of synthetic report manifest and source limitations."
    )
    first=forensic_reports.release_report(draft["report_id"],actor="OP-666666666666")
    assert first["status"]=="released"
    forensics.append_custody_event(
        evidence_id,"reviewed",actor="OP-777777777777",case_id=case["case_id"],
        note="Later custody activity after report release."
    )
    repeated=forensic_reports.release_report(draft["report_id"],actor="OP-666666666666")
    assert repeated["pdf"]==first["pdf"]
    assert repeated["sha256"]==first["sha256"]
