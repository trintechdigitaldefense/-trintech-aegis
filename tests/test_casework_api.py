import os
from datetime import datetime, timezone

from fastapi.testclient import TestClient

os.environ.setdefault("AEGIS_API_KEY", "test-key")
from aegis.main import app
from aegis import casework, workspace

client = TestClient(app, headers={"Authorization": "Bearer test-key"})


def test_case_api_requires_api_key():
    response = TestClient(app).get("/api/v1/cases")
    assert response.status_code == 401


def test_case_create_list_and_status_update():
    created = client.post("/api/v1/cases", json={
        "title": "Reported phishing campaign",
        "category": "phishing",
        "summary": "A suspicious login page was reported by a business."
    })
    assert created.status_code == 201, created.text
    case = created.json()
    assert case["case_id"].startswith("TTD-")
    assert case["status"] == "new"

    listed = client.get("/api/v1/cases")
    assert listed.status_code == 200
    assert any(item["case_id"] == case["case_id"] for item in listed.json()["cases"])

    updated = client.patch(f"/api/v1/cases/{case['case_id']}", json={
        "status": "triage"
    })
    assert updated.status_code == 200
    assert updated.json()["status"] == "triage"


def test_case_rejects_unnecessary_personal_information():
    response = client.post("/api/v1/cases", json={
        "title": "Person at 12 Example Street",
        "category": "phishing",
        "summary": "Contact email is private@example.com"
    })
    assert response.status_code == 422


def test_case_rejects_unknown_fields_and_invalid_status():
    response = client.post("/api/v1/cases", json={
        "title": "Reported phishing",
        "category": "phishing",
        "subject_name": "Private person"
    })
    assert response.status_code == 422

    created = client.post("/api/v1/cases", json={
        "title": "Reported phishing",
        "category": "phishing"
    }).json()
    invalid = client.patch(f"/api/v1/cases/{created['case_id']}", json={"status": "guilty"})
    assert invalid.status_code == 422


def test_indicator_creation_and_exact_technical_correlation():
    first = client.post("/api/v1/cases", json={
        "title": "Phishing report one", "category": "phishing"
    }).json()
    second = client.post("/api/v1/cases", json={
        "title": "Phishing report two", "category": "phishing"
    }).json()

    indicator = client.post(f"/api/v1/cases/{first['case_id']}/indicators", json={
        "indicator_type": "domain", "value": "Example.COM.",
        "source_description": "Domain shown in submitted message"
    })
    assert indicator.status_code == 201, indicator.text
    assert indicator.json()["analyst_reviewed"] is False

    matched = client.post(f"/api/v1/cases/{second['case_id']}/indicators", json={
        "indicator_type": "domain", "value": "example.com",
        "source_description": "Domain independently observed in a second report"
    })
    assert matched.status_code == 201

    correlations = client.get(f"/api/v1/cases/{first['case_id']}/correlations")
    assert correlations.status_code == 200
    assert correlations.json()["candidates"][0]["matched_case_id"] == second["case_id"]
    assert correlations.json()["attribution"] == "not_established"


def test_contact_indicators_are_not_cross_case_correlated():
    first = client.post("/api/v1/cases", json={"title": "Contact indicator one", "category": "payment_fraud"}).json()
    second = client.post("/api/v1/cases", json={"title": "Contact indicator two", "category": "payment_fraud"}).json()
    for case in (first, second):
        response = client.post(f"/api/v1/cases/{case['case_id']}/indicators", json={
            "indicator_type": "phone", "value": "+1 (868) 555-0100",
            "source_description": "Number reported in a suspicious message"
        })
        assert response.status_code == 201
    result = client.get(f"/api/v1/cases/{first['case_id']}/correlations")
    assert result.status_code == 200
    assert result.json()["candidates"] == []


def test_indicator_review_requires_explicit_analyst_action():
    case = client.post("/api/v1/cases", json={"title": "Review indicator", "category": "phishing"}).json()
    created = client.post(f"/api/v1/cases/{case['case_id']}/indicators", json={
        "indicator_type": "domain", "value": "example.net",
        "source_description": "Reported domain"
    }).json()
    reviewed = client.post(f"/api/v1/cases/{case['case_id']}/indicators/{created['indicator_id']}/review")
    assert reviewed.status_code == 200
    assert reviewed.json()["analyst_reviewed"] is True


def test_timeline_events_are_timestamped_and_evidence_references_are_checked():
    case = client.post("/api/v1/cases", json={"title": "Timeline test", "category": "phishing"}).json()
    event = client.post(f"/api/v1/cases/{case['case_id']}/timeline", json={
        "description": "Reporter supplied a screenshot of the message.",
        "source_status": "reported",
        "occurred_at": datetime.now(timezone.utc).isoformat()
    })
    assert event.status_code == 201, event.text
    assert event.json()["recorded_at"]
    invalid = client.post(f"/api/v1/cases/{case['case_id']}/timeline", json={
        "description": "Unlinked evidence reference",
        "source_status": "observed",
        "evidence_ids": ["missing-evidence"]
    })
    assert invalid.status_code == 422


def test_case_not_found_and_malformed_id():
    assert client.get("/api/v1/cases/TTD-00000000").status_code == 404
    assert client.get("/api/v1/cases/not-a-case").status_code == 422


def test_indicator_values_are_not_written_to_audit_details(monkeypatch):
    events = []
    monkeypatch.setattr("aegis.main.record", lambda event, details: events.append((event, details)))
    case = client.post("/api/v1/cases", json={"title": "Audit privacy", "category": "phishing"}).json()
    client.post(f"/api/v1/cases/{case['case_id']}/indicators", json={
        "indicator_type": "domain", "value": "suspicious.example",
        "source_description": "Observed in a reported phishing link"
    })
    assert all("suspicious.example" not in str(details) for _, details in events)


def test_ebc_reference_is_official_reference_only():
    response = client.get("/api/v1/intelligence/ebc-reference")
    assert response.status_code == 200
    data = response.json()
    assert len(data["resources"]) == 3
    assert data["automation"] == "disabled"
    assert any("Search electors" in item for item in data["prohibited_use"])
