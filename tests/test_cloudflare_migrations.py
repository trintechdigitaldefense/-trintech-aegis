import sqlite3
from pathlib import Path

import pytest


MIGRATIONS = Path(__file__).parents[1] / "cloudflare" / "migrations"


@pytest.fixture()
def cloud_schema():
    connection = sqlite3.connect(":memory:")
    for migration in sorted(MIGRATIONS.glob("*.sql")):
        connection.executescript(migration.read_text(encoding="utf-8"))
    yield connection
    connection.close()


def test_cloudflare_migrations_apply_in_order(cloud_schema):
    tables = {
        row[0]
        for row in cloud_schema.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    assert {"tasks", "leads", "approval_requests", "knowledge_items", "audit_events", "rate_limits"} <= tables


def test_knowledge_items_are_operator_scoped(cloud_schema):
    cloud_schema.execute(
        "INSERT INTO knowledge_items "
        "(id, owner_sub, title, category, body, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("note-a", "operator-a", "Internal procedure", "operations", "Review access", "now", "now"),
    )
    own = cloud_schema.execute(
        "SELECT title FROM knowledge_items WHERE id = ? AND owner_sub = ?",
        ("note-a", "operator-a"),
    ).fetchone()
    other = cloud_schema.execute(
        "SELECT title FROM knowledge_items WHERE id = ? AND owner_sub = ?",
        ("note-a", "operator-b"),
    ).fetchone()
    assert own == ("Internal procedure",)
    assert other is None


@pytest.mark.parametrize(
    "title, category, body",
    [
        ("", "operations", "valid body"),
        ("Valid title", "x" * 81, "valid body"),
        ("Valid title", "operations", ""),
        ("x" * 161, "operations", "valid body"),
        ("Valid title", "operations", "x" * 12001),
    ],
)
def test_knowledge_constraints_reject_invalid_records(cloud_schema, title, category, body):
    with pytest.raises(sqlite3.IntegrityError):
        cloud_schema.execute(
            "INSERT INTO knowledge_items "
            "(id, owner_sub, title, category, body, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("invalid-note", "operator-a", title, category, body, "now", "now"),
        )


def test_approval_decision_and_audit_insert_are_atomic(cloud_schema):
    cloud_schema.execute(
        "INSERT INTO approval_requests "
        "(id, owner_sub, title, action_summary, status, requested_at) "
        "VALUES (?, ?, ?, ?, 'pending', ?)",
        ("approval-a", "operator-a", "Review change", "Review only", "now"),
    )
    with cloud_schema:
        cloud_schema.execute(
            "UPDATE approval_requests SET status = 'approved', decided_at = 'later', "
            "decided_by = 'operator-a' WHERE id = 'approval-a' AND owner_sub = 'operator-a' "
            "AND status = 'pending'"
        )
        cloud_schema.execute(
            "INSERT INTO audit_events "
            "(id, actor_sub, action, object_type, object_id, occurred_at) "
            "SELECT 'event-a', 'operator-a', 'approval.approved', 'approval', 'approval-a', 'later' "
            "WHERE changes() > 0"
        )
    status = cloud_schema.execute(
        "SELECT status FROM approval_requests WHERE id = 'approval-a'"
    ).fetchone()[0]
    event_count = cloud_schema.execute(
        "SELECT COUNT(*) FROM audit_events WHERE object_id = 'approval-a'"
    ).fetchone()[0]
    assert status == "approved"
    assert event_count == 1


def test_missing_approval_does_not_create_audit_event(cloud_schema):
    with cloud_schema:
        cloud_schema.execute(
            "UPDATE approval_requests SET status = 'approved' WHERE id = 'missing' "
            "AND owner_sub = 'operator-a' AND status = 'pending'"
        )
        cloud_schema.execute(
            "INSERT INTO audit_events "
            "(id, actor_sub, action, object_type, object_id, occurred_at) "
            "SELECT 'event-missing', 'operator-a', 'approval.approved', 'approval', 'missing', 'later' "
            "WHERE changes() > 0"
        )
    assert cloud_schema.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0


@pytest.mark.parametrize(
    "statement, parameters",
    [
        (
            "INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("t1", "op1", "", "", "open", "now", "now"),
        ),
        (
            "INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("t1", "op1", "valid", "", "unknown", "now", "now"),
        ),
        (
            "INSERT INTO leads (id, owner_sub, organization, service_interest, stage, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("l1", "op1", "", "", "new", "now", "now"),
        ),
        (
            "INSERT INTO leads (id, owner_sub, organization, service_interest, stage, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("l1", "op1", "Example Ltd", "", "unqualified", "now", "now"),
        ),
        (
            "INSERT INTO approval_requests (id, owner_sub, title, action_summary, risk_note, status, requested_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("a1", "op1", "Review", "", "", "pending", "now"),
        ),
        (
            "INSERT INTO approval_requests (id, owner_sub, title, action_summary, risk_note, status, requested_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("a1", "op1", "Review", "Review only", "", "executed", "now"),
        ),
    ],
)
def test_cloud_schema_rejects_invalid_task_lead_and_approval_rows(cloud_schema, statement, parameters):
    with pytest.raises(sqlite3.IntegrityError):
        cloud_schema.execute(statement, parameters)


def test_rate_limit_schema_rejects_negative_counts(cloud_schema):
    with pytest.raises(sqlite3.IntegrityError):
        cloud_schema.execute(
            "INSERT INTO rate_limits(actor_sub, window_start, request_count) VALUES (?, ?, ?)",
            ("operator-a", 1, -1),
        )
