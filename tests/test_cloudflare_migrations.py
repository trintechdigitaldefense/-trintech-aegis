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
