
import pytest

from aegis import database


def test_shared_connection_applies_safety_pragmas_and_private_permissions(tmp_path, monkeypatch):
    root = tmp_path / "aegis"
    db_path = root / "database" / "test.sqlite3"
    monkeypatch.setattr(database, "DATABASE", db_path)

    with database.connect() as db:
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
        assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"

    assert (db_path.stat().st_mode & 0o777) == 0o600
    assert (db_path.parent.stat().st_mode & 0o777) == 0o700


def test_shared_memory_database_supports_backup_and_integrity():
    source = database.connect(":memory:")
    target = database.connect(":memory:")
    try:
        source.execute("CREATE TABLE sample(value TEXT)")
        source.execute("INSERT INTO sample VALUES('canary')")
        database.backup(source, target)
        payload = database.serialize(target)

        restored = database.connect(":memory:")
        try:
            database.deserialize(restored, payload)
            assert database.integrity_check(restored) == "ok"
            assert restored.execute("SELECT value FROM sample").fetchone()[0] == "canary"
        finally:
            restored.close()
    finally:
        source.close()
        target.close()


def test_shared_connection_rejects_symlink_database(tmp_path, monkeypatch):
    root = tmp_path / "aegis"
    root.mkdir()
    real = root / "real.sqlite3"
    real.touch()
    link = root / "linked.sqlite3"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks unavailable on this runner")

    monkeypatch.setattr(database, "DATABASE", link)
    with pytest.raises(RuntimeError, match="symbolic link"):
        database.connect()


def test_production_database_connections_use_shared_boundary():
    import ast
    from pathlib import Path

    root = Path(__file__).parents[1]
    violations = []
    for directory in (root / "aegis", root / "scripts"):
        for source_path in directory.rglob("*.py"):
            if source_path == root / "aegis" / "database.py":
                continue
            tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                owner = node.func.value
                if node.func.attr == "connect" and isinstance(owner, ast.Name) and owner.id == "sqlite3":
                    violations.append(f"{source_path.relative_to(root)}:{node.lineno}")
    assert violations == [], "Direct sqlite3 connections bypass aegis/database.py: " + ", ".join(violations)
