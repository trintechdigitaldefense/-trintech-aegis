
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
        # sqlite3.Connection.backup() can wait indefinitely while the source
        # connection holds an uncommitted write transaction.
        source.commit()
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
    sqlite_imports = []
    for directory in (root / "aegis", root / "scripts"):
        for source_path in directory.rglob("*.py"):
            # The Android acceptance harness deliberately opens the encrypted
            # artifact with stdlib SQLite to prove that plaintext access fails.
            # The migration utility is the sole intentional plaintext SQLite
            # reader; it is offline, explicit, and copies into a keyed SQLCipher DB.
            allowed_stdlib_probes = {
                root / "scripts" / "sqlcipher_android_acceptance.py",
                root / "scripts" / "accept_sqlcipher_termux.py",
                root / "scripts" / "accept_sqlcipher_recovery_termux.py",
            }
            allowed_migration = root / "aegis" / "database_migration.py"
            if source_path in allowed_stdlib_probes | {allowed_migration}:
                continue
            tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
            sqlite_modules = {"sqlite3"}
            sqlite_connect_names = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "sqlite3":
                            sqlite_modules.add(alias.asname or alias.name)
                            if source_path != allowed_migration and source_path not in allowed_stdlib_probes:
                                sqlite_imports.append(f"{source_path.relative_to(root)}:{node.lineno}")
                elif isinstance(node, ast.ImportFrom) and node.module == "sqlite3":
                    if source_path != allowed_migration and source_path != allowed_stdlib_probe:
                        sqlite_imports.append(f"{source_path.relative_to(root)}:{node.lineno}")
                    for alias in node.names:
                        if alias.name == "connect":
                            sqlite_connect_names.add(alias.asname or alias.name)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                direct_module_call = (
                    isinstance(func, ast.Attribute)
                    and func.attr == "connect"
                    and isinstance(func.value, ast.Name)
                    and func.value.id in sqlite_modules
                )
                imported_function_call = (
                    isinstance(func, ast.Name) and func.id in sqlite_connect_names
                )
                if direct_module_call or imported_function_call:
                    violations.append(f"{source_path.relative_to(root)}:{node.lineno}")
    assert sqlite_imports == [], "Production modules must not import stdlib sqlite3: " + ", ".join(sqlite_imports)
    assert violations == [], "Direct sqlite3 connections bypass aegis/database.py: " + ", ".join(violations)


def test_context_managed_connection_is_closed_after_block(tmp_path):
    db_path = tmp_path / "closed.sqlite3"
    with database.connect(db_path) as db:
        db.execute("CREATE TABLE sample(value TEXT)")
        db.execute("INSERT INTO sample VALUES('saved')")
    with pytest.raises(database.DatabaseError, match="closed database"):
        db.execute("SELECT 1")
    with database.connect(db_path) as reopened:
        assert reopened.execute("SELECT value FROM sample").fetchone()[0] == "saved"


def test_fake_database_backend_cannot_be_enabled_outside_pytest(monkeypatch):
    import sys

    monkeypatch.delitem(sys.modules, "pytest", raising=False)
    with pytest.raises(RuntimeError, match="only inside pytest"):
        database.configure_test_backend(object(), "x'" + ("ab" * 32) + "'")
