import sys

import pytest

from aegis import database
from aegis.secure_backup import BackupError
import scripts.restore_database as restore


def _database_bytes(table_name, value):
    db = database.connect(":memory:")
    try:
        db.execute(f"CREATE TABLE {table_name}(value TEXT)")
        db.execute(f"INSERT INTO {table_name}(value) VALUES(?)", (value,))
        return database.serialize(db)
    finally:
        db.close()


def _prepare_restore(tmp_path, monkeypatch, payload):
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    backup_file = backup_dir / "test.aegis.enc"
    backup_file.write_bytes(b"test-envelope")
    target = tmp_path / "data" / "aegis.sqlite3"

    monkeypatch.setattr(restore, "BACKUP_DIR", backup_dir)
    monkeypatch.setattr(restore, "DATABASE", target)
    monkeypatch.setattr(restore, "decrypt_payload", lambda blob, password: payload)
    monkeypatch.setattr(restore, "getpass", lambda prompt: "synthetic-test-password")
    monkeypatch.setattr(sys, "argv", ["restore_database.py", str(backup_file)])
    return backup_file, target


def test_restore_replaces_database_only_after_validation(tmp_path, monkeypatch):
    backup_file, target = _prepare_restore(
        tmp_path, monkeypatch, _database_bytes("tasks", "restored-canary")
    )
    with database.connect(target) as current:
        current.execute("CREATE TABLE old_data(value TEXT)")
        current.execute("INSERT INTO old_data VALUES('existing-canary')")

    pre_restore_backups = []
    monkeypatch.setattr(
        restore,
        "create_backup",
        lambda password: pre_restore_backups.append(password) or {"file": "pre-restore.enc"},
    )

    restore.main()

    assert pre_restore_backups == ["synthetic-test-password"]
    assert backup_file.exists()
    assert (target.stat().st_mode & 0o777) == 0o600
    with database.connect(target) as restored:
        assert restored.execute("SELECT value FROM tasks").fetchone()[0] == "restored-canary"
        with pytest.raises(database.DatabaseError):
            restored.execute("SELECT value FROM old_data")


def test_invalid_restore_payload_leaves_current_database_untouched(tmp_path, monkeypatch):
    _, target = _prepare_restore(tmp_path, monkeypatch, b"not-a-database")
    with database.connect(target) as current:
        current.execute("CREATE TABLE existing(value TEXT)")
        current.execute("INSERT INTO existing VALUES('keep-this-canary')")

    monkeypatch.setattr(
        restore,
        "create_backup",
        lambda password: pytest.fail("pre-restore backup must not run for invalid input"),
    )

    with pytest.raises(SystemExit, match="Backup is not a valid SQLite database"):
        restore.main()

    with database.connect(target) as unchanged:
        assert unchanged.execute("SELECT value FROM existing").fetchone()[0] == "keep-this-canary"


def test_busy_checkpoint_prevents_restore_and_preserves_current_database(tmp_path, monkeypatch):
    _, target = _prepare_restore(
        tmp_path, monkeypatch, _database_bytes("replacement", "must-not-apply")
    )
    with database.connect(target) as current:
        current.execute("CREATE TABLE existing(value TEXT)")
        current.execute("INSERT INTO existing VALUES('preserve-this-canary')")

    monkeypatch.setattr(
        restore,
        "create_backup",
        lambda password: {"file": "pre-restore.enc"},
    )

    class BusyConnection:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def execute(self, statement):
            assert statement == "PRAGMA wal_checkpoint(TRUNCATE)"
            return self

        def fetchone(self):
            return (1, 0, 0)

    monkeypatch.setattr(restore, "db_connect", lambda path: BusyConnection())

    with pytest.raises(SystemExit, match="checkpoint is busy"):
        restore.main()

    with database.connect(target) as unchanged:
        assert unchanged.execute("SELECT value FROM existing").fetchone()[0] == "preserve-this-canary"
        with pytest.raises(database.DatabaseError):
            unchanged.execute("SELECT value FROM replacement")


def test_pre_restore_backup_failure_leaves_current_database_untouched(tmp_path, monkeypatch):
    _, target = _prepare_restore(
        tmp_path, monkeypatch, _database_bytes("replacement", "must-not-apply")
    )
    with database.connect(target) as current:
        current.execute("CREATE TABLE existing(value TEXT)")
        current.execute("INSERT INTO existing VALUES('preserve-this-canary')")

    monkeypatch.setattr(
        restore,
        "create_backup",
        lambda password: (_ for _ in ()).throw(BackupError("synthetic backup failure")),
    )

    with pytest.raises(SystemExit, match="Pre-restore backup failed"):
        restore.main()

    with database.connect(target) as unchanged:
        assert unchanged.execute("SELECT value FROM existing").fetchone()[0] == "preserve-this-canary"
