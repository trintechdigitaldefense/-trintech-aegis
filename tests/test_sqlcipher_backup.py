import os
from pathlib import Path

import pytest

from aegis import key_manager, sqlcipher_backup


LIVE_PASSWORD = "Aegis-live-database-test-passphrase"
BACKUP_PASSWORD = "Aegis-independent-backup-passphrase"


class Cursor:
    def __init__(self, one=None, many=None):
        self.one = one
        self.many = many if many is not None else []

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


class FakeConnection:
    def __init__(self, path, tables):
        self.path = Path(path)
        self.tables = set(tables)
        self.calls = []
        self.closed = False
        self.row_factory = None

    def execute(self, sql):
        self.calls.append(sql)
        if sql == "PRAGMA cipher_version":
            return Cursor(("4.22.0",))
        if sql == "PRAGMA integrity_check":
            return Cursor(("ok",))
        if sql == "PRAGMA foreign_key_check":
            return Cursor(many=[])
        if sql == "PRAGMA table_info(audit_events)":
            return Cursor(many=[
                (0, "id"), (1, "created_at"), (2, "event_type"),
                (3, "details_json"), (4, "prev_hash"), (5, "event_hash"),
            ])
        if sql.startswith("SELECT name FROM sqlite_master"):
            return Cursor(many=[(name,) for name in sorted(self.tables)])
        if sql.startswith("SELECT id,created_at,event_type,details_json,prev_hash,event_hash"):
            return Cursor(many=[])
        if sql == "PRAGMA wal_checkpoint(TRUNCATE)":
            return Cursor((0, 0, 0))
        if sql == "PRAGMA journal_mode=WAL":
            return Cursor(("wal",))
        return Cursor((0,))

    def backup(self, destination):
        destination.tables = set(self.tables)
        destination.path.write_bytes(b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE")

    def close(self):
        self.closed = True


class FakeDriver:
    Row = object

    def __init__(self):
        self.connections = []
        self.keys = []

    def connect(self, path, timeout):
        path = Path(path)
        path.touch(exist_ok=True)
        connection = FakeConnection(
            path,
            {"audit_events", "tasks", "approval_requests"},
        )
        self.connections.append(connection)
        return connection


@pytest.fixture
def unlocked_database(tmp_path):
    database = tmp_path / "live.sqlite3"
    database.write_bytes(b"OLD_ENCRYPTED_DATABASE")
    key_manager.clear_key()
    key_manager.provision_metadata(LIVE_PASSWORD, LIVE_PASSWORD, database)
    key_manager.unlock(LIVE_PASSWORD, database)
    yield database
    key_manager.clear_key()


def test_create_backup_uses_separate_key_and_never_serializes(unlocked_database, tmp_path):
    driver = FakeDriver()
    backup_dir = tmp_path / "backups"

    result = sqlcipher_backup.create_backup(
        BACKUP_PASSWORD,
        unlocked_database,
        backup_dir,
        driver=driver,
    )

    backup_file = backup_dir / Path(result["file"]).name
    blob = backup_file.read_bytes()
    assert blob.startswith(sqlcipher_backup.MAGIC)
    assert b"SQLite format 3" not in blob
    assert b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE" in blob
    assert result["format"] == "AEGISBK3"
    assert backup_file.stat().st_mode & 0o777 == 0o600
    assert len(driver.connections) == 2
    source_key = driver.connections[0].calls[0]
    backup_key = driver.connections[1].calls[0]
    expected_key_prefix = 'PRAGMA key = "x' + "'"
    assert source_key.startswith(expected_key_prefix) and source_key.endswith('"')
    assert backup_key.startswith(expected_key_prefix) and backup_key.endswith('"')
    assert source_key != backup_key
    assert all(connection.closed for connection in driver.connections)


def test_restore_uses_backup_key_then_live_key_and_keeps_rollback(unlocked_database, tmp_path):
    driver = FakeDriver()
    backup_dir = tmp_path / "backups"
    backup_result = sqlcipher_backup.create_backup(
        BACKUP_PASSWORD, unlocked_database, backup_dir, driver=driver
    )
    backup_file = backup_dir / Path(backup_result["file"]).name
    before = unlocked_database.read_bytes()

    restored = sqlcipher_backup.restore_backup(
        backup_file, BACKUP_PASSWORD, unlocked_database, driver=driver
    )

    assert restored["restored"] is True
    assert restored["rollback_file"]
    rollback = Path(restored["rollback_file"])
    assert rollback.read_bytes() == before
    assert unlocked_database.read_bytes() == b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE"
    assert key_manager.metadata_state(unlocked_database) == "active"
    assert all(connection.closed for connection in driver.connections)


def test_wrong_backup_password_preserves_live_database(unlocked_database, tmp_path):
    driver = FakeDriver()
    backup_dir = tmp_path / "backups"
    result = sqlcipher_backup.create_backup(
        BACKUP_PASSWORD, unlocked_database, backup_dir, driver=driver
    )
    backup_file = backup_dir / Path(result["file"]).name
    before = unlocked_database.read_bytes()

    with pytest.raises(sqlcipher_backup.SqlCipherBackupError, match="incorrect"):
        sqlcipher_backup.restore_backup(
            backup_file, "Wrong-backup-passphrase-2026!", unlocked_database, driver=driver
        )

    assert unlocked_database.read_bytes() == before


def test_tampered_backup_verifier_is_rejected_before_database_open(unlocked_database, tmp_path):
    driver = FakeDriver()
    salt = b"\x01" * key_manager.SALT_BYTES
    malformed = tmp_path / "tampered.aegis.enc"
    malformed.write_bytes(
        sqlcipher_backup.MAGIC + salt + (b"\x00" * 32) + b"encrypted"
    )
    before = unlocked_database.read_bytes()

    with pytest.raises(sqlcipher_backup.SqlCipherBackupError, match="incorrect"):
        sqlcipher_backup.restore_backup(
            malformed, BACKUP_PASSWORD, unlocked_database, driver=driver
        )

    assert driver.connections == []
    assert unlocked_database.read_bytes() == before


def test_corrupt_source_audit_chain_blocks_backup(unlocked_database, tmp_path):
    class CorruptAuditConnection(FakeConnection):
        def execute(self, sql):
            if sql.startswith("SELECT id,created_at,event_type,details_json,prev_hash,event_hash"):
                return Cursor(many=[{
                    "id": 1,
                    "created_at": "now",
                    "event_type": "test",
                    "details_json": "{}",
                    "prev_hash": "wrong",
                    "event_hash": "wrong",
                }])
            return super().execute(sql)

    class CorruptAuditDriver(FakeDriver):
        def connect(self, path, timeout):
            path = Path(path)
            path.touch(exist_ok=True)
            connection = CorruptAuditConnection(
                path, {"audit_events", "tasks"}
            )
            self.connections.append(connection)
            return connection

    driver = CorruptAuditDriver()
    with pytest.raises(sqlcipher_backup.SqlCipherBackupError, match="audit hash chain"):
        sqlcipher_backup.create_backup(
            BACKUP_PASSWORD, unlocked_database, tmp_path / "backups", driver=driver
        )
    assert all(connection.closed for connection in driver.connections)


def test_valid_audit_chain_is_accepted_by_backup_validation(unlocked_database, tmp_path):
    import hashlib

    previous = "0" * 64
    created = "2026-12-21T00:00:00+00:00"
    event_type = "test"
    details = "{}"
    payload = "\0".join(("1", created, event_type, details, previous)).encode()
    digest = hashlib.sha256(payload).hexdigest()
    valid_row = {
        "id": 1,
        "created_at": created,
        "event_type": event_type,
        "details_json": details,
        "prev_hash": previous,
        "event_hash": digest,
    }

    class ValidAuditConnection(FakeConnection):
        def execute(self, sql):
            if sql.startswith("SELECT id,created_at,event_type,details_json,prev_hash,event_hash"):
                return Cursor(many=[valid_row])
            return super().execute(sql)

    class ValidAuditDriver(FakeDriver):
        def connect(self, path, timeout):
            path = Path(path)
            path.touch(exist_ok=True)
            connection = ValidAuditConnection(path, {"audit_events", "tasks"})
            self.connections.append(connection)
            return connection

    result = sqlcipher_backup.create_backup(
        BACKUP_PASSWORD,
        unlocked_database,
        tmp_path / "backups",
        driver=ValidAuditDriver(),
    )
    assert result["format"] == "AEGISBK3"


def test_restore_recovers_missing_live_database_without_plaintext_rollback(unlocked_database, tmp_path):
    driver = FakeDriver()
    backup_dir = tmp_path / "backups"
    result = sqlcipher_backup.create_backup(
        BACKUP_PASSWORD, unlocked_database, backup_dir, driver=driver
    )
    backup_file = backup_dir / Path(result["file"]).name
    unlocked_database.unlink()

    restored = sqlcipher_backup.restore_backup(
        backup_file, BACKUP_PASSWORD, unlocked_database, driver=driver
    )

    assert restored["restored"] is True
    assert restored["rollback_file"] is None
    assert unlocked_database.read_bytes() == b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE"
    assert key_manager.metadata_state(unlocked_database) == "active"



def test_android_without_os_link_can_publish_backup_and_restore(unlocked_database, tmp_path, monkeypatch):
    monkeypatch.setattr(sqlcipher_backup.os, "link", None, raising=False)
    driver = FakeDriver()
    backup_dir = tmp_path / "backups"

    result = sqlcipher_backup.create_backup(
        BACKUP_PASSWORD, unlocked_database, backup_dir, driver=driver
    )
    backup_file = backup_dir / Path(result["file"]).name
    assert backup_file.read_bytes().startswith(sqlcipher_backup.MAGIC)

    before = unlocked_database.read_bytes()
    restored = sqlcipher_backup.restore_backup(
        backup_file, BACKUP_PASSWORD, unlocked_database, driver=driver
    )

    rollback = Path(restored["rollback_file"])
    assert rollback.read_bytes() == before
    assert rollback.stat().st_mode & 0o777 == 0o600
    assert unlocked_database.read_bytes() == b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE"


def test_atomic_backup_fallback_does_not_overwrite_existing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlcipher_backup.os, "link", None, raising=False)
    target = tmp_path / "existing.aegis.enc"
    target.write_bytes(b"keep-existing")
    with pytest.raises(sqlcipher_backup.SqlCipherBackupError, match="overwrite"):
        sqlcipher_backup._write_atomic(target, b"replacement")
    assert target.read_bytes() == b"keep-existing"
