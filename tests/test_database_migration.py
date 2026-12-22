import sqlite3

import pytest

from aegis import database_migration, key_manager


PASSPHRASE = "Aegis-migration-test-passphrase"


def _plain_database(path):
    db = sqlite3.connect(path)
    try:
        db.execute("CREATE TABLE tasks(value TEXT)")
        db.execute("INSERT INTO tasks VALUES('migration-canary')")
        db.commit()
    finally:
        db.close()


def test_wrong_passphrase_does_not_touch_plaintext_source(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    original = database.read_bytes()
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)

    with pytest.raises(key_manager.KeyManagementError, match="incorrect"):
        database_migration.migrate_plaintext_database(
            database, "wrong-migration-passphrase-2026!"
        )

    assert database.read_bytes() == original
    assert key_manager.metadata_state(database) == "provisioning"
    assert not database.with_name(database.name + ".plaintext-migration-rollback").exists()
    key_manager.clear_key()


def test_active_metadata_never_accepts_plaintext_database(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    original = database.read_bytes()
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    key_manager.unlock(PASSPHRASE, database)
    key_manager.mark_metadata_active(database)
    key_manager.clear_key()

    with pytest.raises(database_migration.MigrationError, match="points to a plaintext"):
        database_migration.migrate_plaintext_database(database, PASSPHRASE)

    assert database.read_bytes() == original
    assert key_manager.metadata_state(database) == "active"
    key_manager.clear_key()


def test_non_sqlite_file_without_metadata_is_not_migrated(tmp_path):
    database = tmp_path / "unknown.db"
    database.write_bytes(b"not sqlite and not SQLCipher")
    original = database.read_bytes()

    with pytest.raises(database_migration.MigrationError, match="not standard SQLite"):
        database_migration.migrate_plaintext_database(
            database, PASSPHRASE, PASSPHRASE
        )

    assert database.read_bytes() == original
    assert not key_manager.metadata_path(database).exists()


def test_invalid_plaintext_source_is_preserved_and_metadata_stays_resumable(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    database.write_bytes(b"SQLite format 3\x00" + b"broken")
    original = database.read_bytes()

    with pytest.raises(sqlite3.DatabaseError):
        database_migration.migrate_plaintext_database(
            database, PASSPHRASE, PASSPHRASE
        )

    assert database.read_bytes() == original
    assert key_manager.metadata_state(database) == "provisioning"
    key_manager.clear_key()


class MigrationCursor:
    def __init__(self, one=None, many=None):
        self.one = one
        self.many = many if many is not None else []

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


class FakeMigrationConnection:
    def __init__(self, path, fail_final=False, target=None):
        self.path = __import__("pathlib").Path(path)
        self.fail_final = fail_final
        self.target = target
        self.closed = False
        self.row_factory = None

    def execute(self, sql, parameters=()):
        if sql == "PRAGMA cipher_version":
            return MigrationCursor(("4.22.0",))
        if sql == "PRAGMA integrity_check":
            if self.fail_final and str(self.path) == str(self.target):
                return MigrationCursor(("corrupt",))
            return MigrationCursor(("ok",))
        if sql == "PRAGMA foreign_key_check":
            return MigrationCursor(many=[])
        if sql.startswith("SELECT name FROM sqlite_master"):
            return MigrationCursor(many=[("tasks",)])
        if sql == "SELECT count(*) FROM sqlite_master":
            return MigrationCursor((1,))
        if sql.startswith("SELECT sqlcipher_export"):
            self.path.write_bytes(b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE")
            return MigrationCursor((1,))
        if sql.startswith("ATTACH DATABASE"):
            self.attached_path = parameters[0]
            return MigrationCursor((0,))
        if sql == "PRAGMA wal_checkpoint(TRUNCATE)":
            return MigrationCursor((0, 0, 0))
        return MigrationCursor((0,))

    def close(self):
        self.closed = True


class FakeMigrationDriver:
    Row = object

    def __init__(self, fail_final=False, target=None):
        self.fail_final = fail_final
        self.target = target
        self.connections = []

    def connect(self, path, timeout):
        from pathlib import Path
        target = Path(path)
        target.touch(exist_ok=True)
        connection = FakeMigrationConnection(
            target, fail_final=self.fail_final, target=self.target
        )
        self.connections.append(connection)
        return connection


def test_migration_promotes_verified_encrypted_database_and_activates_metadata(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    driver = FakeMigrationDriver()

    result = database_migration.migrate_plaintext_database(
        database, PASSPHRASE, PASSPHRASE, driver=driver
    )

    assert result == {"migrated": True, "already_encrypted": False}
    assert database.read_bytes() == b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE"
    assert key_manager.metadata_state(database) == "active"
    assert not database.with_name(database.name + ".plaintext-migration-rollback").exists()
    assert all(connection.closed for connection in driver.connections)
    key_manager.clear_key()


def test_migration_verification_failure_restores_original_plaintext_database(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    original = database.read_bytes()
    driver = FakeMigrationDriver(fail_final=True, target=database)

    with pytest.raises(Exception):
        database_migration.migrate_plaintext_database(
            database, PASSPHRASE, PASSPHRASE, driver=driver
        )

    assert database.read_bytes() == original
    assert key_manager.metadata_state(database) == "provisioning"
    assert not database.with_name(database.name + ".plaintext-migration-rollback").exists()
    assert all(connection.closed for connection in driver.connections)
    key_manager.clear_key()


def test_migration_resumes_own_hardlink_after_interruption_before_promotion(tmp_path):
    import os

    if not callable(getattr(os, "link", None)):
        pytest.skip("Hard links are unavailable on this platform.")

    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    rollback = database.with_name(database.name + ".plaintext-migration-rollback")
    os.link(database, rollback)
    driver = FakeMigrationDriver()

    result = database_migration.migrate_plaintext_database(
        database, PASSPHRASE, driver=driver
    )

    assert result["migrated"] is True
    assert database.read_bytes() == b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE"
    assert not rollback.exists()
    assert key_manager.metadata_state(database) == "active"
    key_manager.clear_key()


def test_migration_rejects_unrelated_plaintext_hardlink(tmp_path):
    import os

    if not callable(getattr(os, "link", None)):
        pytest.skip("Hard links are unavailable on this platform.")

    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    other = tmp_path / "other.sqlite3"
    os.link(database, other)
    original = database.read_bytes()

    with pytest.raises(database_migration.MigrationError, match="unexpected hard links"):
        database_migration.migrate_plaintext_database(
            database, PASSPHRASE, PASSPHRASE
        )

    assert database.read_bytes() == original
    assert other.read_bytes() == original
    assert not key_manager.metadata_path(database).exists()



def test_migration_uses_private_rollback_copy_when_os_link_is_unavailable(tmp_path, monkeypatch):
    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    original = database.read_bytes()
    driver = FakeMigrationDriver()
    monkeypatch.setattr(database_migration.os, "link", None, raising=False)

    result = database_migration.migrate_plaintext_database(
        database, PASSPHRASE, PASSPHRASE, driver=driver
    )

    assert result == {"migrated": True, "already_encrypted": False}
    assert database.read_bytes() == b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE"
    assert not database.with_name(database.name + ".plaintext-migration-rollback").exists()
    assert key_manager.metadata_state(database) == "active"
    key_manager.clear_key()


def test_migration_copy_rollback_restores_plaintext_after_verification_failure(tmp_path, monkeypatch):
    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    original = database.read_bytes()
    driver = FakeMigrationDriver(fail_final=True, target=database)
    monkeypatch.setattr(database_migration.os, "link", None, raising=False)

    with pytest.raises(Exception):
        database_migration.migrate_plaintext_database(
            database, PASSPHRASE, PASSPHRASE, driver=driver
        )

    assert database.read_bytes() == original
    assert not database.with_name(database.name + ".plaintext-migration-rollback").exists()
    assert key_manager.metadata_state(database) == "provisioning"
    key_manager.clear_key()


def test_migration_resumes_matching_private_rollback_copy(tmp_path, monkeypatch):
    database = tmp_path / "aegis.sqlite3"
    _plain_database(database)
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    rollback = database.with_name(database.name + ".plaintext-migration-rollback")
    rollback.write_bytes(database.read_bytes())
    rollback.chmod(0o600)
    monkeypatch.setattr(database_migration.os, "link", None, raising=False)
    driver = FakeMigrationDriver()

    result = database_migration.migrate_plaintext_database(
        database, PASSPHRASE, driver=driver
    )

    assert result["migrated"] is True
    assert database.read_bytes() == b"FAKE_SQLCIPHER_ENCRYPTED_DATABASE"
    assert not rollback.exists()
    assert key_manager.metadata_state(database) == "active"
    key_manager.clear_key()
