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
