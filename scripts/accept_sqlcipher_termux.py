#!/usr/bin/env python3
"""Run real SQLCipher acceptance against the installed Termux driver.

This is a disposable-device test. It creates only temporary databases and
never reads or modifies the configured AEGIS production database.
"""
import os
import sqlite3
import tempfile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import key_manager
from aegis.database_provisioning import provision_or_unlock
from aegis.database_migration import migrate_plaintext_database
from aegis.sqlcipher_database import connect, SqlCipherDatabaseError
from aegis.sqlcipher_backup import create_backup, restore_backup


LIVE_PASSWORD = "Termux-acceptance-live-key-2026!"
BACKUP_PASSWORD = "Termux-acceptance-backup-key-2026!"
RESTORED_PASSWORD = "Termux-acceptance-restored-key-2026!"
MIGRATION_PASSWORD = "Termux-acceptance-migration-key-2026!"
CANARY = b"AEGIS_TERMUX_SQLCIPHER_CANARY_7f29d1"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def stdlib_rejects(path):
    try:
        db = sqlite3.connect(str(path))
        try:
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        finally:
            db.close()
    except sqlite3.DatabaseError:
        return True
    return False


def assert_no_canary(paths):
    for path in paths:
        path = Path(path)
        if path.is_file():
            require(CANARY not in path.read_bytes(),
                    "Plaintext canary found in " + path.name)


def make_plaintext_source(path):
    db = sqlite3.connect(str(path))
    try:
        db.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("INSERT INTO tasks(value) VALUES (?)", (CANARY.decode(),))
        db.commit()
    finally:
        db.close()


def main():
    key_manager.clear_key()
    with tempfile.TemporaryDirectory(prefix="aegis-termux-sqlcipher-") as tmp:
        root = Path(tmp)
        live = root / "live.sqlite3"
        backup_dir = root / "backups"
        restored = root / "restored.sqlite3"
        plaintext = root / "legacy.sqlite3"

        # First-run provisioning must create and activate a real encrypted DB.
        provision_or_unlock(LIVE_PASSWORD, LIVE_PASSWORD, live)
        with connect(live) as db:
            cipher = db.execute("PRAGMA cipher_version").fetchone()[0]
            require(bool(cipher), "SQLCipher cipher_version unavailable")
            db.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
            db.execute("""CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
                event_type TEXT NOT NULL, details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL)""")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("INSERT INTO tasks(value) VALUES (?)", (CANARY.decode(),))
            db.commit()
            sidecars = [Path(str(live) + suffix) for suffix in ("-wal", "-shm")]
            assert_no_canary([live, *sidecars])
        require(not live.read_bytes().startswith(b"SQLite format 3\x00"),
                "Live database has a plaintext SQLite header")
        require(stdlib_rejects(live), "stdlib sqlite3 unexpectedly opened live SQLCipher DB")
        try:
            connect(live, key_pragma="x'" + ("00" * 32) + "'")
        except SqlCipherDatabaseError:
            pass
        else:
            raise RuntimeError("SQLCipher accepted an incorrect raw database key")
        print("PASS: first-run provisioning, cipher version, encrypted header, wrong raw key and stdlib rejection")

        # Wrong passphrase must fail metadata verification before opening SQLCipher.
        key_manager.clear_key()
        try:
            key_manager.unlock("Termux-acceptance-wrong-key-2026!", live)
        except key_manager.KeyManagementError:
            pass
        else:
            raise RuntimeError("Wrong live passphrase was accepted")
        print("PASS: wrong live passphrase rejected")

        # Independent-key backup and third-key restore.
        key_manager.unlock(LIVE_PASSWORD, live)
        backup = create_backup(BACKUP_PASSWORD, live, backup_dir)
        backup_path = Path(backup["file"])
        if not backup_path.is_absolute():
            backup_path = Path.cwd() / backup_path
        require(backup_path.is_file(), "Backup file was not created")
        assert_no_canary([backup_path])
        require(stdlib_rejects(live), "stdlib sqlite3 opened source database")
        key_manager.clear_key()
        provision_or_unlock(RESTORED_PASSWORD, RESTORED_PASSWORD, restored)
        restore_backup(backup_path, BACKUP_PASSWORD, restored)
        with connect(restored) as db:
            value = db.execute("SELECT value FROM tasks").fetchone()[0]
            require(value == CANARY.decode(), "Restored canary mismatch")
            require(db.execute("PRAGMA integrity_check").fetchone()[0] == "ok",
                    "Restored database integrity check failed")
        require(stdlib_rejects(restored), "stdlib sqlite3 opened restored SQLCipher DB")
        print("PASS: independent backup key, third live key restore and integrity")

        # Explicit plaintext migration is tested only against a disposable DB.
        make_plaintext_source(plaintext)
        original_header = plaintext.read_bytes()[:16]
        require(original_header == b"SQLite format 3\x00",
                "Migration fixture is not plaintext SQLite")
        migrate_plaintext_database(
            plaintext, MIGRATION_PASSWORD, MIGRATION_PASSWORD
        )
        require(not plaintext.read_bytes().startswith(b"SQLite format 3\x00"),
                "Migrated database retains plaintext SQLite header")
        with connect(plaintext) as db:
            require(db.execute("SELECT value FROM tasks").fetchone()[0] == CANARY.decode(),
                    "Migrated canary mismatch")
        require(stdlib_rejects(plaintext), "stdlib sqlite3 opened migrated SQLCipher DB")
        assert_no_canary(root.rglob("*"))
        for artifact in root.rglob("*"):
            if artifact.is_file():
                require(
                    not artifact.read_bytes().startswith(b"SQLite format 3\x00"),
                    "Plaintext SQLite artifact remains after migration: " + artifact.name,
                )
        print("PASS: explicit plaintext migration, data preservation, artifact cleanup and stdlib rejection")

        key_manager.clear_key()
        print("TERMUX SQLCIPHER INTEGRATED ACCEPTANCE: PASSED")
        print("Driver:", cipher)
        print("Temporary test databases were removed.")


if __name__ == "__main__":
    try:
        main()
    finally:
        key_manager.clear_key()
