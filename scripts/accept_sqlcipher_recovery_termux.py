#!/usr/bin/env python3
"""Run destructive SQLCipher recovery checks only in disposable Termux storage.

This harness uses the installed real sqlcipher3 driver and AEGIS recovery code.
It never opens the configured AEGIS database. A child process is deliberately
terminated with os._exit(), but only while holding a temporary test database.
"""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import database_migration, key_manager, sqlcipher_backup
from aegis.database_provisioning import provision_or_unlock
from aegis.sqlcipher_database import connect, SqlCipherDatabaseError


LIVE_PASSWORD = "Termux-recovery-live-test-key-2026!"
BACKUP_PASSWORD = "Termux-recovery-independent-backup-2026!"
LOW_SPACE_PASSWORD = "Termux-recovery-low-space-test-2026!"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def make_encrypted_database(path, password=LIVE_PASSWORD):
    key_manager.clear_key()
    provision_or_unlock(password, password, path)
    with connect(path) as db:
        db.execute(
            "CREATE TABLE tasks (id INTEGER PRIMARY KEY, value TEXT NOT NULL)"
        )
        db.execute(
            """CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
                event_type TEXT NOT NULL, details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL)"""
        )
        db.execute("INSERT INTO tasks(value) VALUES ('baseline')")
        db.commit()


def assert_encrypted_artifacts(paths, forbidden_values):
    for path in paths:
        path = Path(path)
        if not path.is_file():
            continue
        data = path.read_bytes()
        require(
            not data.startswith(b"SQLite format 3\x00"),
            "Plaintext SQLite header found in " + path.name,
        )
        for value in forbidden_values:
            require(value.encode() not in data, "Plaintext canary found in " + path.name)


def test_process_crash_and_wal_recovery(root):
    database = root / "crash-recovery.sqlite3"
    make_encrypted_database(database)
    key_pragma = key_manager.sqlcipher_key_pragma()
    child = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
from aegis.sqlcipher_database import connect
db = connect(sys.argv[2], key_pragma=sys.argv[3])
db.execute("PRAGMA wal_autocheckpoint=0")
db.execute("CREATE TABLE IF NOT EXISTS crash_records(value TEXT NOT NULL)")
db.commit()
db.execute("INSERT INTO crash_records VALUES (?)", ("committed-before-crash",))
db.commit()
db.execute("BEGIN")
db.execute("INSERT INTO crash_records VALUES (?)", ("uncommitted-must-disappear",))
os._exit(73)
"""
    result = subprocess.run(
        [sys.executable, "-c", child, str(ROOT), str(database), key_pragma],
        check=False,
        timeout=45,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    require(result.returncode == 73, "Crash worker did not exit at the intended test point.")
    wal = Path(str(database) + "-wal")
    require(wal.exists() and wal.stat().st_size > 0,
            "Crash test did not leave a WAL for recovery.")
    assert_encrypted_artifacts(
        [database, wal, Path(str(database) + "-shm")],
        ["committed-before-crash", "uncommitted-must-disappear"],
    )
    with connect(database) as recovered:
        rows = [
            row[0] for row in recovered.execute(
                "SELECT value FROM crash_records ORDER BY rowid"
            ).fetchall()
        ]
        require(rows == ["committed-before-crash"],
                "WAL recovery lost a committed row or retained an uncommitted row.")
        require(
            recovered.execute("PRAGMA integrity_check").fetchone()[0].lower() == "ok",
            "Integrity check failed after abrupt process termination.",
        )
    assert_encrypted_artifacts(
        [database, wal, Path(str(database) + "-shm")],
        ["committed-before-crash", "uncommitted-must-disappear"],
    )
    print("PASS: abrupt child-process exit, committed WAL recovery and uncommitted transaction rollback")


def test_busy_wal_checkpoint_fails_closed(root):
    database = root / "wal-contention.sqlite3"
    make_encrypted_database(database)
    reader = connect(database)
    writer = connect(database)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM tasks").fetchone()
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("INSERT INTO tasks(value) VALUES ('writer-commit')")
        writer.commit()
        try:
            sqlcipher_backup._checkpoint(writer)
        except sqlcipher_backup.SqlCipherBackupError as exc:
            require("busy" in str(exc).lower(),
                    "WAL checkpoint failed for an unexpected reason: " + str(exc))
        else:
            raise RuntimeError("Checkpoint unexpectedly succeeded with a pinned reader snapshot.")
    finally:
        reader.close()
        writer.close()
    with connect(database) as recovered:
        require(
            recovered.execute("SELECT count(*) FROM tasks").fetchone()[0] == 2,
            "Committed writer row was not retained after releasing WAL reader.",
        )
        require(
            recovered.execute("PRAGMA integrity_check").fetchone()[0].lower() == "ok",
            "Integrity check failed after WAL contention.",
        )
    print("PASS: busy WAL checkpoint is rejected and database remains readable")


def test_low_storage_preflight_preserves_plaintext_source(root):
    database = root / "low-space-legacy.sqlite3"
    plain = sqlite3.connect(str(database))
    try:
        plain.execute("CREATE TABLE tasks(value TEXT NOT NULL)")
        plain.execute("INSERT INTO tasks VALUES ('low-space-canary')")
        plain.commit()
    finally:
        plain.close()
    original = database.read_bytes()
    key_manager.clear_key()
    try:
        with mock.patch.object(
            database_migration.shutil,
            "disk_usage",
            return_value=SimpleNamespace(total=1, used=1, free=0),
        ):
            try:
                database_migration.migrate_plaintext_database(
                    database, LOW_SPACE_PASSWORD, LOW_SPACE_PASSWORD
                )
            except database_migration.MigrationError as exc:
                require("Insufficient free storage" in str(exc),
                        "Migration rejected for an unexpected reason: " + str(exc))
            else:
                raise RuntimeError("Migration proceeded despite a simulated zero-free-space preflight.")
        require(database.read_bytes() == original,
                "Low-storage preflight modified the original plaintext database.")
        require(key_manager.metadata_state(database) == "provisioning",
                "Low-storage preflight did not leave resumable provisioning metadata.")
        rollback = database.with_name(database.name + ".plaintext-migration-rollback")
        require(not rollback.exists(), "Low-storage preflight left a rollback artifact.")
    finally:
        key_manager.clear_key()
    print("PASS: insufficient-space preflight refuses migration without changing source data")


def test_restore_verification_failure_rolls_back(root):
    database = root / "restore-rollback.sqlite3"
    backup_dir = root / "backups"
    make_encrypted_database(database)
    backup_result = sqlcipher_backup.create_backup(
        BACKUP_PASSWORD, database, backup_dir
    )
    backup_path = Path(backup_result["file"])
    with connect(database) as db:
        db.execute("INSERT INTO tasks(value) VALUES ('must-survive-rollback')")
        db.commit()

    original_connect = sqlcipher_backup.connect
    target_opens = 0

    def fail_final_target_verification(path=None, **kwargs):
        nonlocal target_opens
        if path is not None and Path(path) == database:
            target_opens += 1
            if target_opens == 2:
                raise SqlCipherDatabaseError("injected final verification failure")
        return original_connect(path, **kwargs)

    try:
        with mock.patch.object(
            sqlcipher_backup, "connect", side_effect=fail_final_target_verification
        ):
            try:
                sqlcipher_backup.restore_backup(
                    backup_path, BACKUP_PASSWORD, database
                )
            except sqlcipher_backup.SqlCipherBackupError:
                pass
            else:
                raise RuntimeError("Injected restore verification failure was not reported.")
        require(target_opens == 2,
                "Restore did not reach the post-promotion verification stage.")
        with connect(database) as recovered:
            values = [
                row[0] for row in recovered.execute(
                    "SELECT value FROM tasks ORDER BY id"
                ).fetchall()
            ]
            require(values == ["baseline", "must-survive-rollback"],
                    "Restore rollback did not preserve the original live database contents.")
            require(
                recovered.execute("PRAGMA integrity_check").fetchone()[0].lower() == "ok",
                "Restored rollback database failed integrity check.",
            )
        leftovers = list(root.glob(database.name + ".pre-restore-*"))
        require(not leftovers, "Rollback artifact was not consumed during automatic rollback.")
    finally:
        key_manager.clear_key()
    print("PASS: post-promotion verification failure restores the previous encrypted database")


def main():
    key_manager.clear_key()
    with tempfile.TemporaryDirectory(prefix="aegis-termux-recovery-") as temporary:
        root = Path(temporary)
        test_process_crash_and_wal_recovery(root)
        test_busy_wal_checkpoint_fails_closed(root)
        test_low_storage_preflight_preserves_plaintext_source(root)
        test_restore_verification_failure_rolls_back(root)
        print("TERMUX SQLCIPHER RECOVERY ACCEPTANCE: PASSED")
        print("All databases and recovery artifacts were confined to a temporary directory.")
    key_manager.clear_key()


if __name__ == "__main__":
    try:
        main()
    finally:
        key_manager.clear_key()
