#!/usr/bin/env python3
"""Run real SQLCipher database, backup and restore acceptance on Android/Termux.

All files are created under a disposable temporary directory. This does not
open, migrate, or modify the configured AEGIS database.
"""
import getpass
import os
import sqlite3
import tempfile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import database_provisioning, database_migration, key_manager, sqlcipher_backup
from aegis.sqlcipher_database import connect, SqlCipherDatabaseError


CANARY = b"AEGIS_SQLCIPHER_ANDROID_ACCEPTANCE_CANARY_2026"


def _stdlib_rejects(path):
    legacy = None
    try:
        legacy = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        legacy.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.DatabaseError:
        return True
    finally:
        if legacy is not None:
            legacy.close()
    return False


def main():
    if not os.isatty(0) or not os.isatty(1):
        raise SystemExit("Run this acceptance script from an interactive terminal.")
    live_pass = getpass.getpass("Temporary live-database test passphrase: ")
    backup_pass = getpass.getpass("Independent temporary backup passphrase: ")
    third_pass = getpass.getpass("Third-database restore test passphrase: ")
    migration_pass = getpass.getpass("Plaintext migration test passphrase: ")
    if min(len(live_pass), len(backup_pass), len(third_pass), len(migration_pass)) < 16:
        raise SystemExit("All temporary test passphrases must contain at least 16 characters.")

    with tempfile.TemporaryDirectory(prefix="aegis-sqlcipher-acceptance-") as temp:
        root = Path(temp)
        live_db = root / "live.sqlite3"
        backup_dir = root / "backups"
        backup_db = root / "extracted-backup.sqlite3"
        third_db = root / "restored-third-key.sqlite3"
        try:
            database_provisioning.provision_or_unlock(live_pass, live_pass, live_db)
            with connect(live_db) as db:
                db.execute("PRAGMA wal_autocheckpoint=0")
                db.execute("CREATE TABLE tasks(value TEXT NOT NULL)")
                db.execute("INSERT INTO tasks(value) VALUES(?)", (CANARY.decode(),))
                db.commit()
                assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
                cipher_version = db.execute("PRAGMA cipher_version").fetchone()[0]
                assert str(cipher_version).startswith("4.22.0"), (
                    "Expected the accepted SQLCipher 4.22.0 runtime, got " + str(cipher_version)
                )
                sqlite_version = db.execute("SELECT sqlite_version()").fetchone()[0]
                assert sqlite_version == "3.55.0", (
                    "Expected the accepted SQLite 3.55.0 build, got " + str(sqlite_version)
                )
                maps = Path("/proc/self/maps").read_text(encoding="utf-8", errors="replace")
                assert "/data/data/com.termux/files/usr/lib/libcrypto.so.4" in maps, (
                    "Expected the accepted Termux libcrypto.so.4 runtime to be loaded"
                )
                assert int(db.execute("PRAGMA cipher_memory_security").fetchone()[0]) == 1
                assert int(db.execute("PRAGMA temp_store").fetchone()[0]) == 2
                assert int(db.execute("PRAGMA secure_delete").fetchone()[0]) == 1
                assert int(db.execute("PRAGMA synchronous").fetchone()[0]) == 2
                assert int(db.execute("PRAGMA foreign_keys").fetchone()[0]) == 1
                assert int(db.execute("PRAGMA busy_timeout").fetchone()[0]) == 30000
                for candidate in (live_db, Path(str(live_db) + "-wal"), Path(str(live_db) + "-shm")):
                    if candidate.exists():
                        assert CANARY not in candidate.read_bytes(), (
                            f"Plaintext canary found in {candidate.name}"
                        )
                assert Path(str(live_db) + "-wal").exists(), "WAL file was not created"

            live_pragma = key_manager.sqlcipher_key_pragma()
            key_manager.clear_key()
            try:
                key_manager.unlock("deliberately-wrong-test-passphrase", live_db)
            except key_manager.KeyManagementError:
                pass
            else:
                raise AssertionError("Wrong live-database passphrase was accepted.")
            assert not key_manager.is_unlocked()

            key_manager.unlock(live_pass, live_db)
            with connect(live_db) as db:
                assert db.execute("SELECT value FROM tasks").fetchone()[0] == CANARY.decode()
                assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert live_db.read_bytes()[:16] != b"SQLite format 3\x00"
            assert _stdlib_rejects(live_db), "stdlib SQLite unexpectedly read the live encrypted database"

            backup_result = sqlcipher_backup.create_backup(
                backup_pass, live_db, backup_dir
            )
            backup_file = backup_dir / Path(backup_result["file"]).name
            blob = backup_file.read_bytes()
            assert blob.startswith(sqlcipher_backup.MAGIC)
            assert CANARY not in blob, "Plaintext canary found in backup envelope"
            encrypted_backup, backup_pragma = sqlcipher_backup._read_backup(
                backup_file, backup_pass
            )
            backup_db.write_bytes(encrypted_backup)
            assert backup_db.read_bytes()[:16] != b"SQLite format 3\x00"
            assert CANARY not in backup_db.read_bytes()
            assert _stdlib_rejects(backup_db), "stdlib SQLite unexpectedly read the encrypted backup DB"

            try:
                sqlcipher_backup._read_backup(
                    backup_file, "deliberately-wrong-backup-passphrase"
                )
            except sqlcipher_backup.SqlCipherBackupError:
                pass
            else:
                raise AssertionError("Wrong backup passphrase was accepted.")

            try:
                with connect(backup_db, key_pragma=live_pragma) as wrong_key:
                    wrong_key.execute("SELECT count(*) FROM sqlite_master").fetchone()
            except Exception:
                pass
            else:
                raise AssertionError("Live database key unexpectedly opened backup database.")

            with connect(backup_db, key_pragma=backup_pragma) as verified_backup:
                assert verified_backup.execute(
                    "SELECT value FROM tasks"
                ).fetchone()[0] == CANARY.decode()
                assert verified_backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

            key_manager.clear_key()
            key_manager.provision_metadata(third_pass, third_pass, third_db)
            key_manager.unlock(third_pass, third_db)
            restore_result = sqlcipher_backup.restore_backup(
                backup_file, backup_pass, third_db
            )
            assert restore_result["restored"] is True
            assert key_manager.metadata_state(third_db) == "active"
            with connect(third_db) as restored:
                assert restored.execute(
                    "SELECT value FROM tasks"
                ).fetchone()[0] == CANARY.decode()
                assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert CANARY not in third_db.read_bytes()
            assert _stdlib_rejects(third_db)

            # Exercise the exact offline migration engine against a disposable
            # plaintext SQLite database, never the configured AEGIS database.
            legacy_db = root / "legacy-plaintext.sqlite3"
            legacy = sqlite3.connect(legacy_db)
            try:
                legacy.execute("CREATE TABLE tasks(value TEXT NOT NULL)")
                legacy.execute("INSERT INTO tasks(value) VALUES(?)", (CANARY.decode(),))
                legacy.commit()
            finally:
                legacy.close()
            migration_result = database_migration.migrate_plaintext_database(
                legacy_db, migration_pass, migration_pass
            )
            assert migration_result["migrated"] is True
            assert key_manager.metadata_state(legacy_db) == "active"
            key_manager.unlock(migration_pass, legacy_db)
            with connect(legacy_db) as migrated:
                assert migrated.execute("SELECT value FROM tasks").fetchone()[0] == CANARY.decode()
                assert migrated.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert legacy_db.read_bytes()[:16] != b"SQLite format 3\x00"
            assert CANARY not in legacy_db.read_bytes()
            assert _stdlib_rejects(legacy_db)
            assert not legacy_db.with_name(
                legacy_db.name + ".plaintext-migration-rollback"
            ).exists()

            print("SQLCipher Android database/backup/restore/migration acceptance: PASSED")
            print("Cipher:", cipher_version)
            print("Checks: provisioning, wrong-key rejection, WAL/main-file encryption,")
            print("        independent backup key, wrong-backup-key rejection, stdlib rejection,")
            print("        restore into a third key, plaintext-to-encrypted migration, integrity.")
        finally:
            key_manager.clear_key()
            live_pass = None
            backup_pass = None
            third_pass = None
            migration_pass = None


if __name__ == "__main__":
    main()
