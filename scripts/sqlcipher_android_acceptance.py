#!/usr/bin/env python3
"""Run real SQLCipher acceptance against the installed driver on Android/Termux.

Run from the repository root after installing the pinned sqlcipher3 wheel in
the active virtual environment. This uses only a disposable temporary database.
"""
import getpass
import os
import sqlite3
import tempfile
from pathlib import Path

from aegis import database_provisioning, key_manager
from aegis.sqlcipher_database import connect


CANARY = b"AEGIS_SQLCIPHER_ANDROID_ACCEPTANCE_CANARY_2026"


def main():
    if not os.isatty(0) or not os.isatty(1):
        raise SystemExit("Run this acceptance script from an interactive terminal.")
    first = getpass.getpass("Temporary SQLCipher acceptance passphrase: ")
    if len(first) < 16:
        raise SystemExit("Use at least 16 characters for the temporary test passphrase.")

    with tempfile.TemporaryDirectory(prefix="aegis-sqlcipher-acceptance-") as temp:
        database = Path(temp) / "acceptance.sqlite3"
        try:
            database_provisioning.provision_or_unlock(
                first, first, database
            )
            with connect(database) as db:
                db.execute("PRAGMA wal_autocheckpoint=0")
                db.execute("CREATE TABLE acceptance(value TEXT NOT NULL)")
                db.execute("INSERT INTO acceptance(value) VALUES(?)", (CANARY.decode(),))
                db.commit()
                assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
                cipher_version = db.execute("PRAGMA cipher_version").fetchone()[0]
                assert cipher_version, "SQLCipher cipher_version is unavailable"
                for candidate in (
                    database,
                    Path(str(database) + "-wal"),
                    Path(str(database) + "-shm"),
                ):
                    if candidate.exists():
                        payload = candidate.read_bytes()
                        assert CANARY not in payload, f"Plaintext canary found in {candidate.name}"
                assert Path(str(database) + "-wal").exists(), "WAL file was not created"

            key_manager.clear_key()
            try:
                key_manager.unlock("deliberately-wrong-test-passphrase", database)
            except key_manager.KeyManagementError:
                pass
            else:
                raise AssertionError("Wrong passphrase was accepted.")
            assert not key_manager.is_unlocked()

            key_manager.unlock(first, database)
            with connect(database) as db:
                row = db.execute("SELECT value FROM acceptance").fetchone()
                assert row[0] == CANARY.decode()
                assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

            for candidate in (
                database,
                Path(str(database) + "-wal"),
                Path(str(database) + "-shm"),
            ):
                if candidate.exists():
                    payload = candidate.read_bytes()
                    assert CANARY not in payload, f"Plaintext canary found in {candidate.name}"
            assert database.read_bytes()[:16] != b"SQLite format 3\x00"

            stdlib_rejected = False
            legacy = None
            try:
                legacy = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
                legacy.execute("SELECT count(*) FROM sqlite_master").fetchone()
            except sqlite3.DatabaseError:
                stdlib_rejected = True
            finally:
                if legacy is not None:
                    legacy.close()
            assert stdlib_rejected, "stdlib sqlite3 unexpectedly read the encrypted database"

            print("SQLCipher Android driver acceptance: PASSED")
            print("Cipher:", cipher_version)
            print("Checks: key verifier, encrypted open, restart-style reopen, integrity,")
            print("        main/WAL/SHM canary absence, non-SQLite header, stdlib rejection")
        finally:
            key_manager.clear_key()
            first = None


if __name__ == "__main__":
    main()
