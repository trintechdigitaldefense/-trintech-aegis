#!/usr/bin/env python3
"""Offline, explicit migration of the existing plaintext AEGIS database."""
from aegis.config import DATABASE
from aegis import key_manager
from aegis.database_migration import migrate_interactive, MigrationError
from aegis.runtime_lock import acquire_runtime_lock, RuntimeLockError
from aegis.sqlcipher_database import SqlCipherDatabaseError
from aegis.sqlcipher_backup import SqlCipherBackupError


def main():
    print("AEGIS OFFLINE DATABASE MIGRATION")
    print("Stop all AEGIS processes. The original plaintext database is preserved until")
    print("the SQLCipher replacement passes integrity, foreign-key and audit-chain checks.")
    try:
        with acquire_runtime_lock(DATABASE):
            result = migrate_interactive(DATABASE)
        if result["already_encrypted"]:
            print("Database was already encrypted and verified.")
        else:
            print("Plaintext-to-SQLCipher migration completed and verified.")
            print("The previous plaintext file link was removed after successful verification.")
            print("Flash storage may retain stale physical blocks; secure erasure is not guaranteed.")
    except (
        MigrationError,
        RuntimeLockError,
        key_manager.KeyManagementError,
        SqlCipherDatabaseError,
        SqlCipherBackupError,
        OSError,
        sqlite3.DatabaseError,
    ) as exc:
        raise SystemExit(str(exc))
    finally:
        key_manager.clear_key()


if __name__ == "__main__":
    main()
