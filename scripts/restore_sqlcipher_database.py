#!/usr/bin/env python3
"""Offline SQLCipher-native restore. Stop every AEGIS process first."""
import sys
from getpass import getpass
from pathlib import Path

from aegis import key_manager
from aegis.config import DATABASE
from aegis.sqlcipher_backup import BACKUP_DIR, restore_backup, SqlCipherBackupError
from aegis.runtime_lock import acquire_runtime_lock, RuntimeLockError


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc")
    source = Path(sys.argv[1])
    if BACKUP_DIR.is_symlink():
        raise SystemExit("Configured backup directory must not be a symlink.")
    if source.is_symlink() or not source.is_file() or source.suffix != ".enc":
        raise SystemExit("Choose an existing SQLCipher .enc backup file.")
    resolved = source.resolve()
    if not resolved.is_relative_to(BACKUP_DIR.resolve()):
        raise SystemExit("Backup must be inside the configured AEGIS backups directory.")

    metadata = key_manager.metadata_path(DATABASE)
    if metadata.is_symlink():
        raise SystemExit("Database key metadata must not be a symlink.")
    if not metadata.exists():
        if DATABASE.exists() or any(
            Path(str(DATABASE) + suffix).exists()
            or Path(str(DATABASE) + suffix).is_symlink()
            for suffix in ("-wal", "-shm", "-journal")
        ):
            raise SystemExit(
                "Database exists without key metadata. Refusing to overwrite or guess its key."
            )
    else:
        try:
            if key_manager.metadata_state(DATABASE) not in {"active", "provisioning"}:
                raise SystemExit("Database key metadata state is unsupported.")
        except key_manager.KeyManagementError as exc:
            raise SystemExit(str(exc))

    print("STOP: confirm the AEGIS API and all other AEGIS processes are stopped.")
    live_first = live_second = backup_passphrase = None
    try:
        # The supported API launcher holds this same exclusive lock for its
        # lifetime. Restore therefore cannot race a running AEGIS process.
        with acquire_runtime_lock(DATABASE):
            if metadata.exists():
                live_first = getpass("Unlock live AEGIS database: ")
                key_manager.unlock(live_first, DATABASE)
            else:
                live_first = getpass("Create new live database passphrase for restored DB: ")
                live_second = getpass("Confirm new live database passphrase: ")
                key_manager.provision_metadata(live_first, live_second, DATABASE)
                key_manager.unlock(live_first, DATABASE)

            backup_passphrase = getpass("Independent SQLCipher backup passphrase: ")
            if backup_passphrase == live_first:
                raise SystemExit("Backup passphrase must differ from the live database passphrase.")
            result = restore_backup(source, backup_passphrase, DATABASE)
            print("SQLCipher restore completed and verified.")
            if result["rollback_file"]:
                print("Encrypted pre-restore rollback copy:", result["rollback_file"])
            else:
                print("No previous database existed; no rollback copy was needed.")
    except (
        key_manager.KeyManagementError,
        SqlCipherBackupError,
        RuntimeLockError,
    ) as exc:
        raise SystemExit(str(exc))
    finally:
        key_manager.clear_key()
        live_first = None
        live_second = None
        backup_passphrase = None


if __name__ == "__main__":
    main()
