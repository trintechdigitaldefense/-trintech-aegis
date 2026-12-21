#!/usr/bin/env python3
"""Offline SQLCipher-native restore. Stop every AEGIS process first."""
import sys
from getpass import getpass
from pathlib import Path

from aegis import key_manager
from aegis.config import DATABASE
from aegis.sqlcipher_backup import BACKUP_DIR, restore_backup, SqlCipherBackupError


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc")
    source = Path(sys.argv[1])
    if source.is_symlink() or not source.is_file() or source.suffix != ".enc":
        raise SystemExit("Choose an existing SQLCipher .enc backup file.")
    resolved = source.resolve()
    if not resolved.is_relative_to(BACKUP_DIR.resolve()):
        raise SystemExit("Backup must be inside the configured AEGIS backups directory.")
    if not DATABASE.is_file():
        raise SystemExit("Live database is missing. Use the documented recovery procedure.")
    if key_manager.metadata_state(DATABASE) != "active":
        raise SystemExit("Live database key metadata is not active.")
    print("STOP: confirm the AEGIS API and all other AEGIS processes are stopped.")
    try:
        key_manager.unlock_interactive(DATABASE)
        backup_passphrase = getpass("Independent SQLCipher backup passphrase: ")
        result = restore_backup(source, backup_passphrase, DATABASE)
        print("SQLCipher restore completed and verified.")
        if result["rollback_file"]:
            print("Encrypted pre-restore rollback copy:", result["rollback_file"])
        else:
            print("No previous database existed; no rollback copy was needed.")
    except (key_manager.KeyManagementError, SqlCipherBackupError) as exc:
        raise SystemExit(str(exc))
    finally:
        key_manager.clear_key()
        backup_passphrase = None


if __name__ == "__main__":
    main()
