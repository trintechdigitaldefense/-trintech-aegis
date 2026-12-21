#!/usr/bin/env python3
"""Create a SQLCipher-native backup after unlocking the live AEGIS database."""
from getpass import getpass

from aegis import key_manager
from aegis.config import DATABASE
from aegis.sqlcipher_backup import create_backup, SqlCipherBackupError
from aegis.runtime_lock import acquire_runtime_lock, RuntimeLockError


def main():
    metadata = key_manager.metadata_path(DATABASE)
    if metadata.is_symlink() or not metadata.is_file():
        raise SystemExit("Active SQLCipher key metadata is missing. Refusing to create a database during backup.")
    if not DATABASE.is_file():
        raise SystemExit("No existing AEGIS database. Refusing to create one during backup.")
    try:
        if key_manager.metadata_state(DATABASE) != "active":
            raise SystemExit("AEGIS database key metadata is not active.")
    except key_manager.KeyManagementError as exc:
        raise SystemExit(str(exc))
    try:
        # Backup is deliberately offline so it cannot race migration or restore.
        with acquire_runtime_lock(DATABASE):
            if key_manager.metadata_state(DATABASE) != "active":
                raise SystemExit("AEGIS database key metadata is not active.")
            key_manager.unlock_interactive(DATABASE)
            first = getpass("New independent AEGIS backup passphrase: ")
            second = getpass("Confirm backup passphrase: ")
            if first != second:
                raise SystemExit("Backup passphrases do not match.")
            result = create_backup(first, DATABASE)
            print("SQLCipher backup created:", result["file"])
            print("Size:", result["size_bytes"], "bytes")
            print("Format:", result["format"])
            print("Store this backup passphrase separately from the live database passphrase.")
    except (key_manager.KeyManagementError, SqlCipherBackupError, RuntimeLockError) as exc:
        raise SystemExit(str(exc))
    finally:
        key_manager.clear_key()
        first = None
        second = None


if __name__ == "__main__":
    main()
