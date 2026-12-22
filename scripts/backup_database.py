#!/usr/bin/env python3
from getpass import getpass
from aegis.secure_backup import create_backup, BackupError
from aegis.config import DATABASE
from aegis.database import DATABASE_ENCRYPTION_ENABLED
from aegis.key_manager import metadata_path


def main():
    if metadata_path(DATABASE).exists():
        raise SystemExit("SQLCipher key metadata exists. Use scripts/backup_sqlcipher_database.py instead.")
    first=getpass("New AEGIS backup password (14+ characters): ")
    second=getpass("Confirm password: ")
    if first!=second:
        raise SystemExit("Passwords do not match.")
    try:
        result=create_backup(first)
    except BackupError as exc:
        raise SystemExit(str(exc))
    print("Encrypted backup created:",result["file"])
    print("Size:",result["size_bytes"],"bytes")
    print("Store the password separately. AEGIS cannot recover it.")

if __name__=="__main__":
    main()
