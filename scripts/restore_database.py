#!/usr/bin/env python3
"""Offline restore. Stop the AEGIS API before running this script."""
import os, sys, tempfile
from getpass import getpass
from pathlib import Path
from aegis.config import DATABASE, ROOT
from aegis.database import DATABASE_ENCRYPTION_ENABLED
from aegis.key_manager import metadata_path
from aegis.runtime_lock import acquire_runtime_lock
from aegis.database import connect as db_connect, DatabaseError
from aegis.secure_backup import BACKUP_DIR, BackupError, create_backup, decrypt_payload, validate_database_bytes

def _restore_locked():
    if DATABASE_ENCRYPTION_ENABLED:
        raise SystemExit("The SQLCipher backend is active. Use scripts/restore_sqlcipher_database.py.")
    if metadata_path(DATABASE).exists() or metadata_path(DATABASE).is_symlink():
        raise SystemExit("SQLCipher key metadata exists. Use scripts/restore_sqlcipher_database.py instead.")
    if len(sys.argv)!=2:
        raise SystemExit("Usage: python scripts/restore_database.py backups/FILE.aegis.enc")
    source=Path(sys.argv[1]).resolve()
    root=BACKUP_DIR.resolve()
    if not source.is_relative_to(root) or not source.is_file() or source.suffix!=".enc":
        raise SystemExit("Choose an existing .aegis.enc file inside the backups directory.")
    if source.stat().st_size>100*1024*1024+128:
        raise SystemExit("Backup exceeds the 100 MB limit.")
    blob=source.read_bytes()
    password=getpass("AEGIS backup password: ")
    try:
        payload=decrypt_payload(blob,password)
        validate_database_bytes(payload)
    except BackupError as exc:
        raise SystemExit(str(exc))
    if DATABASE.exists():
        print("Creating an encrypted pre-restore backup of the current database…")
        try:
            print(create_backup(password)["file"])
        except BackupError as exc:
            raise SystemExit("Pre-restore backup failed: "+str(exc))
    DATABASE.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if DATABASE.exists():
        try:
            with db_connect(DATABASE) as db:
                checkpoint = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                if checkpoint and checkpoint[0] != 0:
                    raise SystemExit("Database checkpoint is busy. Stop all AEGIS processes and retry restore.")
        except (DatabaseError, OSError) as exc:
            raise SystemExit("Could not safely checkpoint the current database; restore was not applied.") from exc
    fd,temp_name=tempfile.mkstemp(prefix=".aegis-restore-",dir=DATABASE.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        for suffix in ("-wal","-shm","-journal"):
            sidecar=Path(str(DATABASE)+suffix)
            if sidecar.exists(): sidecar.unlink()
        os.replace(temp_name,DATABASE)
        os.chmod(DATABASE,0o600)
        directory_fd = os.open(DATABASE.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temp_name): os.unlink(temp_name)
    print("Restore completed. Start AEGIS and verify its dashboard and records.")

def main():
    with acquire_runtime_lock(DATABASE):
        _restore_locked()


if __name__=="__main__":
    main()
