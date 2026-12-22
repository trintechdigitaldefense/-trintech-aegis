#!/usr/bin/env python3
"""Supported unlock-first, single-process SQLCipher API launcher."""
from pathlib import Path
import os
import sys


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main():
    os.umask(0o077)
    from aegis.config import DATABASE, HOST, PORT
    from aegis.database import DATABASE_ENCRYPTION_ENABLED
    from aegis.runtime_lock import acquire_runtime_lock, RuntimeLockError
    from aegis.database_provisioning import unlock_interactive, DatabaseProvisioningError
    from aegis.key_manager import clear_key, is_unlocked, KeyManagementError
    from aegis.sqlcipher_database import connect as cipher_connect, SqlCipherDatabaseError

    if not DATABASE_ENCRYPTION_ENABLED:
        raise SystemExit(
            "SQLCipher runtime is not enabled in aegis/database.py. "
            "Refusing to start the application through the staged launcher."
        )

    try:
        lock = acquire_runtime_lock(DATABASE)
    except RuntimeLockError as exc:
        raise SystemExit(str(exc))
    database_ready = False
    try:
        # Unlock and authenticate the encrypted database before importing
        # aegis.main, whose imports load database-dependent application modules.
        unlock_interactive(DATABASE)
        database_ready = True
        from aegis.main import app
        from aegis.audit import verify_chain
        import uvicorn

        audit_status = verify_chain()
        if not audit_status.get("verified"):
            raise SystemExit(
                "AEGIS audit hash chain verification failed. Restore from a verified backup before startup."
            )

        uvicorn.run(
            app,
            host=HOST,
            port=PORT,
            workers=1,
            reload=False,
            access_log=False,
        )
    except (RuntimeLockError, DatabaseProvisioningError, KeyManagementError, SqlCipherDatabaseError) as exc:
        raise SystemExit(str(exc))
    finally:
        try:
            if DATABASE_ENCRYPTION_ENABLED and database_ready and is_unlocked():
                with cipher_connect(DATABASE) as db:
                    checkpoint = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                    if checkpoint and int(checkpoint[0]) != 0:
                        raise RuntimeError("SQLCipher WAL checkpoint remained busy during shutdown.")
        finally:
            clear_key()
            lock.close()


if __name__ == "__main__":
    main()
