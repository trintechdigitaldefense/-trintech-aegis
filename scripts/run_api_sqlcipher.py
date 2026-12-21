#!/usr/bin/env python3
"""Staged SQLCipher API launcher. Do not use until database.py is switched."""
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main():
    from aegis.config import DATABASE, HOST, PORT
    from aegis.runtime_lock import acquire_runtime_lock
    from aegis.database_provisioning import unlock_interactive
    from aegis.key_manager import clear_key

    lock = acquire_runtime_lock(DATABASE)
    try:
        # Unlock and authenticate the encrypted database before importing
        # aegis.main, whose imports load database-dependent application modules.
        unlock_interactive(DATABASE)
        from aegis.main import app
        import uvicorn

        uvicorn.run(
            app,
            host=HOST,
            port=PORT,
            workers=1,
            reload=False,
            access_log=False,
        )
    finally:
        clear_key()
        lock.close()


if __name__ == "__main__":
    main()
