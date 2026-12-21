#!/usr/bin/env python3
"""Current plaintext-prototype launcher with process exclusion.

This launcher refuses SQLCipher-managed databases. It exists only until the
SQLCipher database boundary and migration are approved for the supported path.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main():
    from aegis.config import DATABASE, HOST, PORT
    from aegis.database import DATABASE_ENCRYPTION_ENABLED
    from aegis.key_manager import metadata_path
    from aegis.runtime_lock import acquire_runtime_lock

    if DATABASE_ENCRYPTION_ENABLED:
        raise SystemExit("SQLCipher backend is enabled. Use scripts/run_api_sqlcipher.py.")
    if metadata_path(DATABASE).exists() or metadata_path(DATABASE).is_symlink():
        raise SystemExit(
            "SQLCipher key metadata exists. The current application database backend "
            "is still plaintext SQLite; refusing to start."
        )

    with acquire_runtime_lock(DATABASE):
        if metadata_path(DATABASE).exists() or metadata_path(DATABASE).is_symlink():
            raise SystemExit("SQLCipher metadata appeared during startup; refusing plaintext startup.")
        from aegis.main import app
        import uvicorn

        uvicorn.run(
            app,
            host=HOST,
            port=PORT,
            workers=1,
            reload=False,
        )


if __name__ == "__main__":
    main()
