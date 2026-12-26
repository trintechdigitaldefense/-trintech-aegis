#!/usr/bin/env python3
"""Local break-glass bootstrap-key recovery for the encrypted AEGIS workspace.

Run from the repository root on the trusted AEGIS device. Requires local shell
access and the SQLCipher database passphrase. The new key is displayed once.
"""
import getpass
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import key_manager, identity
from aegis.config import DATABASE
from aegis.runtime_lock import acquire_runtime_lock


def main(database_path=None):
    database_path = Path(database_path) if database_path is not None else DATABASE
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Run this recovery utility from an interactive local terminal.")
    print("AEGIS bootstrap recovery requires trusted local device access.")
    confirmation = input("Type RECOVER AEGIS BOOTSTRAP KEY to continue: ").strip()
    if confirmation != "RECOVER AEGIS BOOTSTRAP KEY":
        raise SystemExit("Recovery cancelled.")
    if not database_path.exists():
        raise SystemExit("AEGIS database does not exist; refusing recovery.")
    passphrase = getpass.getpass("AEGIS SQLCipher database passphrase: ")
    lock = None
    try:
        # Refuse to race an active API process or its WAL checkpoint.
        lock = acquire_runtime_lock(database_path)
        key_manager.unlock(passphrase, database_path)
        result = identity.rotate_bootstrap_key("local-break-glass", database_path=database_path)
        print("\nNew AEGIS bootstrap API key (displayed once):")
        print(result["api_key"])
        print("\nStore it immediately in the approved secret manager. Do not paste it into chat,")
        print("tickets, source control or screenshots. The previous bootstrap key is invalid.")
    except Exception as exc:
        # Do not echo driver or database exception text during break-glass recovery.
        raise SystemExit("Bootstrap recovery failed safely (" + type(exc).__name__ + ").")
    finally:
        key_manager.clear_key()
        if lock is not None:
            lock.close()


if __name__ == "__main__":
    main()
