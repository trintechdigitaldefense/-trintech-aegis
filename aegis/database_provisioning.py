"""Explicit SQLCipher database provisioning and unlock orchestration.

The supported API launcher calls this module before importing the application.
It coordinates metadata lifecycle and the SQLCipher-only connector without a
plaintext path or automatic migration.
"""
import os
from pathlib import Path

from . import key_manager
from .sqlcipher_database import connect, SqlCipherDatabaseError


class DatabaseProvisioningError(RuntimeError):
    """Safe-to-display encrypted database setup or unlock failure."""


def _artifacts(path):
    return [Path(str(path) + suffix) for suffix in ("", "-wal", "-shm", "-journal")]


def _assert_paths_safe(path):
    path = Path(path)
    metadata = key_manager.metadata_path(path)
    for candidate in (path, metadata):
        if candidate.is_symlink():
            raise DatabaseProvisioningError("Database and metadata paths must not be symlinks.")
    current = path.parent
    while current != current.parent:
        if current.is_symlink():
            raise DatabaseProvisioningError("Database path ancestry must not contain symlinks.")
        current = current.parent
    return path


def provision_or_unlock(passphrase, confirmation=None, database_path=None, *, driver=None):
    """Provision a new encrypted DB or unlock an existing one.

    Metadata has a provisioning/active state and a keyed verifier. This lets an
    interrupted first-run setup resume safely, while a wrong passphrase is
    rejected before SQLCipher is allowed to create a database file.
    """
    path = _assert_paths_safe(database_path or __import__(
        "aegis.config", fromlist=["DATABASE"]
    ).DATABASE)
    metadata = key_manager.metadata_path(path)
    db_exists = path.exists()
    metadata_exists = metadata.exists()

    if db_exists and not metadata_exists:
        raise DatabaseProvisioningError(
            "An existing database has no SQLCipher key metadata. Refusing plaintext access or automatic migration."
        )

    if not metadata_exists:
        if any(candidate.exists() for candidate in _artifacts(path)[1:]):
            raise DatabaseProvisioningError(
                "Database sidecars exist without key metadata. Manual recovery is required."
            )
        if db_exists:
            raise DatabaseProvisioningError(
                "Database already exists. Automatic encryption or replacement is forbidden."
            )
        if confirmation is None:
            raise DatabaseProvisioningError("New database setup requires passphrase confirmation.")
        try:
            key_manager.provision_metadata(passphrase, confirmation, path)
        except Exception as exc:
            raise DatabaseProvisioningError("Could not safely create database key metadata.") from exc
        metadata_exists = True

    try:
        state = key_manager.metadata_state(path)
        if state == "active" and not path.exists():
            raise DatabaseProvisioningError(
                "Active database file is missing. Refusing to create an empty replacement."
            )
        key_manager.unlock(passphrase, path)
        with connect(path, driver=driver) as db:
            integrity = db.execute("PRAGMA integrity_check").fetchone()
            if not integrity or str(integrity[0]).lower() != "ok":
                raise DatabaseProvisioningError("Encrypted database integrity check failed.")
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        if state == "provisioning":
            key_manager.mark_metadata_active(path)
        try:
            os.chmod(path.parent, 0o700)
            os.chmod(path, 0o600)
        except OSError as exc:
            raise DatabaseProvisioningError("Could not enforce encrypted database permissions.") from exc
        return True
    except Exception:
        key_manager.clear_key()
        raise


def unlock_interactive(database_path=None, *, driver=None):
    """Prompt without echo; never accept passphrases through argv or environment."""
    import getpass
    import os

    if not os.isatty(0) or not os.isatty(1):
        raise DatabaseProvisioningError("AEGIS database setup requires an interactive terminal.")
    path = _assert_paths_safe(database_path or __import__(
        "aegis.config", fromlist=["DATABASE"]
    ).DATABASE)
    metadata = key_manager.metadata_path(path)
    if metadata.exists():
        first = getpass.getpass("Unlock AEGIS database: ")
        try:
            return provision_or_unlock(first, database_path=path, driver=driver)
        finally:
            first = None
    first = getpass.getpass("Create AEGIS database passphrase: ")
    second = getpass.getpass("Confirm AEGIS database passphrase: ")
    try:
        return provision_or_unlock(first, second, path, driver=driver)
    finally:
        first = None
        second = None
