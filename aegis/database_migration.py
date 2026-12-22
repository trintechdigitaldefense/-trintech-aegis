"""Explicit offline migration from a plaintext SQLite database to SQLCipher.

The original database is never modified until a keyed SQLCipher destination has
been copied and verified. A same-filesystem hard link or exclusive private copy
preserves the original during promotion; it is removed only after the encrypted
replacement verifies. Flash storage may retain stale physical blocks; secure
erasure is not promised.
"""
import os
import secrets
import filecmp
import shutil
import sqlite3
import stat
from pathlib import Path

from . import key_manager
from .sqlcipher_database import connect
from .sqlcipher_backup import _validate_database, _checkpoint


SQLITE_HEADER = b"SQLite format 3\x00"


class MigrationError(RuntimeError):
    """Safe-to-display plaintext migration failure."""


def _validate_plaintext(db):
    result = db.execute("PRAGMA integrity_check").fetchone()
    if not result or str(result[0]).lower() != "ok":
        raise MigrationError("Source SQLite integrity check failed.")
    if db.execute("PRAGMA foreign_key_check").fetchall():
        raise MigrationError("Source SQLite foreign-key validation failed.")
    tables = {
        row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    required = {
        "audit_events", "approval_requests", "chat_messages", "tasks",
        "memories", "business_leads", "evidence_records",
    }
    if not tables.intersection(required):
        raise MigrationError("Source does not contain an AEGIS application table.")
    if "audit_events" in tables:
        columns = {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}
        if {"prev_hash", "event_hash"} <= columns:
            rows = db.execute(
                "SELECT id,created_at,event_type,details_json,prev_hash,event_hash "
                "FROM audit_events ORDER BY id"
            ).fetchall()
            previous = "0" * 64
            for row in rows:
                payload = "\0".join((
                    str(row["id"]), row["created_at"], row["event_type"],
                    row["details_json"], previous,
                )).encode("utf-8")
                import hashlib
                expected = hashlib.sha256(payload).hexdigest()
                if row["prev_hash"] != previous or row["event_hash"] != expected:
                    raise MigrationError("Source audit hash chain verification failed.")
                previous = expected
    return tables


def _sidecars(path):
    return [Path(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")]


def _checkpoint_plaintext(path):
    db = sqlite3.connect(path, timeout=30)
    try:
        row = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if row and int(row[0]) != 0:
            raise MigrationError("Source SQLite WAL is busy. Stop all AEGIS processes and retry.")
        if db.execute("PRAGMA integrity_check").fetchone()[0].lower() != "ok":
            raise MigrationError("Source SQLite integrity check failed.")
    finally:
        db.close()


def _verify_encrypted(path, driver=None):
    with connect(path, driver=driver) as db:
        _validate_database(db, allow_legacy_audit=True)
        _checkpoint(db)


def _rollback_matches_source(source, rollback):
    source = Path(source)
    rollback = Path(rollback)
    if rollback.is_symlink() or not rollback.is_file():
        return False
    try:
        return filecmp.cmp(source, rollback, shallow=False)
    except OSError:
        return False


def _create_rollback(source, rollback):
    """Preserve the plaintext source without requiring Android hard-link support."""
    link = getattr(os, "link", None)
    if callable(link):
        try:
            link(source, rollback, follow_symlinks=False)
            return
        except OSError:
            # Fall back only when hard-link creation is unavailable for this
            # filesystem. Destination creation remains exclusive.
            pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    destination_fd = None
    created = False
    try:
        destination_fd = os.open(rollback, flags, 0o600)
        created = True
        with os.fdopen(source_fd, "rb") as input_file:
            source_fd = None
            with os.fdopen(destination_fd, "wb") as output_file:
                destination_fd = None
                shutil.copyfileobj(input_file, output_file, length=1024 * 1024)
                output_file.flush()
                os.fsync(output_file.fileno())
        os.chmod(rollback, 0o600)
        dir_fd = os.open(Path(rollback).parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if created:
            try:
                Path(rollback).unlink()
            except OSError:
                pass
        raise
    finally:
        if source_fd is not None:
            os.close(source_fd)
        if destination_fd is not None:
            os.close(destination_fd)


def migrate_plaintext_database(database_path, passphrase, confirmation=None, *, driver=None):
    """Migrate one existing plaintext AEGIS database without auto-detection fallback."""
    path = Path(database_path)
    metadata = key_manager.metadata_path(path)
    rollback = path.with_name(path.name + ".plaintext-migration-rollback")
    current = path.parent
    while current != current.parent:
        if current.is_symlink():
            raise MigrationError("Database path ancestry must not contain symlinks.")
        current = current.parent
    if path.is_symlink() or metadata.is_symlink():
        raise MigrationError("Database and metadata paths must not be symlinks.")
    if not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise MigrationError("Existing regular plaintext database file is required.")
    link_count = path.stat().st_nlink
    resumable_rollback = (
        rollback.exists()
        and _rollback_matches_source(path, rollback)
        and link_count in {1, 2}
        and (link_count == 1 or os.path.samefile(path, rollback))
    )
    if link_count != 1 and not resumable_rollback:
        raise MigrationError("Database has unexpected hard links; migration requires manual review.")
    for sidecar in _sidecars(path):
        if sidecar.is_symlink():
            raise MigrationError("Database sidecar must not be a symlink.")
    try:
        os.chmod(path.parent, 0o700)
        os.chmod(path, 0o600)
    except OSError as exc:
        raise MigrationError("Could not secure database permissions before migration.") from exc
    with path.open("rb") as existing:
        header = existing.read(16)
    metadata_exists = metadata.exists()

    if not metadata_exists and header != SQLITE_HEADER:
        raise MigrationError("Database is not standard SQLite and has no SQLCipher metadata.")
    if not metadata_exists:
        if confirmation is None:
            raise MigrationError("New SQLCipher migration requires passphrase confirmation.")
        try:
            key_manager.provision_metadata(passphrase, confirmation, path)
        except key_manager.KeyManagementError as exc:
            raise MigrationError("Could not create migration key metadata.") from exc

    state = key_manager.metadata_state(path)
    if header == SQLITE_HEADER:
        free_bytes = shutil.disk_usage(path.parent).free
        if free_bytes < max(16 * 1024 * 1024, path.stat().st_size * 3 // 2):
            raise MigrationError("Insufficient free storage for a verified encrypted migration.")
    try:
        key_manager.unlock(passphrase, path)
        if header != SQLITE_HEADER:
            if state == "active" or state == "provisioning":
                if rollback.is_symlink():
                    raise MigrationError("Plaintext migration rollback path is a symlink.")
                try:
                    _verify_encrypted_or_fail(path, driver)
                except MigrationError:
                    if state == "provisioning" and rollback.exists():
                        if rollback.is_symlink() or not rollback.is_file():
                            raise MigrationError("Migration rollback artifact is unsafe.")
                        with rollback.open("rb") as rollback_file:
                            rollback_header = rollback_file.read(16)
                        if rollback_header != SQLITE_HEADER:
                            raise MigrationError("Migration rollback artifact is not plaintext SQLite.")
                        _checkpoint_plaintext(rollback)
                        os.replace(rollback, path)
                        dir_fd = os.open(path.parent, os.O_RDONLY)
                        try:
                            os.fsync(dir_fd)
                        finally:
                            os.close(dir_fd)
                    raise
                if rollback.exists():
                    rollback.unlink()
                if state == "provisioning":
                    key_manager.mark_metadata_active(path)
                return {"migrated": False, "already_encrypted": True}
            raise MigrationError("Unexpected database format.")
        if state == "active":
            raise MigrationError("Active SQLCipher metadata points to a plaintext SQLite database.")

        _checkpoint_plaintext(path)
        if rollback.exists():
            if not _rollback_matches_source(path, rollback):
                raise MigrationError("A previous plaintext migration rollback artifact needs manual review.")
        else:
            _create_rollback(path, rollback)

        source = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
        source.row_factory = sqlite3.Row
        temporary = path.with_name("." + path.name + ".sqlcipher-migration-" + secrets.token_hex(8))
        destination = None
        promoted = False
        try:
            _validate_plaintext(source)
            source.close()
            source = None
            destination = connect(
                temporary,
                driver=driver,
                key_pragma=key_manager.sqlcipher_key_pragma(),
            )
            destination.execute(
                "ATTACH DATABASE ? AS plaintext_source KEY ''",
                (str(path),),
            )
            destination.execute(
                "SELECT sqlcipher_export('main', 'plaintext_source')"
            ).fetchone()
            destination.execute("DETACH DATABASE plaintext_source")
            _validate_database(destination, allow_legacy_audit=True)
            _checkpoint(destination)
            destination.close()
            destination = None

            with temporary.open("rb") as migrated_file:
                encrypted_header = migrated_file.read(16)
            if encrypted_header == SQLITE_HEADER:
                raise MigrationError("SQLCipher migration destination has a plaintext SQLite header.")
            for sidecar in _sidecars(path):
                if sidecar.is_symlink():
                    raise MigrationError("Source database sidecar is a symlink.")
                try:
                    sidecar.unlink()
                except FileNotFoundError:
                    pass
            os.replace(temporary, path)
            promoted = True
            os.chmod(path, 0o600)
            with connect(path, driver=driver) as verified:
                _validate_database(verified, allow_legacy_audit=True)
                _checkpoint(verified)

            # Remove the temporary plaintext hard link before publishing active
            # metadata. If cleanup fails, roll back to the original plaintext DB.
            rollback.unlink()
            key_manager.mark_metadata_active(path)
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return {"migrated": True, "already_encrypted": False}
        except Exception:
            if destination is not None:
                destination.close()
            if source is not None:
                source.close()
            if promoted and rollback.exists():
                for sidecar in _sidecars(path):
                    try:
                        sidecar.unlink()
                    except FileNotFoundError:
                        pass
                os.replace(rollback, path)
                dir_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            elif not promoted and rollback.exists():
                rollback.unlink()
            raise
        finally:
            for candidate in [temporary, *[Path(str(temporary) + suffix) for suffix in ("-wal", "-shm", "-journal")]]:
                try:
                    candidate.unlink()
                except FileNotFoundError:
                    pass
    except Exception:
        key_manager.clear_key()
        raise


def _verify_encrypted_or_fail(path, driver):
    try:
        _verify_encrypted(path, driver)
    except Exception as exc:
        raise MigrationError("Encrypted database could not be authenticated or validated.") from exc


def migrate_interactive(database_path):
    import getpass
    import os

    if not os.isatty(0) or not os.isatty(1):
        raise MigrationError("Plaintext migration requires an interactive terminal.")
    path = Path(database_path)
    metadata = key_manager.metadata_path(path)
    if metadata.exists():
        first = getpass.getpass("Existing AEGIS database passphrase: ")
        try:
            return migrate_plaintext_database(path, first)
        finally:
            first = None
    first = getpass.getpass("Create new AEGIS SQLCipher passphrase: ")
    second = getpass.getpass("Confirm new SQLCipher passphrase: ")
    try:
        return migrate_plaintext_database(path, first, second)
    finally:
        first = None
        second = None
