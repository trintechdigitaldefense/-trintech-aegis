"""SQLCipher-native backup and restore with independent backup keys.

This staged implementation never serializes plaintext database pages. Backup
files contain an independently keyed SQLCipher database plus a small public
header carrying the KDF salt and keyed passphrase verifier.
"""
import hashlib
import hmac
import os
import secrets
import shutil
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import key_manager
from .config import DATABASE, ROOT
from .sqlcipher_database import connect, SqlCipherDatabaseError


MAGIC = b"AEGISBK3"
HEADER_BYTES = len(MAGIC) + key_manager.SALT_BYTES + 32
MAX_BACKUP_BYTES = 100 * 1024 * 1024
BACKUP_DIR = ROOT / "backups"
_REQUIRED_TABLES = {
    "audit_events", "approval_requests", "chat_messages", "tasks",
    "memories", "business_leads", "evidence_records",
}
_ZERO_HASH = "0" * 64


class SqlCipherBackupError(RuntimeError):
    """Safe-to-display SQLCipher backup or restore failure."""


def _reject_symlink_ancestors(path):
    candidate = Path(path)
    for current in (candidate, *candidate.parents):
        if current.is_symlink():
            raise SqlCipherBackupError("Backup and database paths must not contain symlinks.")


def _key_pragma(raw_key):
    if not isinstance(raw_key, bytes) or len(raw_key) != key_manager.KEY_BYTES:
        raise SqlCipherBackupError("Backup key derivation returned invalid key material.")
    return "x'" + raw_key.hex() + "'"


def _backup_key_check(raw_key):
    return hmac.new(
        raw_key, b"AEGIS SQLCipher backup verifier v3", hashlib.sha256
    ).digest()


def _validate_password(password):
    try:
        key_manager._validate_passphrase(password)
    except key_manager.KeyManagementError as exc:
        raise SqlCipherBackupError(str(exc)) from exc


def _safe_directory(directory):
    directory = Path(directory)
    _reject_symlink_ancestors(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    current = directory
    while current != current.parent:
        if current.is_symlink():
            raise SqlCipherBackupError("Backup directory ancestry must not contain symlinks.")
        current = current.parent
    try:
        os.chmod(directory, 0o700)
    except OSError as exc:
        raise SqlCipherBackupError("Could not secure backup directory permissions.") from exc
    return directory


def _new_temp_path(directory, prefix):
    fd, name = tempfile.mkstemp(prefix=prefix, dir=directory)
    os.close(fd)
    os.unlink(name)
    return Path(name)


def _checkpoint(db):
    row = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    if row and int(row[0]) != 0:
        raise SqlCipherBackupError("SQLCipher WAL checkpoint is busy; refusing promotion.")


def _verify_audit_chain(db, tables, *, allow_legacy=False):
    if "audit_events" not in tables:
        return
    columns = {
        row[1] for row in db.execute("PRAGMA table_info(audit_events)").fetchall()
    }
    if not {"prev_hash", "event_hash"} <= columns:
        if allow_legacy:
            return
        raise SqlCipherBackupError("Audit hash-chain schema is not initialized.")
    rows = db.execute(
        "SELECT id,created_at,event_type,details_json,prev_hash,event_hash "
        "FROM audit_events ORDER BY id"
    ).fetchall()
    previous = _ZERO_HASH
    for row in rows:
        payload = "\0".join((
            str(row["id"]), row["created_at"], row["event_type"],
            row["details_json"], previous,
        )).encode("utf-8")
        expected = hashlib.sha256(payload).hexdigest()
        if row["prev_hash"] != previous or row["event_hash"] != expected:
            raise SqlCipherBackupError("Database audit hash chain verification failed.")
        previous = expected


def _validate_database(db, *, allow_legacy_audit=False):
    result = db.execute("PRAGMA integrity_check").fetchone()
    if not result or str(result[0]).lower() != "ok":
        raise SqlCipherBackupError("SQLCipher database integrity check failed.")
    foreign_key_errors = db.execute("PRAGMA foreign_key_check").fetchall()
    if foreign_key_errors:
        raise SqlCipherBackupError("SQLCipher database foreign-key validation failed.")
    tables = {
        row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    if not tables.intersection(_REQUIRED_TABLES):
        raise SqlCipherBackupError("Backup does not contain an AEGIS application table.")
    _verify_audit_chain(db, tables, allow_legacy=allow_legacy_audit)
    return tables


def _write_atomic(path, payload):
    path = Path(path)
    _reject_symlink_ancestors(path.parent)
    if path.exists() or path.is_symlink():
        raise SqlCipherBackupError("Refusing to overwrite an existing backup file.")
    temporary = _new_temp_path(path.parent, ".aegis-backup-")
    published = False
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        link = getattr(os, "link", None)
        if callable(link):
            # Hard-link publication is atomic and cannot replace an existing target.
            link(temporary, path, follow_symlinks=False)
            published = True
            temporary.unlink()
        else:
            # Some Android Python builds omit os.link(). Reserve the final name
            # exclusively, then replace our own placeholder with the complete
            # fsynced artifact. A crash before replacement leaves an empty file,
            # never a partially written backup that could be mistaken as valid.
            reserve_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                reserve_flags |= os.O_NOFOLLOW
            reserve_fd = os.open(path, reserve_flags, 0o600)
            reserved = os.fstat(reserve_fd)
            os.close(reserve_fd)
            try:
                os.replace(temporary, path)
                published = True
            except Exception:
                try:
                    current = path.lstat()
                    if (current.st_dev, current.st_ino) == (reserved.st_dev, reserved.st_ino):
                        path.unlink()
                except OSError:
                    pass
                raise
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if published:
            try:
                path.unlink()
            except OSError:
                pass
        raise
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


def _copy_rollback_exclusive(source, destination):
    """Copy an encrypted rollback image without following or overwriting paths."""
    source = Path(source)
    destination = Path(destination)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    destination_fd = None
    created = False
    try:
        destination_fd = os.open(destination, flags, 0o600)
        created = True
        with os.fdopen(source_fd, "rb") as input_file:
            source_fd = None
            with os.fdopen(destination_fd, "wb") as output_file:
                destination_fd = None
                shutil.copyfileobj(input_file, output_file, length=1024 * 1024)
                output_file.flush()
                os.fsync(output_file.fileno())
        os.chmod(destination, 0o600)
        dir_fd = os.open(destination.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if created:
            try:
                destination.unlink()
            except OSError:
                pass
        raise
    finally:
        if source_fd is not None:
            os.close(source_fd)
        if destination_fd is not None:
            os.close(destination_fd)


def create_backup(password, database_path=None, backup_dir=None, *, driver=None):
    """Create an independent-key SQLCipher backup without plaintext page files."""
    _validate_password(password)
    source_path = Path(database_path or DATABASE)
    _reject_symlink_ancestors(source_path)
    if not source_path.is_file() or source_path.stat().st_nlink != 1:
        raise SqlCipherBackupError("The live SQLCipher database is missing or has unsafe hard links.")
    directory = _safe_directory(backup_dir or BACKUP_DIR)
    salt = secrets.token_bytes(key_manager.SALT_BYTES)
    backup_key = key_manager._derive(password, salt)
    backup_pragma = _key_pragma(backup_key)
    temporary_db = _new_temp_path(directory, ".aegis-sqlcipher-db-")
    source = destination = None
    try:
        source = connect(source_path, driver=driver)
        destination = connect(
            temporary_db, driver=driver, key_pragma=backup_pragma
        )
        source._connection.backup(destination._connection)
        _validate_database(destination)
        _checkpoint(destination)
        destination.close()
        destination = None
        source.close()
        source = None
        encrypted_db = temporary_db.read_bytes()
        if not encrypted_db or len(encrypted_db) > MAX_BACKUP_BYTES:
            raise SqlCipherBackupError("Encrypted database exceeds the 100 MB backup limit.")
        if encrypted_db.startswith(b"SQLite format 3\x00"):
            raise SqlCipherBackupError("Backup destination is not SQLCipher-encrypted.")
        verifier = _backup_key_check(backup_key)
        blob = MAGIC + salt + verifier + encrypted_db
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = directory / (
            "aegis-" + stamp + "-" + secrets.token_hex(4) + ".aegis.enc"
        )
        _write_atomic(target, blob)
        return {
            "file": str(target.relative_to(ROOT)) if target.is_relative_to(ROOT) else str(target),
            "size_bytes": len(blob),
            "format": "AEGISBK3",
        }
    except (SqlCipherDatabaseError, key_manager.KeyManagementError) as exc:
        raise SqlCipherBackupError("SQLCipher backup could not be created safely.") from exc
    finally:
        if destination is not None:
            destination.close()
        if source is not None:
            source.close()
        for suffix in ("", "-wal", "-shm", "-journal"):
            candidate = Path(str(temporary_db) + suffix)
            try:
                candidate.unlink()
            except FileNotFoundError:
                pass
        backup_key = None


def _read_backup(path, password, directory=None):
    source = Path(path)
    _reject_symlink_ancestors(source)
    try:
        info = source.lstat()
    except OSError as exc:
        raise SqlCipherBackupError("Backup file is missing or unsafe.") from exc
    if not stat.S_ISREG(info.st_mode):
        raise SqlCipherBackupError("Backup path must be a regular file.")
    if info.st_size > MAX_BACKUP_BYTES + HEADER_BYTES:
        raise SqlCipherBackupError("Backup exceeds the 100 MB limit.")
    blob = source.read_bytes()
    if len(blob) <= HEADER_BYTES or not blob.startswith(MAGIC):
        raise SqlCipherBackupError("Invalid or unsupported SQLCipher backup file.")
    offset = len(MAGIC)
    salt = blob[offset:offset + key_manager.SALT_BYTES]
    verifier = blob[offset + key_manager.SALT_BYTES:HEADER_BYTES]
    encrypted_db = blob[HEADER_BYTES:]
    _validate_password(password)
    backup_key = key_manager._derive(password, salt)
    if not hmac.compare_digest(verifier, _backup_key_check(backup_key)):
        raise SqlCipherBackupError("Backup passphrase is incorrect or backup metadata was altered.")
    return encrypted_db, _key_pragma(backup_key)


def _remove_sidecars(path):
    for suffix in ("-wal", "-shm", "-journal"):
        candidate = Path(str(path) + suffix)
        if candidate.is_symlink():
            raise SqlCipherBackupError("Database sidecar must not be a symlink.")
        try:
            candidate.unlink()
        except FileNotFoundError:
            pass


def restore_backup(backup_path, backup_password, database_path=None, *, driver=None):
    """Restore into a fresh live-key database, then atomically promote it.

    A hard-linked encrypted rollback copy is retained when a previous database
    exists. The caller must stop every AEGIS process before this offline action.
    """
    target = Path(database_path or DATABASE)
    _reject_symlink_ancestors(target)
    if target.exists() and (not target.is_file() or target.stat().st_nlink != 1):
        raise SqlCipherBackupError("Existing database must be a regular file without extra hard links.")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(target.parent, 0o700)
    except OSError as exc:
        raise SqlCipherBackupError("Could not secure database directory.") from exc
    target_state = key_manager.metadata_state(target)
    if not target.exists():
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(target) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                raise SqlCipherBackupError(
                    "Database sidecars exist without the main database; refusing unsafe restore."
                )
    live_pragma = key_manager.sqlcipher_key_pragma()
    encrypted_db, backup_pragma = _read_backup(backup_path, backup_password)
    if encrypted_db.startswith(b"SQLite format 3\x00"):
        raise SqlCipherBackupError("Backup contains a plaintext SQLite database.")

    backup_temp = _new_temp_path(target.parent, ".aegis-backup-source-")
    restored_temp = _new_temp_path(target.parent, ".aegis-restore-target-")
    source = destination = current = None
    rollback = None
    promoted = False
    try:
        fd = os.open(backup_temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(encrypted_db)
            output.flush()
            os.fsync(output.fileno())

        source = connect(backup_temp, driver=driver, key_pragma=backup_pragma)
        _validate_database(source)
        destination = connect(restored_temp, driver=driver, key_pragma=live_pragma)
        source._connection.backup(destination._connection)
        _validate_database(destination)
        _checkpoint(destination)
        destination.close()
        destination = None
        source.close()
        source = None

        if target.exists():
            current = connect(target, driver=driver, key_pragma=live_pragma)
            # The old database may be the reason restore is needed. Authenticate
            # its key and checkpoint WAL, but do not require its audit chain to
            # be healthy before restoring a separately verified backup.
            _checkpoint(current)
            current.close()
            current = None
            rollback = target.with_name(
                target.name + ".pre-restore-" + secrets.token_hex(6)
            )
            link = getattr(os, "link", None)
            if callable(link):
                try:
                    link(target, rollback, follow_symlinks=False)
                except OSError:
                    _copy_rollback_exclusive(target, rollback)
            else:
                _copy_rollback_exclusive(target, rollback)
            _remove_sidecars(target)

        os.replace(restored_temp, target)
        promoted = True
        os.chmod(target, 0o600)
        dir_fd = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        with connect(target, driver=driver, key_pragma=live_pragma) as verified:
            _validate_database(verified)
            _checkpoint(verified)
        if target_state == "provisioning":
            key_manager.mark_metadata_active(target)
        return {
            "restored": True,
            "rollback_file": str(rollback) if rollback else None,
            "database": str(target),
        }
    except Exception as exc:
        if current is not None:
            current.close()
        if destination is not None:
            destination.close()
        if source is not None:
            source.close()
        if promoted:
            try:
                _remove_sidecars(target)
                if rollback and rollback.exists():
                    os.replace(rollback, target)
                else:
                    target.unlink()
                dir_fd = os.open(target.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError as rollback_exc:
                raise SqlCipherBackupError(
                    "Restore verification failed and automatic rollback also failed; preserve the rollback file."
                ) from rollback_exc
        elif rollback and rollback.exists():
            try:
                rollback.unlink()
            except OSError:
                pass
        if isinstance(exc, (SqlCipherBackupError, key_manager.KeyManagementError)):
            raise
        raise SqlCipherBackupError("SQLCipher restore failed; the original database was preserved.") from exc
    finally:
        for path in (backup_temp, restored_temp):
            for suffix in ("", "-wal", "-shm", "-journal"):
                candidate = Path(str(path) + suffix)
                try:
                    candidate.unlink()
                except FileNotFoundError:
                    pass
