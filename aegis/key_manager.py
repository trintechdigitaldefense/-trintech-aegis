"""Fail-closed SQLCipher database key provisioning and unlock.

This module does not open databases. The launcher unlocks the key before importing
the application; aegis.database applies it to every new SQLCipher connection.
"""
import getpass
import hashlib
import hmac
import json
import os
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

from .config import DATABASE

FORMAT_VERSION = 1
KDF_NAME = "scrypt"
SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
KEY_BYTES = 32
SALT_BYTES = 16
MAXMEM_BYTES = 64 * 1024 * 1024
MIN_PASSPHRASE_LENGTH = 16
MAX_PASSPHRASE_LENGTH = 1024

_KEY = None


class KeyManagementError(RuntimeError):
    """Safe-to-display key lifecycle failure."""


def metadata_path(database_path=None):
    database = Path(database_path or DATABASE)
    return database.with_name(database.name + ".keymeta.json")


def _validate_passphrase(passphrase):
    if not isinstance(passphrase, str) or not (
        MIN_PASSPHRASE_LENGTH <= len(passphrase) <= MAX_PASSPHRASE_LENGTH
    ):
        raise KeyManagementError(
            "Database passphrase must contain 16 to 1024 characters."
        )
    if "\n" in passphrase or "\r" in passphrase:
        raise KeyManagementError("Database passphrase must not contain line breaks.")


def _derive(passphrase, salt):
    _validate_passphrase(passphrase)
    try:
        return hashlib.scrypt(
            passphrase.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=KEY_BYTES,
            maxmem=MAXMEM_BYTES,
        )
    except (ValueError, MemoryError) as exc:
        raise KeyManagementError(
            "Database key derivation failed; parameters were not weakened."
        ) from exc


def _metadata(database_path, salt, key):
    return {
        "format_version": FORMAT_VERSION,
        "kdf": KDF_NAME,
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "dklen": KEY_BYTES,
        "salt": salt.hex(),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "state": "provisioning",
        "key_check": hmac.new(key, b"AEGIS SQLCipher metadata verifier v1", hashlib.sha256).hexdigest(),
    }


def provision_metadata(passphrase, confirmation, database_path=None):
    """Create metadata exclusively. Caller must separately initialize SQLCipher."""
    _validate_passphrase(passphrase)
    if passphrase != confirmation:
        raise KeyManagementError("Passphrase confirmation did not match.")
    path = metadata_path(database_path)
    parent = path.parent
    if path.is_symlink() or parent.is_symlink():
        raise KeyManagementError("Database key metadata path must not be a symlink.")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(parent, 0o700)
    if not parent.resolve().is_relative_to(Path(database_path or DATABASE).resolve().parent):
        raise KeyManagementError("Database key metadata directory failed containment.")
    salt = secrets.token_bytes(SALT_BYTES)
    # Validate that the selected KDF can run before committing metadata.
    derived_key = _derive(passphrase, salt)
    payload = (json.dumps(_metadata(database_path, salt, derived_key), sort_keys=True) + "\n").encode()
    temporary = parent / (".keymeta-" + secrets.token_hex(12) + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        link = getattr(os, "link", None)
        if callable(link):
            # Hard-link publication is atomic and cannot replace an existing target.
            link(temporary, path, follow_symlinks=False)
            temporary.unlink()
        else:
            # Android Python builds may omit os.link(). Reserve the destination
            # with O_EXCL, then atomically replace our own reservation with the
            # fully written file. A crash before replacement leaves an invalid
            # placeholder, which load_metadata() rejects rather than trusting.
            reserve_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                reserve_flags |= os.O_NOFOLLOW
            reserve_fd = os.open(path, reserve_flags, 0o600)
            reserved = os.fstat(reserve_fd)
            os.close(reserve_fd)
            try:
                os.replace(temporary, path)
            except Exception:
                try:
                    current = path.lstat()
                    if (current.st_dev, current.st_ino) == (reserved.st_dev, reserved.st_ino):
                        path.unlink()
                except OSError:
                    pass
                raise
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except FileExistsError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise KeyManagementError(
            "Database key metadata already exists; refusing to replace it."
        ) from exc
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return path


def load_metadata(database_path=None):
    path = metadata_path(database_path)
    if path.is_symlink():
        raise KeyManagementError("Database key metadata path must not be a symlink.")
    if not path.exists():
        raise KeyManagementError(
            "Database key metadata is missing. Refusing to create or open a database."
        )
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
        raise KeyManagementError("Database key metadata must be a regular 0600 file.")
    if path.parent.is_symlink() or not path.resolve().is_relative_to(path.parent.resolve()):
        raise KeyManagementError("Database key metadata path failed validation.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise KeyManagementError("Database key metadata is unreadable or malformed.") from exc
    expected = {
        "format_version": FORMAT_VERSION,
        "kdf": KDF_NAME,
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "dklen": KEY_BYTES,
    }
    if not isinstance(data, dict) or any(data.get(k) != v for k, v in expected.items()):
        raise KeyManagementError("Database key metadata uses unsupported parameters.")
    try:
        salt = bytes.fromhex(data["salt"])
    except (KeyError, TypeError, ValueError) as exc:
        raise KeyManagementError("Database key metadata salt is invalid.") from exc
    if len(salt) != SALT_BYTES:
        raise KeyManagementError("Database key metadata salt is invalid.")
    if not isinstance(data.get("created_at"), str):
        raise KeyManagementError("Database key metadata timestamp is invalid.")
    if data.get("state") not in {"provisioning", "active"}:
        raise KeyManagementError("Database key metadata state is invalid.")
    verifier = data.get("key_check")
    if not isinstance(verifier, str) or len(verifier) != 64:
        raise KeyManagementError("Database key metadata verifier is invalid.")
    try:
        bytes.fromhex(verifier)
    except ValueError as exc:
        raise KeyManagementError("Database key metadata verifier is invalid.") from exc
    return salt


def metadata_state(database_path=None):
    """Return the validated lifecycle state stored in key metadata."""
    path = metadata_path(database_path)
    load_metadata(database_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise KeyManagementError("Database key metadata is unreadable or malformed.") from exc
    return data["state"]


def mark_metadata_active(database_path=None):
    """Atomically mark metadata active after an encrypted DB has been verified."""
    path = metadata_path(database_path)
    if path.is_symlink() or path.parent.is_symlink():
        raise KeyManagementError("Database key metadata path must not be a symlink.")
    load_metadata(database_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["state"] = "active"
    payload = (json.dumps(data, sort_keys=True) + "\n").encode()
    temporary = path.parent / (".keymeta-" + secrets.token_hex(12) + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def unlock(passphrase, database_path=None):
    """Derive and cache the raw SQLCipher key for this process only."""
    global _KEY
    _KEY = None
    salt = load_metadata(database_path)
    derived = _derive(passphrase, salt)
    try:
        data = json.loads(metadata_path(database_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise KeyManagementError("Database key metadata is unreadable or malformed.") from exc
    expected = hmac.new(
        derived, b"AEGIS SQLCipher metadata verifier v1", hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, data["key_check"]):
        raise KeyManagementError("Database passphrase is incorrect.")
    _KEY = derived
    return True


def unlock_interactive(database_path=None):
    """Compatibility entrypoint using the full encrypted provisioning workflow."""
    from .database_provisioning import unlock_interactive as provision_and_unlock
    return provision_and_unlock(database_path)


def sqlcipher_key_pragma():
    if _KEY is None:
        raise KeyManagementError("AEGIS database is locked. Start it through scripts/run_api.sh.")
    return "x'" + _KEY.hex() + "'"


def clear_key():
    """Drop the process reference; Python cannot guarantee memory zeroization."""
    global _KEY
    _KEY = None


def is_unlocked():
    return _KEY is not None
