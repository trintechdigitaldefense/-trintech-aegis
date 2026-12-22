"""SQLCipher-only connection boundary used by the production AEGIS database layer.

There is no stdlib SQLite fallback. The separate explicit CI fake driver is
injected only by pytest and does not provide cryptographic evidence.
"""
import os
import re
from pathlib import Path


class SqlCipherDatabaseError(RuntimeError):
    """SQLCipher connection could not be safely initialized."""


_CIPHER_VERIFIED = False


def cipher_runtime_verified():
    return _CIPHER_VERIFIED


_KEY_RE = re.compile(r"^x'[0-9a-f]{64}'$")


class ClosingConnection:
    """Small proxy that closes the underlying DB-API connection on context exit."""

    def __init__(self, connection):
        self._connection = connection

    def __getattr__(self, name):
        if name in {"serialize", "deserialize", "iterdump"}:
            raise AttributeError("Plaintext database export is disabled.")
        return getattr(self._connection, name)

    def _call(self, name, *args, **kwargs):
        try:
            return getattr(self._connection, name)(*args, **kwargs)
        except Exception as exc:
            detail = str(exc).strip()[:240]
            message = "SQLCipher database operation failed."
            if detail:
                message += " " + detail
            raise SqlCipherDatabaseError(message) from exc

    def execute(self, *args, **kwargs):
        return self._call("execute", *args, **kwargs)

    def executemany(self, *args, **kwargs):
        return self._call("executemany", *args, **kwargs)

    def executescript(self, *args, **kwargs):
        return self._call("executescript", *args, **kwargs)

    def commit(self):
        return self._call("commit")

    def rollback(self):
        return self._call("rollback")

    def backup(self, destination, *args, **kwargs):
        if not isinstance(destination, ClosingConnection):
            raise SqlCipherDatabaseError(
                "SQLCipher backup destination must be another keyed AEGIS connection."
            )
        return self._call("backup", destination._connection, *args, **kwargs)

    def serialize(self, *args, **kwargs):
        raise SqlCipherDatabaseError("Plaintext database serialization is disabled.")

    def deserialize(self, *args, **kwargs):
        raise SqlCipherDatabaseError("Plaintext database deserialization is disabled.")

    def iterdump(self):
        raise SqlCipherDatabaseError("Plaintext SQL dumps are disabled.")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if hasattr(self._connection, "__exit__"):
                return self._connection.__exit__(exc_type, exc_value, traceback)
            return False
        finally:
            self._connection.close()

    def close(self):
        return self._connection.close()


def _load_driver():
    try:
        from sqlcipher3 import dbapi2
    except ImportError as exc:
        raise SqlCipherDatabaseError(
            "SQLCipher Python driver is unavailable; refusing plaintext SQLite fallback."
        ) from exc
    return dbapi2


def _load_key_pragma():
    from . import key_manager
    return key_manager.sqlcipher_key_pragma()


def _prepare_path(path):
    target = Path(path)
    if target.is_symlink():
        raise SqlCipherDatabaseError("AEGIS database path must not be a symbolic link.")
    parent = target.parent
    current = parent
    while current != current.parent:
        if current.is_symlink():
            raise SqlCipherDatabaseError("AEGIS database path ancestry must not contain symlinks.")
        current = current.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(parent, 0o700)
    except OSError as exc:
        raise SqlCipherDatabaseError("Could not secure the database directory.") from exc
    return target


def connect(path=None, *, driver=None, key_pragma=None, key_provider=None):
    """Open SQLCipher and authenticate it before returning a usable connection.

    driver/key_pragma/key_provider are explicit test seams. Normal callers use
    the pinned sqlcipher3 driver and the process-local unlocked key manager.
    """
    if driver is not None and key_pragma is not None and key_provider is not None:
        raise ValueError("Supply key_pragma or key_provider, not both.")
    if key_pragma is not None and key_provider is not None:
        raise ValueError("Supply key_pragma or key_provider, not both.")

    global _CIPHER_VERIFIED
    _CIPHER_VERIFIED = False
    selected_driver = driver if driver is not None else _load_driver()
    if key_pragma is None:
        provider = key_provider if key_provider is not None else _load_key_pragma
        key_pragma = provider()
    if not isinstance(key_pragma, str) or not _KEY_RE.fullmatch(key_pragma):
        raise SqlCipherDatabaseError("SQLCipher key material is missing or malformed.")

    memory = path == ":memory:"
    target = ":memory:" if memory else _prepare_path(path if path is not None else _default_database())
    try:
        db = selected_driver.connect(str(target), timeout=30)
    except Exception as exc:
        raise SqlCipherDatabaseError("SQLCipher could not open the database.") from exc

    try:
        # This must remain the first SQL statement. Do not inspect schema first.
        db.execute('PRAGMA key = "' + key_pragma + '"')
        version_row = db.execute("PRAGMA cipher_version").fetchone()
        if not version_row or not version_row[0]:
            raise SqlCipherDatabaseError(
                "The loaded SQLite driver does not expose SQLCipher; refusing plaintext access."
            )
        # cipher_version proves the extension is present, not that this key is
        # correct. Reading sqlite_master forces page decryption/authentication.
        db.execute("PRAGMA cipher_memory_security=ON")
        db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA secure_delete=ON")
        if not memory:
            try:
                os.chmod(target, 0o600)
            except OSError as exc:
                raise SqlCipherDatabaseError("Could not secure the database file.") from exc
            db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=30000")
        if hasattr(selected_driver, "Row"):
            db.row_factory = selected_driver.Row
        _CIPHER_VERIFIED = True
        return ClosingConnection(db)
    except Exception as exc:
        try:
            db.close()
        finally:
            if isinstance(exc, SqlCipherDatabaseError):
                raise
            detail = str(exc).strip()[:240]
            message = "SQLCipher connection initialization failed; database access was refused."
            if detail:
                message += " " + detail
            raise SqlCipherDatabaseError(message) from exc


def _default_database():
    from .config import DATABASE
    return DATABASE
