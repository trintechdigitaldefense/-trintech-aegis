"""Single SQLCipher-only database access boundary for AEGIS.

There is deliberately no stdlib SQLite production fallback. Tests inject an
explicit fake DB-API driver; that test backend is not cryptographic evidence.
"""
import sys

from .config import DATABASE
from .sqlcipher_database import (
    ClosingConnection,
    SqlCipherDatabaseError,
    cipher_runtime_verified,
    connect as _sqlcipher_connect,
)


DATABASE_ENCRYPTION_ENABLED = True
DatabaseError = SqlCipherDatabaseError

_TEST_DRIVER = None
_TEST_KEY_PRAGMA = None


def configure_test_backend(driver, key_pragma):
    """Explicit CI-only driver injection. Never called by production startup."""
    global _TEST_DRIVER, _TEST_KEY_PRAGMA, DATABASE_ENCRYPTION_ENABLED
    global DatabaseError
    if "pytest" not in sys.modules:
        raise RuntimeError("The fake SQLCipher backend is available only inside pytest.")
    if driver is None or not isinstance(key_pragma, str):
        raise ValueError("A test DB-API driver and explicit test key are required.")
    _TEST_DRIVER = driver
    _TEST_KEY_PRAGMA = key_pragma
    DATABASE_ENCRYPTION_ENABLED = False


def encryption_verified():
    """True only while the production SQLCipher backend is unlocked and verified."""
    if not DATABASE_ENCRYPTION_ENABLED:
        return False
    from . import key_manager
    return key_manager.is_unlocked() and cipher_runtime_verified()


def connect(path=None):
    """Open a keyed SQLCipher connection. Missing driver/key fails closed."""
    if _TEST_DRIVER is not None:
        return _sqlcipher_connect(
            path if path is not None else DATABASE,
            driver=_TEST_DRIVER,
            key_pragma=_TEST_KEY_PRAGMA,
        )
    return _sqlcipher_connect(path if path is not None else DATABASE)


def backup(source, destination):
    """Create a logical backup between independently keyed SQLCipher connections."""
    source.backup(destination)


def serialize(db):
    """Plaintext SQLite serialization is available only to the explicit CI fake."""
    if _TEST_DRIVER is not None:
        return db._connection.serialize()
    raise DatabaseError(
        "Database serialization is disabled. Use the SQLCipher-native backup API."
    )


def deserialize(db, payload):
    """Plaintext SQLite deserialization is available only to the explicit CI fake."""
    if _TEST_DRIVER is not None:
        return db._connection.deserialize(payload)
    raise DatabaseError(
        "Database deserialization is disabled. Use the SQLCipher-native restore API."
    )


def integrity_check(db):
    return db.execute("PRAGMA integrity_check").fetchone()[0]
