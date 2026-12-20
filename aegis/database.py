"""Single SQLite access boundary for AEGIS.

Current backend is standard SQLite and is NOT encrypted. This module centralises
connection creation so a verified SQLCipher provider can replace it without
leaving application, audit, backup, or restore paths on separate drivers.
Do not use this backend for client-sensitive data.
"""
import os
import sqlite3
from pathlib import Path

from .config import DATABASE, ROOT


def connect(path=None):
    """Open a database through the one configured driver boundary.

    The current implementation deliberately uses stdlib SQLite. It provides
    consistent permissions and connection pragmas, not database encryption.
    """
    target = Path(path) if path is not None and str(path) != ":memory:" else path
    if target == ":memory:":
        db = sqlite3.connect(":memory:", timeout=30)
    else:
        target = Path(target or DATABASE)
        if target.is_symlink():
            raise RuntimeError("AEGIS database path must not be a symbolic link")
        resolved_parent = target.parent.resolve()
        if not resolved_parent.is_relative_to(ROOT.resolve()):
            raise RuntimeError("AEGIS database must remain inside the application directory")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(target.parent, 0o700)
        except OSError:
            pass
        db = sqlite3.connect(target, timeout=30)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        db.execute("PRAGMA journal_mode=WAL")
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=30000")
    return db


def backup(source, destination):
    """Create a consistent SQLite snapshot using the configured driver."""
    source.backup(destination)


def serialize(db):
    return db.serialize()


def deserialize(db, payload):
    db.deserialize(payload)


def integrity_check(db):
    return db.execute("PRAGMA integrity_check").fetchone()[0]
