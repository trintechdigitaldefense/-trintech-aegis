"""Shared test environment; the fake SQLCipher adapter is explicit CI-only."""
import os
import sqlite3

os.environ.setdefault("AEGIS_API_KEY", "test-key")


class _FakeCursor:
    def __init__(self, cursor=None, row=None):
        self._cursor = cursor
        self._row = row

    def fetchone(self):
        if self._cursor is not None:
            return self._cursor.fetchone()
        return self._row

    def fetchall(self):
        if self._cursor is not None:
            return self._cursor.fetchall()
        return []

    def __iter__(self):
        if self._cursor is not None:
            return iter(self._cursor)
        return iter([])

    def __getattr__(self, name):
        if self._cursor is None:
            raise AttributeError(name)
        return getattr(self._cursor, name)


class _FakeSqlCipherConnection:
    def __init__(self, raw):
        self._raw = raw

    @property
    def row_factory(self):
        return self._raw.row_factory

    @row_factory.setter
    def row_factory(self, value):
        self._raw.row_factory = value

    def execute(self, sql, parameters=()):
        if sql.startswith("PRAGMA key = "):
            return _FakeCursor(row=(None,))
        if sql == "PRAGMA cipher_version":
            return _FakeCursor(row=("FAKE-CI-ONLY-NOT-CRYPTO",))
        return _FakeCursor(cursor=self._raw.execute(sql, parameters))

    def executemany(self, sql, parameters):
        return _FakeCursor(cursor=self._raw.executemany(sql, parameters))

    def executescript(self, sql):
        return _FakeCursor(cursor=self._raw.executescript(sql))

    def backup(self, destination, *args, **kwargs):
        raw_destination = getattr(destination, "_raw", destination)
        return self._raw.backup(raw_destination, *args, **kwargs)

    def serialize(self):
        return self._raw.serialize()

    def deserialize(self, payload):
        return self._raw.deserialize(payload)

    def commit(self):
        return self._raw.commit()

    def rollback(self):
        return self._raw.rollback()

    def close(self):
        return self._raw.close()

    def __enter__(self):
        self._raw.__enter__()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return self._raw.__exit__(exc_type, exc_value, traceback)

    def __getattr__(self, name):
        return getattr(self._raw, name)


class _FakeSqlCipherDriver:
    Row = sqlite3.Row
    DatabaseError = sqlite3.DatabaseError

    @staticmethod
    def connect(path, timeout=30):
        return _FakeSqlCipherConnection(
            sqlite3.connect(path, timeout=timeout)
        )


from aegis import database as _database

_database.configure_test_backend(
    _FakeSqlCipherDriver(),
    "x'" + ("ab" * 32) + "'",
)
