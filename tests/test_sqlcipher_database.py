import pytest

from aegis import sqlcipher_database as cipher_db


KEY = "x'" + ("ab" * 32) + "'"


class FakeCursor:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self, cipher_version=("4.22.0",), fail_on=None):
        self.calls = []
        self.closed = False
        self.cipher_version = cipher_version
        self.fail_on = fail_on
        self.row_factory = None

    def execute(self, sql):
        self.calls.append(sql)
        if sql == self.fail_on:
            raise RuntimeError("simulated SQLCipher failure")
        if sql == "PRAGMA cipher_version":
            return FakeCursor(self.cipher_version)
        return FakeCursor((0,))

    def close(self):
        self.closed = True


class FakeDriver:
    Row = object

    def __init__(self, connection):
        self.connection = connection
        self.opened = []

    def connect(self, path, timeout):
        self.opened.append((path, timeout))
        if path != ":memory:":
            from pathlib import Path
            Path(path).touch(exist_ok=True)
        return self.connection


def test_sqlcipher_key_is_first_statement_and_cipher_is_verified(tmp_path):
    raw = FakeConnection()
    driver = FakeDriver(raw)
    path = tmp_path / "db" / "aegis.sqlite3"

    wrapped = cipher_db.connect(path, driver=driver, key_pragma=KEY)

    assert raw.calls[:2] == ['PRAGMA key = "' + KEY + '"', "PRAGMA cipher_version"]
    assert raw.calls[2:6] == [
        "PRAGMA cipher_memory_security=ON",
        "SELECT count(*) FROM sqlite_master",
        "PRAGMA temp_store=MEMORY",
        "PRAGMA secure_delete=ON",
    ]
    assert raw.calls[6:] == [
        "PRAGMA journal_mode=WAL",
        "PRAGMA synchronous=FULL",
        "PRAGMA foreign_keys=ON",
        "PRAGMA busy_timeout=30000",
    ]
    assert driver.opened == [(str(path), 30)]
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    wrapped.close()
    assert raw.closed


def test_missing_cipher_version_fails_closed_and_closes_connection(tmp_path):
    raw = FakeConnection(cipher_version=(None,))
    with pytest.raises(cipher_db.SqlCipherDatabaseError, match="does not expose SQLCipher"):
        cipher_db.connect(tmp_path / "aegis.sqlite3", driver=FakeDriver(raw), key_pragma=KEY)
    assert raw.calls[:2] == ['PRAGMA key = "' + KEY + '"', "PRAGMA cipher_version"]
    assert raw.closed


def test_key_authentication_error_closes_connection_without_pragmas(tmp_path):
    raw = FakeConnection(fail_on="SELECT count(*) FROM sqlite_master")
    with pytest.raises(cipher_db.SqlCipherDatabaseError, match="simulated"):
        cipher_db.connect(tmp_path / "aegis.sqlite3", driver=FakeDriver(raw), key_pragma=KEY)
    assert raw.calls == [
        'PRAGMA key = "' + KEY + '"',
        "PRAGMA cipher_version",
        "PRAGMA cipher_memory_security=ON",
        "SELECT count(*) FROM sqlite_master",
    ]
    assert raw.closed


def test_invalid_key_material_is_rejected_before_open(tmp_path):
    driver = FakeDriver(FakeConnection())
    with pytest.raises(cipher_db.SqlCipherDatabaseError, match="malformed"):
        cipher_db.connect(tmp_path / "aegis.sqlite3", driver=driver, key_pragma="not-a-key")
    assert driver.opened == []


def test_unlocked_key_provider_is_required(tmp_path):
    driver = FakeDriver(FakeConnection())
    with pytest.raises(RuntimeError, match="locked"):
        cipher_db.connect(
            tmp_path / "aegis.sqlite3",
            driver=driver,
            key_provider=lambda: (_ for _ in ()).throw(RuntimeError("locked")),
        )
    assert driver.opened == []


def test_symlink_database_path_is_rejected(tmp_path):
    real = tmp_path / "real.sqlite3"
    real.touch()
    link = tmp_path / "linked.sqlite3"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks unavailable")
    driver = FakeDriver(FakeConnection())
    with pytest.raises(cipher_db.SqlCipherDatabaseError, match="symbolic link"):
        cipher_db.connect(link, driver=driver, key_pragma=KEY)
    assert driver.opened == []


def test_memory_connection_uses_same_key_and_cipher_gate():
    raw = FakeConnection()
    wrapped = cipher_db.connect(":memory:", driver=FakeDriver(raw), key_pragma=KEY)
    assert raw.calls[:4] == [
        'PRAGMA key = "' + KEY + '"',
        "PRAGMA cipher_version",
        "PRAGMA cipher_memory_security=ON",
        "SELECT count(*) FROM sqlite_master",
    ]
    assert "PRAGMA journal_mode=WAL" not in raw.calls
    wrapped.close()
    assert raw.closed


def test_plaintext_export_and_dump_methods_are_blocked(tmp_path):
    raw = FakeConnection()
    wrapped = cipher_db.connect(tmp_path / "no-export.sqlite3", driver=FakeDriver(raw), key_pragma=KEY)
    with pytest.raises(cipher_db.SqlCipherDatabaseError, match="serialization is disabled"):
        wrapped.serialize()
    with pytest.raises(cipher_db.SqlCipherDatabaseError, match="deserialization is disabled"):
        wrapped.deserialize(b"plaintext")
    with pytest.raises(cipher_db.SqlCipherDatabaseError, match="SQL dumps are disabled"):
        wrapped.iterdump()
    wrapped.close()


def test_backup_refuses_non_sqlcipher_destination(tmp_path):
    import sqlite3

    raw = FakeConnection()
    wrapped = cipher_db.connect(tmp_path / "source.sqlite3", driver=FakeDriver(raw), key_pragma=KEY)
    plaintext_destination = sqlite3.connect(tmp_path / "plaintext.sqlite3")
    try:
        with pytest.raises(cipher_db.SqlCipherDatabaseError, match="keyed AEGIS connection"):
            wrapped.backup(plaintext_destination)
    finally:
        plaintext_destination.close()
        wrapped.close()


def test_real_termux_acceptance_harness_is_syntax_valid_and_disposable():
    import ast
    from pathlib import Path

    source = Path(__file__).resolve().parents[1] / "scripts" / "accept_sqlcipher_termux.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imports = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "tempfile" in imports
    assert "sqlite3" in imports
    assert any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "TemporaryDirectory"
        for node in ast.walk(tree)
    )


def test_termux_recovery_harness_is_syntax_valid_and_disposable():
    import ast
    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[1]
        / "scripts"
        / "accept_sqlcipher_recovery_termux.py"
    )
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imports = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert {"tempfile", "subprocess", "sqlite3"} <= imports
    assert any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "TemporaryDirectory"
        for node in ast.walk(tree)
    )
    # The deliberate crash occurs inside the child-process source string,
    # not in the harness module's own AST.
    assert "os._exit(73)" in source.read_text(encoding="utf-8")
