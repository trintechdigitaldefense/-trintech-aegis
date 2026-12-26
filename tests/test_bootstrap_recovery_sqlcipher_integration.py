"""End-to-end bootstrap recovery checks against real disposable SQLCipher files.

These tests deliberately provision databases under pytest's temporary directory.
They never use the configured AEGIS database.
"""
import hashlib
import importlib.util
import io
import sys
from pathlib import Path

import pytest

from aegis import database, identity, key_manager
from aegis.database_provisioning import provision_or_unlock
from aegis.runtime_lock import acquire_runtime_lock


SCRIPT = Path(__file__).parents[1] / "scripts" / "recover_bootstrap_key.py"
TEST_PASSPHRASE = "Disposable-Recovery-Drill-Passphrase-2026"


class _TTY(io.StringIO):
    def isatty(self):
        return True


def _recovery_module():
    spec = importlib.util.spec_from_file_location(
        "aegis_bootstrap_recovery_sqlcipher_integration", SCRIPT
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _use_real_sqlcipher_backend(monkeypatch):
    """Bypass conftest.py's global fake so these tests exercise real encryption."""
    monkeypatch.setattr(database, "_TEST_DRIVER", None)
    monkeypatch.setattr(database, "_TEST_KEY_PRAGMA", None)
    monkeypatch.setattr(database, "DATABASE_ENCRYPTION_ENABLED", True)


def _prepare_database(path):
    provision_or_unlock(
        TEST_PASSPHRASE,
        TEST_PASSPHRASE,
        database_path=path,
    )
    old_key = "aegis_disposable_previous_credential"
    old_hash = hashlib.sha256(old_key.encode("utf-8")).hexdigest()
    from aegis.workspace import connect

    with connect(path) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS aegis_bootstrap_key("
            "id INTEGER PRIMARY KEY CHECK(id=1), key_hash TEXT NOT NULL, "
            "rotated_at TEXT NOT NULL, rotated_by TEXT NOT NULL)"
        )
        db.execute(
            "INSERT OR REPLACE INTO aegis_bootstrap_key"
            "(id,key_hash,rotated_at,rotated_by) VALUES(1,?,?,?)",
            (old_hash, "2026-01-01T00:00:00+00:00", "integration-test"),
        )
    key_manager.clear_key()
    return old_hash


def _configure_terminal(monkeypatch, module, passphrase=TEST_PASSPHRASE):
    output = _TTY()
    monkeypatch.setattr(sys, "stdin", _TTY(""))
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt="": "RECOVER AEGIS BOOTSTRAP KEY",
    )
    monkeypatch.setattr(module.getpass, "getpass", lambda prompt="": passphrase)
    return output


def _read_bootstrap_state(database_path):
    from aegis.workspace import connect

    key_manager.unlock(TEST_PASSPHRASE, database_path)
    try:
        with connect(database_path) as db:
            row = db.execute(
                "SELECT key_hash,rotated_by FROM aegis_bootstrap_key WHERE id=1"
            ).fetchone()
            audit_table = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_events'"
            ).fetchone()
            events = 0
            if audit_table is not None:
                events = db.execute(
                    "SELECT COUNT(*) FROM audit_events "
                    "WHERE event_type='bootstrap_api_key_rotated'"
                ).fetchone()[0]
        return row, events
    finally:
        key_manager.clear_key()


def test_real_sqlcipher_recovery_rotates_key_and_audits_once(monkeypatch, tmp_path):
    pytest.importorskip("sqlcipher3.dbapi2")
    _use_real_sqlcipher_backend(monkeypatch)
    database_path = tmp_path / "recovery-success.sqlite3"
    old_hash = _prepare_database(database_path)
    module = _recovery_module()
    output = _configure_terminal(monkeypatch, module)

    module.main(database_path=database_path)

    rendered = output.getvalue()
    lines = rendered.splitlines()
    key_lines = [line.strip() for line in lines if line.strip().startswith("aegis_")]
    assert len(key_lines) == 1
    replacement_key = key_lines[0]
    assert rendered.count(replacement_key) == 1
    assert TEST_PASSPHRASE not in rendered

    row, audit_count = _read_bootstrap_state(database_path)
    expected_hash = hashlib.sha256(replacement_key.encode("utf-8")).hexdigest()
    assert row["key_hash"] == expected_hash
    assert row["key_hash"] != old_hash
    assert row["rotated_by"] == "local-break-glass"
    assert audit_count == 1


def test_real_sqlcipher_recovery_refuses_existing_runtime_lock(monkeypatch, tmp_path):
    pytest.importorskip("sqlcipher3.dbapi2")
    _use_real_sqlcipher_backend(monkeypatch)
    database_path = tmp_path / "recovery-locked.sqlite3"
    old_hash = _prepare_database(database_path)
    module = _recovery_module()
    output = _configure_terminal(monkeypatch, module)
    held_lock = acquire_runtime_lock(database_path)
    try:
        with pytest.raises(SystemExit, match="Bootstrap recovery failed safely"):
            module.main(database_path=database_path)
    finally:
        held_lock.close()

    assert "aegis_" not in output.getvalue()
    row, audit_count = _read_bootstrap_state(database_path)
    assert row["key_hash"] == old_hash
    assert audit_count == 0


def test_real_sqlcipher_audit_failure_preserves_previous_key_and_hides_secret(
    monkeypatch, tmp_path
):
    pytest.importorskip("sqlcipher3.dbapi2")
    _use_real_sqlcipher_backend(monkeypatch)
    database_path = tmp_path / "recovery-audit-failure.sqlite3"
    old_hash = _prepare_database(database_path)
    module = _recovery_module()
    output = _configure_terminal(monkeypatch, module)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("simulated audit storage failure with sensitive detail")

    monkeypatch.setattr(identity, "record_on_connection", fail_audit)
    with pytest.raises(SystemExit, match="Bootstrap recovery failed safely"):
        module.main(database_path=database_path)

    rendered = output.getvalue()
    assert "aegis_" not in rendered
    assert "sensitive detail" not in rendered
    row, audit_count = _read_bootstrap_state(database_path)
    assert row["key_hash"] == old_hash
    assert audit_count == 0
