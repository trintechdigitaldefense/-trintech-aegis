import importlib.util
import io
import sys
from pathlib import Path

import pytest


SCRIPT = Path(__file__).parents[1] / "scripts" / "recover_bootstrap_key.py"


def load_recovery_module():
    spec = importlib.util.spec_from_file_location("aegis_bootstrap_recovery_cli", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _TTY(io.StringIO):
    def isatty(self):
        return True


class _Lock:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def _terminal(monkeypatch, module, confirmation="RECOVER AEGIS BOOTSTRAP KEY"):
    output = _TTY()
    monkeypatch.setattr(sys, "stdin", _TTY(""))
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr("builtins.input", lambda prompt="": confirmation)
    monkeypatch.setattr(module.getpass, "getpass", lambda prompt="": "disposable-test-passphrase")
    return output


def test_recovery_cli_displays_replacement_once_and_releases_lock(monkeypatch, tmp_path):
    module = load_recovery_module()
    module.DATABASE = tmp_path / "disposable.sqlite3"
    module.DATABASE.touch()
    output = _terminal(monkeypatch, module)
    lock = _Lock()
    calls = []
    rotations = []
    monkeypatch.setattr(module, "acquire_runtime_lock", lambda path: lock)
    monkeypatch.setattr(module.key_manager, "unlock", lambda phrase, path: calls.append(("unlock", path)))
    monkeypatch.setattr(
        module.identity,
        "rotate_bootstrap_key",
        lambda actor, database_path=None: (rotations.append((actor, database_path)) or {"api_key": "aegis_DISPOSABLE_SECRET", "rotated": True}),
    )
    cleared = []
    monkeypatch.setattr(module.key_manager, "clear_key", lambda: cleared.append(True))

    module.main(database_path=module.DATABASE)

    rendered = output.getvalue()
    assert rendered.count("aegis_DISPOSABLE_SECRET") == 1
    assert "Store it immediately" in rendered
    assert calls == [("unlock", module.DATABASE)]
    assert rotations == [("local-break-glass", module.DATABASE)]
    assert lock.closed is True
    assert cleared == [True]


def test_recovery_cli_cancellation_does_not_unlock_or_acquire_lock(monkeypatch, tmp_path):
    module = load_recovery_module()
    module.DATABASE = tmp_path / "disposable.sqlite3"
    module.DATABASE.touch()
    _terminal(monkeypatch, module, confirmation="CANCEL")
    calls = []
    monkeypatch.setattr(module, "acquire_runtime_lock", lambda path: calls.append("lock"))
    monkeypatch.setattr(module.key_manager, "unlock", lambda *args: calls.append("unlock"))
    monkeypatch.setattr(module.key_manager, "clear_key", lambda: calls.append("clear"))

    with pytest.raises(SystemExit, match="Recovery cancelled"):
        module.main()

    assert calls == []


def test_recovery_cli_lock_refusal_never_unlocks_database(monkeypatch, tmp_path):
    from aegis.runtime_lock import RuntimeLockError

    module = load_recovery_module()
    module.DATABASE = tmp_path / "disposable.sqlite3"
    module.DATABASE.touch()
    output = _terminal(monkeypatch, module)
    calls = []
    monkeypatch.setattr(
        module,
        "acquire_runtime_lock",
        lambda path: (_ for _ in ()).throw(RuntimeLockError("database busy")),
    )
    monkeypatch.setattr(module.key_manager, "unlock", lambda *args: calls.append("unlock"))
    monkeypatch.setattr(module.key_manager, "clear_key", lambda: calls.append("clear"))

    with pytest.raises(SystemExit, match="Bootstrap recovery failed safely"):
        module.main()

    assert calls == ["clear"]
    assert "aegis_" not in output.getvalue()


def test_recovery_cli_audit_failure_does_not_display_replacement_key(monkeypatch, tmp_path):
    module = load_recovery_module()
    module.DATABASE = tmp_path / "disposable.sqlite3"
    module.DATABASE.touch()
    output = _terminal(monkeypatch, module)
    lock = _Lock()
    monkeypatch.setattr(module, "acquire_runtime_lock", lambda path: lock)
    monkeypatch.setattr(module.key_manager, "unlock", lambda *args: None)
    monkeypatch.setattr(
        module.identity,
        "rotate_bootstrap_key",
        lambda actor, database_path=None: (_ for _ in ()).throw(RuntimeError("simulated audit failure")),
    )
    monkeypatch.setattr(module.key_manager, "clear_key", lambda: None)

    with pytest.raises(SystemExit, match="Bootstrap recovery failed safely"):
        module.main()

    assert lock.closed is True
    assert "aegis_" not in output.getvalue()
