import ast
from pathlib import Path

import pytest

from aegis.runtime_lock import RuntimeLockError, acquire_runtime_lock


def test_runtime_lock_excludes_second_process_and_releases_cleanly(tmp_path):
    database = tmp_path / "database" / "aegis.sqlite3"
    first = acquire_runtime_lock(database)
    try:
        with pytest.raises(RuntimeLockError, match="Another AEGIS"):
            acquire_runtime_lock(database)
    finally:
        first.close()

    with acquire_runtime_lock(database):
        pass


def test_runtime_lock_rejects_symlinked_lock_file(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    real = tmp_path / "real.lock"
    real.touch()
    lock_path = database.with_name(database.name + ".runtime.lock")
    lock_path.symlink_to(real)
    with pytest.raises(RuntimeLockError, match="must not be a symlink"):
        acquire_runtime_lock(database)


def test_sqlcipher_launcher_unlocks_before_importing_application():
    script = Path(__file__).parents[1] / "scripts" / "run_api_sqlcipher.py"
    source = script.read_text(encoding="utf-8")
    tree = ast.parse(source)
    unlock_line = None
    app_import_line = None
    uvicorn_call = None
    audit_verify_line = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "unlock_interactive":
                unlock_line = node.lineno
            if node.func.id == "verify_chain":
                audit_verify_line = node.lineno
        if isinstance(node, ast.ImportFrom) and node.module == "aegis.main":
            app_import_line = node.lineno
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "run" and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "uvicorn":
                    uvicorn_call = node
    assert unlock_line is not None and app_import_line is not None
    assert unlock_line < app_import_line
    assert uvicorn_call is not None
    assert audit_verify_line is not None
    assert app_import_line < audit_verify_line < uvicorn_call.lineno
    keywords = {item.arg: item.value for item in uvicorn_call.keywords}
    assert isinstance(keywords["workers"], ast.Constant) and keywords["workers"].value == 1
    assert isinstance(keywords["reload"], ast.Constant) and keywords["reload"].value is False


def test_current_database_backend_is_explicitly_not_encrypted():
    from aegis.database import DATABASE_ENCRYPTION_ENABLED

    assert DATABASE_ENCRYPTION_ENABLED is False


def test_sqlcipher_launcher_contains_backend_enablement_guard():
    script = Path(__file__).parents[1] / "scripts" / "run_api_sqlcipher.py"
    source = script.read_text(encoding="utf-8")
    assert "if not DATABASE_ENCRYPTION_ENABLED" in source
    assert "Refusing to start the application through the staged launcher" in source


def test_runtime_lock_rejects_symlinked_database_path(tmp_path):
    real = tmp_path / "real.sqlite3"
    real.touch()
    link = tmp_path / "linked.sqlite3"
    link.symlink_to(real)
    with pytest.raises(RuntimeLockError, match="Database path must not be a symlink"):
        acquire_runtime_lock(link)
