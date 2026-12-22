import json
import os
import pytest

from aegis import key_manager


PASSPHRASE = "Aegis-test-passphrase-2026!"


def test_provision_metadata_is_private_and_does_not_store_key(tmp_path):
    database = tmp_path / "database" / "aegis.sqlite3"
    path = key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    assert path.exists()
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    raw = path.read_text()
    assert PASSPHRASE not in raw
    assert key_manager._derive(PASSPHRASE, key_manager.load_metadata(database)) != b""
    assert len(key_manager._derive(PASSPHRASE, key_manager.load_metadata(database))) == 32


def test_metadata_creation_is_exclusive(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    with pytest.raises(key_manager.KeyManagementError, match="already exists"):
        key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)


def test_confirmation_mismatch_does_not_create_metadata(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    with pytest.raises(key_manager.KeyManagementError, match="did not match"):
        key_manager.provision_metadata(PASSPHRASE, "a-different-test-passphrase", database)
    assert not key_manager.metadata_path(database).exists()


def test_short_passphrase_rejected(tmp_path):
    with pytest.raises(key_manager.KeyManagementError, match="16 to 1024"):
        key_manager.provision_metadata("too-short", "too-short", tmp_path / "aegis.sqlite3")


@pytest.mark.parametrize("bad_passphrase", ["Aegis-test-passphrase\n2026!", "Aegis-test-passphrase\r2026!"])
def test_line_breaks_in_passphrase_rejected(tmp_path, bad_passphrase):
    with pytest.raises(key_manager.KeyManagementError, match="line breaks"):
        key_manager.provision_metadata(
            bad_passphrase, bad_passphrase, tmp_path / "aegis.sqlite3"
        )


def test_unlock_uses_metadata_salt_and_sets_process_key(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    key_manager.clear_key()
    assert key_manager.unlock(PASSPHRASE, database)
    assert key_manager.is_unlocked()
    assert len(key_manager.sqlcipher_key_pragma()) == 67
    key_manager.clear_key()
    assert not key_manager.is_unlocked()
    with pytest.raises(key_manager.KeyManagementError, match="locked"):
        key_manager.sqlcipher_key_pragma()


def test_wrong_passphrase_derives_different_key(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    salt = key_manager.load_metadata(database)
    expected = key_manager._derive(PASSPHRASE, salt)
    actual = key_manager._derive("Different-test-passphrase-2026!", salt)
    assert actual != expected
    key_manager.unlock(PASSPHRASE, database)
    assert key_manager.is_unlocked()
    with pytest.raises(key_manager.KeyManagementError, match="incorrect"):
        key_manager.unlock("Different-test-passphrase-2026!", database)
    assert not key_manager.is_unlocked()


def test_missing_metadata_fails_closed(tmp_path):
    with pytest.raises(key_manager.KeyManagementError, match="missing"):
        key_manager.load_metadata(tmp_path / "missing.sqlite3")


def test_permissive_metadata_rejected(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    path = key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    os.chmod(path, 0o644)
    with pytest.raises(key_manager.KeyManagementError, match="0600"):
        key_manager.load_metadata(database)


def test_symlink_metadata_rejected(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    real = key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    link = key_manager.metadata_path(tmp_path / "other.sqlite3")
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks unavailable")
    with pytest.raises(key_manager.KeyManagementError, match="symlink"):
        key_manager.load_metadata(tmp_path / "other.sqlite3")


def test_unsupported_or_malformed_metadata_rejected(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    path = key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    data = json.loads(path.read_text())
    data["n"] = 16384
    path.write_text(json.dumps(data))
    os.chmod(path, 0o600)
    with pytest.raises(key_manager.KeyManagementError, match="unsupported"):
        key_manager.load_metadata(database)

def test_metadata_publication_without_os_link_is_exclusive(tmp_path, monkeypatch):
    database = tmp_path / "aegis.sqlite3"
    monkeypatch.setattr(key_manager.os, "link", None, raising=False)

    path = key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)

    assert path.is_file()
    assert path.stat().st_mode & 0o777 == 0o600
    assert key_manager.load_metadata(database)
    original = path.read_bytes()
    with pytest.raises(key_manager.KeyManagementError, match="already exists"):
        key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    assert path.read_bytes() == original
