import pytest

from aegis import database_provisioning as provisioning
from aegis import key_manager


PASSPHRASE = "Aegis-test-passphrase-2026!"


class Cursor:
    def __init__(self, value):
        self.value = value

    def fetchone(self):
        return (self.value,)


class ProvisioningConnection:
    def __init__(self):
        self.calls = []
        self.closed = False
        self.row_factory = None

    def execute(self, sql):
        self.calls.append(sql)
        if sql == "PRAGMA cipher_version":
            return Cursor("4.22.0")
        if sql == "PRAGMA integrity_check":
            return Cursor("ok")
        return Cursor(0)

    def close(self):
        self.closed = True


class ProvisioningDriver:
    Row = object

    def __init__(self):
        self.connections = []

    def connect(self, path, timeout):
        from pathlib import Path
        Path(path).touch(exist_ok=True)
        connection = ProvisioningConnection()
        self.connections.append(connection)
        return connection


def test_first_run_provisions_and_activates_only_after_cipher_integrity(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    driver = ProvisioningDriver()

    assert provisioning.provision_or_unlock(
        PASSPHRASE, PASSPHRASE, database, driver=driver
    )
    assert database.exists()
    assert key_manager.metadata_state(database) == "active"
    assert key_manager.is_unlocked()
    assert driver.connections[0].calls[:4] == [
        'PRAGMA key = "' + key_manager.sqlcipher_key_pragma() + '"',
        "PRAGMA cipher_version",
        "PRAGMA cipher_memory_security=ON",
        "SELECT count(*) FROM sqlite_master",
    ]
    assert driver.connections[0].closed
    key_manager.clear_key()


def test_wrong_passphrase_during_interrupted_provisioning_cannot_create_database(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    driver = ProvisioningDriver()

    with pytest.raises(key_manager.KeyManagementError, match="incorrect"):
        provisioning.provision_or_unlock(
            "A-different-test-passphrase-2026!", database_path=database, driver=driver
        )
    assert not database.exists()
    assert driver.connections == []
    assert key_manager.metadata_state(database) == "provisioning"


def test_interrupted_provisioning_resumes_with_correct_passphrase(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    driver = ProvisioningDriver()

    assert provisioning.provision_or_unlock(
        PASSPHRASE, database_path=database, driver=driver
    )
    assert database.exists()
    assert key_manager.metadata_state(database) == "active"
    key_manager.clear_key()


def test_active_metadata_with_missing_database_fails_closed(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    key_manager.provision_metadata(PASSPHRASE, PASSPHRASE, database)
    key_manager.unlock(PASSPHRASE, database)
    key_manager.mark_metadata_active(database)
    key_manager.clear_key()

    driver = ProvisioningDriver()
    with pytest.raises(provisioning.DatabaseProvisioningError, match="missing"):
        provisioning.provision_or_unlock(
            PASSPHRASE, database_path=database, driver=driver
        )
    assert driver.connections == []


def test_existing_plaintext_database_without_metadata_is_never_replaced(tmp_path):
    database = tmp_path / "aegis.sqlite3"
    database.write_bytes(b"legacy plaintext marker")
    driver = ProvisioningDriver()

    with pytest.raises(provisioning.DatabaseProvisioningError, match="no SQLCipher"):
        provisioning.provision_or_unlock(
            PASSPHRASE, PASSPHRASE, database, driver=driver
        )
    assert database.read_bytes() == b"legacy plaintext marker"
    assert driver.connections == []
}