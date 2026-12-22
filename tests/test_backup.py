import shutil, sqlite3, pytest
from aegis import secure_backup

@pytest.mark.skipif(not shutil.which("openssl"),reason="OpenSSL CLI unavailable")
def test_encrypted_backup_roundtrip_and_authentication(tmp_path,monkeypatch):
    monkeypatch.setattr(secure_backup,"ROOT",tmp_path)
    monkeypatch.setattr(secure_backup,"BACKUP_DIR",tmp_path/"backups")
    memory=sqlite3.connect(":memory:")
    memory.executescript("CREATE TABLE chat_messages(id INTEGER); CREATE TABLE tasks(id INTEGER); CREATE TABLE memories(id INTEGER);")
    payload=memory.serialize()
    memory.close()
    password="TrinTech"+"-AEGIS-Backup-2026!"
    blob=secure_backup.encrypt_payload(payload,password)
    restored=secure_backup.decrypt_payload(blob,password)
    assert restored==payload
    assert secure_backup.validate_database_bytes(restored)
    with pytest.raises(secure_backup.BackupError):
        secure_backup.decrypt_payload(blob,"Wrong-TrinTech-Backup-Password")
    changed=bytearray(blob)
    changed[-1]^=1
    with pytest.raises(secure_backup.BackupError):
        secure_backup.decrypt_payload(bytes(changed),password)

def test_backup_rejects_short_password():
    with pytest.raises(secure_backup.BackupError):
        secure_backup.encrypt_payload(b"test","short")

def test_backup_and_restore_scripts_compile():
    from pathlib import Path
    root=Path(__file__).parents[1]
    for name in (
        "backup_database.py", "restore_database.py", "doctor.py",
        "backup_sqlcipher_database.py", "restore_sqlcipher_database.py",
        "sqlcipher_android_acceptance.py", "run_api_locked.py", "run_api_sqlcipher.py",
        "migrate_plaintext_database.py",
    ):
        source=(root/"scripts"/name).read_text(encoding="utf-8")
        compile(source,str(root/"scripts"/name),"exec")
