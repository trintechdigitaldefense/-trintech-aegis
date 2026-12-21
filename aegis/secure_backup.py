"""Evidence-payload encryption and legacy pre-SQLCipher backup helpers.

Plaintext SQLite database snapshots are disabled when the production SQLCipher
backend is active. Evidence payload encryption remains a separate feature.
"""
import hashlib, hmac, os, subprocess, tempfile
from contextlib import contextmanager
from pathlib import Path
from .config import DATABASE, ROOT
from .database import (
    DATABASE_ENCRYPTION_ENABLED,
    connect as db_connect,
    backup as db_backup,
    serialize as db_serialize,
    deserialize as db_deserialize,
    integrity_check,
    DatabaseError,
)

MAGIC=b"AEGISBK2"
ITERATIONS=600_000
BACKUP_DIR=ROOT/"backups"
MAX_BACKUP_BYTES=100*1024*1024

class BackupError(RuntimeError):
    pass

@contextmanager
def _password_file(password):
    if not isinstance(password,str) or len(password)<14 or len(password)>1024 or "\n" in password or "\r" in password:
        raise BackupError("Use a backup password of 14 to 1024 characters without line breaks.")
    if BACKUP_DIR.is_symlink():
        raise BackupError("Backup directory must not be a symlink.")
    BACKUP_DIR.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not BACKUP_DIR.resolve().is_relative_to(ROOT):
        raise BackupError("Backup directory must remain inside the AEGIS repository.")
    try: os.chmod(BACKUP_DIR,0o700)
    except OSError: pass
    fd,name=tempfile.mkstemp(prefix=".aegis-pass-",dir=BACKUP_DIR)
    try:
        os.fchmod(fd,0o600)
        os.write(fd,password.encode("utf-8")+b"\n")
        os.close(fd)
        yield name
    finally:
        try: os.close(fd)
        except OSError: pass
        try: os.unlink(name)
        except OSError: pass

def _openssl(data,password,decrypt=False):
    mode=["-d"] if decrypt else []
    with _password_file(password) as passfile:
        cmd=["openssl","enc",*mode,"-aes-256-cbc","-salt","-pbkdf2","-iter",str(ITERATIONS),"-md","sha256","-pass","file:"+passfile]
        try:
            result=subprocess.run(cmd,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180,check=True)
        except FileNotFoundError as exc:
            raise BackupError("OpenSSL command is unavailable. Install openssl-tool in Termux.") from exc
        except subprocess.CalledProcessError as exc:
            raise BackupError("OpenSSL could not process the backup.") from exc
        except subprocess.TimeoutExpired as exc:
            raise BackupError("Backup encryption/decryption timed out.") from exc
    if len(result.stdout)>MAX_BACKUP_BYTES:
        raise BackupError("Backup exceeds the 100 MB limit.")
    return result.stdout

def encrypt_payload(payload,password):
    if len(payload)>MAX_BACKUP_BYTES:
        raise BackupError("Database exceeds the 100 MB backup limit.")
    encrypted=_openssl(payload,password)
    if not encrypted.startswith(b"Salted__") or len(encrypted)<32:
        raise BackupError("Unexpected OpenSSL encrypted output.")
    salt=encrypted[8:16]
    mac_key=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt+b"AEGIS-HMAC-SHA256-v1",ITERATIONS,dklen=32)
    tag=hmac.new(mac_key,MAGIC+encrypted,hashlib.sha256).digest()
    return MAGIC+tag+encrypted

def decrypt_payload(blob,password):
    if len(blob)>MAX_BACKUP_BYTES+128 or len(blob)<56 or not blob.startswith(MAGIC):
        raise BackupError("Invalid or unsupported AEGIS backup file.")
    tag=blob[len(MAGIC):len(MAGIC)+32]
    encrypted=blob[len(MAGIC)+32:]
    if not encrypted.startswith(b"Salted__") or len(encrypted)<32:
        raise BackupError("Backup envelope is malformed.")
    salt=encrypted[8:16]
    mac_key=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt+b"AEGIS-HMAC-SHA256-v1",ITERATIONS,dklen=32)
    expected=hmac.new(mac_key,MAGIC+encrypted,hashlib.sha256).digest()
    if not hmac.compare_digest(tag,expected):
        raise BackupError("Backup authentication failed. Password may be wrong or file altered.")
    return _openssl(encrypted,password,decrypt=True)

def database_snapshot():
    if DATABASE_ENCRYPTION_ENABLED:
        raise BackupError("Plaintext SQLite snapshots are disabled. Use the SQLCipher-native backup command.")
    if not DATABASE.exists():
        raise BackupError("No AEGIS database exists yet.")
    source=db_connect(DATABASE)
    target=db_connect(":memory:")
    try:
        db_backup(source,target)
        payload=db_serialize(target)
    finally:
        target.close()
        source.close()
    if len(payload)>MAX_BACKUP_BYTES:
        raise BackupError("Database exceeds the 100 MB backup limit.")
    return payload

def create_backup(password):
    payload=database_snapshot()
    encrypted=encrypt_payload(payload,password)
    if BACKUP_DIR.is_symlink():
        raise BackupError("Backup directory must not be a symlink.")
    BACKUP_DIR.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not BACKUP_DIR.resolve().is_relative_to(ROOT):
        raise BackupError("Backup directory must remain inside the AEGIS repository.")
    try: os.chmod(BACKUP_DIR,0o700)
    except OSError: pass
    import datetime, uuid
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path=BACKUP_DIR/f"aegis-{stamp}-{uuid.uuid4().hex[:8]}.aegis.enc"
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as output:
        output.write(encrypted)
        output.flush()
        os.fsync(output.fileno())
    return {"file":str(path.relative_to(ROOT)),"size_bytes":len(encrypted),"format":"AEGISBK2"}

def validate_database_bytes(payload):
    if not payload or len(payload)>MAX_BACKUP_BYTES:
        raise BackupError("Restored database is empty or too large.")
    db=db_connect(":memory:")
    try:
        db_deserialize(db,payload)
        result=integrity_check(db)
        if result!="ok":
            raise BackupError("SQLite integrity check failed.")
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not tables.intersection({"audit_events","approval_requests","chat_messages","tasks","memories","business_leads","evidence_records"}):
            raise BackupError("Backup does not contain an AEGIS application table.")
    except DatabaseError as exc:
        raise BackupError("Backup is not a valid SQLite database.") from exc
    finally:
        db.close()
    return True
