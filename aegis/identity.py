"""Local operator identity and session management for the encrypted AEGIS workspace.

The API key is retained only as a bootstrap/break-glass administrator credential.
Day-to-day operators use individual accounts and short-lived opaque sessions.
"""
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from .workspace import connect, now

SESSION_HOURS = 8
ROLES = {"admin", "analyst", "reviewer"}


class IdentityError(ValueError):
    pass


def _ensure_schema():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS aegis_operators(
          operator_id TEXT PRIMARY KEY,
          username TEXT NOT NULL UNIQUE,
          password_salt BLOB NOT NULL,
          password_hash BLOB NOT NULL,
          role TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS aegis_sessions(
          token_hash TEXT PRIMARY KEY,
          operator_id TEXT NOT NULL,
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          revoked_at TEXT,
          FOREIGN KEY(operator_id) REFERENCES aegis_operators(operator_id)
        );
        CREATE INDEX IF NOT EXISTS idx_aegis_sessions_operator
          ON aegis_sessions(operator_id, expires_at);
        """)


def _password_hash(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def create_operator(username, password, role="analyst"):
    _ensure_schema()
    if not isinstance(username, str) or not 3 <= len(username.strip()) <= 64:
        raise IdentityError("Username must contain 3 to 64 characters.")
    if not isinstance(password, str) or not 16 <= len(password) <= 256:
        raise IdentityError("Operator password must contain 16 to 256 characters.")
    if role not in ROLES:
        raise IdentityError("Role must be admin, analyst or reviewer.")
    operator_id = "OP-" + uuid.uuid4().hex[:12].upper()
    salt = secrets.token_bytes(16)
    digest = _password_hash(password, salt)
    try:
        with connect() as db:
            db.execute(
                "INSERT INTO aegis_operators(operator_id,username,password_salt,password_hash,role,created_at) VALUES(?,?,?,?,?,?)",
                (operator_id, username.strip().lower(), salt, digest, role, now()),
            )
    except Exception as exc:
        raise IdentityError("Username already exists or operator could not be created.") from exc
    return {"operator_id": operator_id, "username": username.strip().lower(), "role": role}


def authenticate(username, password):
    _ensure_schema()
    with connect() as db:
        row = db.execute(
            "SELECT * FROM aegis_operators WHERE username=? AND active=1",
            ((username or "").strip().lower(),),
        ).fetchone()
    if not row or not isinstance(password, str):
        return None
    candidate = _password_hash(password, bytes(row["password_salt"]))
    if not hmac.compare_digest(candidate, bytes(row["password_hash"])):
        return None
    return {"operator_id": row["operator_id"], "username": row["username"], "role": row["role"]}


def issue_session(operator):
    _ensure_schema()
    token = secrets.token_urlsafe(40)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    created = datetime.now(timezone.utc)
    expires = created + timedelta(hours=SESSION_HOURS)
    with connect() as db:
        db.execute(
            "INSERT INTO aegis_sessions(token_hash,operator_id,created_at,expires_at) VALUES(?,?,?,?)",
            (token_hash, operator["operator_id"], created.isoformat(), expires.isoformat()),
        )
    return {"access_token": token, "token_type": "bearer", "expires_at": expires.isoformat(), "operator": operator}


def authenticate_session(token):
    if not isinstance(token, str) or len(token) < 32 or len(token) > 256:
        return None
    _ensure_schema()
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with connect() as db:
        row = db.execute(
            """SELECT o.operator_id,o.username,o.role,s.expires_at
               FROM aegis_sessions s JOIN aegis_operators o ON o.operator_id=s.operator_id
               WHERE s.token_hash=? AND s.revoked_at IS NULL AND o.active=1""",
            (token_hash,),
        ).fetchone()
    if not row:
        return None
    try:
        if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            return None
    except ValueError:
        return None
    return {"operator_id": row["operator_id"], "username": row["username"], "role": row["role"]}


def revoke_session(token):
    if not isinstance(token, str):
        return False
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with connect() as db:
        cur = db.execute(
            "UPDATE aegis_sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
            (now(), token_hash),
        )
    return bool(cur.rowcount)



def change_password(operator_id, current_password, new_password):
    _ensure_schema()
    if not isinstance(new_password,str) or not 16 <= len(new_password) <= 256:
        raise IdentityError("New operator password must contain 16 to 256 characters.")
    with connect() as db:
        row=db.execute("SELECT password_salt,password_hash FROM aegis_operators WHERE operator_id=? AND active=1",
          (operator_id,)).fetchone()
        if not row:
            raise IdentityError("Operator account not found.")
        candidate=_password_hash(current_password,bytes(row["password_salt"])) if isinstance(current_password,str) else b""
        if not hmac.compare_digest(candidate,bytes(row["password_hash"])):
            raise IdentityError("Current password is incorrect.")
        salt=secrets.token_bytes(16)
        digest=_password_hash(new_password,salt)
        db.execute("UPDATE aegis_operators SET password_salt=?,password_hash=? WHERE operator_id=?",
          (salt,digest,operator_id))
        db.execute("UPDATE aegis_sessions SET revoked_at=? WHERE operator_id=? AND revoked_at IS NULL",
          (now(),operator_id))
    return True


def set_operator_active(operator_id, active, actor_id):
    """Suspend or reactivate an operator; suspension revokes every active session."""
    _ensure_schema()
    if not isinstance(active, bool):
        raise IdentityError("Account active state must be boolean.")
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        target=db.execute("SELECT operator_id,role,active FROM aegis_operators WHERE operator_id=?",
          (operator_id,)).fetchone()
        if not target:
            raise IdentityError("Operator account not found.")
        if operator_id == actor_id and not active:
            raise IdentityError("Administrators cannot suspend their own account.")
        if target["role"] == "admin" and target["active"] and not active:
            admins=db.execute("SELECT COUNT(*) AS n FROM aegis_operators WHERE role='admin' AND active=1").fetchone()["n"]
            if admins <= 1:
                raise IdentityError("Cannot suspend the last active administrator.")
        db.execute("UPDATE aegis_operators SET active=? WHERE operator_id=?",(1 if active else 0,operator_id))
        if not active:
            db.execute("UPDATE aegis_sessions SET revoked_at=? WHERE operator_id=? AND revoked_at IS NULL",
              (now(),operator_id))
    return {"operator_id":operator_id,"active":active,"sessions_revoked":not active}


def admin_reset_password(operator_id, new_password):
    """Admin-assisted recovery: set a new secret and invalidate all existing sessions."""
    _ensure_schema()
    if not isinstance(new_password,str) or not 16 <= len(new_password) <= 256:
        raise IdentityError("Recovery password must contain 16 to 256 characters.")
    salt=secrets.token_bytes(16)
    digest=_password_hash(new_password,salt)
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT operator_id,active FROM aegis_operators WHERE operator_id=?",
          (operator_id,)).fetchone()
        if not row:
            raise IdentityError("Operator account not found.")
        if not row["active"]:
            raise IdentityError("Suspended operator must be reactivated before password recovery.")
        db.execute("UPDATE aegis_operators SET password_salt=?,password_hash=? WHERE operator_id=?",
          (salt,digest,operator_id))
        db.execute("UPDATE aegis_sessions SET revoked_at=? WHERE operator_id=? AND revoked_at IS NULL",
          (now(),operator_id))
    return {"operator_id":operator_id,"password_reset":True,"sessions_revoked":True}
