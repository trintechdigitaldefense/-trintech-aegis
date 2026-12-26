"""Operator-triggered retention preview and logical expiry for local AEGIS data.

No background deletion is performed. Filesystem unlink is not a secure-erasure guarantee.
"""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .config import ROOT, DATABASE
from .workspace import connect
from .evidence import EVIDENCE_DIR

def _days(name):
    raw=os.getenv(name,"0")
    try:
        value=int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a whole number of days.") from exc
    if value<0 or value>3650:
        raise ValueError(f"{name} must be between 0 and 3650 days.")
    return value

def _cutoff(days):
    if not days:
        return None
    return (datetime.now(timezone.utc)-timedelta(days=days)).isoformat()

def preview_retention():
    chat_days=_days("AEGIS_CHAT_RETENTION_DAYS")
    evidence_days=_days("AEGIS_EVIDENCE_RETENTION_DAYS")
    backup_days=_days("AEGIS_BACKUP_RETENTION_DAYS")
    result={"policy":{"chat_days":chat_days,"evidence_days":evidence_days,"backup_days":backup_days},
      "eligible":{"chat_messages":0,"evidence_records":0,"encrypted_backups":0},
      "disabled":["chat_messages" if not chat_days else None,
                  "evidence_records" if not evidence_days else None,
                  "encrypted_backups" if not backup_days else None]}
    result["disabled"]=[x for x in result["disabled"] if x]
    if chat_days:
        with connect() as db:
            result["eligible"]["chat_messages"]=db.execute(
                "SELECT COUNT(*) FROM chat_messages WHERE created_at<?",(_cutoff(chat_days),)).fetchone()[0]
    if evidence_days:
        with connect() as db:
            rows=db.execute("SELECT id,stored_name,imported_at FROM evidence_records WHERE imported_at<?",
                (_cutoff(evidence_days),)).fetchall()
        result["eligible"]["evidence_records"]=len(rows)
    if backup_days:
        directory=ROOT/"backups"
        if directory.exists() and not directory.is_symlink() and directory.resolve().is_relative_to(ROOT):
            cutoff=datetime.now(timezone.utc).timestamp()-backup_days*86400
            files=[p for p in directory.glob("*.aegis.enc") if p.is_file() and not p.is_symlink() and p.stat().st_mtime<cutoff]
            files.sort(key=lambda p:p.stat().st_mtime,reverse=True)
            result["eligible"]["encrypted_backups"]=max(0,len(files)-3)
    return result

def apply_retention(confirm=False):
    if confirm is not True:
        raise ValueError("Explicit confirm=true is required to apply retention.")
    preview=preview_retention()
    deleted={"chat_messages":0,"evidence_records":0,"encrypted_backups":0}
    chat_days=preview["policy"]["chat_days"]
    if chat_days:
        with connect() as db:
            cur=db.execute("DELETE FROM chat_messages WHERE created_at<?",(_cutoff(chat_days),))
            deleted["chat_messages"]=cur.rowcount
    evidence_days=preview["policy"]["evidence_days"]
    if evidence_days:
        cutoff=_cutoff(evidence_days)
        if EVIDENCE_DIR.is_symlink() or (EVIDENCE_DIR.exists() and not EVIDENCE_DIR.resolve().is_relative_to(ROOT)):
            raise ValueError("Evidence directory failed path validation.")
        quarantine=EVIDENCE_DIR/".retention-quarantine"
        if quarantine.is_symlink():
            raise ValueError("Evidence retention quarantine must not be a symlink.")
        if quarantine.exists() and not quarantine.resolve().is_relative_to(EVIDENCE_DIR.resolve()):
            raise ValueError("Evidence retention quarantine escaped the evidence directory.")
        quarantine.mkdir(parents=True,exist_ok=True,mode=0o700)
        os.chmod(quarantine,0o700)

        # Reconcile interrupted prior runs before beginning a new transaction:
        # restore staged files whose database rows still exist; discard only
        # staged files whose rows were already committed as deleted.
        with connect() as db:
            staged_rows=db.execute("SELECT id,stored_name FROM evidence_records").fetchall()
            live_names={row["stored_name"] for row in staged_rows}
        for staged in quarantine.iterdir():
            if staged.is_symlink() or not staged.is_file():
                raise ValueError("Unexpected object in evidence retention quarantine.")
            original_name=staged.name
            if original_name in live_names:
                original=EVIDENCE_DIR/original_name
                if original.exists() or original.is_symlink():
                    raise ValueError("Cannot recover quarantined evidence over an existing path.")
                os.replace(staged,original)
            else:
                staged.unlink()

        staged_files=[]
        try:
            with connect() as db:
                # Acquire the write lock before selecting candidates so the
                # filename metadata cannot change between selection and staging.
                db.execute("BEGIN IMMEDIATE")
                rows=db.execute(
                    "SELECT id,stored_name FROM evidence_records WHERE imported_at<?",
                    (cutoff,),
                ).fetchall()
                for row in rows:
                    name=Path(row["stored_name"]).name
                    if name!=row["stored_name"] or not name.endswith(".aegis.enc"):
                        raise ValueError("Evidence metadata contains an invalid stored filename.")
                    path=EVIDENCE_DIR/name
                    if path.is_symlink():
                        raise ValueError("Evidence file failed symlink validation.")
                    if not path.is_file():
                        # Never erase the custody metadata for an artifact that
                        # is already missing. Stop and require manual reconciliation.
                        raise FileNotFoundError(
                            f"Evidence file is missing; retention refused for record {row['id']}."
                        )
                    resolved=path.resolve(strict=True)
                    if not resolved.is_relative_to(EVIDENCE_DIR.resolve()):
                        raise ValueError("Evidence file escaped the evidence directory.")
                    staged=quarantine/name
                    if staged.exists() or staged.is_symlink():
                        raise ValueError("Evidence quarantine already contains this filename.")
                    os.replace(path,staged)
                    staged_files.append((path,staged))
                    db.execute("DELETE FROM evidence_records WHERE id=?",(row["id"],))
        except Exception:
            # Restore staged encrypted artifacts only when the DB transaction
            # failed and its evidence rows remain live.
            for original,staged in reversed(staged_files):
                try:
                    if staged.exists() and not original.exists() and not original.is_symlink():
                        os.replace(staged,original)
                except OSError:
                    # Leave the encrypted artifact in quarantine for reconciliation.
                    pass
            raise

        # The DB transaction has committed. Cleanup is deliberately outside
        # the rollback handler: failed unlink leaves an orphan in quarantine,
        # which the next retention run safely removes because its row is gone.
        for _original,staged in staged_files:
            staged.unlink()
        deleted["evidence_records"]=len(rows)
    backup_days=preview["policy"]["backup_days"]
    if backup_days:
        directory=ROOT/"backups"
        if directory.exists() and not directory.is_symlink() and directory.resolve().is_relative_to(ROOT):
            cutoff=datetime.now(timezone.utc).timestamp()-backup_days*86400
            files=[p for p in directory.glob("*.aegis.enc") if p.is_file() and not p.is_symlink() and p.stat().st_mtime<cutoff]
            files.sort(key=lambda p:p.stat().st_mtime,reverse=True)
            for path in files[3:]:
                path.unlink()
                deleted["encrypted_backups"]+=1
    if DATABASE.exists():
        with connect() as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return {"applied":True,"deleted":deleted,"retained_latest_backups":3,
      "secure_erasure":"not_guaranteed_on_flash_storage",
      "note":"Logical expiry only. Review exports and separately stored backup copies under the approved retention policy."}
