"""Encrypted, provenance-labelled evidence vault. Imported content is never auto-fed to the model."""
import base64, hashlib, json, os, uuid
from pathlib import Path
from .config import ROOT
from .workspace import connect, now
from .secure_backup import encrypt_payload, decrypt_payload, BackupError

EVIDENCE_DIR=ROOT/"reports"/"evidence"
MAX_EVIDENCE_BYTES=5*1024*1024
ALLOWED_TOOLS={"Sentinel","Mirage","CyberGuardian","CamGuard","FortifyOne","Apex Recon"}
ALLOWED_EXTENSIONS={".json",".md",".txt",".pdf"}

class EvidenceError(ValueError):
    pass

def import_evidence(source_tool,version,engagement_reference,authorization_reference,scope_summary,filename,media_type,content,password,actor="authenticated_operator",derivative_of=None,transformation_note=""):
    if source_tool not in ALLOWED_TOOLS:
        raise EvidenceError("Unknown TrinTech source tool.")
    if not all(isinstance(x,str) and x.strip() for x in (version,engagement_reference,authorization_reference,scope_summary,filename)):
        raise EvidenceError("Version, engagement reference, authorization reference, scope and filename are required.")
    if not content or len(content)>MAX_EVIDENCE_BYTES:
        raise EvidenceError("Evidence must be between 1 byte and 5 MB.")
    safe_name=Path(filename).name
    suffix=Path(safe_name).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise EvidenceError("Only JSON, Markdown, text and PDF evidence files are accepted.")
    if suffix==".json":
        try:
            parsed=json.loads(content.decode("utf-8"))
            if not isinstance(parsed,dict): raise ValueError("JSON root must be an object")
        except (UnicodeDecodeError,ValueError) as exc:
            raise EvidenceError("JSON evidence must be a valid UTF-8 object.") from exc
    elif suffix in {".md",".txt"}:
        try: content.decode("utf-8")
        except UnicodeDecodeError as exc: raise EvidenceError("Text evidence must be UTF-8.") from exc
    elif suffix==".pdf" and not content.startswith(b"%PDF-"):
        raise EvidenceError("PDF signature is invalid.")
    evidence_id=str(uuid.uuid4())
    digest=hashlib.sha256(content).hexdigest()
    detected_media={".json":"application/json",".md":"text/markdown",".txt":"text/plain",".pdf":"application/pdf"}[suffix]
    if derivative_of is not None:
        if not isinstance(derivative_of,str) or not derivative_of or not isinstance(transformation_note,str) or not 10 <= len(transformation_note.strip()) <= 1000:
            raise EvidenceError("A derivative requires a parent evidence ID and a 10 to 1000 character transformation note.")
        with connect() as db:
            if not db.execute("SELECT 1 FROM evidence_records WHERE id=?",(derivative_of,)).fetchone():
                raise EvidenceError("Parent evidence record not found.")
    envelope={"id":evidence_id,"derivative_of":derivative_of,"transformation_note":transformation_note.strip() if derivative_of else None,"source_tool":source_tool,"version":version[:80],
      "engagement_reference":engagement_reference[:160],"authorization_reference":authorization_reference[:160],
      "scope_summary":scope_summary[:2000],"filename":safe_name[:180],"media_type":detected_media,
      "sha256":digest,"content_b64":base64.b64encode(content).decode("ascii")}
    try:
        encrypted=encrypt_payload(json.dumps(envelope,ensure_ascii=False).encode("utf-8"),password)
    except BackupError as exc:
        raise EvidenceError(str(exc)) from exc
    if EVIDENCE_DIR.is_symlink():
        raise EvidenceError("Evidence directory must not be a symlink.")
    EVIDENCE_DIR.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not EVIDENCE_DIR.resolve().is_relative_to(ROOT):
        raise EvidenceError("Evidence directory must remain inside the AEGIS repository.")
    try: os.chmod(EVIDENCE_DIR,0o700)
    except OSError: pass
    path=EVIDENCE_DIR/(evidence_id+".aegis.enc")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as output:
        output.write(encrypted); output.flush(); os.fsync(output.fileno())
    from .forensics import append_custody_event, _ensure_schema as ensure_custody_schema
    ensure_custody_schema()
    try:
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO evidence_records(id,imported_at,source_tool,sha256,size_bytes,stored_name) VALUES(?,?,?,?,?,?)",
              (evidence_id,now(),source_tool,digest,len(content),path.name))
            append_custody_event(evidence_id, "imported", actor=actor, db=db)
            if derivative_of:
                db.execute("""CREATE TABLE IF NOT EXISTS evidence_derivatives(
                  derivative_id TEXT PRIMARY KEY,parent_evidence_id TEXT NOT NULL,
                  transformation_type TEXT NOT NULL,transformation_note TEXT NOT NULL,
                  created_at TEXT NOT NULL,FOREIGN KEY(derivative_id) REFERENCES evidence_records(id),
                  FOREIGN KEY(parent_evidence_id) REFERENCES evidence_records(id))""")
                db.execute("INSERT INTO evidence_derivatives(derivative_id,parent_evidence_id,transformation_type,transformation_note,created_at) VALUES(?,?,?,?,?)",
                  (evidence_id,derivative_of,"redacted_text",transformation_note.strip(),now()))
                append_custody_event(derivative_of,"derivative_created",actor=actor,
                  note="A separate redacted text derivative was created; original bytes were not modified.",db=db)
                append_custody_event(evidence_id,"derivative_created",actor=actor,
                  note="Redacted text derivative created from parent evidence "+derivative_of+".",db=db)
    except Exception:
        try: path.unlink()
        except OSError: pass
        raise
    return {"id":evidence_id,"source_tool":source_tool,"sha256":digest,"size_bytes":len(content),
      "encrypted":True,"auto_ingested":False,"note":"Evidence is encrypted at rest and is not automatically sent to the AI model."}

def list_evidence(limit=100):
    with connect() as db:
        rows=db.execute("SELECT id,imported_at,source_tool,sha256,size_bytes FROM evidence_records ORDER BY imported_at DESC LIMIT ?",
          (max(1,min(int(limit),200)),)).fetchall()
    return [dict(r) for r in rows]

def decrypt_evidence(evidence_id,password):
    with connect() as db:
        row=db.execute("SELECT stored_name,sha256 FROM evidence_records WHERE id=?",(evidence_id,)).fetchone()
    if not row: return None
    path=EVIDENCE_DIR/row["stored_name"]
    try:
        if path.is_symlink():
            raise EvidenceError("Evidence path failed validation.")
        if EVIDENCE_DIR.is_symlink() or not EVIDENCE_DIR.resolve().is_relative_to(ROOT):
            raise EvidenceError("Evidence directory failed validation.")
        resolved=path.resolve(strict=True)
        if not resolved.is_relative_to(EVIDENCE_DIR.resolve()):
            raise EvidenceError("Evidence path failed validation.")
        if resolved.stat().st_size>12*1024*1024:
            raise EvidenceError("Encrypted evidence file exceeds the storage limit.")
        blob=resolved.read_bytes()
        raw=decrypt_payload(blob,password)
        envelope=json.loads(raw.decode("utf-8"))
        content=base64.b64decode(envelope["content_b64"],validate=True)
        digest=hashlib.sha256(content).hexdigest()
        if digest!=row["sha256"] or digest!=envelope["sha256"]:
            raise EvidenceError("Evidence integrity hash does not match.")
        return {"metadata":envelope,"content":content}
    except (OSError,ValueError,KeyError,UnicodeDecodeError,BackupError,json.JSONDecodeError) as exc:
        if isinstance(exc,EvidenceError): raise
        raise EvidenceError("Evidence could not be authenticated or decoded.") from exc



def create_redacted_text_derivative(parent_evidence_id, password, filename, content, transformation_note, actor="authenticated_operator"):
    """Create a separately encrypted UTF-8 text derivative; never modify parent bytes."""
    parent=decrypt_evidence(parent_evidence_id,password)
    if parent is None:
        raise EvidenceError("Parent evidence record not found.")
    parent_name=Path(parent["metadata"]["filename"]).name
    if Path(filename).suffix.lower() not in {".txt",".md"}:
        raise EvidenceError("Redacted derivative filename must end in .txt or .md.")
    if Path(parent_name).suffix.lower() not in {".txt",".md"}:
        raise EvidenceError("Redacted derivatives are currently supported only for UTF-8 TXT and Markdown originals.")
    if not isinstance(content,bytes) or not content or len(content)>MAX_EVIDENCE_BYTES:
        raise EvidenceError("Redacted derivative must contain 1 byte to 5 MB.")
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EvidenceError("Redacted derivative must be valid UTF-8 text.") from exc
    metadata=parent["metadata"]
    result=import_evidence(metadata["source_tool"],metadata["version"],
      metadata["engagement_reference"],metadata["authorization_reference"],
      metadata["scope_summary"],filename,"text/plain",content,password,actor=actor,
      derivative_of=parent_evidence_id,transformation_note=transformation_note)
    result["derivative_of"]=parent_evidence_id
    result["transformation_type"]="redacted_text"
    result["original_sha256_unchanged"]=metadata["sha256"]==hashlib.sha256(parent["content"]).hexdigest()
    return result
