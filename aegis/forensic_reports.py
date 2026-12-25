"""Neutral case-report drafting, approval and PDF rendering.

Reports are generated from case metadata, timeline entries and the existing evidence
vault manifest. Original evidence bytes are never copied into reports.
"""
import hashlib
import html
import io
import json
import secrets
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

from .workspace import connect, now
from . import casework, forensics
from .forensics import append_custody_event, verify_custody_chain, ForensicsError


class ReportError(ValueError):
    pass


def _ensure_schema():
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS forensic_reports(
          report_id TEXT PRIMARY KEY,
          case_id TEXT NOT NULL,
          creator_id TEXT NOT NULL DEFAULT 'legacy-unknown',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          status TEXT NOT NULL,
          draft_json TEXT NOT NULL,
          approved_at TEXT,
          approver TEXT,
          approval_note TEXT NOT NULL DEFAULT '',
          released_at TEXT,
          pdf_sha256 TEXT,
          pdf_bytes BLOB,
          FOREIGN KEY(case_id) REFERENCES threat_cases(case_id)
        )""")
        columns = {row["name"] for row in db.execute("PRAGMA table_info(forensic_reports)")}
        if "pdf_bytes" not in columns:
            db.execute("ALTER TABLE forensic_reports ADD COLUMN pdf_bytes BLOB")
        if "creator_id" not in columns:
            db.execute("ALTER TABLE forensic_reports ADD COLUMN creator_id TEXT NOT NULL DEFAULT 'legacy-unknown'")
        db.execute("CREATE INDEX IF NOT EXISTS idx_forensic_reports_case ON forensic_reports(case_id, created_at)")


def _draft_payload(case_id):
    case = casework.get_case(case_id)
    if not case:
        raise ReportError("Case not found.")
    timeline = casework.list_timeline(case_id)
    evidence = casework.list_case_evidence(case_id)
    custody = verify_custody_chain()
    if not custody["verified"]:
        raise ReportError("Evidence custody chain failed integrity verification.")
    evidence_manifest = []
    for item in evidence:
        evidence_manifest.append({
            "evidence_id": item["id"],
            "imported_at": item["imported_at"],
            "source_tool": item["source_tool"],
            "sha256": item["sha256"],
            "size_bytes": item["size_bytes"],
            "linked_at": item["linked_at"],
            "custody_history": forensics.get_custody_events(item["id"]),
        })
    technical_indicators = []
    for item in casework.list_indicators(case_id):
        if item["indicator_type"] in {"url", "domain", "ip", "file_hash", "certificate_fingerprint"}:
            technical_indicators.append({
                "type": item["indicator_type"],
                "value": item["value"],
                "source_description": item["source_description"],
                "observed_at": item["observed_at"],
                "confidence": item["confidence"],
                "analyst_reviewed": item["analyst_reviewed"],
            })
    return {
        "case": {
            "case_id": case["case_id"],
            "title": case["title"],
            "category": case["category"],
            "status": case["status"],
            "created_at": case["created_at"],
            "updated_at": case["updated_at"],
            "intake_summary": case["summary"],
            "confidence": case["confidence"],
            "confidence_rationale": case["confidence_rationale"],
        },
        "timeline": timeline,
        "evidence": evidence_manifest,
        "technical_indicators": technical_indicators,
        "custody_chain": custody,
        "report_notes": [
            "This report summarizes information recorded in AEGIS; it is not a determination of criminal liability or identity.",
            "Intake summaries and reported events are not independently verified unless corroborated by a separate source.",
            "Evidence manifest hashes are recorded intake values; report generation does not decrypt or re-hash original evidence bytes. Run the evidence integrity-check workflow before relying on a current file-integrity claim.",
            "Observed technical indicators are limited to the supplied records and are not proof of who controlled an account, device, domain or network.",
            "No private-person identity search, voter-register lookup or residential-address inference was performed.",
            "Absence of an item from this report does not establish that the event did not occur.",
        ],
    }


def create_draft(case_id, creator_id="legacy-unknown"):
    _ensure_schema()
    payload = _draft_payload(case_id)
    report_id = "RPT-" + secrets.token_hex(6).upper()
    stamp = now()
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""INSERT INTO forensic_reports
          (report_id,case_id,creator_id,created_at,updated_at,status,draft_json)
          VALUES(?,?,?,?,?,?,?)""",
          (report_id, case_id, creator_id, stamp, stamp, "draft", json.dumps(payload, ensure_ascii=False, sort_keys=True)))
        for item in payload["evidence"]:
            append_custody_event(item["evidence_id"], "report_drafted", actor=creator_id, case_id=case_id,
              note="A report draft references this evidence record.", db=db)
    return get_report(report_id)


def _report_from_row(row):
    if not row:
        return None
    result = dict(row)
    result.pop("pdf_bytes", None)
    result["content"] = json.loads(result.pop("draft_json"))
    return result


def get_report(report_id):
    _ensure_schema()
    with connect() as db:
        row = db.execute("SELECT * FROM forensic_reports WHERE report_id=?", (report_id,)).fetchone()
    return _report_from_row(row)


def list_reports(case_id):
    _ensure_schema()
    with connect() as db:
        rows = db.execute("SELECT report_id FROM forensic_reports WHERE case_id=? ORDER BY created_at DESC", (case_id,)).fetchall()
    return [get_report(row["report_id"]) for row in rows]


def _validate_report_evidence_snapshot(report, db):
    """Validate manifest and custody while holding the caller's write transaction."""
    current = db.execute(
        """SELECT e.id,e.imported_at,e.source_tool,e.sha256,e.size_bytes,ce.linked_at
           FROM threat_case_evidence ce JOIN evidence_records e ON e.id=ce.evidence_id
           WHERE ce.case_id=? ORDER BY ce.linked_at DESC""",
        (report["case_id"],),
    ).fetchall()
    current_by_id = {item["id"]: item for item in current}
    drafted = report["content"].get("evidence", [])
    if set(current_by_id) != {item["evidence_id"] for item in drafted}:
        raise ReportError("Evidence manifest changed after drafting; create a fresh report draft.")
    for item in drafted:
        live = current_by_id[item["evidence_id"]]
        expected = (item["sha256"], item["size_bytes"], item["source_tool"], item["imported_at"], item["linked_at"])
        actual = (live["sha256"], live["size_bytes"], live["source_tool"], live["imported_at"], live["linked_at"])
        if actual != expected:
            raise ReportError("Evidence metadata changed after drafting; create a fresh report draft.")
        current_history = db.execute(
            """SELECT event_id,evidence_id,case_id,event_type,occurred_at,actor,note,prev_hash,event_hash
               FROM evidence_custody_events WHERE evidence_id=? ORDER BY rowid""",
            (item["evidence_id"],),
        ).fetchall()
        lifecycle_events = {"report_drafted", "report_approved", "report_released"}
        current_source_history = [dict(event) for event in current_history if event["event_type"] not in lifecycle_events]
        drafted_source_history = [event for event in item.get("custody_history", []) if event["event_type"] not in lifecycle_events]
        if current_source_history != drafted_source_history:
            raise ReportError("Evidence custody history changed after drafting; create a fresh report draft.")
    custody = verify_custody_chain(db=db)
    if not custody["verified"]:
        raise ReportError("Evidence custody chain failed integrity verification.")
    return custody


def approve_report(report_id, approver, note):
    if not isinstance(approver,str) or not approver:
        raise ReportError("Approver must be an authenticated operator identity.")
    if not isinstance(note, str) or len(note.strip()) < 10 or len(note) > 1000:
        raise ReportError("Approval rationale must be 10 to 1000 characters.")
    _ensure_schema()
    stamp = now()
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM forensic_reports WHERE report_id=?", (report_id,)).fetchone()
        report = _report_from_row(row)
        if not report:
            return None
        if report["status"] != "draft":
            raise ReportError("Only draft reports can be approved.")
        if approver == report.get("creator_id"):
            raise ReportError("Report approval requires a different authenticated operator from the report creator.")
        _validate_report_evidence_snapshot(report, db)
        cur = db.execute("""UPDATE forensic_reports SET status='approved',updated_at=?,approved_at=?,
          approver=?,approval_note=? WHERE report_id=? AND status='draft'""",
          (stamp, stamp, approver, note.strip(), report_id))
        if not cur.rowcount:
            raise ReportError("Report state changed; reload before approving.")
        for item in report["content"]["evidence"]:
            append_custody_event(item["evidence_id"], "report_approved", actor=approver, case_id=report["case_id"],
              note="Report approved for controlled release.", db=db)
    return get_report(report_id)

def _pdf_bytes(report):
    payload = report["content"]
    output = io.BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
      topMargin=16*mm, bottomMargin=16*mm, title="AEGIS Investigation Report",
      author="TrinTech Digital Defense")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallBody", parent=styles["BodyText"], fontSize=8, leading=11))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], textColor=colors.HexColor("#12324a"), spaceBefore=10))
    story = [
      Paragraph("TRINTECH DIGITAL DEFENSE", styles["Title"]),
      Paragraph("AEGIS Investigation Report", styles["Heading2"]),
      Paragraph("CONFIDENTIAL • CONTROLLED DISTRIBUTION", styles["SmallBody"]),
      Spacer(1, 8),
      Paragraph("Case details", styles["Section"]),
    ]
    case = payload["case"]
    rows = [
      ["Case ID", case["case_id"]],
      ["Title", case["title"]],
      ["Category / status", case["category"] + " / " + case["status"]],
      ["Created (UTC)", case["created_at"]],
      ["Case confidence", case["confidence"] or "Not assessed"],
      ["Confidence rationale", case["confidence_rationale"] or "Not recorded"],
    ]
    table = Table([[Paragraph(html.escape(str(a)), styles["SmallBody"]),
                    Paragraph(html.escape(str(b)), styles["SmallBody"])] for a,b in rows],
                  colWidths=[42*mm, 130*mm])
    table.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),colors.HexColor("#eaf0f4")),
      ("GRID",(0,0),(-1,-1),0.35,colors.HexColor("#b7c4ce")),("VALIGN",(0,0),(-1,-1),"TOP"),
      ("LEFTPADDING",(0,0),(-1,-1),6),("RIGHTPADDING",(0,0),(-1,-1),6),
      ("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5)]))
    story.extend([table, Paragraph("Intake summary (not independently verified)", styles["Section"]),
      Paragraph(html.escape(case["intake_summary"] or "No intake summary recorded."), styles["SmallBody"]),
      Paragraph("Timeline", styles["Section"])])
    if payload["timeline"]:
      for event in payload["timeline"]:
        line = "<b>" + html.escape(event["source_status"].upper()) + "</b> • " + html.escape(event["occurred_at"]) + "<br/>" + html.escape(event["description"])
        story.append(KeepTogether([Paragraph(line, styles["SmallBody"]), Spacer(1,4)]))
    else:
      story.append(Paragraph("No timeline events recorded.", styles["SmallBody"]))
    story.append(Paragraph("Evidence manifest", styles["Section"]))
    if payload["evidence"]:
      erows = [["Evidence ID","Source","SHA-256","Size (bytes)"]]
      erows.extend([[x["evidence_id"],x["source_tool"],x["sha256"],str(x["size_bytes"])] for x in payload["evidence"]])
      etable = Table([[Paragraph(html.escape(str(v)),styles["SmallBody"]) for v in row] for row in erows],
        colWidths=[32*mm,25*mm,85*mm,25*mm], repeatRows=1)
      etable.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#dbe6ed")),
        ("GRID",(0,0),(-1,-1),0.3,colors.HexColor("#b7c4ce")),("VALIGN",(0,0),(-1,-1),"TOP")]))
      story.append(etable)
    else:
      story.append(Paragraph("No evidence records linked to this case.",styles["SmallBody"]))
    story.append(Paragraph("Evidence custody history", styles["Section"]))
    for item in payload["evidence"]:
      story.append(Paragraph("Evidence " + html.escape(item["evidence_id"]), styles["SmallBody"]))
      if item.get("custody_history"):
        for event in item["custody_history"]:
          detail = (html.escape(event["event_type"].replace("_", " ").title()) +
            " • " + html.escape(event["occurred_at"]) + " • " +
            html.escape(event["actor"]) + " • " + html.escape(event["note"] or "No note"))
          story.append(Paragraph(detail, styles["SmallBody"]))
      else:
        story.append(Paragraph("No custody events recorded for this evidence item.", styles["SmallBody"]))
    story.append(Paragraph("Technical indicators", styles["Section"]))
    if payload["technical_indicators"]:
      for item in payload["technical_indicators"]:
        status = "analyst reviewed" if item["analyst_reviewed"] else "not analyst reviewed"
        story.append(Paragraph(html.escape(item["type"] + ": " + item["value"] + " • " + status), styles["SmallBody"]))
    else:
      story.append(Paragraph("No eligible technical indicators recorded.", styles["SmallBody"]))
    story.append(Paragraph("Limitations and interpretation", styles["Section"]))
    for note in payload["report_notes"]:
      story.append(Paragraph("• " + html.escape(note), styles["SmallBody"]))
    if report.get("approved_at"):
      story.extend([Spacer(1,8), Paragraph("Approval record",styles["Section"]),
        Paragraph("Approved at: " + html.escape(report["approved_at"]),styles["SmallBody"]),
        Paragraph("Approver operator ID: " + html.escape(report.get("approver") or "Not recorded"),styles["SmallBody"]),
        Paragraph("Approval rationale: " + html.escape(report["approval_note"]),styles["SmallBody"])])
    story.extend([Spacer(1,10), Paragraph("Custody chain verification: " +
      ("VERIFIED" if payload["custody_chain"]["verified"] else "FAILED") +
      " (" + str(payload["custody_chain"]["events_checked"]) + " events checked at draft time).", styles["SmallBody"])])
    doc.build(story)
    return output.getvalue()


def release_report(report_id, actor='authenticated_operator'):
    _ensure_schema()
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM forensic_reports WHERE report_id=?", (report_id,)).fetchone()
        report = _report_from_row(row)
        if not report:
            return None
        if report["status"] not in {"approved", "released"}:
            raise ReportError("Report must be approved before release.")
        if report["status"] == "released":
            custody = verify_custody_chain(db=db)
            if not custody["verified"]:
                raise ReportError("Evidence custody chain failed integrity verification.")
            stored = db.execute("SELECT pdf_bytes,pdf_sha256 FROM forensic_reports WHERE report_id=?",
              (report_id,)).fetchone()
            if not stored or not stored["pdf_bytes"]:
                raise ReportError("Released PDF archive is missing.")
            pdf = bytes(stored["pdf_bytes"])
            digest = hashlib.sha256(pdf).hexdigest()
            if digest != stored["pdf_sha256"]:
                raise ReportError("Released PDF archive failed its SHA-256 integrity check.")
            return {"report_id":report_id,"case_id":report["case_id"],"pdf":pdf,
              "sha256":digest,"status":"released"}
        _validate_report_evidence_snapshot(report, db)
        pdf = _pdf_bytes(report)
        digest = hashlib.sha256(pdf).hexdigest()
        stamp = now()
        cur = db.execute("""UPDATE forensic_reports SET status='released',updated_at=?,released_at=?,
          pdf_sha256=?,pdf_bytes=? WHERE report_id=? AND status='approved'""",
          (stamp,stamp,digest,pdf,report_id))
        if not cur.rowcount:
            raise ReportError("Report state changed; reload before releasing.")
        for item in report["content"]["evidence"]:
            append_custody_event(item["evidence_id"], "report_released", actor=actor, case_id=report["case_id"],
              note="Approved PDF report released.", db=db)
    return {"report_id":report_id,"case_id":report["case_id"],"pdf":pdf,
      "sha256":digest,"status":"released"}
