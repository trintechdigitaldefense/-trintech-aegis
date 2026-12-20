"""Local read-only operational summary for the AEGIS dashboard."""
from datetime import datetime, timezone
from .business import summary as business_summary
from .workspace import tasks, memories
from .approvals import list_requests
from .evidence import list_evidence
from .audit import verify_chain

def build_briefing():
    task_rows=tasks(200)
    approval_rows=list_requests(100)
    memory_rows=memories(100)
    evidence_rows=list_evidence(200)
    return {
      "generated_at":datetime.now(timezone.utc).isoformat(),
      "business":business_summary(),
      "tasks":{"total":len(task_rows),
        "proposed":sum(x["status"]=="proposed" for x in task_rows),
        "in_progress":sum(x["status"]=="in_progress" for x in task_rows),
        "blocked":sum(x["status"]=="blocked" for x in task_rows)},
      "approvals_pending":sum(x["status"]=="pending" for x in approval_rows),
      "memories_pending":sum(not x["approved"] for x in memory_rows),
      "encrypted_evidence_items":len(evidence_rows),
      "audit_integrity":verify_chain(),
      "note":"Local records only. No external tool telemetry or client protection status is inferred."
    }
