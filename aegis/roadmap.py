"""Safe task proposals for TrinTech operations. This module never runs commands."""
DEFAULT_TASKS = [
("Complete AEGIS knowledge base","Curate verified company, service, pricing, policy and tool documentation.","business","high"),
("Build tool inventory adapters","Inspect each tool repository and document supported read-only interfaces before connecting anything.","integration","high"),
("Create client authorization workflow","Capture written authorization, NDA, Authority to Access, target, scope, window, rate limits and emergency contact.","governance","critical"),
("Create reporting workspace","Generate evidence-linked assessment and monitoring reports with clear confidence and limitations.","reporting","high"),
("Add supervised monitoring workflows","Define alert intake, triage, escalation, acknowledgement and human-controlled response.","operations","high"),
("Add business operations workspace","Track enquiries, proposals, follow-ups, service delivery and internal tasks without exposing client records.","business","normal"),
("Add backup and recovery controls","Document encrypted backup, restore testing, retention and recovery procedures.","reliability","high"),
("Add security hardening","Add authentication, role separation, secrets handling, rate limits, dependency pinning and secure deployment checks.","security","critical"),
]
def seed_tasks(add_task):
    return [add_task(*item) for item in DEFAULT_TASKS]
