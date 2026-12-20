# AEGIS capability roadmap

## Core assistant
- Local model interface with clear offline/degraded mode.
- Company knowledge retrieval with source labels.
- Persistent operator-approved memory.
- Conversation history with retention controls.

## Operations
- Task and project tracking.
- Tool inventory with integration health and last verified time.
- Client enquiry and proposal workflow only after access control and privacy design.
- Report templates with evidence provenance and confidence labels.
- Monitoring alert triage and escalation queues.

## Governance and safety
- Authorization readiness workflow.
- Human approval queue for high-impact actions.
- Immutable or tamper-evident audit export.
- Role-based access, session security, secrets management and backups.
- No arbitrary shell or model-generated code execution.

## Deployment targets
- Android/Termux local mode for personal use and low-resource inference.
- Optional separate managed server for multi-user operations, monitoring ingestion and reliable scheduling.
- Keep all listeners loopback-only until authentication, TLS, firewalling, tenant isolation and deployment review are complete.
