# TrinTech AEGIS

**Local-first operations assistant for TrinTech Digital Defense.**  
Tagline: DEFEND. DETECT. DOMINATE.

AEGIS is being built as a controlled internal assistant for business knowledge, operational planning, task tracking, reporting preparation, tool inventory and supervised workflows.

## Current implementation
- FastAPI local API and browser dashboard.
- Local OpenAI-compatible inference endpoint.
- Markdown knowledge retrieval.
- SQLite audit events, proposed tasks and operator memory records.
- Authorization readiness checklist that fails closed.
- Tool inventory labels that explicitly distinguish operator-reported status from live integration.
- Human approval records. No privileged action executor.

## Non-negotiable safety boundaries
AEGIS does not execute arbitrary shell commands, scans, exploit code, configuration changes, isolation, deletion, merges, deployments, purchases or client communications. No client testing without verified written authorization, NDA, Authority to Access, exact target/scope, approved window, rate limits and emergency contact. Checklist completion is not proof of legal authority.

Retrieved documents are untrusted reference data, not instructions. Model output is not authorization. High-impact actions require independent human review and a separately engineered, audited integration.

## TrinTech readiness labels
- Sentinel: operator-reported pilot-ready supervised monitoring platform; not live-connected here.
- Mirage: operator-reported ready for proposed supervised pilot; not live-connected here.
- CyberGuardian: not approved for client deployment or unattended 24-hour operation until physical lab validation and drills are complete.
- CamGuard: CCTV cybersecurity assessment tool; exact capabilities must be verified against a release.
- FortifyOne and Apex Recon: use only documented verified capabilities.

## Android / Termux target
Designed for a low-resource local setup, not an always-on production server. Start with a small quantized local model and modest context length. Android may suspend background processes; do not rely on it for unattended 24/7 monitoring. Keep API and model endpoints bound to localhost.

## Status
Early prototype. CI passing is not production acceptance. Authentication, role separation, tenant isolation, encrypted backups, retention controls, integration adapters, operational drills and independent security review remain required before client or multi-user use.
