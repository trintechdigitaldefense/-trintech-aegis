# AEGIS complete-build plan

**Owner:** TrinTech Digital Defense  
**Target:** Local-first Android/Termux assistant first; optional managed service later.  
**Primary rule:** Build and verify the agent before asking the operator to install or test it.

## What AEGIS is meant to manage

### 1. TrinTech business operations
- Maintain the approved company knowledge base and source-of-truth service catalogue.
- Track leads, enquiries, follow-ups, proposals, engagement milestones and internal tasks.
- Draft quotations, proposals, client updates and business reports for operator review.
- Maintain a brand/content calendar and prepare website, social and marketing drafts.
- Track website and repository health, deployment status and documentation changes.
- Never send messages, publish content, issue invoices, accept clients or spend money without explicit approval.

### 2. Cybersecurity operations
- Maintain a versioned inventory of TrinTech security tools and their real readiness boundaries.
- Ingest completed reports and monitoring evidence with source, timestamp, scope and integrity metadata.
- Summarize findings, prioritize remediation and draft client-safe reports.
- Triage monitoring alerts, identify stale telemetry and prepare escalation notes.
- Track client authorization, ROE, NDA, Authority to Access, targets, exclusions, window, rate limits and emergency contacts.
- Never launch scans or containment actions from model-generated commands.

### 3. Knowledge and memory
- Search the curated company/tool/policy knowledge base.
- Keep local conversation history and operator-approved persistent memories.
- Keep proposed memories separate from approved memories.
- Preserve source and confidence labels; never silently turn guesses into company facts.
- Provide local deletion and backup/restore controls before storing sensitive records.

### 4. Tool and repository management
- Read GitHub repository metadata, Actions, releases and pull requests through a least-privilege read-only connection.
- Review source and propose changes with evidence.
- Add tool adapters only after each target has a documented schema, dedicated credential, tenant/scope controls, rate limits and integration tests.
- Keep tool writes, deployments, merges, scans and disruptive actions disabled until a separately reviewed approval system exists.

## Build status

### Foundation implemented
- Local FastAPI service and mobile-friendly dashboard.
- Loopback-only local inference client with bounded prompt context for small models.
- Local API key authentication, security headers, request-size limits and per-minute model request limit.
- Contextual conversation history, local deletion and operator-reviewed persistent memory.
- Knowledge retrieval that skips symlinks, hidden/private/client directories and oversized files.
- Task queue, approval records and authorization readiness checklist. Approval does not execute actions.
- SHA-256 chained audit log with a local integrity-verification endpoint; chain is tamper-evident, not externally signed.
- Local operations briefing for leads, follow-ups, tasks, approvals, evidence and audit-chain status.
- Local business pipeline: organization-level leads, follow-up tracking, TT-dollar proposal drafts and marketing drafts. No client contact fields or outbound send/publish actions.
- Optional allowlisted read-only GitHub integration for repository metadata, Actions and pull requests.
- Fixed-domain read-only website health check for the TrinTech homepage.
- Password-encrypted SQLite backups and offline restore with pre-restore backup.
- Encrypted evidence vault for completed JSON/Markdown/text/PDF artifacts, provenance labels and SHA-256 checks. Operator-triggered, bounded CamGuard 0.7.x and documented FortifyOne JSON summaries are read-only and never auto-fed to the model.
- Versioned TrinTech tool inventory and source-based adapter plan.
- Read-only Termux environment diagnostics (`scripts/doctor.py`).
- 53 automated Python, dashboard JavaScript, safety, workspace, backup, evidence, report-parser and website tests.
- CI Bandit static analysis, pip-audit vulnerability scanning and CycloneDX SBOM summary generation.

### Remaining before the first operator installation
1. Finish and verify CI against the latest commit.
2. Add retention, secure deletion and a decision on live SQLite at-rest encryption.
3. Validate CamGuard/FortifyOne parsers against representative versioned output fixtures and independently verify report provenance; add other parsers only after stable schemas exist.
4. Build the Sentinel read-only export path. Current central API master credentials also grant enrollment/revocation, so AEGIS must not use them as read-only credentials.
5. Build the Mirage read-only export path. Its health-report routine refreshes local heartbeat/mesh state and is not a pure read; reconcile the README/runtime version mismatch.
6. Extend business workflows with lead-stage editing, follow-up reminders, service catalogue controls and reporting.
7. Add stronger request streaming limits, dependency pinning/SBOM, restore drills and an independent code/security review.
8. Keep multi-user/client work disabled until managed OIDC/MFA, staff RBAC, tenant isolation, encrypted live storage, audit retention and recovery have been independently validated.

## Delivery phases

| Phase | Deliverable | Gate |
|---|---|---|
| 0 | Local assistant foundation | Core CI passes; local API protected; no arbitrary execution |
| 1 | Evidence and read-only tool visibility | Adapters tested against fixtures and isolated lab instances |
| 2 | Business operations and brand workspace | Draft-only workflows; operator approval before external actions |
| 3 | Client engagement workspace | RBAC, tenant isolation, verified authorization documents, privacy controls |
| 4 | Supervised security operations | Alert triage, escalation, evidence integrity, staffed coverage and recovery drills |
| 5 | Optional managed deployment | OIDC/MFA, TLS, encrypted storage, backup/restore, monitoring and independent acceptance |

## First service workflow to support

Prioritize the initial TrinTech offer rather than trying to automate every service at once: an authorized client-network audit using FortifyOne as the documented primary audit engine, with the Sentinel + Mirage supervised protection pilot as a separate post-audit layer. CamGuard remains the specialized CCTV assessment tool. Do not market unattended 24/7 response or CyberGuardian client deployment while their documented gates remain open.

## Hardware and service limits

A 4 GB Android device can host a small quantized model and lightweight local API, but it is not a reliable always-on server or enterprise SOC. Android may suspend processes, local storage may be lost, and small models have limited reasoning capacity. Keep long-running monitoring on supported always-on hosts and keep human coverage commitments explicit.
