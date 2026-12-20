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
- Local API key authentication, per-response nonce CSP, streamed API body ceilings, authenticated API request throttling and per-minute model request limit.
- Best-effort plaintext data guard for common email, phone, credential and private IPv4 patterns in chat, memory, task, approval, lead-note and proposal fields. This is not comprehensive DLP and does not replace encryption.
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
- Operator-confirmed retention preview and logical expiry for chat history, encrypted evidence and encrypted backups; disabled by default and retains the newest three backups. Flash-storage secure erasure is not guaranteed.
- Local operator runbook for device loss, incident response, backup/recovery, updates and model changes; vulnerability disclosure policy in `SECURITY.md`.
- Immutable GitHub Actions pins, weekly Dependabot update checks, high-confidence tracked-secret scanning, Bandit, pip-audit and CycloneDX SBOM generation.
- Latest fully verified CI run: 73 tests passed, one deprecation warning; tracked-secret scan, Bandit, pip-audit and CycloneDX SBOM generation all passed.
- Direct runtime, development and pip-audit dependencies are pinned to exact CI-tested versions. Full transitive hash-locking remains outstanding.

### Remaining before production approval
1. Implement and Android-validate live SQLite encryption (SQLCipher or an equivalent maintained solution), including key creation, rotation, migration and recovery. The live database is currently plaintext; no client-sensitive data is permitted.
2. Approve retention periods for every record class and extend tested export, expiry and deletion to business records and audit data. Current manual retention covers only chat, encrypted evidence and backups, is disabled by default and is logical deletion only.
3. Validate CamGuard/FortifyOne parsers against sanitized, versioned controlled-run fixtures; add adversarial cases and independent provenance verification. Parser acceptance is not proof of report authenticity or authorization.
4. Build Sentinel read-only export only after a dedicated least-privilege API role and documented read-only contract exist. Do not use central master credentials that also grant enrollment/revocation.
5. Build Mirage read-only export only after a pure read-only endpoint, version reconciliation and tenant/scope contract exist. Do not call its state-refreshing health-report routine as a read.
6. Complete service catalogue lifecycle, follow-up reminders and export/reporting. Current follow-up dates are tracked but no scheduler or external notification is active.
7. Generate a fully pinned, reproducible dependency lock (prefer hashes), configure repository-level secret scanning and branch protection/required checks, and obtain an independent source/security review. The connector currently cannot read or change the required repository administration settings.
8. Execute Android/Termux drills: reboot/background suspension, storage exhaustion, model crash/restart, network loss, API-key rotation, filesystem/symlink validation and clean-device backup/restore. These cannot be certified from GitHub CI.
9. Keep managed/multi-user/client work disabled until OIDC/MFA, staff RBAC, tenant isolation, TLS, encrypted live storage, audit retention, monitoring and disaster recovery are independently validated.
10. Keep Sentinel/Mirage disconnected and CyberGuardian excluded from client/unattended deployment until their separate integration and physical validation gates are evidenced.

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
