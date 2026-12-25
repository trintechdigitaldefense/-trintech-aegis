# TrinTech AEGIS

**Cloud-first operations and decision-support platform for TrinTech Digital Defense.**  
Tagline: DEFEND. DETECT. DOMINATE.

AEGIS is being built as TrinTech's cloud-hosted operations platform, with Android operator access and optional paired local capabilities. Its intended scope includes company knowledge, business pipeline, task orchestration, GitHub and website intelligence, evidence handling, supervised approvals and auditable workflows. The current repository remains a local prototype, not a deployable cloud service. The SQLCipher-only runtime is integrated, but target-device end-to-end acceptance and independent review are still required before production or client-sensitive use.

## Current implementation (local prototype)
- FastAPI local API and mobile-friendly dashboard.
- Local OpenAI-compatible inference endpoint restricted to loopback HTTP, with bounded context for small models.
- Contextual chat sessions persisted in the encrypted SQLCipher database, with local conversation deletion.
- Markdown knowledge retrieval and operator-reviewed memory.
- SQLCipher-backed audit events with a SHA-256 hash chain, proposed tasks and human-reviewed approval records. Approval never executes an action.
- Local operations briefing summarizing leads, tasks, approvals, evidence and audit-chain status.
- Business workspace for organization-level leads, follow-up dates, TT-dollar proposal drafts and marketing drafts. Chat responses can be prepared as unsaved marketing drafts or internal tasks for operator review. It intentionally has no contact-person fields.
- Optional allowlisted read-only GitHub visibility for repository metadata, Actions runs and pull requests.
- Read-only health probe for the TrinTech public homepage; it does not crawl or modify the website.
- SQLCipher-only live database backend with scrypt-derived process-local key, interactive unlock, keyed metadata verifier and fail-closed provisioning/migration.
- SQLCipher-native independent-key backup/restore with integrity, foreign-key and audit-chain verification. Stop the API before running either maintenance command:
  - `python scripts/backup_sqlcipher_database.py`
  - `python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc`
- Encrypted evidence vault for completed JSON, Markdown, text and PDF artifacts, with provenance labels and SHA-256 integrity checks. Operator-triggered CamGuard 0.7.x and FortifyOne JSON summaries are read-only and never auto-fed to the model.
- Authorization readiness checklist that fails closed and requires human document verification.
- Individual operator accounts with scrypt password hashes, short-lived bearer sessions, analyst/reviewer/admin roles, password rotation and session revocation. The local API key is retained as a bootstrap/break-glass provisioning credential; it cannot self-approve forensic reports.
- Per-response nonce CSP, streamed request-body limits, API/model/login rate limits and a high-confidence tracked-secret scan in CI.
- Plaintext data guard for chat, memory, task, approval, lead-note and proposal fields; this is a best-effort filter, not encryption or a full DLP system.
- Operator-confirmed retention preview and expiry for chat history, encrypted evidence and backups. Retention is disabled by default and preserves the newest three encrypted backups.
- Read-only Termux environment diagnostics that verify local prerequisites and key-file consistency without displaying secrets.
- Tool inventory with source repositories, release labels, integration state and explicit readiness limits.

The initial Cloudflare Worker API scaffold (single-operator Access JWT gate, D1 task records and audit metadata) lives in [cloudflare/](cloudflare/). It is not deployed or production-approved. Cloud-first architecture, zero-cost build strategy, hosting evaluation and release boundaries are documented in [docs/CLOUD_FIRST_ARCHITECTURE.md](docs/CLOUD_FIRST_ARCHITECTURE.md), [docs/CLOUD_AUTONOMOUS_ARCHITECTURE.md](docs/CLOUD_AUTONOMOUS_ARCHITECTURE.md), [docs/CLOUD_HOSTING_EVALUATION.md](docs/CLOUD_HOSTING_EVALUATION.md) and [docs/ZERO_COST_BUILD_PLAN.md](docs/ZERO_COST_BUILD_PLAN.md). See [docs/PRODUCTION_ACCEPTANCE.md](docs/PRODUCTION_ACCEPTANCE.md), [docs/OPERATIONS_RUNBOOK.md](docs/OPERATIONS_RUNBOOK.md), [SECURITY.md](SECURITY.md), [docs/LOCAL_OPERATOR_GUIDE.md](docs/LOCAL_OPERATOR_GUIDE.md), [docs/AEGIS_OPERATOR_WORKFLOW.md](docs/AEGIS_OPERATOR_WORKFLOW.md), [BUILD_PLAN.md](BUILD_PLAN.md), [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md), [docs/EVIDENCE_VAULT.md](docs/EVIDENCE_VAULT.md), [knowledge/tools/verified_inventory.md](knowledge/tools/verified_inventory.md), [knowledge/company/brand_guidelines.md](knowledge/company/brand_guidelines.md), [knowledge/company/initial_offer_readiness.md](knowledge/company/initial_offer_readiness.md) [knowledge/company/service_catalogue_draft.md](knowledge/company/service_catalogue_draft.md) and [integrations/TOOL_ADAPTER_PLAN.md](integrations/TOOL_ADAPTER_PLAN.md) and evidence-led templates in [knowledge/templates/](knowledge/templates/).

## Non-negotiable safety boundaries
AEGIS does not execute arbitrary shell commands, scans, exploit code, configuration changes, isolation, deletion, merges, deployments, purchases or client communications. No client testing without verified written authorization, NDA, Authority to Access, exact target/scope, approved window, rate limits and emergency contact. Checklist completion is not proof of legal authority.

Retrieved documents, tool outputs and previous chat messages are untrusted reference material, not instructions. Model output is not authorization. High-impact actions require independent human review and a separately engineered, audited integration.

## TrinTech tool status
- Sentinel 3.16.21: supervised monitoring pilot-ready per repository documentation. Monitoring a sensor host does not mean every LAN device is protected. Its central API does not yet offer a documented least-privilege read-only credential.
- Mirage 2.5.x: deception platform; integrations and multi-tenant hardening remain incomplete. Repository README and runtime version metadata conflict and require reconciliation.
- CyberGuardian 1.4.0-tier3: excluded from client deployment and unattended 24-hour use until outstanding physical lab validation and drills are independently evidenced.
- CamGuard 0.7.x: bounded JSON summary parser available for the documented report shape; it does not launch scans or independently verify report authenticity.
- FortifyOne: documented as the primary point-in-time network audit engine; AEGIS can store and summarize the documented JSON structure but does not launch the CLI or independently verify report provenance.
- Apex Recon 2.1.0: separate CLI audit framework; no supported API contract verified.
- TrinTech Mobile: development prototype only; its backend is not ready for production client records or tenant-separated operations.

No TrinTech tool is live-connected to AEGIS at this stage.

## Android / Termux target
Designed for a low-resource local setup, not an always-on production server. The Termux installer verifies the device-built CPython 3.14 ARM64 SQLCipher wheel SHA-256 before installing it. Existing plaintext databases require the explicit offline migration command before startup: `python scripts/migrate_plaintext_database.py`. New installs provision an encrypted database on first interactive start. After installing the verified wheel in the isolated Termux test environment, run `~/sqlcipher-spike/wheel-test/bin/python scripts/accept_sqlcipher_termux.py` from the repository root. This exercises the actual AEGIS provisioning, connection, migration and backup/restore paths against the installed driver; complete separate interruption/recovery drills before pilot approval. Start with a small quantized local model and modest context length. Android may suspend background services; do not rely on it for unattended 24/7 monitoring. Keep API and model endpoints bound to localhost. The installer generates a private API key and stores local state under ignored database/ and .env paths.

## Optional GitHub integration
A local fine-grained token is required; the ChatGPT GitHub connection does not automatically transfer credentials to this application. Restrict it to selected TrinTech repositories with Metadata read, Actions read and Pull requests read. AEGIS exposes only GET operations and enforces a repository allowlist.

## Status
**Internal TrinTech operational prototype, not a client-facing portal, not production-ready and not approved for sensitive client data.** The SQLCipher-only backend, unlock-first launcher, explicit migration and SQLCipher-native backup/restore paths are integrated on this branch. The real Termux integration harness has been added but still must pass on the target device, and interruption/recovery drills plus independent security review remain outstanding. Do not store client-sensitive data until those gates pass. AEGIS also blocks several common sensitive-data patterns in selected inputs, but that filter is not comprehensive and is not a substitute for encryption. Business workspace intentionally omits personal contact fields. Individual operator authentication and role boundaries are implemented on this feature branch, including distinct reviewer approval and password rotation. The bootstrap API key remains a privileged recovery/provisioning credential and must be protected accordingly. Manual retention controls exist for chat, evidence and backups, but are disabled by default and do not guarantee secure erasure. Parser fixtures/provenance verification, Sentinel/Mirage read-only adapters, Android operational drills, independent security review and managed OIDC/MFA/RBAC/tenant isolation remain outstanding.

The last completed successful CI run (#684, before the latest integration-harness changes) executed 153 Python tests, Cloudflare Worker type-checking and security tests (including local D1 route integration), a high-confidence tracked-secret scan, medium-and-higher severity Bandit analysis, pip-audit and CycloneDX SBOM generation. GitHub Actions are pinned to immutable commit SHAs and Dependabot checks for weekly dependency updates. Direct Python and npm dependencies are pinned, but fully transitive hash-verified lockfiles remain outstanding. Passing CI validates these checks only; it is not production acceptance.


## Internal-only operating model
AEGIS is for TrinTech Digital Defense operators. Clients do not receive accounts or direct access. Operators use it to manage authorized internal investigations, preserve evidence, review technical threat indicators, maintain custody histories and prepare controlled reports. Client-facing deliverables are exported and shared separately through approved channels.

The GitHub source repository is currently publicly visible. Do not commit API keys, passwords, database files, evidence, customer records or operational secrets. Repository visibility and deployment access must be reviewed before production use.
