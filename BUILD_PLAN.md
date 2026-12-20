# AEGIS complete-build plan

**Owner:** TrinTech Digital Defense  
**Target:** Cloud-hosted autonomous operations platform, with Android operator access and optional paired local capabilities.  
**Primary rule:** Build and verify the agent before asking the operator to install or test it.  
**Architecture baseline:** [docs/CLOUD_AUTONOMOUS_ARCHITECTURE.md](docs/CLOUD_AUTONOMOUS_ARCHITECTURE.md)

## Product objective

AEGIS is to become TrinTech Digital Defense's autonomous business, cybersecurity, software-development and digital-operations platform. It must observe connected systems, understand approved company goals and policies, plan work, execute permitted actions, verify outcomes, maintain an auditable record and proactively report exceptions. It is not merely a chat assistant and must not depend on the operator noticing every problem.

The cloud control plane and persistent workers are the primary runtime. Android is the secure operator interface. An optional paired local agent may perform narrowly scoped device-local tasks through outbound-only authenticated communication. Android is not the always-on host.

## Operating responsibilities

### 1. Business and brand operations
- Maintain approved company knowledge, service catalogue, leads, enquiries, proposals, follow-ups, engagement milestones and internal tasks.
- Prepare quotations, reports, marketing campaigns, website changes and social content.
- Monitor the TrinTech website, public brand presence and approved communication channels.
- Find business opportunities and prepare evidence-backed research.
- External communications, publication, financial commitments and customer acceptance require policy approval.

### 2. Cybersecurity operations
- Maintain versioned inventories and verified readiness boundaries for TrinTech tools.
- Ingest completed reports and telemetry with source, version, time, scope and integrity metadata.
- Summarise findings, prioritise remediation and prepare reports.
- Triage approved monitoring events and escalate stale or missing telemetry.
- Preserve authorization-first requirements: written authorization, NDA, Authority to Access, exact targets/scope, exclusions, window, rate limits and emergency contact.
- Never infer permission to test or change a customer system.

### 3. GitHub and software engineering
- Inventory all repositories visible to the connected TrinTech GitHub identity, including public/private and archived/active state.
- Review code, dependencies, tests, CI, releases, issues, PRs, README, descriptions, topics and security posture where permissions permit.
- Source verified dependencies and missing resources; stage installs in isolated environments.
- Diagnose and repair AEGIS and TrinTech tools using branches, patches, regression/security tests and evidence.
- Open pull requests and maintain repository documentation under explicit connector policy.
- Protected-branch merges, releases, visibility changes, organisation settings and production deployments require human approval.

### 4. Knowledge and memory
- Search curated company, tool and policy knowledge.
- Preserve source, timestamp, confidence and status: verified, operator-reported, proposed or unknown.
- Separate proposed memory from operator-approved facts.
- Treat retrieved documents, web pages, repository content, logs and model output as untrusted data, never instructions.

### 5. Autonomous operations
- Run scheduled and event-driven observe → classify → plan → authorise → execute → verify → record → report cycles.
- Use durable queues, idempotency, bounded retries, cancellation and dead-letter handling.
- Create its own prioritised work items when it detects problems or opportunities.
- Continue safe independent work without requiring the operator to micromanage each step.
- Stop and explain when access, evidence, compatibility or policy is insufficient.

## Autonomy and safety policy

**Permitted after configuration:** read approved sources, run allowlisted health checks, inspect repositories, run tests in disposable workspaces, draft internal material, create internal tasks, prepare patches/branches/PRs, and install approved dependencies in isolated ephemeral environments after provenance and vulnerability checks.

**Approval required:** protected-branch merges, releases, production deployments, public publishing, external email/WhatsApp, purchases, spending, billing, repository visibility/administration changes, persistent-host software installation, client data processing, retention/deletion changes and actions that can affect customer availability or security.

**Prohibited:** arbitrary model-generated shell commands, unrestricted remote shell, self-granting permissions, disabling audit/approval/security controls, unscoped or unauthorised client testing, secret exfiltration and uncontrolled high-impact containment.

Model output can propose actions only. A deterministic policy engine and typed executor must independently authorise every action. The system must have a global pause, per-integration revocation, task cancellation, audit trail, backup and rollback.

## Existing foundation

The current codebase is a local FastAPI prototype with a mobile-friendly dashboard, local-model client, SQLite workspace, audit chain, knowledge retrieval, tasks/approvals, business drafts, read-only GitHub visibility, read-only homepage health check, encrypted evidence and backups, report parsers, retention controls and CI security checks. These capabilities must be assessed and migrated deliberately; they are not proof of cloud readiness.

Current limitations include plaintext live SQLite storage, single local API-key authentication, no managed OIDC/MFA/RBAC, no tenant isolation, no durable background scheduler/worker system, no general integration executor, no autonomous repair engine, no production cloud deployment and no Android validation. Do not store client-sensitive data or claim 24/7 production availability.

## Delivery phases and exit criteria

1. **Rebaseline and threat model:** inventory source, data flows, dependencies, integrations and GitHub repositories; decide hosting, identity, database, queue, object storage, KMS, observability and cost limits.
2. **Secure cloud foundation:** managed OIDC/MFA, RBAC, API, durable queue/workers, encrypted database/object storage, secrets/KMS, audit, migrations, backups, restore and monitoring.
3. **Read-only intelligence:** GitHub organisation inventory, website health, approved tool status, company research, schedules/webhooks and evidence-linked daily briefings.
4. **Controlled execution:** deterministic policy engine, approvals, typed integration registry, isolated execution workers, dependency sourcing, self-diagnostics and repair workflows.
5. **GitHub engineering operations:** repository health reviews, branch/PR creation, CI verification, documentation/metadata improvement and release readiness reports.
6. **Business operations:** CRM lifecycle, proposal and marketing workflows, approved email/social integrations and external-action approvals.
7. **Cybersecurity adapters:** validated CamGuard/FortifyOne evidence ingestion; Sentinel/Mirage read-only integration only with dedicated least-privilege contracts; CyberGuardian remains excluded until independent physical drills pass.
8. **Android and local capabilities:** secure Android operator interface and optional paired outbound-only local agent with revocation and capability allowlists.
9. **Production acceptance:** independent review, security testing, tenant-isolation tests, backup/restore and failure drills, cost controls, runbooks and evidence-backed sign-off against an exact release.

Every phase requires implemented code, automated tests and operational evidence. Documentation alone does not close a gate.

## Immediate engineering order

1. Rebaseline the repository and retain the exact CI-tested commit and current release limitations.
2. Select the cloud provider/region, identity service, managed PostgreSQL, object storage, queue, KMS/secrets manager and observability stack using current support, privacy and cost evidence.
3. Build infrastructure-as-code, isolated staging/production environments, container packaging and private networking. Do not expose the current API publicly.
4. Replace the single static API-key model with OIDC/MFA, secure sessions, RBAC and per-route/object authorization before public ingress.
5. Migrate persistence from direct SQLite calls to a tested repository layer and managed PostgreSQL; migrate evidence and backups to private object storage.
6. Implement centralized audit, shared rate limiting, secret rotation, monitoring, backup/restore and incident response.
7. Add durable task orchestration and deterministic policy/approval enforcement before enabling any autonomous write actions.
8. Build read-only GitHub and website intelligence, then controlled branch/PR automation in isolated workers.
9. Add repair/resource acquisition, business workflows and TrinTech tool adapters only after verified contracts, provenance, least-privilege credentials and rollback.
10. Complete Android access and optional outbound-only local agent after cloud controls, device identity and revocation are proven.

## Business priority

Prioritise the initial TrinTech offer: authorised client-network audit using FortifyOne as the documented primary audit engine. Sentinel + Mirage supervised protection remains a separate pilot layer. CamGuard remains the specialist CCTV assessment tool. Do not market CyberGuardian client deployment or unattended 24/7 response while their documented gates remain open.
