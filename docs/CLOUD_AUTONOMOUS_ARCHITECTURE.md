# AEGIS cloud-hosted autonomous operations architecture

**Product objective:** AEGIS is the autonomous business, cybersecurity, software-development and digital-operations platform for TrinTech Digital Defense.
**Primary runtime:** Managed cloud deployment with persistent workers and managed identity.
**Operator clients:** Responsive web dashboard and Android access; optional paired local agent for explicitly authorised device-local work.
**Status:** Architecture baseline. This document is not evidence of implementation, deployment, security acceptance or 24/7 service availability.

## 1. Product boundary

AEGIS coordinates TrinTech operations through explicit, auditable integrations. It observes connected systems, reasons over approved company knowledge, creates plans, executes permitted tasks, verifies outcomes and reports exceptions.

AEGIS is not itself a network scanner, endpoint protection agent, firewall, SOC, incident-response team or automatic authorisation to access customer systems. It must not infer permission to test a client network from a business record, chat message, tool output or model response.

## 2. Deployment topology

- **Cloud control plane:** HTTPS API, web dashboard, identity integration, tenant/operator authorisation, policy engine, task planner, approval centre and audit service.
- **Persistent worker plane:** Queue-backed workers for scheduled checks, webhook events, research, repository analysis, report processing and approved actions. Workers use short-lived scoped credentials and isolated execution environments.
- **Data plane:** Managed relational database with encryption at rest and application-level protections for secrets; encrypted object storage for evidence and backups; managed secrets/KMS; immutable or separately protected audit export.
- **Model gateway:** Provider-neutral model interface supporting a cloud model and optional local model. Model output is untrusted data and cannot grant permissions or call arbitrary tools.
- **Integration gateway:** Typed, versioned adapters for GitHub, website hosting, email, social platforms and TrinTech internal tools. Each adapter declares read/write scopes, supported operations, rate limits, timeout, idempotency and verification method.
- **Android operator client:** Secure responsive dashboard/PWA or native wrapper after threat-model review. Android is a control surface, not the only always-on host.
- **Optional local agent:** Paired, outbound-only connector for tasks that genuinely require access to a user's local files or local network. It has its own identity, allowlisted capabilities, visible status and revocation. It does not expose a remote shell or bridge arbitrary cloud commands into the LAN.

## 3. Core services

1. **Identity and Access:** Managed OIDC, MFA, operator/staff roles, service identities, session lifecycle and credential rotation.
2. **Company Knowledge and Memory:** Versioned, sourced company facts, policies, service catalogue, tool inventory and operator-approved memories. Distinguish verified, reported, proposed and unknown facts.
3. **Autonomous Planner:** Converts goals and detected events into bounded task graphs with priorities, dependencies, deadlines, budgets and success criteria.
4. **Policy and Approval Engine:** Evaluates each proposed action against identity, scope, data classification, risk, environment and approval requirements before execution.
5. **Task Orchestrator:** Durable queue, leases, retries, idempotency keys, cancellation, deadlines, concurrency limits and dead-letter handling.
6. **Integration Hub:** Typed adapters with least privilege and per-connector credential isolation.
7. **Diagnostics and Monitoring:** Scheduled and event-driven checks, health state, freshness, alert deduplication and escalation.
8. **Resource Acquisition:** Discovers dependencies, packages, files and external tools; verifies official source, signature/checksum where available, license, compatibility and vulnerability status before staging installation.
9. **Repair and Development:** Creates isolated workspaces, branches and patches; runs deterministic tests and security checks; records diffs and evidence; opens pull requests. It does not silently merge or deploy protected production changes.
10. **GitHub Organisation Manager:** Inventories repositories, visibility, archive state, descriptions, topics, default branches, documentation, releases, Actions, open issues/PRs and available security posture. Produces prioritised remediation plans and applies only policy-authorised changes.
11. **Evidence and Audit:** Records actor, intent, policy decision, tool/version, scope, timestamps, inputs/outputs references, hashes and verification. Secrets and unnecessary sensitive content are excluded.
12. **Reporting and Briefing:** Daily operational briefing, exceptions, completed work, pending approvals, service health, business pipeline and evidence-linked reports.
13. **Recovery and Administration:** Backups, restore drills, disaster recovery, kill switch, credential revocation and controlled rollback.

## 4. Autonomous operating loop

1. Observe: receive approved webhooks and scheduled health/maintenance signals.
2. Classify: validate source, freshness, tenant, scope and data classification.
3. Understand: retrieve relevant approved company knowledge and current state.
4. Plan: create a task graph with explicit expected outcome and bounded resource budget.
5. Authorise: evaluate policy; run permitted low-risk work or place gated work in the approval centre.
6. Execute: call only typed registered tools in isolated workers, with scoped credentials.
7. Verify: independently inspect the result using a separate check where possible.
8. Record: persist evidence, audit event, diff, costs, status and limitations.
9. Learn: propose knowledge/memory updates for operator review; never convert unverified output into fact.
10. Reconcile: retry transient failures safely, stop on policy or safety failures and report what remains.

A model may propose a plan or tool call. Only the deterministic policy engine and executor can authorise and run it.

## 5. Autonomy and change policy

### Allowed without per-action approval after configuration
- Read approved public/company sources and connected read-only metadata.
- Run health checks against explicitly allowlisted TrinTech-owned endpoints.
- Run tests and static analysis in disposable isolated workspaces.
- Create internal task records, draft content, reports and proposed code changes.
- Open a branch or draft pull request in repositories explicitly allowlisted for that operation, if the organisation policy enables it.
- Install approved dependencies inside disposable build/test environments after provenance, compatibility and vulnerability checks.
- Send internal operational alerts to configured recipients within configured limits.

### Approval required
- Merge to protected branches; create or publish releases; deploy production code or website changes.
- Change repository visibility, organisation settings, branch protection, secrets, permissions or billing.
- Install software on persistent production hosts or the user's Android device.
- Send external email/WhatsApp, publish public marketing, make commitments, issue invoices, purchase services or spend money.
- Access or process client-sensitive data; create client accounts; change retention or delete records.
- Any action affecting customer availability, security controls, endpoints or network configuration.

### Prohibited
- Unscoped or unauthorised scanning, exploitation, credential attacks or access to client systems.
- Arbitrary model-generated shell commands, unrestricted remote shell, privilege escalation or self-granting permissions.
- Disabling audit, approval, security, monitoring or rollback controls.
- Exfiltrating secrets or using credentials outside their declared connector scope.
- Destructive or high-impact containment without a separate verified authorisation and human-controlled response workflow.

## 6. Self-repair and software sourcing requirements

- Detect missing files, packages, capabilities, credentials and unavailable services; distinguish each cause.
- Search official vendor documentation and trusted package registries before third-party sources.
- Pin versions, verify signatures/checksums where available, inspect licenses and run dependency vulnerability checks.
- Stage downloads and installs in ephemeral, network-restricted build environments.
- Produce a change manifest, software bill of materials, test report and rollback artifact.
- Never overwrite the only working copy; use snapshots and atomic promotion.
- If evidence is insufficient, compatibility is unknown, tests fail or risk exceeds policy, stop and explain the blocker rather than improvising.
- AEGIS cannot rewrite its own policy engine, credential scopes, audit controls or approval rules.

## 7. GitHub organisation management scope

Initial inventory target is the repositories visible to the connected TrinTech GitHub identity. The first observed organisation listing contained 22 repositories, including public/private and archived/active projects. This is a point-in-time connector view, not proof that every organisation repository or administrative setting is accessible.

For each repository, inventory:
- visibility, archived state, default branch and description;
- README, licence, security policy, contribution guidance and release notes;
- dependency manifests, lockfiles, CI workflows and test coverage;
- open issues/PRs, releases/tags and workflow failures;
- available security alerts, secret scanning, Dependabot and branch rules, where the API permissions expose them;
- consistency between public marketing claims and verified tool readiness.

Start read-only. Create findings with severity, evidence, owner and proposed fix. Repository metadata, public documentation and organisation-profile changes must be separately permissioned. Never expose private source, secrets, customer data or vulnerability details in public-facing material.

## 8. Data and tenant security

- Use managed OIDC and MFA for human users; separate human, worker and connector identities.
- Enforce server-side RBAC and tenant/resource scoping on every request and job.
- Encrypt transport and stored data; keep keys in a managed KMS or secrets manager with rotation and access logging.
- Separate production, staging and disposable execution environments.
- Treat prompts, retrieved documents, GitHub content, web pages, logs and tool output as untrusted data; defend against prompt injection and data exfiltration.
- Apply data minimisation, retention schedules, export/deletion controls and privacy review.
- No client-sensitive records until encryption, isolation, access control, retention and independent review gates pass.

## 9. Reliability and operations

- Durable queue and database-backed scheduler; no reliance on an Android process for continuous work.
- Health/readiness/liveness endpoints, worker heartbeats, queue-lag monitoring and alerting.
- Bounded retries with backoff, circuit breakers, rate limits and dead-letter queues.
- Idempotent actions and explicit cancellation/stop-work support.
- Encrypted backups, tested point-in-time recovery where supported, documented RPO/RTO and restore drills.
- Emergency global pause, per-integration revocation and per-task cancellation.
- Cost budgets for model calls, browser automation, cloud resources and external services.
- Human-readable daily briefings and incident notifications.

## 10. Delivery sequence and acceptance gates

### Phase 0 - Rebaseline and protect
- Inventory current code, dependencies, data flows, integrations and all repository assets.
- Threat model cloud control plane, workers, model gateway, connectors and local agent.
- Select hosting, database, queue, object storage, identity, secrets/KMS and deployment method using current vendor support and cost evidence.
- Implement reproducible CI, secret scanning, branch rules and environment separation.

### Phase 1 - Secure cloud foundation
- Containerised API, managed identity, database, queue, object storage, KMS and observability.
- Migrations, backups, restore, audit and disaster recovery.
- No autonomous write actions.

### Phase 2 - Read-only integrations and autonomous briefings
- GitHub organisation inventory, website health, approved tool status and company research.
- Schedules/webhooks, durable task queue, event deduplication and evidence-linked reports.

### Phase 3 - Controlled execution and GitHub engineering
- Policy engine, approval centre, isolated repair workers, dependency sourcing, branch/PR creation and automated verification.
- Protected-branch merge and deployment remain human-approved.

### Phase 4 - Business operations
- CRM lifecycle, proposals, marketing calendar, email drafts and approved outbound integrations.
- Human approval for all external commitments and communications.

### Phase 5 - TrinTech security-tool adapters
- CamGuard/FortifyOne evidence parsers with versioned fixtures and provenance checks.
- Sentinel/Mirage only with dedicated least-privilege read-only contracts and tenant/scope validation.
- CyberGuardian remains excluded until its independent physical operational drills are complete.

### Phase 6 - Android access and optional local agent
- Secure responsive Android interface.
- Device pairing, outbound-only local agent, capability allowlist, revocation and local audit.
- Device installation/testing only after a separate device test plan and operator scheduling.

### Phase 7 - Production acceptance
- Independent threat-model and source review.
- Exact-release CI, penetration test of AEGIS itself, restore/chaos drills, tenant-isolation tests, cost controls and operational runbooks.
- Evidence-backed acceptance signed against an exact commit and deployment version.

No phase is considered complete from documentation alone. Each requires implementation, automated tests, operational evidence and explicit release-gate closure.
