# AEGIS production acceptance and release gates

**Product:** TrinTech AEGIS  
**Target:** Cloud-hosted autonomous operations platform with Android operator access and optional paired local capabilities  
**Release posture:** Not production-approved. This document is the release control checklist, not a certification.

## Cloud-first architecture baseline

The target architecture is documented in [CLOUD_AUTONOMOUS_ARCHITECTURE.md](CLOUD_AUTONOMOUS_ARCHITECTURE.md) and the implementation/security sequence in [CLOUD_FIRST_ARCHITECTURE.md](CLOUD_FIRST_ARCHITECTURE.md). These documents define the intended design; neither is evidence of deployment or acceptance.

The current application is a local FastAPI + SQLCipher prototype. The SQLCipher-only connection boundary, unlock-first launcher, explicit offline plaintext migration and SQLCipher-native independent-key backup/restore are implemented on this branch. The real Termux driver acceptance harness and interruption/recovery drills remain pending. Keep the application private and limited to synthetic/non-sensitive internal data until those gates pass. Do not expose it publicly until OIDC/MFA, session security, authorization, managed persistence, secrets management, network controls, monitoring and recovery are implemented and tested.

## Release classes

- **Internal development:** May use synthetic data and controlled lab fixtures only.
- **Cloud operator pilot:** Requires cloud identity, authorization, managed data services, monitoring, backup/restore, incident response and independent review gates; Android client validation is separate.
- **Client-sensitive data:** Blocked until real-device SQLCipher acceptance, recovery drills, retention/deletion controls, privacy review, access control and independent security review are complete.
- **Client multi-tenant service:** Blocked until OIDC/MFA, staff/client RBAC, tenant isolation, TLS, central monitoring, incident response, privacy review and disaster recovery are independently tested.

## Gate A: cloud platform and identity

- [ ] Hosting provider, region, data flows, contractual terms and privacy assessment approved.
- [ ] Infrastructure-as-code and isolated development/staging/production environments.
- [ ] OIDC, MFA, secure session lifecycle, logout/revocation and per-route/object authorization.
- [ ] Managed PostgreSQL with private networking, TLS, migrations and tested point-in-time recovery.
- [ ] Private encrypted object storage for evidence, exports and backups.
- [ ] Secrets manager/KMS, service identities, credential rotation and emergency revocation.
- [ ] WAF/edge protections, ingress/egress controls and shared distributed rate limiting.
- [ ] Central monitoring, alerting, incident response and append-only audit export.
- [ ] Private model gateway and approved model-provider data/retention policy.
- [ ] Durable queue/workers with isolation, idempotency, cancellation and dead-letter handling before autonomous task execution.
- [ ] Android access and optional outbound-only local connector threat-tested and revocable.

## Gate B: source and supply chain

- [x] Automated Python and dashboard checks run in GitHub Actions.
- [x] Bandit medium-and-higher severity scan.
- [x] pip-audit and CycloneDX SBOM generation in CI.
- [x] Pin direct runtime, development and pip-audit dependencies to exact CI-tested versions.
- [ ] Generate a fully transitive, hash-verified lockfile and validate it on Android/Termux.
- [x] Pin third-party GitHub Actions to immutable commit SHAs and add weekly Dependabot update PRs for Actions and Python packages.
- [x] Add a high-confidence tracked-text secret scan to CI.
- [ ] Enable GitHub repository-level secret scanning, branch protection/rulesets and required status checks. The current GitHub connection cannot read or change the required administration settings.
- [ ] Independent source review covering API authorization, filesystem boundaries, SQLite concurrency, prompt injection and supply-chain risks.

## Gate C: prototype application security

- [x] Individual local operator accounts, password hashing, expiring sessions, analyst/reviewer/admin roles and session revocation; bootstrap API key retained as privileged recovery/provisioning credential.
- [x] Report approval requires a distinct authenticated reviewer identity; reviewer/admin role required for approval and PDF release.
- [x] Loopback-only service/model endpoint and per-response nonce CSP.
- [x] Bounded model context, retrieval filtering and no arbitrary command execution.
- [x] Request Content-Length limits, evidence size cap, model request throttling and browser security headers.
- [x] Enforce streamed request-body limits even when Content-Length is absent or false; add authenticated API and model-request rate limits.
- [x] Replace inline dashboard script/style allowances with per-response nonce CSP; unsafe-inline is disabled.
- [x] Add best-effort plaintext data checks for common emails, phone numbers, credentials and private IPv4 ranges in selected workspace fields. This is not comprehensive DLP and does not replace database encryption.
- [x] No cookie-authenticated or cross-origin mode is enabled; CSRF/origin controls remain a prerequisite before either is introduced.
- [ ] Verify filesystem permissions and symlink/path handling on real Android shared/private storage.
- [x] Authenticated operator logout and password rotation with session revocation.
- [ ] Add safe bootstrap API-key rotation/recovery and operator suspension/revocation administration.

## Gate D: data protection and lifecycle

The local SQLCipher runtime in [DATABASE_ENCRYPTION_PLAN.md](DATABASE_ENCRYPTION_PLAN.md) applies to the local companion. The cloud system of record is expected to use managed PostgreSQL with encryption, private networking, managed keys, migrations and tested recovery. Neither path is implemented as a production cloud service yet.

- [x] Encrypted evidence artifacts and SQLCipher-native, independently keyed offline database backup/restore implementation.
- [x] Explicit, offline plaintext-to-SQLCipher migration with rollback preservation and fail-closed format handling.
- [ ] Pass the integrated real-driver Termux acceptance harness on the target Android device (`scripts/accept_sqlcipher_termux.py`).
- [ ] Complete interrupted provisioning/migration/restore, wrong-key, disk-full, WAL-busy, process-crash and power-loss recovery drills on the target device.
- [x] Evidence integrity verification and provenance labels.
- [x] Retain SQLCipher for the local companion; the cloud system of record remains a separate planned managed-PostgreSQL service. Do not allow the local companion to become a second ungoverned system of record.
- [ ] Approve retention periods for all record classes and implement complete export/deletion workflows. Operator-confirmed logical expiry now covers chat history, encrypted evidence and backups only; it is disabled by default.
- [x] Document the limits of flash-storage secure deletion; do not promise physical erasure on Android flash media.
- [ ] Ensure deletion covers database rows, evidence blobs, WAL/SHM files, backup copies and exported copies according to the approved retention policy.
- [ ] Add key rotation, lost-passphrase recovery policy and backup inventory/expiry controls.
- [ ] Complete restore drills on a clean Termux environment, including interrupted restore, missing-database recovery, disk-full scenarios and rollback verification.

## Gate E: tool integrations and evidence

- [x] Bounded CamGuard 0.7.x and documented FortifyOne JSON summary parsers.
- [ ] Add versioned sanitized fixtures from actual controlled runs and negative/adversarial fixtures for both parsers.
- [ ] Independently verify report source, tool version, scope, timestamps and integrity; parser success alone is not provenance.
- [ ] Build Sentinel read-only export only after a dedicated least-privilege role/API contract exists. Do not use enrollment/revocation master credentials.
- [ ] Build Mirage read-only export only after a pure read-only endpoint, version reconciliation and tenant/scope contract exist.
- [ ] Keep CyberGuardian excluded from client deployment and unattended 24-hour use until its outstanding physical lab drills are independently evidenced.
- [ ] Do not connect CLI scanners or permit AEGIS to launch scans, exploit checks, containment or configuration changes.

## Gate F: operations and business workflows

- [ ] Add controlled lead-stage editing, service catalogue lifecycle, reminders and export/reporting with validation and audit coverage.
- [x] Document operator onboarding, lost-device response, incident handling, update/rollback and support procedures in the local operations runbook.
- [ ] Validate Android process suspension, reboot recovery, storage exhaustion, model crash/restart, backup/restore and network loss.
- [ ] Document model compatibility, checksum verification, memory budget and safe model update/rollback.
- [ ] Demonstrate that no external message, publication, invoice, client acceptance or payment can occur without explicit human action.

## Gate G: independent acceptance

- [ ] Threat model and independent code/security review completed.
- [ ] All automated tests, static analysis, dependency audit and SBOM checks pass on the exact release commit.
- [ ] Controlled operational drills pass with retained evidence.
- [ ] No unresolved critical/high security findings; medium findings risk-accepted with owner and due date.
- [ ] Release owner signs the acceptance record with exact commit SHA, test evidence, limitations and rollback plan.

## Explicit non-goals until separate acceptance gates pass

AEGIS is not a substitute for a staffed SOC or incident-response team, and it is not an autonomous scanner or unrestricted containment engine. Android is an operator client, not the primary always-on host. Cloud hosting alone does not establish production readiness.

## Current decision

**Development may continue. The cloud service is not deployed or production-approved. Public exposure, client-sensitive data, autonomous write actions, client tenancy and 24/7 service remain blocked until their specific security, recovery, operational and independent-review evidence is complete.**
