# AEGIS production acceptance and release gates

**Product:** TrinTech AEGIS  
**Target:** Cloud-hosted autonomous operations platform with Android operator access and optional paired local capabilities  
**Release posture:** Not production-approved. This document is the release control checklist, not a certification.

## Release classes

- **Internal development:** May use synthetic data and controlled lab fixtures only.
- **Operator pilot:** Requires all local-device gates below, documented limitations, encrypted backup/restore drills and a named operator.
- **Client-sensitive data:** Blocked until live database encryption, retention/deletion controls, privacy review, access control and independent security review are complete.
- **Managed or multi-user service:** Blocked until OIDC/MFA, staff RBAC, tenant isolation, TLS, central monitoring, incident response and disaster recovery are independently tested.

## Gate A: source and supply chain

- [x] Automated Python and dashboard checks run in GitHub Actions.
- [x] Bandit medium-and-higher severity scan.
- [x] pip-audit and CycloneDX SBOM generation in CI.
- [x] Pin direct runtime, development and pip-audit dependencies to exact CI-tested versions.
- [ ] Generate a fully transitive, hash-verified lockfile and validate it on Android/Termux.
- [x] Pin third-party GitHub Actions to immutable commit SHAs and add weekly Dependabot update PRs for Actions and Python packages.
- [x] Add a high-confidence tracked-text secret scan to CI.
- [ ] Enable GitHub repository-level secret scanning, branch protection/rulesets and required status checks. The current GitHub connection cannot read or change the required administration settings.
- [ ] Independent source review covering API authorization, filesystem boundaries, SQLite concurrency, prompt injection and supply-chain risks.

## Gate B: local application security

- [x] Local API key authentication and loopback-only service/model endpoint.
- [x] Bounded model context, retrieval filtering and no arbitrary command execution.
- [x] Request Content-Length limits, evidence size cap, model request throttling and browser security headers.
- [x] Enforce streamed request-body limits even when Content-Length is absent or false; add authenticated API and model-request rate limits.
- [x] Replace inline dashboard script/style allowances with per-response nonce CSP; unsafe-inline is disabled.
- [x] Add best-effort plaintext data checks for common emails, phone numbers, credentials and private IPv4 ranges in selected workspace fields. This is not comprehensive DLP and does not replace database encryption.
- [x] No cookie-authenticated or cross-origin mode is enabled; CSRF/origin controls remain a prerequisite before either is introduced.
- [ ] Verify filesystem permissions and symlink/path handling on real Android shared/private storage.
- [ ] Add an explicit operator lock/logout flow and safe API-key rotation/recovery procedure.

## Gate C: data protection and lifecycle

See [docs/DATABASE_ENCRYPTION_PLAN.md](DATABASE_ENCRYPTION_PLAN.md) for the required SQLCipher architecture, migration, rollback, Android validation and release gates. This plan is not evidence that encryption has been implemented.

- [x] Encrypted evidence artifacts and password-encrypted offline database backups.
- [x] Evidence integrity verification and provenance labels.
- [ ] Select and implement supported live SQLite encryption (for example, a maintained SQLCipher build) or formally restrict data classification to non-sensitive internal data. Do not treat Android device encryption as equivalent.
- [ ] Approve retention periods for all record classes and implement complete export/deletion workflows. Operator-confirmed logical expiry now covers chat history, encrypted evidence and backups only; it is disabled by default.
- [x] Document the limits of flash-storage secure deletion; do not promise physical erasure on Android flash media.
- [ ] Ensure deletion covers database rows, evidence blobs, WAL/SHM files, backup copies and exported copies according to the approved retention policy.
- [ ] Add key rotation, lost-passphrase recovery policy and backup inventory/expiry controls.
- [ ] Complete restore drills on a clean Termux environment, including interrupted restore and disk-full scenarios.

## Gate D: tool integrations and evidence

- [x] Bounded CamGuard 0.7.x and documented FortifyOne JSON summary parsers.
- [ ] Add versioned sanitized fixtures from actual controlled runs and negative/adversarial fixtures for both parsers.
- [ ] Independently verify report source, tool version, scope, timestamps and integrity; parser success alone is not provenance.
- [ ] Build Sentinel read-only export only after a dedicated least-privilege role/API contract exists. Do not use enrollment/revocation master credentials.
- [ ] Build Mirage read-only export only after a pure read-only endpoint, version reconciliation and tenant/scope contract exist.
- [ ] Keep CyberGuardian excluded from client deployment and unattended 24-hour use until its outstanding physical lab drills are independently evidenced.
- [ ] Do not connect CLI scanners or permit AEGIS to launch scans, exploit checks, containment or configuration changes.

## Gate E: operations and business workflows

- [ ] Add controlled lead-stage editing, service catalogue lifecycle, reminders and export/reporting with validation and audit coverage.
- [x] Document operator onboarding, lost-device response, incident handling, update/rollback and support procedures in the local operations runbook.
- [ ] Validate Android process suspension, reboot recovery, storage exhaustion, model crash/restart, backup/restore and network loss.
- [ ] Document model compatibility, checksum verification, memory budget and safe model update/rollback.
- [ ] Demonstrate that no external message, publication, invoice, client acceptance or payment can occur without explicit human action.

## Gate F: independent acceptance

- [ ] Threat model and independent code/security review completed.
- [ ] All automated tests, static analysis, dependency audit and SBOM checks pass on the exact release commit.
- [ ] Controlled operational drills pass with retained evidence.
- [ ] No unresolved critical/high security findings; medium findings risk-accepted with owner and due date.
- [ ] Release owner signs the acceptance record with exact commit SHA, test evidence, limitations and rollback plan.

## Explicit non-goals until separate acceptance gates pass

AEGIS is not a substitute for a staffed SOC or incident-response team, and it is not an autonomous scanner or unrestricted containment engine. Android is an operator client, not the primary always-on host. Cloud hosting alone does not establish production readiness.

## Current decision

**Development may continue. Cloud deployment, operator use, autonomous write actions, client-sensitive data and multi-user service each remain gated on their own security, recovery, operational and independent-review evidence.**
