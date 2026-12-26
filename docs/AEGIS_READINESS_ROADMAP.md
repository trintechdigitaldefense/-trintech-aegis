# AEGIS Finish, Security and Operator-Acceptance Roadmap

**Owner:** TrinTech Digital Defense  
**Purpose:** Finish the internal AEGIS workspace and establish evidence-based gates before routine operator use.  
**Current delivery branch:** `feat/scam-threat-intelligence-foundation`  
**Current pull request:** #12 (draft, do not merge without explicit approval)

This roadmap is the working source of truth for the remaining work. Update the status and attach test evidence as each item is completed. A code change is not complete merely because it was committed.

## Operating boundary

- AEGIS is an internal TrinTech operator workspace, not a client portal or a public service.
- Keep the API and model endpoints bound to loopback. Do not expose them through tunnels, LAN binding or a public reverse proxy.
- Until all required acceptance gates pass, use synthetic, public or low-sensitivity internal data only. Do not place client-sensitive information, credentials or live case evidence in this prototype.
- Never use electoral records to identify, locate or profile private people. The EBC feature remains reference-only.
- Technical indicator matches are candidate correlations, not identity attribution.
- No merge, deployment, public exposure, client-data onboarding or high-impact automated action is authorized by this roadmap.

## Status key

- **PASS:** verified by a recorded test or review on the current revision.
- **IN PROGRESS:** implementation or verification is underway.
- **BLOCKED:** cannot proceed until a named prerequisite is resolved.
- **NOT STARTED:** work remains.
- **NOT REQUIRED FOR LOCAL PILOT:** deliberately deferred with a documented reason.

## Phase 0: Baseline and change control

| Item | Status | Exit evidence |
|---|---|---|
| Latest completed GitHub Actions workflow | PASS for exact code head `9845d540f56cf8855d8e29fafe5332355f2e5624` | GitHub Actions run #855 (`AEGIS tests`) completed successfully for this exact PR head. The workflow's Python tests, Cloudflare Worker type-check and security tests, high-confidence secret scan, Bandit, dependency audit and CycloneDX SBOM passed. The subsequent documentation-only commit will require its own CI run. |
| Keep PR #12 draft and unmerged | PASS | Confirm PR state before each release decision. |
| Confirm repository visibility and data boundary | BLOCKED | Repository is currently public. Decide and explicitly authorize visibility/access changes before any sensitive operational data is introduced. |
| Keep dependency risk documented | IN PROGRESS | Pillow CVE exception is a documented, narrow mitigation, not a patched dependency. Reassess on every dependency update and remove the exception when a verified fixed release is available. |
| Maintain a known-good revision and rollback path | NOT STARTED | Record approved SHA, encrypted backup, dependency snapshot and rollback test before pilot. |

**Phase exit:** current revision and risk register are known; no sensitive data is present in source control; repository access decision is recorded.

## Phase 1: Authentication, authorization and audit hardening

| Item | Status | Exit evidence |
|---|---|---|
| Individual operator accounts, roles and expiring sessions | PASS for current automated coverage | Identity API tests pass. |
| Password change, admin recovery, suspension and session revocation | PASS for current automated coverage | Identity API tests pass; re-test on current head. |
| Bootstrap API-key rotation and recovery | PASS for the tested recovery paths; broader lifecycle review remains | Admin-only one-time rotation stores only a SHA-256 digest in SQLCipher and invalidates the configured key. Local break-glass utility acquires the exclusive runtime lock before unlock/rotation. On exact Termux code head `9845d540f56cf8855d8e29fafe5332355f2e5624`, real-SQLCipher integration tests passed 3/3: successful key-hash rotation with one-time replacement display and one audit event; safe refusal while the runtime lock is held; and audit-write failure rollback with no credential output. GitHub Actions run #855 also passed on that code head. Session-revocation expectations, two-admin provisioning, broader recovery lifecycle review and independent review remain outstanding. |
| Atomic account mutation plus audit event | PASS for current automated coverage | Operator creation, suspension/reactivation, admin password recovery, self-service password change and bootstrap-key rotation append audit events on the same SQLCipher connection/transaction. Fault-injection tests verify create, suspend and recovery roll back when audit append fails. Independent review remains outstanding. |
| Rate limiting and lockout review | IN PROGRESS | Login is limited to five attempts per client address per rolling 60 seconds; all API requests are limited to 120 per client address per rolling 60 seconds. Automated tests cover the sixth-login rejection and account-enumeration response parity. Counters are process-memory only, reset on restart and are not a durable or distributed lockout. Review sensitive admin endpoints, proxy/client-IP trust and production suitability before any remote or multi-process use. |
| Admin bootstrap lifecycle | IN PROGRESS | Runbook now documents one-time key rotation and local break-glass recovery. Two-admin provisioning and recovery drill still need acceptance. |
| Authentication negative tests | PASS for current automated coverage | CI #834 passed on `6a60a9791744b0034b31c4a88db7e28e9f12842f`. Tests cover analyst denial for report approval/release, reviewer access to review routes but not operator administration, sixth login attempt rejection, non-enumerating login failures, expired sessions and wrong-current-password rejection without changing credentials or revoking the session. Real-device and independent review remain outstanding. |

**Phase exit:** privileged credential lifecycle is recoverable and tested; authorization is least-privilege; security-relevant changes cannot silently occur without corresponding audit evidence.

## Phase 2: Evidence, custody and report integrity

| Item | Status | Exit evidence |
|---|---|---|
| Encrypted evidence vault and SHA-256 intake metadata | PASS for current automated coverage | Evidence API tests pass. |
| Hash-chained custody ledger | PASS for current automated coverage | Custody verification tests pass. |
| Report approval by a different operator | PASS for current automated coverage | Forensic report tests pass. |
| Report evidence snapshot and custody validation | PASS for automated coverage | Approval and first release reload report state and validate evidence IDs, metadata, link timestamps, non-lifecycle custody history and the custody hash chain under one write transaction. Released PDF retrieval verifies archived PDF hash and custody-chain integrity without invalidating the archive for later legitimate events. Regression tests cover evidence/custody changes after draft/approval and repeat retrieval after later custody activity. CI passed on commit `cb56d6b`. Independent review remains outstanding. |
| Redacted text derivatives | PASS with limitations | TXT/Markdown only; manual operator preparation and review. Not automatic redaction or metadata scrubbing. |
| Export, retention and deletion limitations | IN PROGRESS | Operator-triggered logical expiry only; no background deletion and no secure-erasure guarantee on flash storage. Encrypted evidence is staged in a restricted quarantine, DB deletion is transactional, staged files restore on transaction failure, and interrupted staging is reconciled. Post-commit cleanup failure leaves the encrypted file quarantined for later reconciliation. Missing evidence files now cause retention to fail closed rather than deleting the database record; regression test added in `ace2b28` and validated by CI run #51873406586 on exact head `440d2f6`. Backups/exports/WAL and independent copies remain separate retention surfaces; independent review is outstanding. |
| Forensic report review | NOT STARTED | Independent reviewer checks source labels, limitations, hash statements, custody history and no unsupported identity/legal conclusions. |

**Phase exit:** evidence intake, derivative handling, report approval/release and retention limitations are understood and independently reviewed.

## Phase 3: Android / Termux device acceptance

| Item | Status | Exit evidence |
|---|---|---|
| SQLCipher Android driver and encryption acceptance | PASS for driver/encryption checks and bootstrap recovery integration | Actual Termux Android Python 3.14.11 aarch64 environment uses SQLCipher 4.22.0 community. Earlier disposable checks confirmed authenticated encryption, non-plaintext database header, correct-key reopen, wrong-key rejection and rejection by standard SQLite. On exact code head `9845d540f56cf8855d8e29fafe5332355f2e5624`, the three real-SQLCipher bootstrap recovery integration tests passed (`3 passed in 2.65s`). These results do not establish full Android device acceptance, clean restore, reboot/background recovery or filesystem safety. |
| Abrupt-exit and WAL recovery acceptance | PASS | Re-run on actual Termux device on 2026-12-25 after pulling PR head `633344a`: abrupt child-process exit, committed WAL recovery, uncommitted transaction rollback, busy checkpoint rejection with readable DB, insufficient-space preflight preserving source data, and failed-promotion rollback all passed. Test artifacts remained in a temporary directory. Re-run on 2026-12-25 at exact PR head `4854ac8`; actual Termux output confirmed PASS. |
| Reboot and background-process recovery | NOT STARTED | Procedure is documented in docs/ANDROID_ACCEPTANCE_DRILL.md. Run it on the actual target device and retain device/OS details, steps, outcome and recovery evidence. |
| Clean Termux environment backup restore | NOT STARTED | Procedure is documented in docs/ANDROID_ACCEPTANCE_DRILL.md. Restore to a clean environment using a separate backup key; verify integrity and expected records. |
| Storage exhaustion and interrupted restore | PASS for disposable recovery harness | The 2026-12-25 Termux run at exact head `4854ac8` passed insufficient-space preflight and post-promotion rollback checks in a temporary directory. This does not replace clean-environment restore or real-device filesystem checks. See docs/ANDROID_ACCEPTANCE_DRILL.md. |
| Filesystem permissions, symlink and path checks | NOT STARTED | Verify on Android storage and app working directory. |
| Model crash/restart and network-loss behaviour | NOT STARTED | Confirm AEGIS remains safe and usable when the optional local model is unavailable. |
| Device resource and thermal soak | NOT STARTED | Measure memory, CPU, storage and stability on the actual 4 GB device during representative synthetic workloads. |

**Phase exit:** device recovery and operational limits are demonstrated on the actual Android/Termux device. A successful SQLCipher test alone is not full device acceptance.

## Phase 4: Operator pilot acceptance

| Item | Status | Exit evidence |
|---|---|---|
| Repository privacy/access decision | BLOCKED | Resolve public repository exposure and access controls before any sensitive records are used. |
| Two individually controlled administrators | NOT STARTED | Provision and test separate named admin accounts and emergency recovery. |
| Operator runbook and incident response | IN PROGRESS | Update runbook after credential lifecycle and device drills. |
| Backup/restore and key custody procedure | NOT STARTED | Record who controls live and backup keys, where they are stored, and how recovery is tested. |
| Independent security review | NOT STARTED | Reviewer not responsible for the implementation checks code, configuration, tests and runbook. |
| Pilot scope and acceptance sign-off | NOT STARTED | Written internal approval, approved data classification, named operators, rollback plan and documented known risks. |

**Phase exit:** explicit internal pilot approval. Begin with synthetic/public or low-sensitivity internal material. Expand data classification only after a separate risk decision.

## Phase 5: Integrations and operational expansion

These are separate from the initial local AEGIS pilot and must not delay or be misrepresented as completed core functionality.

- Verify and document real API contracts before integrating Sentinel, Mirage, CamGuard, FortifyOne or Apex Recon.
- Keep each integration read-only and disconnected by default until its authentication, permissions, rate limits, logging and failure behaviour are reviewed.
- Do not claim live monitoring or connected tools based only on dashboard labels.
- Keep high-impact actions human-approved and outside the initial pilot.
- Reassess hosting, identity, MFA/SSO, central logging and service availability before any move away from local-only operation.

## Working order

1. Recheck CI and the exact PR head after every code change; run #855 passed on code head `9845d540f56cf8855d8e29fafe5332355f2e5624`.
2. Bootstrap recovery success, runtime-lock refusal and audit-failure rollback now pass in actual Termux against disposable SQLCipher databases; retain session-revocation verification and broader lifecycle review as open work.
3. Review report release snapshot race conditions and retention/deletion claims.
4. Update the operations runbook and dependency risk register.
5. Run Android reboot, clean restore, storage, permissions and model-recovery drills.
6. Resolve repository privacy/access controls through an explicit owner decision.
7. Obtain independent review and written internal pilot acceptance.
8. Only then begin the restricted operator pilot.

## Release decision

**Current decision: NOT APPROVED for sensitive operational use or client-data handling.**

Restricted development and local testing with synthetic, public or low-sensitivity internal data may continue under the operating boundary above. A successful CI run is necessary but not sufficient for pilot approval.

Every status change must identify the commit SHA, test/review performed, result and any remaining limitation.
