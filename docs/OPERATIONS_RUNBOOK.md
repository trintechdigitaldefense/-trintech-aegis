# AEGIS internal operator operations runbook

**Scope:** TrinTech internal AEGIS prototype on Android/Termux. This is an operational procedure, not evidence that a drill has passed or permission to use client-sensitive data.

## 1. Data classification

Until real-device acceptance, recovery drills, repository controls and independent review are complete:

- Use synthetic, public or low-sensitivity TrinTech internal information only.
- Do not store client reports, credentials, personal information, network maps, incident records or confidential client data.
- The live local database is SQLCipher-only and the evidence vault encrypts evidence files separately. This does not by itself establish production readiness, reliable deletion, or safe cloud hosting.
- Keep API and model endpoints bound to 127.0.0.1. Never expose them through LAN binding, port forwarding, tunnels or a public reverse proxy.
- The GitHub source repository is currently publicly visible. Never commit operational secrets, database files, evidence or customer records. Repository visibility and access controls must be reviewed before production.

## 2. Operator accounts and access

- Use an individual AEGIS operator account for routine work. Do not share usernames, passwords or bearer sessions.
- Roles are analyst, reviewer and administrator. Analysts can perform routine case/evidence work; reviewers can approve and release reports; administrators can provision operators and apply retention.
- Report approval requires a different authenticated operator from the report creator. A bootstrap API key is not an independent reviewer identity.
- The bootstrap API key is a privileged recovery/provisioning credential. Keep it offline/private and do not use it for routine work.
- Use a long unique password (16+ characters). Rotate it through the authenticated password-change flow; existing sessions are revoked.
- Log out when finished. Treat an unlocked device or copied session token as compromised.
- The current local identity system is not OIDC/MFA, enterprise SSO or centrally managed staff identity. Do not expose it as a cloud login service.
- Operator creation, account suspension/reactivation, admin password recovery and bootstrap-key rotation append their audit events in the same SQLCipher transaction as the account/credential mutation. If the audit write fails, the mutation must roll back.
- The local API currently limits login requests to five per client address per rolling 60-second window and all API requests to 120 per client address per rolling 60-second window. These counters are process-memory only and reset when the API restarts; they are not a durable account lockout, distributed rate limiter or substitute for MFA. Keep the API loopback-only and review the limits before any multi-process or remote deployment.

## 3. Start and stop

1. Confirm the device is trusted, storage is available and the repository commit is the approved development revision.
2. Start the local model server separately and bind it to loopback only, if using it.
3. Start AEGIS through the supplied launcher. Enter the database passphrase only into the local unlock prompt.
4. Open the dashboard from the same device and sign in with an individual operator account.
5. Check system status, SQLCipher verification, model health if configured, audit-chain integrity and custody-chain integrity.
6. To stop, terminate the AEGIS API and model server cleanly. Do not force-stop during a database write unless recovering from a crash.

A running Android process is not a guaranteed always-on service. Battery optimization, memory pressure, reboot and OS process management can stop it. Do not use the phone as an unattended 24/7 monitoring host.

## 4. Internal investigation workflow

1. Create a case using a neutral title and factual summary. Separate reported claims from independently corroborated facts.
2. Record technical indicators only when they are relevant to the authorized investigation. Exact technical matches are candidate correlations, not attribution.
3. Import completed evidence only after checking the engagement authorization, source, tool version, scope and retention requirements outside AEGIS. Evidence import stores encrypted bytes and a metadata/custody record.
4. Run the evidence integrity check when appropriate. It decrypts the original artifact and compares its SHA-256 to the vault record; the custody event records the operator identity.
5. Link evidence to the case and maintain timeline events with timezone-aware timestamps and clear source status.
6. Draft a forensic report. Review the manifest, custody history, source labels, technical indicators and limitations.
7. A different named reviewer must approve the draft with a written rationale. A reviewer/admin session is required to release the approved PDF.
8. Verify the released PDF hash and share it outside AEGIS only through an approved TrinTech channel. Do not treat the report as a legal finding or identity attribution.

The EBC module is reference-only for official electoral-administration and aggregate research information. It must not be used to identify, locate or profile private people. AEGIS does not automate voter-list lookups or identity matching.

## 5. Device loss or suspected compromise

1. Treat the device and all local data as exposed until assessed.
2. From a separate trusted device, revoke the optional GitHub fine-grained token in GitHub settings.
3. Rotate any other external credentials that were ever configured on the device.
4. Revoke affected operator accounts/sessions where the current controls allow; rotate the bootstrap API key through a separately reviewed recovery procedure. Do not assume deleting a local key file invalidates copied credentials.
5. Preserve an encrypted backup separately only if it is believed uncompromised; do not restore onto a potentially compromised device.
6. Record the incident time, device, affected data classes, tokens revoked and recovery decision.
7. Rebuild from a verified repository commit and restore only after the device is trusted.

## Operator account recovery and revocation

- Day-to-day access uses named operator accounts. The bootstrap API key is not a reviewer identity and must not be used as a routine operator login.
- An administrator can suspend an account with `PATCH /api/v1/operators/{operator_id}/status` and `{"active":false}`. Suspension revokes all active sessions for that operator.
- Reactivation uses the same endpoint with `{"active":true}`; the operator must authenticate again.
- An administrator can reset an active operator's password with `POST /api/v1/operators/{operator_id}/recover`. The replacement password must be delivered out-of-band using an approved secure channel. All existing sessions are revoked.
- Password reset is administrator-assisted recovery, not email-based self-service recovery. No email reset link is issued.
- Administrators cannot suspend their own account. Keep at least two individually controlled admin accounts; do not share credentials.
- Password rotation by the operator also revokes all existing sessions.
- An individually authenticated administrator can rotate the bootstrap API key with `POST /api/v1/bootstrap/rotate`. The new key is returned once; only its SHA-256 digest is stored in the encrypted SQLCipher workspace, and the previous configured key stops authenticating after rotation.
- Capture the returned key directly into an approved secret manager before closing the response. Do not paste it into chat, tickets, source control, screenshots or logs. If the one-time value is lost, use `python scripts/recover_bootstrap_key.py` only from a trusted local terminal with the SQLCipher passphrase, after stopping the AEGIS API. The utility acquires the exclusive runtime lock and refuses to race a running API process, requires an explicit confirmation phrase, rotates the key, writes its audit event in the same database transaction and displays the replacement once. This recovery utility has been added but still requires automated and real-device acceptance before it is considered proven. Do not delete the database row or improvise a reset.

## Evidence redaction derivatives

- The original evidence object is retained unchanged in the encrypted vault. A derivative is stored as a separate encrypted evidence record with a parent ID, transformation note and custody events.
- The current derivative workflow supports UTF-8 TXT and Markdown only. An operator must prepare and review the redacted copy before importing it as a derivative.
- This is not automatic redaction. It does not perform pixel-level PDF/image redaction, metadata scrubbing, or guaranteed detection of all sensitive content.
- Re-open both parent and derivative after creation, verify the original SHA-256 is unchanged, review the derivative for residual identifiers, and record the transformation rationale.
- Never overwrite the original evidence or treat a redacted derivative as a substitute for the preserved source.

## 6. Suspected AEGIS security incident

1. Stop the API and model server.
2. Do not delete logs, audit records or evidence that may be relevant.
3. Isolate the device from untrusted networks.
4. Preserve an encrypted database backup and relevant encrypted evidence, if safe to do so.
5. Record the exact repository commit, app version, Android/Termux versions and observed symptoms.
6. Rotate API and external tokens from a trusted device.
7. Review audit-chain integrity, custody-chain integrity, local file permissions, recent changes and GitHub Actions results.
8. Do not resume internal operational use until an independent reviewer has assessed the incident and the operator has approved recovery.

## 7. Backup and recovery

- Stop the AEGIS API before backup or restore.
- Create an SQLCipher-native encrypted backup with `python scripts/backup_sqlcipher_database.py`.
- Restore with `python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc`.
- Use a backup passphrase separate from the live database passphrase. Keep it in an approved password manager. A lost passphrase means the backup cannot be recovered.
- Restore retains an encrypted pre-restore rollback copy and verifies the backup before promotion.
- After restore, run diagnostics, verify the audit and custody chains, inspect the workspace and confirm expected record counts and timestamps.
- A successful database integrity check does not prove that the restored data is complete or correct.
- Clean-device, interrupted-restore, disk-full and WAL recovery drills remain mandatory before operator pilot acceptance.

## 8. Model selection and update

- Use only a model file from a publisher-controlled repository with a reviewed model card and licence.
- Verify exact filename, quantization, architecture, context length, runtime compatibility and checksum from the publisher before download.
- Keep the model server bound to loopback; do not expose the model endpoint.
- For a constrained 4 GB Android device, a small quantized model and short context are only starting points, not measured performance guarantees.
- Keep the previous known-good model until the replacement passes local health checks and representative prompt tests.
- No specific model download is approved by this runbook; verify the publisher's current model card before selecting one.

## 9. Updates and rollback

1. Review release notes, commit diff, dependency changes and CI results.
2. Confirm the exact commit SHA and retain the previous known-good revision.
3. Stop AEGIS and create an encrypted SQLCipher backup before upgrading.
4. Update only from the approved TrinTech repository over a trusted connection.
5. Install dependencies in the project virtual environment; do not run project code as root.
6. Run diagnostics, automated tests and audit/custody integrity verification.
7. If checks fail, stop AEGIS, restore the previous code and dependency set, and restore the pre-upgrade database only if schema changes require it.
8. Record the upgrade/rollback commit SHA and outcome.

## Android / Termux acceptance procedure

Use [`ANDROID_ACCEPTANCE_DRILL.md`](ANDROID_ACCEPTANCE_DRILL.md) for the repeatable SQLCipher, crash recovery, background, reboot, clean restore, filesystem and local-model interruption drills. Retain redacted test output and the exact repository SHA. The existence of the procedure is not evidence that the drills passed.

## 10. Operator pilot prerequisites

Before an internal operator pilot is accepted, retain evidence of:

- Real Android/Termux SQLCipher driver acceptance.
- Android reboot and background-process recovery.
- Model crash/restart and network-loss recovery.
- Storage exhaustion and interrupted database-write behaviour.
- Backup and restore on a clean Termux environment.
- Key/session revocation and recovery procedure.
- Filesystem permissions and symlink/path checks on Android storage.
- Independent source and security review.
- Repository privacy/access controls and required branch protection.
- Documented retention policy and tested export/deletion limitations.

## 11. Service boundary

AEGIS is an internal TrinTech operations and decision-support platform. It is not a client portal, SOC, 24/7 monitoring host, scanner launcher, incident-response team or containment engine. It does not send client communications, publish marketing, accept proposals, process payments or execute high-impact security actions. No client receives an AEGIS account.
