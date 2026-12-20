# AEGIS local operator operations runbook

**Scope:** Single-operator local AEGIS on Android/Termux. This is an operational procedure, not evidence that a drill has passed.

## 1. Data classification

Until live database encryption, retention controls and independent review are complete:

- Use synthetic, public or low-sensitivity TrinTech internal information only.
- Do not store client reports, credentials, personal information, network maps, incident records or other confidential client data in AEGIS SQLite tables.
- The evidence vault encrypts its own files, but the metadata database is not SQLCipher-encrypted.
- Offline encrypted backups protect backup files only; they do not encrypt the live SQLite database.
- Keep the API bound to 127.0.0.1. Never expose it through LAN binding, port forwarding, tunnels or a public reverse proxy.

## 2. Start and stop

1. Start the local model server separately and bind it to loopback only.
2. Run the AEGIS API using the supplied script.
3. Open the dashboard from the same device.
4. Check the API health, model health, diagnostics and audit-chain status.
5. To stop, terminate the AEGIS API and model server cleanly. Do not force-stop during a database write unless recovering from a crash.

A running Android process is not a guaranteed always-on service. Battery optimization, memory pressure, reboot and OS process management can stop it.

## 3. Device loss or suspected compromise

1. Treat the device and all local data as exposed until assessed.
2. From a separate trusted device, revoke the optional GitHub fine-grained token in GitHub settings.
3. Rotate any other external credentials that were ever configured on the device.
4. Do not assume deleting the AEGIS API key file remotely invalidates a copied key. Replace the API key in the restored/rebuilt environment and verify the old key is rejected.
5. Preserve the encrypted backup separately if it is believed uncompromised; do not restore onto a potentially compromised device.
6. Record the incident time, device, affected data classes, tokens revoked and recovery decision.
7. Rebuild from a verified repository commit and restore only after the device is trusted.

## 4. Suspected AEGIS security incident

1. Stop the API and model server.
2. Do not delete logs, audit records or evidence that may be relevant.
3. Isolate the device from untrusted networks.
4. Preserve a password-encrypted database backup and relevant encrypted evidence, if safe to do so.
5. Record the exact repository commit, app version, Android/Termux versions and observed symptoms.
6. Rotate API and external tokens from a trusted device.
7. Review audit-chain integrity, local file permissions, recent changes and GitHub Actions results.
8. Do not resume client work until an independent reviewer has assessed the incident and the operator has approved recovery.

## 5. Backup and recovery

- Create backups using `scripts/backup_database.py`; retain them outside the phone as well as in the private backup directory.
- Keep the passphrase in a separate approved password manager. A lost passphrase means the backup cannot be recovered.
- Restore only after stopping the API, using `scripts/restore_database.py`.
- The restore procedure makes a pre-restore backup and validates SQLite integrity before replacement.
- After restore, run diagnostics, verify the audit chain, inspect the workspace and confirm the expected backup timestamp.
- A successful SQLite integrity check does not prove that the restored data is complete or correct.
- Clean-device, interrupted-restore, disk-full and WAL recovery drills remain mandatory before operator pilot acceptance.

## 6. Model selection and update

- Use only a model file from a publisher-controlled repository with a reviewed model card and licence.
- Verify the exact filename, quantization, architecture, context length, runtime compatibility and checksum from the publisher's release page before download.
- Do not rely on a filename alone to establish authenticity.
- Keep the model server bound to loopback; redirects and non-loopback model URLs are rejected by AEGIS configuration.
- For a constrained 4 GB Android device, the initial target is a small approximately 0.8B quantized model, 2K context and two CPU threads. This is a starting budget, not a measured performance guarantee.
- Keep the previous known-good model until the replacement passes local health checks and representative prompt tests.
- Roll back by stopping the server, restoring the prior verified model file and configuration, then restarting and checking health.
- No specific model download is approved by this runbook; verify the publisher's current model card before selecting one.

## 7. Updates and rollback

1. Review the release notes, commit diff, dependency changes and CI results.
2. Confirm the exact commit SHA and keep a copy of the prior known-good commit.
3. Create an encrypted database backup before upgrading.
4. Update only from the private TrinTech repository over a trusted connection.
5. Install dependencies in the project virtual environment; do not run project code as root.
6. Run diagnostics, tests and audit-chain verification.
7. If checks fail, stop AEGIS, restore the previous code and dependency set, and restore the pre-upgrade database only if the schema changed and rollback requires it.
8. Record the upgrade/rollback commit SHA and outcome.

## 8. Operator pilot prerequisites

Before any operator pilot is accepted, the release owner must retain evidence of:

- Android reboot and background-process recovery.
- Model crash/restart and network-loss recovery.
- Storage exhaustion and interrupted database-write behaviour.
- Backup and restore on a clean Termux environment.
- API key rotation and old-key rejection.
- Filesystem permissions and symlink/path checks on Android storage.
- No client data stored before live database encryption and retention controls are independently accepted.

## 9. Service boundary

AEGIS is a local business operations assistant. It is not a SOC, a 24/7 monitoring host, a client portal, a scanner launcher, an incident-response team or a containment engine. It does not send client communications, publish marketing, accept proposals, process payments or execute high-impact security actions.
