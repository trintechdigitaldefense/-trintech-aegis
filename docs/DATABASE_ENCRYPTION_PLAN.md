# Live database encryption implementation plan

**Status:** Design and implementation boundary documented. Live SQLCipher is not implemented.
**Target:** Single-operator Android/Termux installation first.
**Security decision:** Do not store client-sensitive data until the encrypted database, migration, backup/restore and Android validation gates pass.

## Why this is a cross-cutting change

The current application opens the same SQLite database through multiple paths:

- `aegis/workspace.py` creates the application tables and opens workspace connections.
- `aegis/audit.py` opens separate connections to the same file for the tamper-evident audit chain.
- `aegis/secure_backup.py` uses Python's standard SQLite driver to create a consistent snapshot and validate restored database bytes.
- `aegis/retention.py` deletes records and checkpoints the WAL through workspace connections.
- `scripts/restore_database.py` writes a restored database file and removes SQLite sidecars.

Changing only one connection path would leave unencrypted access paths or break the audit and recovery workflows.

## Required architecture

1. Introduce one database-access module as the sole owner of database connections. Workspace, audit, retention, backup and restore must use this module or an explicitly documented offline encrypted-database API.
2. Use a maintained SQLCipher-compatible SQLite driver that is demonstrably buildable and supportable on the target Android/Termux Python environment. Do not assume a desktop wheel or a package with a similar name is SQLCipher.
3. Require encryption by default for any operator-pilot profile. If the encrypted driver or key is unavailable, fail closed; do not silently create or open a plaintext database.
4. Apply the database key immediately after opening the connection and before schema access. Verify the active cipher/version and encrypted database header in an automated test. A successful `PRAGMA key` statement alone is not proof that encryption is active.
5. Keep WAL, SHM, rollback-journal and temporary database files inside the private application directory with restrictive permissions. Test that WAL content is encrypted and that checkpoint/recovery works.
6. Use a dedicated database key, separate from the backup passphrase and evidence-encryption password. Never log, display, commit, or pass keys in command-line arguments.
7. Define key creation, file permissions, recovery, rotation and lost-key behavior before enabling encryption. A lost database key must be treated as unrecoverable unless a tested recovery mechanism exists.
8. Keep the existing password-encrypted backup envelope only after adapting it to snapshot an encrypted database safely and proving restore behavior. A backup must not accidentally become plaintext SQLite bytes.
9. Add explicit database format/version metadata and a controlled migration utility. Never overwrite the only copy of the source database during migration.

## Migration and rollback procedure

1. Stop the API and all processes that can open the database.
2. Create and verify an encrypted backup of the existing plaintext database using the currently supported backup path. Preserve the original file and all sidecars.
3. Verify source integrity, schema version, audit hash chain and record counts.
4. Create a new encrypted database at a separate temporary path using the selected SQLCipher implementation and a newly generated database key.
5. Copy records transactionally; preserve primary keys, foreign keys, indexes, timestamps and audit-chain fields.
6. Verify destination integrity, encryption state, schema, record counts, representative record hashes and the complete audit chain.
7. Perform a controlled swap only after verification, retaining the original database in a restricted rollback location until the restore drill is accepted.
8. Test rollback and interrupted migration. Do not delete the original plaintext database until the operator has independently confirmed encrypted restore and recovery.
9. Record the migration version and outcome without logging key material or sensitive record contents.

## Required automated tests

- Encrypted database cannot be opened as ordinary plaintext SQLite.
- Correct key opens the database; incorrect or missing key fails closed.
- Database header and representative pages do not expose plaintext schema or seeded canary values.
- Workspace and audit modules use the same encrypted connection policy.
- WAL writes, checkpoint, process restart and recovery preserve encryption.
- Backup creation and restore preserve encryption and pass integrity/audit-chain checks.
- Wrong backup password, wrong database key, truncated backup and tampered backup fail safely.
- Migration preserves schema, records, foreign keys and audit-chain verification.
- Interrupted migration leaves the original database intact and recoverable.
- Key rotation and lost-key procedures are exercised and documented.
- No secret appears in logs, process arguments, exception messages or test output.

## Android / Termux acceptance

Before operator-pilot approval, validate on the actual supported Android/Termux environment:

- Install/build the selected SQLCipher driver from a reproducible, pinned source.
- Confirm the compiled SQLite library is SQLCipher-enabled and record its version/build metadata.
- Verify encrypted database, WAL and backup behavior on the device filesystem.
- Test process termination, device restart, low storage, interrupted writes, backup/restore and migration rollback.
- Measure memory, CPU, startup and query performance on the target 4 GB device.
- Confirm key-file permissions and recovery after app data backup/restore.
- Retain test logs and evidence with secrets and sensitive data removed.

## Release gates

Do not mark this work complete until all of the following are true:

- [ ] Supported Android/Termux SQLCipher driver selected and reproducibly built.
- [ ] Single database connection layer implemented and all SQLite call sites migrated.
- [ ] Fail-closed encryption and key lifecycle implemented.
- [ ] Safe plaintext-to-encrypted migration and rollback implemented.
- [ ] Backup, restore, retention and audit-chain workflows adapted.
- [ ] Automated encryption, migration, corruption and recovery tests pass.
- [ ] Actual Android/Termux device validation passes.
- [ ] Independent review approves the design and implementation.
- [ ] Production acceptance checklist updated with exact tested commit and evidence.

Until then, the application remains a non-sensitive internal prototype. File permissions, Android device encryption, encrypted backups and encrypted evidence are not substitutes for live database encryption.
