# SQLCipher backup and restore integration gap

**Status:** SQLCipher-native backup/restore engine and offline CLI commands are integrated with the SQLCipher-only runtime. The Android acceptance harness covers the full backup/restore flow, but it has not yet been executed on the target device. Interruption/recovery drills and independent review remain release blockers.

## Current implementation evidence

### Legacy path retained but blocked

`aegis/secure_backup.py` still contains the older AES-256-CBC/HMAC envelope helpers used by the evidence-vault workflow. Its plaintext SQLite database snapshot path now refuses to run when the SQLCipher backend is active. `scripts/backup_database.py` and `scripts/restore_database.py` also refuse to operate under the SQLCipher backend or when key metadata exists.

### SQLCipher-native backup

The supported backup CLI obtains the exclusive runtime lock, so it cannot race a running API, migration or restore. `aegis/sqlcipher_backup.py` implements the independent-key `AEGISBK3` format:

1. Derive an independent backup key from a separately prompted passphrase and random scrypt salt.
2. Open the live database with its live key.
3. Open a new SQLCipher destination with the independent backup key.
4. Copy through the SQLCipher backup API.
5. Verify integrity, foreign keys, required AEGIS tables and the full audit hash chain.
6. Checkpoint WAL, close connections, and atomically publish a mode-0600 backup envelope.

The envelope contains a format marker, KDF salt, keyed passphrase verifier and encrypted SQLCipher database bytes. It does not contain plaintext serialized SQLite pages.

### SQLCipher-native restore

Restore validates the envelope and backup passphrase before opening the encrypted backup. It restores through SQLCipher into a new database protected by the live database key, verifies integrity, foreign keys, required tables and audit-chain continuity, checkpoints and closes it, then atomically promotes it. A hard-linked encrypted pre-restore rollback copy is retained.

The restore command obtains the exclusive runtime lock. The supported API launcher holds that same lock for its lifetime, preventing restore from racing a running API process. Disaster recovery is supported when the live database file is missing: existing active/provisioning metadata is reused, or a new live database passphrase and metadata record are created when both the database and metadata are missing. Existing plaintext databases without metadata are never overwritten. If sidecars remain without a main database, restore fails closed.

### Android acceptance

`scripts/accept_sqlcipher_termux.py` exercises first-run provisioning, wrong raw-key and standard SQLite rejection, encrypted main/WAL/SHM canary checks, independent-key backup, restore into a third database with a third independent key, and plaintext-to-SQLCipher migration using disposable temporary files. It has not yet been run against the target Termux wheel in the AEGIS repository environment.

## Required SQLCipher design

Do not adapt this by merely swapping the import from `sqlite3` to `sqlcipher3`. The backup and restore semantics must be designed and tested explicitly.

1. **Encrypted snapshot:** use the SQLCipher driver's backup API to copy from the keyed live connection to a separately keyed SQLCipher destination. The backup destination must have its own independent database key.
2. **No plaintext database artifacts:** do not serialize database pages into plaintext files, temporary databases, or application-level backup payloads. Keep plaintext page data out of disk-backed temporary artifacts. Document the unavoidable in-process memory boundary.
3. **Backup envelope:** if an additional password-based transport/storage envelope remains, treat it as a separate layer around an already encrypted SQLCipher backup. Authenticate before decryption and keep the backup database key lifecycle explicit.
4. **Restore through SQLCipher:** open the encrypted backup with its backup key, validate it, then use SQLCipher connections and its backup API to restore into a newly created destination encrypted under the live database key. Do not write decrypted page bytes directly over the live database file.
5. **Atomic promotion:** restore to a new, private, same-filesystem database path; verify SQLCipher cipher version, integrity, schema, foreign keys, application invariants and audit-chain continuity; checkpoint and close all connections; then perform a controlled promotion with a recoverable rollback path.
6. **WAL discipline:** ensure all AEGIS processes are stopped or otherwise exclusively coordinated. Checkpoint and close the old database safely. Do not blindly unlink WAL/SHM files while connections may still be active. Test interruption at every promotion stage.
7. **Key separation:** live database key, backup database key and optional backup-envelope password are distinct secrets. Never log them, place them in process arguments, or include them in backup metadata.
8. **Failure behavior:** wrong keys, missing keys, malformed metadata, corrupt backups, insufficient storage, busy WAL, and interrupted restore must fail closed without replacing the known-good database.

## Required acceptance tests

- Inspect backup files and every temporary artifact for the synthetic plaintext canary and standard SQLite header.
- Prove the backup cannot be opened by standard-library SQLite.
- Prove the live key cannot open the backup and the backup key cannot open the live database.
- Restore into a third database with a third key, then close and reopen it.
- Verify integrity, schema, representative records, foreign keys and the complete audit chain after restore.
- Simulate wrong key, wrong envelope password, tampering, truncation, low storage, busy WAL, abrupt process termination and interrupted atomic promotion.
- Confirm that failure leaves the original database recoverable and no plaintext database file or sidecar is left behind.
- Repeat the full workflow on the supported Android/Termux device, not only Linux CI.

## Release gate

The existing application-level encrypted backup format may remain useful for protecting plaintext prototype backups, but it is not proof of live database encryption. Until the real Termux acceptance harness, process-exclusion, interruption and recovery drills, and independent review pass, AEGIS must remain restricted to non-sensitive internal data even though the SQLCipher runtime and backup/restore implementation are now integrated.
