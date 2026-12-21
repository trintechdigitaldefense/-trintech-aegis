# SQLCipher backup and restore integration gap

**Status:** A staged SQLCipher-native backup/restore engine and offline CLI commands now exist on the acceptance branch. They are not wired into the live application or approved for production. Real Android backup/restore acceptance and process-exclusion controls remain release blockers.

## Current implementation evidence

The current application still uses standard-library SQLite in `aegis/database.py`. The present backup and restore pipeline is not compatible with an encrypted SQLCipher database and must not be reused unchanged after SQLCipher integration.

### Backup path

`aegis/secure_backup.py` currently:

1. Opens the live database through the shared database boundary.
2. Backs it up into a standard in-memory SQLite connection.
3. Calls `serialize()` on that in-memory connection.
4. Encrypts the serialized bytes as an application-level AES-256-CBC plus HMAC backup envelope.

This means the snapshot payload is ordinary SQLite database content in process memory before application-level backup encryption. It is not a SQLCipher-encrypted database snapshot. Calling SQLCipher's `serialize()` must not be assumed to return encrypted pages.

### Restore path

`scripts/restore_database.py` currently:

1. Decrypts the application-level backup envelope into a plaintext SQLite payload.
2. Validates those bytes by deserializing them into an in-memory standard SQLite connection.
3. Writes the plaintext payload to a temporary file beside the live database.
4. Replaces the live database file and removes WAL/SHM/journal sidecars.

That procedure is incompatible with SQLCipher. It would install plaintext SQLite bytes rather than restore an encrypted database, and file replacement plus sidecar deletion is not a safe substitute for a SQLCipher-aware restore operation.

## Staged implementation added\n\n`aegis/sqlcipher_backup.py` now implements an independent-key SQLCipher backup format (`AEGISBK3`) and restore path. The file contains a public KDF salt and keyed verifier followed by an independently encrypted SQLCipher database. Backup uses the SQLCipher backup API from the live keyed connection into a destination opened with the backup key. Restore opens that encrypted backup, copies it through the SQLCipher backup API into a new database protected by the live key, verifies integrity, foreign keys, application tables and audit-chain continuity, checkpoints it, then atomically promotes it while retaining a hard-linked encrypted rollback copy.\n\nNew operator commands are `scripts/backup_sqlcipher_database.py` and `scripts/restore_sqlcipher_database.py`. The legacy plaintext SQLite backup/restore commands now refuse to operate when SQLCipher key metadata exists. Contract tests use an explicit fake DB-API driver; they test ordering, key separation, failure handling and rollback behavior, not cryptographic implementation. The Android Termux acceptance script still needs the real backup/restore round trip added and executed.\n\n## Required SQLCipher design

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

The existing application-level encrypted backup format may remain useful for protecting plaintext prototype backups, but it is not proof of live database encryption. Until the staged backup/restore engine passes real Termux acceptance, process-exclusion, interruption and recovery drills, and independent review, live application SQLCipher integration must remain blocked and AEGIS must remain restricted to non-sensitive internal data.
