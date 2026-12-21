# SQLCipher runtime integration design

**Status:** The production shared database boundary is SQLCipher-only. Key provisioning, explicit plaintext migration, independent-key backup/restore, runtime lock and unlock-first single-process launcher are integrated. The actual Android end-to-end acceptance harness and independent review remain outstanding.
**Target:** Single-operator Android/Termux runtime, one Uvicorn worker, no unattended startup.
**Security rule:** No plaintext fallback. Until all release gates pass, AEGIS remains non-sensitive internal prototype only.

## Current code facts

- `aegis/database.py` is SQLCipher-only in production. There is no stdlib SQLite fallback. An explicit fake DB-API driver is injected by `tests/conftest.py` for CI contract tests only; the test backend reports encryption disabled.
- `aegis/key_manager.py` derives and caches the process-local key, tracks `provisioning`/`active` metadata state, verifies passphrases before database creation, and supports atomic activation after database authentication.
- `scripts/run_api.sh` now uses `scripts/run_api_locked.py`, which acquires an exclusive database runtime lock, refuses to start when SQLCipher metadata exists, and only then imports the app. This remains the plaintext-prototype launcher.\n- `scripts/run_api_sqlcipher.py` acquires the same lock, performs interactive unlock before importing `aegis.main`, starts one Uvicorn worker without reload, checkpoints WAL on shutdown and clears the process key. It refuses to start while `aegis/database.py` reports encryption disabled.
- Importing `aegis.main` imports audit, workspace, approvals, retention and other modules before application startup. Therefore an unlock operation added to a FastAPI startup event would be too late to satisfy the requirement that the key be available before any database access or schema initialization.
- The existing application tests run against an explicit fake DB-API adapter that wraps stdlib SQLite and simulates only the connection contract. Serialization/deserialization are available only in that test seam; production `aegis/database.py` refuses them and directs operators to SQLCipher-native backup/restore.

## Required startup order

The supported launcher owns the process lifecycle and performs these steps in order:

1. Load non-secret configuration and validate the configured database path.
2. Reject symlinked database, metadata and parent paths; verify directory/file permissions and reject ambiguous existing DB/WAL/SHM state.
3. Run interactive key provisioning only for a genuinely new database with no database or sidecars. Existing databases without metadata must stop with a recovery/migration error. Never auto-migrate.
4. Prompt for the passphrase without echo, derive the key using the recorded fixed KDF parameters, then discard the passphrase reference as far as Python permits.
5. Import the FastAPI application only after successful unlock. No module imported before this point may open the database.
6. Start Uvicorn programmatically in the same process with exactly one worker and reload disabled. The raw `uvicorn aegis.main:app` entrypoint must not remain a supported bypass.
7. On shutdown, close database connections, checkpoint WAL where safe, clear the process key reference, and exit. Do not claim guaranteed memory zeroization.

No key or passphrase may appear in command-line arguments, environment variables, logs, exception messages, health endpoints or API requests. The SQLCipher key pragma must be applied to each new connection before any schema query, pragma that touches schema, or application statement.

## Database boundary contract

The replacement `aegis/database.py` remains the only application database connection boundary.

- Production driver: the explicitly selected `sqlcipher3.dbapi2` module. Missing driver must raise a safe startup error; never import stdlib SQLite as a fallback.
- The SQLCipher connection must receive the key immediately after opening. Verify `PRAGMA cipher_version` is non-empty before schema access.
- A wrong key against an existing encrypted database must fail before any application query.
- A missing key must fail before opening the configured database.
- Configure foreign keys, busy timeout, WAL and secure file permissions only after key application and cipher verification.
- Keep the connection context manager close-on-exit behavior.
- Preserve only operations that have SQLCipher-supported semantics. Do not assume `serialize()` or `deserialize()` yields encrypted page bytes.
- Internal tests may inject a test driver explicitly. The production path must never infer test mode from pytest, environment names, missing imports or CI platform.

## CI and test strategy

The current Ubuntu CI runner does not provide the Android Termux wheel. Do not add a plaintext compatibility fallback just to keep tests green.

Use two explicit test layers:

1. **Backend contract tests:** inject a purpose-built fake DB-API adapter or test fixture at the connection-factory seam. Verify key application occurs before the first schema statement, no connection is returned while locked, and driver-load failures are fatal. These tests verify call ordering and fail-closed policy only; they do not claim cryptographic behavior.
2. **Real SQLCipher integration tests:** run against a pinned SQLCipher-capable driver in a controlled environment, and retain the separate Android/Termux acceptance run for the exact target wheel. Test correct/wrong key, stdlib rejection, encrypted main DB/WAL, process restart, encrypted backup/restore and artifact leakage.

Do not monkeypatch `sqlite3` globally or let a fake adapter become the default application driver.

## Application call-site and startup audit

Before switching the backend:

- Confirm all application DB access routes through `aegis/database.py`, including workspace, audit, approvals, retention, secure backup and restore.
- Keep schema creation after successful key verification.
- Remove direct `sqlite3` imports from production modules except the explicit legacy migration utility, if one is later approved.
- Ensure module import does not create tables or open database connections.
- Keep health/status endpoints truthful and report encryption enabled only after a real keyed SQLCipher connection has been verified in the running process.
- Do not allow a second Uvicorn worker, reload subprocess, background task runner or maintenance script to bypass the unlock lifecycle.

## Sequenced implementation plan

1. Add driver-independent tests for the connection-factory contract and import-time no-I/O invariant.
2. Refactor `aegis/database.py` behind an explicit driver seam while keeping the current runtime behavior unchanged until the full SQLCipher path is ready. Do not advertise encryption during this interim.
3. Implement a SQLCipher-only production connector with key-before-schema ordering and explicit cipher-version verification.
4. The staged unlock-first launcher and exclusive runtime lock now exist. Change the supported start command only when the shared database backend and backup/restore integration land together.
5. Migrate all backup/restore code to the separate SQLCipher-aware design in `SQLCIPHER_BACKUP_RESTORE_GAP.md`.
6. Implement an offline, explicit plaintext-to-encrypted migration with immutable source preservation, exclusive process lock, encrypted destination, schema/data/foreign-key/audit-chain checks, atomic promotion and rollback.
7. Run Linux contract/integration CI, then the complete target Android/Termux test matrix.
8. Obtain independent review before changing the product's data classification or enabling client-sensitive data.

## Explicit non-goals for the first encrypted release

- No unattended boot or background auto-unlock.
- No multi-worker Uvicorn.
- No automatic plaintext migration.
- No automatic key recovery or passphrase reset.
- No claim of secure memory erasure.
- No client-sensitive data until the complete migration, backup/restore, recovery and independent-review gates are signed off.


## Current process exclusion

The current supported launcher holds an exclusive `aegis.sqlite3.runtime.lock` for the entire API lifetime. Offline legacy restore and the staged SQLCipher restore command must acquire the same lock, so they cannot race a supported running API process. The lock file is private and persistent; the advisory lock is held by the open file descriptor, not by the file's existence. Backup remains online-capable through the SQLite/SQLCipher backup API.

The SQLCipher launcher checks `DATABASE_ENCRYPTION_ENABLED` before startup. The production module sets it true; the explicit CI fake backend sets it false. This prevents the application from starting through the SQLCipher launcher if the shared database module is ever reverted to a plaintext backend.
