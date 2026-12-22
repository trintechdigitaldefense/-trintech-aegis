# AEGIS database key management design

**Status:** SQLCipher-only shared database boundary, passphrase verifier, provisioning-state tracking, unlock-first launcher, offline migration, independent-key backup/restore and runtime lock are implemented on the acceptance branch. Real Android end-to-end acceptance and independent review remain outstanding.
**Target:** Single-operator Android/Termux deployment.
**Security objective:** Keep the SQLCipher raw key out of persistent configuration, source control, shell history, process arguments and logs.

## 1. Decision: interactive operator unlock

The first encrypted AEGIS release will require an operator to unlock the database interactively when starting the API. Unattended startup is intentionally unsupported until a separately reviewed Android Keystore integration is available and tested.

The operator enters a database passphrase at a hidden terminal prompt. A key-derivation function derives the 256-bit raw SQLCipher key. The derived key exists only in the AEGIS process while it is running.

Do not reuse the AEGIS API bearer token, evidence-vault password, encrypted-backup password, or any GitHub/model-provider token.

## 2. KDF proposal

Use Python's standard-library scrypt implementation for the initial design, avoiding a new runtime crypto dependency solely for password derivation.

Proposed initial parameters:
- KDF: scrypt.
- N: 32768 (2^15).
- r: 8.
- p: 1.
- Output: 32 bytes.
- Salt: 16 cryptographically random bytes from secrets.token_bytes.
- SQLCipher input: raw-key form, encoded as x'<64 lowercase hex characters>'.

**Target-device benchmark (2026-12-21):** CPython 3.14.11 on Android 16/API 36, ARM64 Termux completed scrypt N=32768, r=8, p=1, dklen=32, maxmem=64 MiB in 0.207 seconds using a temporary test passphrase. This confirms derivation performance on that device only. It does not approve passphrase policy or the full lifecycle. The memory requirement is approximately 32 MiB, excluding process overhead. Do not silently reduce the work factor on resource errors.

A future format version may increase the work factor. KDF name, parameters, salt and format version are public metadata, not secrets.

## 3. Metadata and filesystem handling

Store metadata in a dedicated file adjacent to the configured database, for example database/aegis.sqlite3.keymeta.json. It contains format version, KDF identifier and parameters, random salt, creation timestamp, a non-secret keyed passphrase verifier, and lifecycle state (`provisioning` or `active`). It never contains the raw key or passphrase. It must never contain the passphrase or derived key.

Creation requirements:
1. Require an interactive terminal and explicit confirmation of the new passphrase.
2. Enforce a minimum passphrase length of 16 characters and a reasonable maximum (1024 characters); do not trim or normalize user input.
3. Create the metadata file with exclusive creation, mode 0600, under a 0700 parent directory.
4. Write atomically, flush and fsync the file, then fsync the containing directory.
5. Refuse symlinks, unexpected file types, permissive existing metadata, malformed metadata and unsupported KDF parameters.
6. Never replace existing metadata automatically. Reinitialization is a separate destructive recovery procedure requiring an explicit operator workflow.
7. Keep metadata outside source control and include its exact path in the backup/recovery documentation.

The salt is not secret, but protecting metadata integrity prevents accidental KDF changes and denial-of-service confusion. Metadata loss is a recovery event, not an invitation to generate a new salt and silently create an empty database.

## 4. Startup and connection lifecycle

1. The launcher checks that stdin is a TTY before attempting unlock.
2. It obtains the passphrase with a hidden prompt. Do not accept it from command-line flags, URL parameters, ordinary environment variables, .env, stdin pipes or API requests.\n3. For a new database, metadata starts in `provisioning` state. A keyed verifier rejects incorrect passphrases before a missing database can be created. A successful SQLCipher open, authenticated schema read and integrity check transitions metadata to `active`. An active metadata record with a missing database is a hard failure, never an invitation to create an empty replacement.
3. Derive the key using the parameters stored in the validated metadata.
4. Open the configured SQLCipher database and apply the raw key as the first database operation, before schema reads, pragmas that access schema, migrations or application queries.
5. Verify the cipher provider/version and force an authenticated page read. Wrong keys, absent keys, malformed metadata or a non-SQLCipher driver must fail closed.
6. Set required connection pragmas only after key application and verification.
7. Cache the derived key only in process memory for subsequent connections. Do not write it to disk or log it.
8. Clear references to the passphrase as soon as practical. Python does not guarantee secure zeroization of immutable strings or all copies; this is a documented limitation.
9. On shutdown, close all database connections and clear the in-process key reference.

The API must not start serving requests until database unlock and integrity/schema checks have succeeded. A failed unlock must not create a new empty database or overwrite existing files.

## 5. Android Keystore position

Do not claim Android hardware-backed key storage from Termux unless a specific integration has been implemented and independently tested on the target device. The first release therefore uses interactive passphrase unlock, not an assumed Android Keystore API.

A future Keystore-backed wrapper may improve convenience, but must document device migration, backup, biometric/device-lock changes, key invalidation, hardware-backed status and recovery behavior. It must not make the only decryption key unrecoverable without an explicitly accepted recovery process.

## 6. Recovery, rotation and loss

- Lost passphrase: database is unrecoverable unless a previously tested encrypted recovery copy and its required keys remain available. Support must not offer a bypass.
- Lost metadata: do not recreate it automatically. Recover the exact metadata from a verified protected copy, or restore through a tested recovery process.
- Wrong passphrase: fail closed, preserve all database and sidecar files, and rate-limit repeated interactive attempts where practical.
- Rotation: create a new encrypted database under a newly derived key, copy all data transactionally, verify integrity/schema/record counts/audit chain, close all handles, atomically promote only after verification, and retain a protected rollback copy. Do not assume a simple PRAGMA key change re-encrypts an existing SQLCipher database.
- Backup restore: restore must require both the backup-envelope password and the destination database unlock material where applicable. Backup encryption and database encryption remain separate layers.
- Device migration: transfer the encrypted database, metadata and separately protected recovery material through a documented process. Test on a clean Termux installation before declaring support.

## 7. Threats and limitations

This design protects database files and sidecars at rest against casual offline inspection when the device is powered off and the passphrase is strong. It does not protect data from malware or a compromised/rooted device while AEGIS is unlocked, a malicious process running as the same Android/Termux UID, memory inspection or process debugging with sufficient privileges, screenshots/clipboard capture/shoulder surfing/operator disclosure, weak or reused passphrases, or data intentionally exported/displayed by the application.

The device's Android lock-screen encryption remains an additional layer, not a substitute for SQLCipher.

## 8. Implementation acceptance tests

- Metadata creation is exclusive, atomic, private and symlink-safe.
- Metadata never contains passphrase or derived key.
- Passphrase prompt refuses non-TTY operation.
- Confirmation mismatch does not create metadata or a database.
- Correct passphrase derives a key that opens the intended SQLCipher DB.
- Wrong passphrase, missing metadata, malformed metadata and missing SQLCipher driver fail closed without creating/replacing the DB.
- Key is applied before any schema access.
- No key or passphrase appears in logs, exceptions, process arguments, environment dumps, API responses or test output.
- Multiple concurrent connections use the same in-process key and close correctly.
- Shutdown/restart requires a fresh unlock.
- Key rotation, lost-key behavior, metadata backup/restore and device migration are exercised.
- Android performance and memory use are measured with the real KDF parameters.

## 9. Release status

The branch now wires `aegis/key_manager.py` and `aegis/database_provisioning.py` into the SQLCipher-only `aegis/database.py` and unlock-first API launcher. The lifecycle includes fixed scrypt parameters, exclusive metadata publication, a keyed passphrase verifier, provisioning/active state, atomic activation, file/directory permissions, process-local key caching and fail-closed interrupted-setup recovery. The explicit offline migration utility, SQLCipher-native independent-key backup/restore, runtime lock and legacy-path guards are also integrated. CI contract tests pass. The Android acceptance harness covers the installed driver, encrypted WAL, independent-key backup, third-key restore and disposable plaintext migration, but it has not yet been executed on the integrated branch/device. No Android Keystore integration or independent review is claimed. Keep client-sensitive data disabled until real device acceptance, recovery drills and independent review pass.

## Android/Termux acceptance command

Install the already-built, device-validated wheel into the AEGIS virtual environment (adjust the path only if your wheelhouse is elsewhere):

```bash
source .venv/bin/activate
WHEEL="$HOME/sqlcipher-spike/wheelhouse/sqlcipher3-0.7.0-cp314-cp314-android_24_arm64_v8a.whl"
echo "8dbbab4db4ad02c4bac18282e38719b4d8b51667a632509f0372a78e7bfe0b4d  $WHEEL" | sha256sum -c -
python -m pip install --no-deps "$WHEEL"
~/sqlcipher-spike/wheel-test/bin/python scripts/accept_sqlcipher_termux.py
```

Expected wheel SHA-256 from the earlier Termux build: `8dbbab4db4ad02c4bac18282e38719b4d8b51667a632509f0372a78e7bfe0b4d`. Verify it locally before installation. The wheel is not committed to this repository.

Use four temporary test passphrases only, one each for the live database, independent backup, third-key restore and plaintext migration. The script creates and removes disposable databases. It checks the encrypted main file and live WAL/SHM artifacts for a canary, rejects wrong live and backup passphrases, creates an independently keyed SQLCipher backup, restores into a third database with a third key, migrates a disposable plaintext SQLite database through SQLCipher export, checks integrity and audit/foreign-key invariants, and confirms stdlib SQLite cannot read encrypted databases. It does not touch the configured AEGIS database.


## SQLCipher-native backup and restore commands

The supported SQLCipher commands are separate from the legacy plaintext-SQLite scripts:

```bash
# Stop the AEGIS API before backup and restore.
python scripts/backup_sqlcipher_database.py
# Stop the AEGIS API and every other AEGIS process before restore.
python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc
```

The live database passphrase and independent backup passphrase are prompted separately. The restore command retains an encrypted pre-restore rollback file when a previous database exists. It can also restore a missing database using active metadata, or create new live-key metadata when both the database and metadata are missing. It refuses to overwrite an existing plaintext database or proceed when orphaned WAL/SHM/journal sidecars exist. Do not use the legacy `backup_database.py` or `restore_database.py` commands under the SQLCipher backend. The integrated engine still requires real Android backup/restore and interruption testing before production approval.
