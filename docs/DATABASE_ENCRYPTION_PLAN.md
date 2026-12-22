# Live database encryption implementation plan

**Status:** SQLCipher-only runtime, key lifecycle, explicit plaintext migration, independent-key backup/restore and process exclusion are implemented on the acceptance branch. CI contract tests pass. The real Android end-to-end acceptance harness and independent review remain outstanding.
**Target:** Single-operator Android/Termux deployment, interactive unlock, one Uvicorn worker.
**Security decision:** Do not store client-sensitive data until the target-device acceptance, interruption/recovery drills and independent review pass.

## Implemented architecture

- `aegis/database.py` is the single production database boundary and uses the explicitly installed `sqlcipher3.dbapi2` driver. There is no stdlib SQLite production fallback.
- Each connection applies the raw key before schema access, verifies `PRAGMA cipher_version`, forces an authenticated schema read, and then applies WAL, foreign-key, busy-timeout and private-file settings.
- `aegis/key_manager.py` uses scrypt N=32768, r=8, p=1, 32-byte output, 16-byte salt, process-local key caching, keyed passphrase verifier, and `provisioning`/`active` metadata states.
- `aegis/database_provisioning.py` provisions a new encrypted database only when no database or sidecars exist. It resumes interrupted setup safely and refuses active metadata with a missing database.
- `scripts/run_api.sh` starts the unlock-first, single-process SQLCipher launcher. The launcher acquires an exclusive runtime lock, unlocks before importing the app, initializes/verifies the audit hash chain before serving, disables reload/multiple workers, checkpoints WAL on shutdown and clears the key reference.
- `aegis/database_migration.py` and `scripts/migrate_plaintext_database.py` implement explicit offline plaintext migration using SQLCipher `sqlcipher_export`, source validation, encrypted temporary destination, verification and a temporary rollback hard link. There is no automatic migration.
- `aegis/sqlcipher_backup.py` implements independent-key `AEGISBK3` backup and restore. Restore validates integrity, foreign keys, required tables and audit-chain continuity, promotes atomically and retains an encrypted pre-restore rollback copy.
- Legacy plaintext snapshot/restore paths refuse to run under the SQLCipher backend. Evidence-payload encryption helpers remain separate from database encryption.
- CI injects a fake DB-API driver explicitly. It tests connection ordering, application integration, migration/backup/restore contracts and fail-closed behavior; it does not claim cryptographic proof.

## Why this is a cross-cutting change

Workspace, audit, approvals, retention, evidence metadata and business operations all use the shared database boundary. Backup, restore and migration are separate SQLCipher-aware operations. No production module may open standard SQLite directly.

## Operator migration and startup

For an existing plaintext AEGIS database:

1. Stop all AEGIS processes. The supported launcher and maintenance commands share an exclusive runtime lock.
2. Install the verified Termux SQLCipher wheel into the AEGIS virtual environment. The installer checks the exact SHA-256.
3. Run `python scripts/migrate_plaintext_database.py` and create a new database passphrase. The utility validates source integrity, foreign keys, AEGIS tables and any existing audit hash chain; exports into a separately keyed SQLCipher destination; verifies the encrypted file; and only then promotes it. If a legacy source has no audit hash columns, the unlock-first launcher initializes and verifies the chain before serving.
4. If interrupted, rerun the migration command and use the same passphrase. Provisioning metadata and encrypted/rollback state allow safe recovery.
5. Start with `bash scripts/run_api.sh`. Existing plaintext databases without metadata are never opened or silently replaced by the runtime.
6. Stop the API before maintenance backup or restore. Create SQLCipher-native backups with `python scripts/backup_sqlcipher_database.py`. Restore offline with `python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc`. Both commands acquire the exclusive runtime lock.

Migration requires additional free storage. The temporary plaintext rollback hard link is removed after successful verification, but flash storage may retain stale physical blocks. Secure erasure is not guaranteed.

## Required automated and device tests

CI contract tests currently pass on GitHub Actions. The exact target-device test is:

```bash
~/sqlcipher-spike/wheel-test/bin/python scripts/accept_sqlcipher_termux.py
```

It uses disposable databases and verifies live database/WAL/SHM canary absence, wrong live-key rejection, independent backup key, wrong backup-key rejection, standard SQLite rejection, restore into a third database with a third key, integrity checks, and plaintext-to-SQLCipher migration. Run it on the supported Android/Termux wheel before production approval.

Additional release drills still required:
- abrupt process termination during migration and restore;
- low-storage and busy-WAL behavior;
- interrupted atomic promotion and rollback;
- Android process/device restart and backup/restore recovery;
- key loss and rotation runbooks;
- independent implementation review.

## Release gates

- [x] SQLCipher driver built and inspected on the target Termux device.
- [x] Single production database boundary switched to SQLCipher-only.
- [x] Fail-closed key provisioning and interactive unlock implemented.
- [x] Explicit plaintext-to-encrypted migration and rollback implemented.
- [x] SQLCipher-native backup/restore and legacy-path guards implemented.
- [x] CI contract, security and application tests pass.
- [ ] Full Android/Termux end-to-end acceptance script passes on the integrated AEGIS branch.
- [ ] Interruption, low-storage, process-crash and recovery drills pass.
- [ ] Independent review approves design and implementation.
- [ ] Production acceptance checklist records the exact accepted commit and evidence.

Until the remaining gates pass, AEGIS remains restricted to non-sensitive internal data. File permissions, Android device encryption and encrypted backups are not substitutes for verified live database encryption.

## Target-device driver evidence (2026-12-21)

The current Termux device is Android 16/API 36, ARM64, CPython 3.14.11. A local `sqlcipher3==0.7.0` source build was packaged as:

- Wheel: `sqlcipher3-0.7.0-cp314-cp314-android_24_arm64_v8a.whl`
- Wheel SHA-256: `8dbbab4db4ad02c4bac18282e38719b4d8b51667a632509f0372a78e7bfe0b4d`
- Extension SHA-256: `f43b6d1607d45f0f4c8f1959b57e92b1de61a963dfd67674a837c061e369ae94`
- SQLCipher CLI: 4.22.0 community; SQLite 3.55.0.
- OpenSSL runtime: Termux `libcrypto.so.4`; process maps confirmed this library was loaded by the extension.
- Disposable tests already completed on the device: correct/wrong key, stdlib SQLite rejection, encrypted main DB and WAL/SHM canary checks, cross-process reopen, independent-key SQLCipher backup and third-key restore, integrity checks, and scrypt benchmark.

The packaged wheel was built from the already-built extension; it was not an independent reproducible rebuild. The wheel is specific to this device ABI/Python/Termux runtime and is not a universal Android artifact. The integrated `scripts/accept_sqlcipher_termux.py` must still be run on the target device to validate the orchestration and migration/backup/restore modules end to end.

## Driver research checkpoint (2026-12-20)

No driver has been approved for production use yet. The following candidates were reviewed to avoid selecting a package based on its name alone:

- **Reject `pysqlcipher3` for a new deployment.** Its upstream project explicitly says it is no longer actively maintained and warns that security vulnerabilities may exist. The PyPI release history also shows an old latest release. Sources: https://github.com/rigglemania/pysqlcipher3 and https://pypi.org/project/pysqlcipher3/
- **Investigate `sqlcipher3` as a Python candidate, not an approved dependency.** Its upstream project describes a self-contained SQLCipher-linked wheel and a source-build path. That does not establish that a compatible wheel exists for the exact Android/Termux Python ABI or that its source build succeeds in Termux. The exact Termux build, cryptographic configuration, version metadata and runtime behavior must be tested before adoption. Sources: https://github.com/coleifer/sqlcipher3 and https://pypi.org/project/sqlcipher3/0.6.3/
- **Do not substitute the Android Java library for a Python driver.** The official SQLCipher Android project documents an Android AAR / Java / AndroidX integration and Android ABI support. It is a valid option for a future native Android application, but it is not by itself a drop-in DB-API driver for this Python/FastAPI application running inside Termux. Source: https://github.com/sqlcipher/sqlcipher-android

### Next engineering spike

1. On a disposable Termux test environment only, record Android ABI, Termux version, Python version, compiler/toolchain versions and available storage.
2. Attempt a pinned `sqlcipher3` source build in an isolated environment. Do not install it into the active AEGIS environment or change runtime requirements during this spike.
3. Confirm the resulting extension is linked to SQLCipher, not ordinary SQLite. Record SQLCipher and SQLite versions and the compile options; verify the cipher provider and KDF settings using supported SQLCipher diagnostics.
4. Create a disposable encrypted database, then prove that ordinary `sqlite3` cannot read its schema or seeded canary values, while the SQLCipher driver can. Repeat with a wrong key.
5. Test WAL creation/checkpoint and a process restart. Inspect the main database and WAL for plaintext schema/canary leakage.
6. If the build or runtime proof fails, stop and evaluate a small native Android/Java database service boundary rather than weakening the encryption requirement.

This is a research checkpoint, not a completed implementation or a claim of Android compatibility. No live AEGIS database has been migrated, no encryption dependency has been added, and no phone/device test has been performed.


## Updated SQLCipher package review (2026-12-20)

A fresh package review identified `sqlcipher3` as a viable candidate for a controlled compatibility spike, not as an approved production dependency.

- PyPI currently lists `sqlcipher3` 0.7.0, published 2026-12-20. Its project description says the package provides a self-contained binary wheel from 0.6.2 onward and includes a SQLCipher build. [PyPI project](https://pypi.org/project/sqlcipher3/)
- The published 0.7.0 wheel list includes CPython 3.13, 3.14 and 3.15 variants for Windows, macOS, and Linux glibc/musl architectures, including Linux aarch64. The inspected wheel list did not show Android/Bionic or Termux-specific wheels. A Linux aarch64 wheel must not be assumed to work on Android/Bionic.
- The upstream package documentation warns that SQLCipher 4.7.0 changed its build system and no longer provides a conventional `libsqlcipher` library, so building against system libraries needs special care. [Upstream project](https://github.com/coleifer/sqlcipher3)
- The Android-native SQLCipher library is a separate Android Java/Kotlin integration and is not a direct Python DB-API replacement for Termux. [SQLCipher Android](https://github.com/sqlcipher/sqlcipher-android)

**Decision:** Do not add `sqlcipher3` to runtime requirements yet. The candidate needs a pinned-version review, source/build provenance review, ABI inspection, and a disposable Termux build/runtime test. No Android test was performed and no device was modified.

The first integration test must verify `PRAGMA cipher_version`, encrypted file header/page behavior, failure to open the encrypted file with stdlib SQLite, wrong-key rejection, WAL/checkpoint/restart, backup/restore through the shared driver, and absence of plaintext temporary artifacts. The driver must be selected explicitly and the application must fail closed if the encrypted backend cannot be loaded. No plaintext fallback is permitted.


## Termux native SQLCipher availability checkpoint (2026-12-20)

A further review found that Termux maintains a native `sqlcipher` package. The Termux package issue history records the package being added to the repository, and a 2026 package-conflict report shows an installed Termux `sqlcipher` package at version 4.12.0. The packaging conflict was subsequently addressed in Termux package maintenance. Sources: https://github.com/termux/termux-packages/issues/5096 and https://github.com/termux/termux-packages/issues/27877

This improves the feasibility of a native Termux build, but it does **not** prove that the Python `sqlcipher3` extension can safely link against the installed Termux library. The `sqlcipher3` upstream documentation notes that SQLCipher 4.7+ changed its build model and does not provide the conventional `libsqlcipher` shared-library arrangement expected by older build instructions. Source: https://pypi.org/project/sqlcipher3/

### Revised disposable Termux spike

1. On a disposable Termux environment, inspect `pkg show sqlcipher`, installed package version, package file list, headers, library names and symlink targets. Do not assume the CLI executable alone is enough.
2. Run the Termux SQLCipher CLI against a disposable database and record `PRAGMA cipher_version`. Verify that ordinary SQLite cannot read its schema and that an incorrect key fails.
3. Inspect the installed package's headers, symbols, compile options and crypto provider. Record the exact package version and ABI.
4. Separately attempt a pinned Python DB-API binding build. Determine whether it can use the packaged native library or must build its own bundled SQLCipher sources. Do not mix the two libraries or assume ABI compatibility.
5. Run the full Python binding proof: correct/wrong key, stdlib SQLite rejection, encrypted main database and WAL, checkpoint/restart, backup/restore and absence of plaintext temporary artifacts.
6. If the Python binding cannot be built and verified reproducibly, do not force a fragile link. Evaluate a small, narrowly scoped native bridge or a separately maintained Termux package build, with independent review.

**Status remains unchanged:** no Termux device test has been performed, no Python SQLCipher driver has been selected, no runtime dependency has been added, and live AEGIS data remains unencrypted. This checkpoint is research only.


## Binding strategy clarification (2026-12-20)

The native Termux package is useful evidence that a SQLCipher-enabled SQLite build is available for the platform, but it does not make the Python binding a trivial system-library link.

The current `sqlcipher3` upstream build notes say SQLCipher 4.7+ no longer exposes the conventional `libsqlcipher` library expected by older `build_system` instructions. Its documented current route for a custom SQLCipher build is to replace the binding's vendored `sqlite3.c` and `sqlite3.h` amalgamation sources, then build the Python extension. [sqlcipher3 upstream build notes](https://pypi.org/project/sqlcipher3/0.7.0/)

The Termux package may rename SQLCipher's SQLite library artifacts to avoid collisions with ordinary SQLite. Therefore, package names, CLI availability, library filenames and symlinks must be inspected on the actual device. A successful `pkg install sqlcipher` or CLI `PRAGMA cipher_version` is not proof that a Python extension links to the same SQLCipher implementation.

### Safer binding decision tree

1. First prove the Termux SQLCipher CLI works in isolation and record its exact version.
2. Inspect the installed package's actual library files, symlink targets, headers, exported symbols and build metadata. Do not assume the library is named `libsqlcipher.so` or that a linker flag is valid.
3. Prefer a reproducible Python extension build using a pinned SQLCipher amalgamation and cryptographic dependencies, rather than linking against an unverified renamed system library.
4. If reusing the Termux package's own amalgamation/build recipe, pin the exact Termux package source revision and verify the resulting extension's `PRAGMA cipher_version`, binary linkage and provenance.
5. If neither route can be reproduced and independently verified, stop. Do not patch symlinks manually, force linker flags, or silently fall back to ordinary SQLite.

The 0.7.0 source distribution currently has no PyPI provenance attestation. Its published SHA-256 is `715dca2516237cd0511b0ba1e14ec2091cb32bf7f0b5988b04115b4f908d4b66`. Verify this digest when obtaining the archive, but do not mistake a checksum published by the same package index for independent source provenance. [PyPI 0.7.0 release metadata](https://pypi.org/project/sqlcipher3/0.7.0/)

**No driver is approved by this research.** The Termux CLI and Python binding must be tested separately on the target Android device.


### Disposable Termux CLI probe script

The repository now includes `scripts/termux_sqlcipher_probe.sh`. Run it from Termux after installing the native diagnostic prerequisites and SQLCipher package:

```sh
pkg install sqlcipher openssl python
bash scripts/termux_sqlcipher_probe.sh
```

The script reports platform/package/library metadata, creates a disposable encrypted database under a private temporary directory, checks the cipher version, tests wrong-key rejection, verifies standard-library SQLite cannot read the encrypted database, checkpoints WAL, and checks the database/WAL bytes for its synthetic canary. It deletes its temporary directory on exit and does not access the AEGIS database.

This is only a CLI/platform diagnostic. It does **not** prove the Python DB-API extension, AEGIS connection integration, key lifecycle, migration, backups or restore. Save its output with personal paths redacted, and do not treat a CLI pass as production acceptance.


## Android SQLCipher Python binding acceptance checkpoint (2026-12-20)

**Result: disposable driver acceptance passed on the target Android/Termux environment. This does not mean AEGIS integration or production acceptance is complete.**

### Environment and build evidence

- Device ABI: Android ARM64 / aarch64.
- Android release/API: Android 16 / API 36.
- Termux Python: CPython 3.14.11.
- Termux SQLCipher CLI package: 4.22.0 community; SQLite core 3.55.0.
- Python DB-API binding: `sqlcipher3` 0.7.0, built from the source distribution in an isolated virtual environment.
- Source archive SHA-256 verified before build: `715dca2516237cd0511b0ba1e14ec2091cb32bf7f0b5988b04115b4f908d4b66`.
- The upstream build script did not configure Android's API level and unconditionally redetected the Conan profile. A disposable source copy was patched to set Conan `os=Android` and `os.api_level=36`, and to fail on unsuccessful Conan subprocesses. The build produced an `android_24_arm64_v8a` CPython 3.14 wheel.
- The extension reports SQLCipher 4.22.0 community and SQLite 3.55.0.
- Extension SHA-256 on the tested device: `f43b6d1607d45f0f4c8f1959b57e92b1de61a963dfd67674a837c061e369ae94`.
- ELF dependencies include `libcrypto.so.4`; `/proc/self/maps` confirmed the process loaded `/data/data/com.termux/files/usr/lib/libcrypto.so.4`. The Termux OpenSSL package reports 4.1.1.
- The extension is built with its SQLCipher/SQLite sources; the fact that the Termux SQLCipher CLI has the same reported cipher version does not mean the Python extension dynamically links to the CLI package's SQLCipher library.

### Disposable acceptance results

The following tests were run against temporary databases under Termux's private temporary directory, not the AEGIS workspace:

1. Encryption: SQLCipher created an encrypted database; its header was not the standard SQLite header; the seeded canary was absent from the main database file.
2. Key rejection: a wrong key raised `DatabaseError`; the correct key reopened and retrieved the canary.
3. Driver separation: Python standard-library SQLite could not read the encrypted database.
4. WAL confidentiality: with WAL mode enabled and auto-checkpoint disabled, the canary was absent from the main database, WAL and SHM files.
5. Restart: a separate Python process reopened the encrypted database with the correct key and recovered the committed record.
6. Wrong-key restart/access: rejected.
7. Encrypted backup: SQLCipher's DB-API backup API copied the live database to a destination encrypted under a distinct backup-database key; integrity check returned `ok`; the canary was absent from the backup file.
8. Backup key separation: attempting to open the backup with the live database key was rejected.
9. Restore: the encrypted backup was restored into a third database encrypted under a third independent key; integrity check returned `ok`; closing and reopening recovered the record.
10. Driver separation on backup: standard-library SQLite could not read the encrypted backup.

**Disposable driver gate: PASS.** These results establish that this particular locally built extension can perform the tested SQLCipher operations on this device.

### Remaining blockers before the driver can be approved

- Preserve and review the exact source patch and build recipe; reproduce the build from a clean environment and pin/verify all build inputs, including Conan dependencies and OpenSSL.
- Review upstream maintenance, source provenance, license and vulnerability status for the exact 0.7.0 source and bundled SQLCipher amalgamation. The source archive checksum alone is not independent provenance.
- Confirm the runtime package strategy for supported Termux installs. The locally built Android wheel is not a published upstream Android wheel and must not be assumed portable to other Python/Termux combinations.
- Implement and test a dedicated database-key provisioning, storage, recovery and rotation design. Never place the key in command-line arguments, logs, repository files, ordinary environment dumps or the backup password file.
- Integrate the encrypted driver through `aegis/database.py`; migrate every application connection, including approvals, audit, retention, backup and restore.
- Rework backup/restore around SQLCipher-aware encrypted snapshots. Do not assume `serialize()` returns encrypted pages; test every byte-level artifact and sidecar.
- Implement a safe plaintext-to-encrypted migration with independent source preservation, transactional copy, schema/record/audit-chain verification, atomic promotion, interrupted-migration recovery and rollback.
- Test missing key, wrong key, corrupted DB, corrupted backup, low storage, abrupt process termination, Android device restart, key loss, rotation and restore on the actual device.
- Add automated Linux CI coverage using an explicitly installed SQLCipher-capable driver where available, plus a dedicated Android/Termux acceptance procedure. CI cannot substitute for device testing.

**Current AEGIS status remains non-sensitive internal prototype only.** The production `aegis/database.py` now uses the SQLCipher-only connector, and the unlock-first launcher, explicit migration and SQLCipher-native backup/restore are integrated on this branch. The real-driver AEGIS acceptance harness has been added but must still pass on the target device; interruption/recovery drills and independent review remain outstanding. No client-sensitive data is approved. Do not enable a plaintext fallback if the SQLCipher driver or key is unavailable.


## Key lifecycle design checkpoint (2026-12-20)

A first key-management code checkpoint now exists in `aegis/key_manager.py`, with tests in `tests/test_key_manager.py`. It implements metadata/KDF operations and interactive prompt helpers but is not wired into the database layer or launcher. The target Android device benchmarked scrypt N=32768, r=8, p=1, 32-byte output at 0.207 seconds using a temporary test passphrase. This confirms performance only. Runtime unlock, SQLCipher connection enforcement, encrypted migration, backup/restore, recovery and rotation remain incomplete. The first encrypted release will not support unattended startup. Do not store the raw key or passphrase in .env, command-line arguments, logs, repository files or API requests. Android Keystore integration is not assumed or approved without a separately tested implementation.


## Real Termux integration acceptance

CI tests use explicit fake DB-API drivers to verify call ordering and failure
handling. They are not cryptographic evidence. After installing the verified
SQLCipher wheel into the isolated Termux environment, run:

```sh
~/sqlcipher-spike/wheel-test/bin/python scripts/accept_sqlcipher_termux.py
```

This disposable harness exercises the actual repository provisioning,
connection, backup/restore and plaintext migration paths against the installed
SQLCipher driver. Do not approve sensitive-data use until this test passes on
the target device and the separate interruption/recovery drills are complete.
