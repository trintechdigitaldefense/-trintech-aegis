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

**Current AEGIS status remains non-sensitive internal prototype only.** The production `aegis/database.py` still uses standard-library SQLite and is not encrypted. No SQLCipher runtime dependency has been added, no AEGIS database has been migrated, and no client-sensitive data is approved. Do not enable a plaintext fallback if the SQLCipher driver or key is unavailable.


## Key lifecycle design checkpoint (2026-12-20)

A first key-management code checkpoint now exists in `aegis/key_manager.py`, with tests in `tests/test_key_manager.py`. It implements metadata/KDF operations and interactive prompt helpers but is not wired into the database layer or launcher. The target Android device benchmarked scrypt N=32768, r=8, p=1, 32-byte output at 0.207 seconds using a temporary test passphrase. This confirms performance only. Runtime unlock, SQLCipher connection enforcement, encrypted migration, backup/restore, recovery and rotation remain incomplete. The first encrypted release will not support unattended startup. Do not store the raw key or passphrase in .env, command-line arguments, logs, repository files or API requests. Android Keystore integration is not assumed or approved without a separately tested implementation.
