# Termux SQLCipher Python wheel artifact checkpoint

**Status:** A wheel has been packaged from the already-built Android extension on one target device. This is an artifact-preservation checkpoint, not an independently reproduced clean build or production driver approval.

## Recorded target environment

- Platform: Android 16 / API 36, ARM64 / aarch64.
- Python: CPython 3.14.11 in Termux.
- Binding: `sqlcipher3` 0.7.0.
- SQLCipher runtime reported by the disposable acceptance tests: 4.22.0 community.
- SQLite runtime reported by the disposable acceptance tests: 3.55.0.
- Android extension filename: `_sqlite3.cpython-314-aarch64-linux-android.so`.
- Extension SHA-256: `f43b6d1607d45f0f4c8f1959b57e92b1de61a963dfd67674a837c061e369ae94`.

## Wheel artifact

- Filename: `sqlcipher3-0.7.0-cp314-cp314-android_24_arm64_v8a.whl`
- Device-local output path: `~/sqlcipher-spike/wheelhouse/`
- Size: approximately 3.4 MiB.
- SHA-256: `8dbbab4db4ad02c4bac18282e38719b4d8b51667a632509f0372a78e7bfe0b4d`.
- The wheel contains the Python package, the Android ARM64 extension, package metadata and license.
- The wheel was produced with `setup.py bdist_wheel` from the patched source tree after the extension had already been built. It packaged the existing extension; this step did not independently compile or reproduce it.

## Build configuration evidence

The inspected `setup.py` contains:
- Conan setting `os=Android`.
- Android API level from `SQLCIPHER3_ANDROID_API_LEVEL`.
- Conan `os.api_level` setting.
- `check=True` on the relevant Conan subprocess calls.

The wheel tag is specific to CPython 3.14 and Android API 24+ ARM64. Do not use it on Linux, desktop Python, another Python minor version, another Android ABI, or an unsupported Termux runtime.

## Reproduction and integrity checks still required

1. Preserve the exact source patch as a reviewable patch file and record its SHA-256.
2. Pin the source archive, Conan version, Conan dependency graph/lockfile, compiler, NDK/toolchain inputs, Termux OpenSSL package and all build dependencies.
3. Rebuild from a clean source extraction and clean build directory, without relying on the existing extension in `build/`.
4. Compare the rebuilt extension and wheel hashes. If nondeterministic metadata changes the wheel hash, compare normalized contents and explain the difference.
5. The wheel was installed in a separate disposable CPython 3.14 Termux virtual environment. Driver import, cipher version, wrong-key rejection, stdlib SQLite rejection, WAL confidentiality, cross-process reopen, independent-key backup and third-key restore passed there. The integrated AEGIS acceptance harness still must pass on the target device.
6. Retain the wheel and source patch in a private, access-controlled artifact store. Do not commit the binary wheel or private build outputs to the application repository.

## Security boundary

This wheel is a device-specific build artifact. A checksum establishes identity of the file that was recorded; it does not establish source provenance, independent reproducibility, absence of vulnerabilities, or compatibility with other devices.

The SQLCipher driver is integrated into the `aegis/database.py` boundary, unlock-first launcher, explicit migration and SQLCipher-native backup/restore paths on the acceptance branch. The integrated AEGIS acceptance harness passed on the target Android/Termux device, including provisioning, wrong-passphrase rejection, independent-key backup, third-key restore and explicit plaintext migration. The separate recovery acceptance harness is now available but has not yet been run on the target device. Crash/power-loss, real ENOSPC behavior and independent review remain outstanding. Do not place client-sensitive data in AEGIS. No production approval is implied by this checkpoint.


## Integrated AEGIS acceptance on the target device

After installing the verified wheel into the isolated Termux test environment,
run the repository integration harness from the AEGIS checkout:

```sh
cd /path/to/-trintech-aegis
~/sqlcipher-spike/wheel-test/bin/python scripts/accept_sqlcipher_termux.py
```

The harness creates only disposable databases under a temporary directory. It
exercises the repository's actual key manager, SQLCipher connection boundary,
first-run provisioning, independent-key backup, restore into a separately
keyed database, explicit plaintext migration, integrity checks, wrong-key
rejection and standard-library SQLite rejection. It checks a plaintext canary
against the live database, WAL/SHM sidecars and backup artifact. It never opens
or modifies the configured AEGIS database.

A successful run is required before treating the Android runtime integration
as device-accepted. CI uses explicit fake DB-API drivers and is not a substitute
for this real-driver test.

## Recovery acceptance on the target device

Run the recovery harness only from the AEGIS checkout and the isolated
Termux wheel-test environment:

```sh
cd "$HOME/-trintech-aegis"
~/sqlcipher-spike/wheel-test/bin/python scripts/accept_sqlcipher_recovery_termux.py
```

The harness uses the installed real SQLCipher driver and actual AEGIS
connection, migration and backup/restore modules. Every database is created
under a fresh `TemporaryDirectory`; the configured AEGIS database is never
opened. It tests:

- abrupt child-process termination after a committed WAL transaction and
  during a subsequent uncommitted transaction;
- recovery of committed data, rollback of the uncommitted transaction and
  integrity after restart;
- a pinned WAL reader that makes a truncating checkpoint report busy;
- the migration free-space preflight with a deterministic simulated zero-free-
  space result, verifying the plaintext source remains byte-for-byte unchanged;
- automatic preservation of the previous encrypted live database when
  post-promotion restore verification is deliberately made to fail.

The low-storage case simulates the disk-usage result at the migration boundary.
It does not fill device storage or prove behavior under every filesystem-level
ENOSPC condition. The restore case injects a post-promotion verification
failure and exercises the code's rollback handler; it is not a physical
power-loss test between filesystem operations. Do not describe these checks
as power-loss acceptance.

A successful run is required on the target Android/Termux device. CI's fake
DB-API tests and this harness serve different purposes: CI checks deterministic
logic, while this harness checks the installed SQLCipher runtime and real
filesystem behavior in disposable storage.
