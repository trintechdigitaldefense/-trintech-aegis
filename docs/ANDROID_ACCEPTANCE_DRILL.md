# AEGIS Android / Termux Acceptance Drill

**Purpose:** collect repeatable evidence that the local AEGIS workspace survives the target Android device's real operating conditions. This is a test procedure, not proof that any drill has passed.

## Safety and test-data rules

- Use synthetic cases and disposable evidence only. Do not use client records, credentials or live investigation evidence during acceptance.
- Do not run destructive recovery tests against the configured live database. The SQLCipher acceptance and recovery scripts create disposable temporary databases.
- Keep the API and model server bound to `127.0.0.1`. Do not use tunnels, LAN binding or public proxies.
- Record the device model, Android version, Termux version, Python version, SQLCipher version, repository commit SHA, date/time and test outcome.
- Stop if the database passphrase, backup passphrase or key metadata is unavailable. Do not guess or weaken encryption settings.

## 1. Establish the tested revision

From the AEGIS repository in Termux:

```bash
cd "$HOME/-trintech-aegis"
git status --short
git branch --show-current
git rev-parse HEAD
```

The branch should be `feat/scam-threat-intelligence-foundation`. Record the exact SHA. Do not test with uncommitted changes.

Activate the project environment:

```bash
source .venv/bin/activate
python --version
python -c "import sqlcipher3.dbapi2 as db; print(db.connect(':memory:').execute('PRAGMA cipher_version').fetchone())"
```

The expected accepted runtime for the existing device acceptance is SQLCipher 4.22.0. If the installed runtime differs, record it and stop before treating the earlier acceptance as applicable.

## 2. Re-run disposable SQLCipher acceptance

These scripts use temporary databases and must not modify the configured live AEGIS database:

```bash
python scripts/sqlcipher_android_acceptance.py
python scripts/accept_sqlcipher_recovery_termux.py
```

Enter only the temporary test passphrases requested by the scripts. Retain the terminal output showing each PASS result. A failure is a blocker. Do not proceed by weakening KDF, encryption or recovery checks.

## 3. Live database preflight (read-only checks)

Before starting the API, confirm the configured database and key metadata exist and are not symlinks:

```bash
python - <<'PY'
from aegis.config import DATABASE
from aegis.key_manager import metadata_path, metadata_state
print("database_exists:", DATABASE.is_file())
print("database_symlink:", DATABASE.is_symlink())
print("metadata_exists:", metadata_path(DATABASE).is_file())
print("metadata_symlink:", metadata_path(DATABASE).is_symlink())
print("metadata_state:", metadata_state(DATABASE))
PY
```

Expected: database exists, neither path is a symlink, and metadata state is `active`. Do not print or copy the database passphrase or SQLCipher key.

## 4. Start, background and restart behaviour

1. Start AEGIS using `scripts/run_api.sh` in a dedicated Termux session. Enter the live database passphrase only at the local prompt.
2. In another Termux session, run:

   ```bash
   curl -fsS http://127.0.0.1:8787/health
   ```

3. Record the health response and verify the reported database encryption state is `sqlcipher_verified`. A response of `unverified` is a blocker.
4. Return to Android home, leave Termux in the background for at least 30 minutes under normal battery settings, then return to Termux and repeat the health check.
5. Repeat once with the device's normal battery-optimization settings and once after documenting any Termux battery exception. Do not use a wake lock for the normal-background test.
6. Stop the API cleanly with Ctrl+C. Confirm the process exits and the launcher performs its normal WAL checkpoint.
7. Restart through the supported launcher and repeat the health check.

Record whether Android suspended or killed the process. A successful background drill does not make the phone an unattended 24/7 monitoring host.

## 5. Reboot recovery

1. Stop AEGIS cleanly.
2. Reboot the device.
3. Open Termux manually after reboot. Do not assume the service starts automatically.
4. Start AEGIS through `scripts/run_api.sh` and unlock using the live database passphrase.
5. Confirm `/health` reports `sqlcipher_verified`.
6. Sign in with a named operator account and confirm the system status, audit chain and evidence custody chain are verified.
7. Record any startup delay, missing files, WAL recovery messages or permission changes.

## 6. Encrypted backup and restore drill

This drill is destructive if run against the live database. Perform it only during a planned maintenance window after creating and verifying a separate encrypted backup. Never run restore while the API is active.

1. Stop every AEGIS process.
2. Run `python scripts/backup_sqlcipher_database.py`.
3. Use a backup passphrase different from the live database passphrase. Store it separately in the approved password manager.
4. Copy the encrypted backup to a separate trusted storage location. Do not copy the live database, WAL, SHM or key metadata as a substitute for the supported backup.
5. For clean-environment acceptance, use a separate Termux installation/device or a disposable test environment. Restore using the supported `scripts/restore_sqlcipher_database.py` procedure and the exact backup file under the configured backup directory.
6. Verify the restored database opens with its new live passphrase, SQLCipher integrity checks pass, audit chain verifies, custody chain verifies, and expected synthetic record counts match.
7. Do not overwrite the original live database during the first clean-environment restore drill. Record the target path and preserve the original encrypted backup.
8. Record whether the restore was complete, whether the independent backup key worked, and whether any expected data or metadata was missing.

## 7. Storage exhaustion and interrupted restore

The disposable recovery script already exercises low-space preflight and rollback behaviour. Re-run it after changes to database migration or backup code:

```bash
python scripts/accept_sqlcipher_recovery_termux.py
```

Do not fill the phone's real storage to simulate disk exhaustion. Do not kill a restore process against the live database. The test must remain confined to its disposable temporary directory.

## 8. Filesystem and permissions checks

Record and review:

```bash
stat -c '%a %n' database
stat -c '%a %n' database/aegis.sqlite3
stat -c '%a %n' database/aegis.sqlite3.keymeta.json
find database -maxdepth 1 -type l -print
```

Expected: private database directory and key metadata permissions consistent with the SQLCipher/key-manager requirements, no symlinked database or metadata path, and no plaintext database copy. If a path does not exist or permissions differ, stop and investigate instead of changing permissions blindly.

## 9. Local model interruption

If a local model is configured:

1. Start AEGIS and verify health.
2. Stop the model server while leaving AEGIS running.
3. Confirm the API remains available and reports model unavailability without crashing or corrupting the workspace.
4. Restart the model server and confirm the health check recovers.
5. Repeat with temporary network loss if the model runtime requires local network communication.

No model outage should trigger an automatic scan, containment action, data deletion or external communication.

## 10. Evidence to retain

For every drill, record:

- Date/time and operator.
- Device and Android/Termux/Python/SQLCipher versions.
- Exact repository SHA and clean/dirty Git status.
- Test command and exit code.
- Redacted terminal output showing PASS/FAIL.
- Whether the API was running and whether the device rebooted.
- Any failure, recovery action and retest result.

Do not attach passphrases, API keys, session tokens, client data or unredacted evidence to the test record.

## Acceptance decision

A test passes only when its expected result is observed and evidence is retained. SQLCipher encryption acceptance and disposable crash-recovery acceptance do not replace reboot, background, clean-environment restore, filesystem and model-interruption drills.

**Current decision:** not approved for sensitive operational use. Complete all applicable drills, obtain independent review, resolve repository visibility/access and receive written internal pilot approval before expanding beyond synthetic/public or low-sensitivity internal data.
