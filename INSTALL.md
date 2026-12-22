# Android / Termux installation (4 GB RAM)

AEGIS requires Python 3.10 or newer. The current verified SQLCipher wheel targets CPython 3.14, Android ARM64 and the Termux OpenSSL runtime. The Termux installer verifies the wheel SHA-256 and refuses to continue without it; this wheel is device/build-specific, not a portable universal artifact. Development and test tools stay out of the Android environment. Install Termux from one official source. In Termux run:

    pkg update && pkg upgrade -y
    pkg install -y git python clang cmake make
    uname -m
    getprop ro.soc.model
    grep MemTotal /proc/meminfo

Clone:

    git clone https://github.com/trintechdigitaldefense/-trintech-aegis.git
    cd ./-trintech-aegis
    bash scripts/install_termux.sh

Check for a llama.cpp Termux package with: pkg search llama. If available, install its exact package name. Otherwise use the official upstream Android instructions at https://github.com/ggml-org/llama.cpp.

Download a small Qwen 0.8B GGUF Q4_0 model from https://huggingface.co/ggml-org/Qwen3.5-0.8B-GGUF. Verify the exact filename on the model card. Keep it outside this repository:

    mkdir -p "$HOME/models"

Start llama-server in a separate Termux session, replacing the filename:

    llama-server -m "$HOME/models/REPLACE_WITH_MODEL.gguf" --host 127.0.0.1 --port 8080 --ctx-size 2048 --threads 2

In another session:

    cd ./-trintech-aegis
    source .venv/bin/activate
    python scripts/doctor.py

For an existing AEGIS installation with a plaintext SQLite database, stop every AEGIS process and migrate it before starting the new backend:

    python scripts/migrate_plaintext_database.py

The migration asks for a new database passphrase, validates the source, exports into SQLCipher, verifies the encrypted replacement, and only then promotes it. It requires additional free storage. Do not interrupt it. If migration was interrupted, rerun the same command and use the same passphrase to resume.

For a new installation with no database, skip migration. Start AEGIS:

    bash scripts/run_api.sh

Open http://127.0.0.1:8787/ for the dashboard. The generated API key is stored in database/aegis-api-key.txt. The installer does not print it. Keep it private. The interactive API documentation is at http://127.0.0.1:8787/docs.

**Database security:** The live application database boundary on this branch is SQLCipher-only. The installer verifies the Termux wheel SHA-256 before installation. The API launcher obtains the database passphrase interactively before importing the application, holds an exclusive runtime lock, and refuses standard-SQLite fallback. The health endpoint reports `sqlcipher_verified` only after an unlocked connection has passed SQLCipher checks.

Stop the AEGIS API, then create an encrypted backup with a separate backup passphrase:

    python scripts/backup_sqlcipher_database.py

For restore, stop the API first, then run:

    python scripts/restore_sqlcipher_database.py backups/FILE.aegis.enc

Restore verifies the backup and retains an encrypted pre-restore rollback copy. The legacy plaintext-oriented backup and restore commands refuse to run with the SQLCipher backend.

**Acceptance gate:** Run the disposable Android end-to-end acceptance suite before production use:

    ~/sqlcipher-spike/wheel-test/bin/python scripts/accept_sqlcipher_termux.py

It exercises the installed driver, WAL encryption, independent-key backup, restore into a third database with a third key, and plaintext-to-SQLCipher migration. CI's fake driver tests are contract tests, not cryptographic proof. Until the real Termux suite and independent operational review are complete, keep client-sensitive data, credentials, private network details and raw security findings out of AEGIS.

This small model is a lightweight assistant, not a high-end autonomous reasoner. Android may kill background services. Do not expose either port publicly.