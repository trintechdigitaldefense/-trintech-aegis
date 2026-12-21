# Android / Termux installation (4 GB RAM)

AEGIS requires Python 3.10 or newer. The Termux installer installs only runtime dependencies; development and test tools stay out of the Android environment. Install Termux from one official source. In Termux run:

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
    bash scripts/run_api.sh

Open http://127.0.0.1:8787/ for the dashboard. The generated API key is stored in database/aegis-api-key.txt. The installer does not print it. Keep it private. The interactive API documentation is at http://127.0.0.1:8787/docs.

**Database security status:** The live application backend on this branch still uses standard SQLite and is not encrypted at rest. The legacy `scripts/backup_database.py` creates a separately encrypted backup envelope using OpenSSL AES-256-CBC/PBKDF2 plus HMAC; it does not encrypt the live database. Keep AEGIS restricted to non-sensitive internal prototype data. Do not store client-sensitive data, credentials, private network details or raw security findings in it.

SQLCipher driver, key management, encrypted backup/restore and Android acceptance work are staged on the `security/sqlcipher-termux-acceptance` branch. The SQLCipher-specific commands are not yet the supported production startup or recovery workflow. Do not run them against your live AEGIS data until the full integration release and migration procedure are approved.

This small model is a lightweight assistant, not a high-end autonomous reasoner. Android may kill background services. Do not expose either port publicly.