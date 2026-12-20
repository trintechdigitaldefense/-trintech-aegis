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

Open http://127.0.0.1:8787/ for the dashboard. The generated API key is stored in database/aegis-api-key.txt. The installer does not print it. Keep it private. The interactive API documentation is at http://127.0.0.1:8787/docs. Create an encrypted database backup with `python scripts/backup_database.py`. Restore offline only after stopping the API: `python scripts/restore_database.py backups/FILE.aegis.enc`. Backups use OpenSSL AES-256-CBC with PBKDF2 and an HMAC integrity check; keep the password separately. The restore script creates an encrypted pre-restore backup before replacing the database. This small model is a lightweight assistant, not a high-end autonomous reasoner. Android may kill background services. Do not expose either port publicly.