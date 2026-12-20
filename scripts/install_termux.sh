#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
if [ -z "${PREFIX:-}" ] || [ ! -d "$PREFIX" ]; then echo "Run inside Termux."; exit 1; fi
pkg update -y
pkg install -y python git
cd "$(dirname "$0")/.."
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
mkdir -p database logs reports backups
[ -f .env ] || cp .env.example .env
echo "Install complete. Start llama-server separately, then run scripts/run_api.sh"
