#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
umask 077
if [ -z "${PREFIX:-}" ] || [ ! -d "$PREFIX" ]; then echo "Run inside Termux."; exit 1; fi
pkg update -y
pkg install -y python git openssl-tool
cd "$(dirname "$0")/.."
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
mkdir -p database logs reports backups
chmod 700 database logs reports backups
[ -f .env ] || cp .env.example .env
if ! grep -q '^AEGIS_API_KEY=.' .env; then
  KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
  python - "$KEY" <<'PY'
import pathlib,sys
p=pathlib.Path(".env")
lines=[line for line in p.read_text().splitlines() if not line.startswith("AEGIS_API_KEY=")]
lines.append("AEGIS_API_KEY="+sys.argv[1])
p.write_text("\n".join(lines)+"\n")
PY
  printf '%s' "$KEY" > database/aegis-api-key.txt
  echo "Generated local API key."
fi
KEY="$(sed -n 's/^AEGIS_API_KEY=//p' .env | head -n 1)"
if [ -n "$KEY" ]; then
  printf '%s' "$KEY" > database/aegis-api-key.txt
  chmod 600 .env database/aegis-api-key.txt
  echo "Local API key saved in database/aegis-api-key.txt. Keep it private."
else
  echo "ERROR: AEGIS_API_KEY could not be configured."
  exit 1
fi
echo "Install complete. Start llama-server separately, then run scripts/run_api.sh"
