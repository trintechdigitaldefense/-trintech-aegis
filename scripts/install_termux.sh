#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
umask 077
if [ -z "${PREFIX:-}" ] || [ ! -d "$PREFIX" ]; then echo "Run inside Termux."; exit 1; fi
pkg update -y
pkg install -y python git openssl openssl-tool coreutils
cd "$(dirname "$0")/.."
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
SQLCIPHER_WHEEL="${AEGIS_SQLCIPHER_WHEEL:-$HOME/sqlcipher-spike/wheelhouse/sqlcipher3-0.7.0-cp314-cp314-android_24_arm64_v8a.whl}"
SQLCIPHER_SHA256="8dbbab4db4ad02c4bac18282e38719b4d8b51667a632509f0372a78e7bfe0b4d"
if [ ! -f "$SQLCIPHER_WHEEL" ]; then
  echo "Missing the device-built SQLCipher wheel: $SQLCIPHER_WHEEL"
  echo "Build/transfer the verified CPython 3.14 ARM64 Termux wheel first."
  exit 1
fi
ACTUAL_SQLCIPHER_SHA256="$(sha256sum "$SQLCIPHER_WHEEL" | awk '{print $1}')"
if [ "$ACTUAL_SQLCIPHER_SHA256" != "$SQLCIPHER_SHA256" ]; then
  echo "SQLCipher wheel SHA-256 mismatch. Refusing installation."
  exit 1
fi
python -m pip install --no-deps "$SQLCIPHER_WHEEL"
python - <<'PY'
import sqlcipher3.dbapi2 as db
connection = db.connect(":memory:")
try:
    row = connection.execute("PRAGMA cipher_version").fetchone()
    if not row or not row[0]:
        raise SystemExit("SQLCipher runtime verification failed.")
    print("SQLCipher runtime:", row[0])
finally:
    connection.close()
PY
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
