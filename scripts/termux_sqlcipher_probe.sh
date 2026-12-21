#!/data/data/com.termux/files/usr/bin/bash
# Read-only package inspection plus disposable SQLCipher CLI proof.
# Does not install packages or touch the AEGIS database.
set -Eeuo pipefail
umask 077

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
command -v pkg >/dev/null 2>&1 || fail "Termux pkg command not found"
command -v sqlcipher >/dev/null 2>&1 || fail "sqlcipher CLI not installed"
command -v python >/dev/null 2>&1 || fail "Termux Python not found"
command -v openssl >/dev/null 2>&1 || fail "OpenSSL not found"

printf '%s\n' '=== Termux SQLCipher environment ==='
printf 'Architecture: '; uname -m
printf 'Android kernel: '; uname -sr
printf 'Termux prefix: %s\n' "${PREFIX:-unknown}"
printf 'Python: '; python --version
printf 'SQLCipher CLI: '; command -v sqlcipher
printf '%s\n' '--- Installed package metadata ---'
pkg show sqlcipher 2>/dev/null | sed -n '1,18p' || true
printf '%s\n' '--- Package-owned files (first 80) ---'
dpkg-query -L sqlcipher 2>/dev/null | sed -n '1,80p' || true
printf '%s\n' '--- Linker-visible SQLCipher/SQLite libraries ---'
find "${PREFIX:-/nonexistent}/lib" -maxdepth 1 \( -name '*sqlcipher*' -o -name '*sqlite*' \) -print 2>/dev/null | sort || true

tmp="$(mktemp -d "${TMPDIR:-${PREFIX:-/data/data/com.termux/files/usr}/tmp}/aegis-sqlcipher-probe.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
db="$tmp/probe.db"
key="$(openssl rand -hex 32)"
canary='AEGIS_SQLCIPHER_CANARY_7f4a91c2'

printf '%s\n' '--- Create disposable encrypted database ---'
output="$(
  sqlcipher -batch "$db" <<SQL
.bail on
PRAGMA key = "x'$key'";
PRAGMA cipher_version;
PRAGMA journal_mode=WAL;
CREATE TABLE probe(value TEXT NOT NULL);
INSERT INTO probe(value) VALUES('$canary');
SELECT value FROM probe;
PRAGMA wal_checkpoint(TRUNCATE);
SQL
)" || fail "SQLCipher CLI could not create/read the disposable encrypted database"
printf '%s\n' "$output" | sed "s/$canary/[CANARY-VERIFIED]/g"
printf '%s\n' "$output" | grep -Eq '[0-9]+\.[0-9]+' || fail "No cipher version was reported"
printf '%s\n' "$output" | grep -q "$canary" || fail "Encrypted database canary read-back failed"

printf '%s\n' '--- Verify ordinary Python SQLite cannot read encrypted database ---'
python - "$db" <<'PY'
import sqlite3, sys
try:
    connection = sqlite3.connect(sys.argv[1])
    connection.execute("SELECT name FROM sqlite_master").fetchall()
except sqlite3.DatabaseError:
    print("PASS: stdlib SQLite rejected the encrypted database")
else:
    raise SystemExit("FAIL: stdlib SQLite unexpectedly read the encrypted database")
finally:
    try:
        connection.close()
    except (NameError, Exception):
        pass
PY

printf '%s\n' '--- Verify wrong key is rejected ---'
wrong_output="$(
  sqlcipher -batch "$db" <<'SQL' 2>&1 || true
.bail on
PRAGMA key = 'definitely-the-wrong-key';
SELECT value FROM probe;
SQL
)"
printf '%s\n' "$wrong_output" | grep -Eqi 'not a database|file is encrypted|SQL logic error' || fail "Wrong-key rejection was not demonstrated"
printf '%s\n' 'PASS: wrong key was rejected'

printf '%s\n' '--- Check database and WAL for plaintext canary ---'
if grep -a -q "$canary" "$db" "$db-wal" 2>/dev/null; then
  fail "Plaintext canary found in database or WAL"
fi
printf '%s\n' 'PASS: canary not found in database/WAL bytes'
printf '%s\n' 'PASS: disposable SQLCipher CLI probe completed'
printf '%s\n' 'NOTE: This does NOT validate a Python SQLCipher binding or AEGIS integration.'
