#!/usr/bin/env python3
"""Read-only AEGIS local environment diagnostics. Does not change configuration."""
import os, platform, shutil, stat, subprocess, sys
from pathlib import Path
from aegis.config import ROOT, DATABASE
from aegis.model import health_check
from dotenv import dotenv_values

def mode(path):
    try: return oct(stat.S_IMODE(path.stat().st_mode))
    except OSError: return "unavailable"

def main():
    checks=[]
    checks.append(("Python >= 3.10",sys.version_info>=(3,10),platform.python_version()))
    openssl=shutil.which("openssl")
    version="missing"
    if openssl:
        try: version=subprocess.run([openssl,"version"],capture_output=True,text=True,timeout=5).stdout.strip()[:120]
        except Exception: version="present; version query failed"
    checks.append(("OpenSSL CLI",bool(openssl),version))
    try:
        import sqlcipher3.dbapi2 as sqlcipher
        connection=sqlcipher.connect(":memory:")
        try:
            cipher=connection.execute("PRAGMA cipher_version").fetchone()
            cipher_version=str(cipher[0]) if cipher and cipher[0] else "unavailable"
        finally:
            connection.close()
        checks.append(("SQLCipher runtime",bool(cipher_version and cipher_version!="unavailable"),cipher_version))
    except Exception:
        checks.append(("SQLCipher runtime",False,"driver import or cipher_version check failed"))
    env=ROOT/".env"
    checks.append(("Local .env exists",env.is_file(),f"permissions {mode(env)}" if env.exists() else "not created"))
    key=ROOT/"database"/"aegis-api-key.txt"
    checks.append(("Local API key file",key.is_file(),f"permissions {mode(key)}" if key.exists() else "not created"))
    if env.exists() and key.exists():
        try:
            expected=dotenv_values(env).get("AEGIS_API_KEY") or ""
            actual=key.read_text(encoding="utf-8").strip()
            checks.append(("API key file matches .env",bool(expected) and actual==expected,"values not displayed"))
        except OSError:
            checks.append(("API key file matches .env",False,"cannot inspect"))
    if key.exists():
        checks.append(("API key owner-only permissions",stat.S_IMODE(key.stat().st_mode)==0o600,mode(key)))
    if env.exists():
        try: checks.append((".env owner-only permissions",stat.S_IMODE(env.stat().st_mode)==0o600,mode(env)))
        except OSError: checks.append((".env owner-only permissions",False,"cannot inspect"))
    checks.append(("Database path contained in project",DATABASE.is_relative_to(ROOT),str(DATABASE.relative_to(ROOT))))
    if DATABASE.exists():
        checks.append(("Database owner-only permissions",stat.S_IMODE(DATABASE.stat().st_mode)==0o600,mode(DATABASE)))
    else:
        checks.append(("Database initialized",False,"created on first application use"))
    checks.append(("Local model server",health_check(),"loopback /health endpoint"))
    print("AEGIS local diagnostics")
    print("Project:",ROOT)
    for name,ok,detail in checks:
        print(("PASS" if ok else "CHECK"),"-",name,"-",detail)
    critical=[name for name,ok,_ in checks if name in {"Python >= 3.10","OpenSSL CLI","SQLCipher runtime","Local .env exists","Local API key file","API key file matches .env","Database path contained in project"} and not ok]
    return 1 if critical else 0

if __name__=="__main__":
    raise SystemExit(main())
