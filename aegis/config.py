import os
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")
HOST = os.getenv("AEGIS_HOST", "127.0.0.1")
PORT = int(os.getenv("AEGIS_PORT", "8787"))
MODEL_URL = os.getenv("AEGIS_MODEL_URL", "http://127.0.0.1:8080/v1/chat/completions")
MODEL_NAME = os.getenv("AEGIS_MODEL_NAME", "local-model")
API_KEY = os.getenv("AEGIS_API_KEY", "")
_database_setting = Path(os.getenv("AEGIS_DATABASE", "database/aegis.sqlite3"))
DATABASE_PATH = _database_setting if _database_setting.is_absolute() else ROOT / _database_setting
if DATABASE_PATH.is_symlink():
    raise RuntimeError("AEGIS_DATABASE must not be a symbolic link")
if not DATABASE_PATH.parent.resolve().is_relative_to(ROOT.resolve()):
    raise RuntimeError("AEGIS_DATABASE parent must remain inside the local AEGIS repository directory")
DATABASE = DATABASE_PATH.resolve()
if not DATABASE.is_relative_to(ROOT.resolve()):
    raise RuntimeError("AEGIS_DATABASE must remain inside the local AEGIS repository directory")
KNOWLEDGE_DIR = ROOT / "knowledge"
GITHUB_TOKEN = os.getenv("AEGIS_GITHUB_TOKEN", "")
GITHUB_OWNER = os.getenv("AEGIS_GITHUB_OWNER", "trintechdigitaldefense")
GITHUB_REPOS = {x.strip() for x in os.getenv("AEGIS_GITHUB_REPOS", "-trintech-aegis,Sentinel,Mirage,cyberguardian,CamGuard,fortifyone,Apex-Recon-").split(",") if x.strip()}
