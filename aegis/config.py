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
DATABASE = ROOT / os.getenv("AEGIS_DATABASE", "database/aegis.sqlite3")
KNOWLEDGE_DIR = ROOT / "knowledge"
GITHUB_TOKEN = os.getenv("AEGIS_GITHUB_TOKEN", "")
GITHUB_OWNER = os.getenv("AEGIS_GITHUB_OWNER", "trintechdigitaldefense")
GITHUB_REPOS = {x.strip() for x in os.getenv("AEGIS_GITHUB_REPOS", "-trintech-aegis,Sentinel,Mirage,cyberguardian,CamGuard,fortifyone,Apex-Recon-").split(",") if x.strip()}
