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
