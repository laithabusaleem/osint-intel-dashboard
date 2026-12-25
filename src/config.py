import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).parent.parent
load_dotenv(BASE_DIR / ".env")

# Relative SQLite paths are resolved by Flask against the instance/ folder.
DATABASE_URL = os.getenv("DATABASE_URL") or "sqlite:///osint.db"

HOST = os.getenv("HOST") or "127.0.0.1"
PORT = int(os.getenv("PORT") or 5000)
DEBUG = os.getenv("DEBUG", "").lower() == "true"

# Required on write requests when set, and required to listen beyond localhost.
API_TOKEN = os.getenv("API_TOKEN", "")
