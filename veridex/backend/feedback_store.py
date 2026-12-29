import importlib
import logging
import os
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

_lock = threading.Lock()
_memory = {}
_adapter = None
_adapter_name = os.getenv("FEEDBACK_STORE_MODULE", "backend.db" if os.getenv("TURSO_DATABASE_URL") else "").strip()
if _adapter_name:
    try:
        _adapter = importlib.import_module(_adapter_name)
    except ImportError:
        logging.exception("Feedback adapter could not be loaded; using fallback")


def normalize_domain(value):
    try:
        parsed = urlsplit(value if "://" in value else "https://" + value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return ""
        return parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError):
        return ""


def connection():
    path = Path(os.getenv("FEEDBACK_DB_PATH", "/tmp/veridex-feedback.sqlite3"))
    path.parent.mkdir(parents=True, exist_ok=True)
    database = sqlite3.connect(str(path), timeout=5)
    database.execute("CREATE TABLE IF NOT EXISTS feedback (id TEXT PRIMARY KEY, input TEXT NOT NULL, input_type TEXT NOT NULL, correct_label TEXT NOT NULL, timestamp TEXT NOT NULL)")
    return database


def save_feedback(record):
    if _adapter is not None:
        try:
            _adapter.save_feedback(record)
            return "external"
        except Exception:
            logging.exception("External feedback storage unavailable; using fallback")
    try:
        with _lock, closing(connection()) as database, database:
            database.execute(
                "INSERT OR IGNORE INTO feedback VALUES (?, ?, ?, ?, ?)",
                (record["id"], record["input"], record["input_type"], record["correct_label"], record.get("timestamp", datetime.now(timezone.utc).isoformat())),
            )
        return "local"
    except (OSError, sqlite3.Error):
        logging.exception("Local feedback storage unavailable; using bounded memory")
        with _lock:
            _memory[record["id"]] = record.copy()
            while len(_memory) > 1000:
                del _memory[next(iter(_memory))]
        return "memory"


def is_globally_safe(value):
    domain = normalize_domain(value)
    if not domain:
        return False
    curated = {normalize_domain(item.strip()) for item in os.getenv("GLOBAL_SAFE_DOMAINS", "").split(",") if item.strip()}
    if domain in curated:
        return True
    if _adapter is not None:
        try:
            return bool(_adapter.is_globally_safe(domain))
        except Exception:
            logging.exception("Global safe-site lookup unavailable")
    return False
