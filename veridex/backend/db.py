import hashlib
import os
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from urllib.parse import urlsplit

_lock = threading.RLock()
_client = None
_cache = {}
_ready = False
TTL = 60

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS url_feedback (url_hash TEXT PRIMARY KEY, domain TEXT NOT NULL, input_type TEXT NOT NULL, snippet TEXT, safe_votes INTEGER DEFAULT 1, updated_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_url_feedback_domain ON url_feedback(domain)",
    "CREATE TABLE IF NOT EXISTS feedback_receipts (id TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS global_safe_domains (domain TEXT PRIMARY KEY, approved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
)


def domain_of(value):
    try:
        parsed = urlsplit(value if "://" in value else "https://" + value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return ""
        return parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError):
        return ""


def configured():
    return bool(os.getenv("TURSO_DATABASE_URL") and os.getenv("TURSO_AUTH_TOKEN"))


def database():
    global _client, _ready
    with _lock:
        if not configured():
            raise RuntimeError("Turso is not configured")
        if _client is None:
            from libsql_client import create_client_sync
            _client = create_client_sync(
                os.environ["TURSO_DATABASE_URL"].replace("libsql://", "https://", 1),
                auth_token=os.environ["TURSO_AUTH_TOKEN"],
            )
        if not _ready:
            for statement in _SCHEMA:
                _client.execute(statement)
            _ready = True
        return _client


def _local_connection():
    local = sqlite3.connect(os.getenv("FEEDBACK_DB_PATH", "/tmp/veridex-url-feedback.sqlite3"), timeout=5)
    try:
        for statement in _SCHEMA:
            local.execute(statement)
        return local
    except Exception:
        local.close()
        raise


def record_safe_feedback(input_value, input_type, receipt_id=None):
    domain = domain_of(input_value) if input_type == "url" else ""
    identity = domain or input_value.strip()
    digest = hashlib.sha256((input_type + ":" + identity).encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    sql = "INSERT INTO url_feedback (url_hash, domain, input_type, snippet, safe_votes, updated_at) SELECT ?, ?, ?, ?, 1, ? WHERE NOT EXISTS (SELECT 1 FROM feedback_receipts WHERE id = ?) ON CONFLICT(url_hash) DO UPDATE SET safe_votes = safe_votes + 1, updated_at = excluded.updated_at"
    args = [digest, domain, input_type, input_value[:200], now, receipt_id]
    with _lock:
        if not configured():
            with closing(_local_connection()) as local, local:
                local.execute(sql, args)
                if receipt_id:
                    local.execute("INSERT OR IGNORE INTO feedback_receipts VALUES (?)", (receipt_id,))
                row = local.execute("SELECT safe_votes FROM url_feedback WHERE url_hash = ?", (digest,)).fetchone()
        else:
            from libsql_client import Statement
            client = database()
            statements = [Statement(sql, args)]
            if receipt_id:
                statements.append(Statement("INSERT OR IGNORE INTO feedback_receipts VALUES (?)", [receipt_id]))
            client.batch(statements)
            rows = client.execute(Statement("SELECT safe_votes FROM url_feedback WHERE url_hash = ?", [digest])).rows
            row = rows[0] if rows else None
        return row[0] if row else 0


def save_feedback(record):
    if record["correct_label"] not in {"legitimate", "genuine"}:
        raise ValueError("Only safe feedback is supported by this adapter")
    record_safe_feedback(record["input"], record["input_type"], record["id"])


def is_globally_safe(value):
    domain = domain_of(value)
    if not domain:
        return False
    with _lock:
        cached = _cache.get(domain)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        try:
            if not configured():
                with closing(_local_connection()) as local:
                    approved = local.execute("SELECT 1 FROM global_safe_domains WHERE domain = ?", (domain,)).fetchone() is not None
            else:
                from libsql_client import Statement
                approved = bool(database().execute(Statement("SELECT 1 FROM global_safe_domains WHERE domain = ?", [domain])).rows)
            if len(_cache) >= 10000:
                _cache.clear()
            _cache[domain] = (time.monotonic() + TTL, approved)
            return approved
        except Exception:
            return False


def ping_db():
    if not configured():
        return False
    try:
        return database().execute("SELECT 1").rows[0][0] == 1
    except Exception:
        return False
