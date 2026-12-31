"""Normalized 12-Table Relational Database Layer (SQLite zero-config default + PostgreSQL/MySQL support)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import Config, INSTANCE_DIR
from s3_service import get_s3_engine

try:
    import bcrypt as _bcrypt  # type: ignore

    BCRYPT_AVAILABLE = True
except ImportError:
    _bcrypt = None  # type: ignore[assignment]
    BCRYPT_AVAILABLE = False


# ---------------------------------------------------------------------------
# Password, Phone & File Hashing Helpers
# ---------------------------------------------------------------------------
def hash_password(password: str, salt: Optional[str] = None) -> tuple[str, str]:
    """Hash password with bcrypt (preferred) or salted PBKDF2-HMAC-SHA256 fallback."""
    if salt is None and BCRYPT_AVAILABLE and _bcrypt is not None:
        hashed = _bcrypt.hashpw(password.encode("utf-8"), _bcrypt.gensalt(rounds=12)).decode("utf-8")
        return "bcrypt", hashed
    if salt is None or salt == "bcrypt":
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 260_000)
    return salt, dk.hex()


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    """Constant-time verification supporting both bcrypt ($2a$/$2b$/$2y$) and legacy PBKDF2 hashes."""
    if expected_hash and expected_hash.startswith("$2") and BCRYPT_AVAILABLE and _bcrypt is not None:
        try:
            return bool(_bcrypt.checkpw(password.encode("utf-8"), expected_hash.encode("utf-8")))
        except Exception:
            return False
    if not salt or salt == "bcrypt":
        return False
    _, computed = hash_password(password, salt=salt)
    return hmac.compare_digest(computed, expected_hash)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_phone(raw_phone: str) -> str:
    """Normalize mobile numbers (digits + leading +) for consistent lookup and Amazon SNS SMS."""
    cleaned = re.sub(r"[\s\-\(\)]", "", (raw_phone or "").strip())
    if not cleaned:
        return ""
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    if not cleaned.startswith("+") and cleaned.isdigit() and len(cleaned) == 10:
        cleaned = "+91" + cleaned
    return cleaned


def is_valid_phone(phone_number: str) -> bool:
    norm = normalize_phone(phone_number)
    return bool(re.match(r"^\+[1-9]\d{7,14}$", norm))


def classify_file(filename: str, mime_type: str = "") -> str:
    """Categorize a file by extension/MIME type."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    mt = (mime_type or "").lower()
    if ext == "pdf" or "pdf" in mt:
        return "pdf"
    if ext in {"png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico"} or mt.startswith("image/"):
        return "image"
    if ext in {"doc", "docx", "odt", "rtf"} or "word" in mt:
        return "word"
    if ext in {"xls", "xlsx", "ods", "csv"} or "spreadsheet" in mt or "excel" in mt:
        return "excel"
    if ext in {"ppt", "pptx", "odp"} or "presentation" in mt or "powerpoint" in mt:
        return "powerpoint"
    if ext in {"txt", "md", "json", "xml", "yaml", "yml", "log", "py", "js", "html", "css", "sql"} or mt.startswith("text/"):
        return "text"
    if ext in {"zip", "tar", "gz", "7z"} or "zip" in mt or "compressed" in mt:
        return "zip"
    return "other"


def infer_ai_metadata(filename: str, mime_type: str = "", raw_bytes: bytes = b"") -> Tuple[str, List[str]]:
    """Smart AI-style categorization and automatic keyword tagging from filename and content."""
    cat = classify_file(filename, mime_type)
    lower_name = filename.lower()
    sample_text = ""
    if raw_bytes and cat in {"text", "pdf"}:
        sample_text = raw_bytes[:16000].decode("utf-8", errors="ignore").lower()
    combined = f"{lower_name} {sample_text}"

    tags: List[str] = [cat.upper()]
    keyword_map = {
        "aws": "AWS",
        "s3": "Amazon S3",
        "iam": "IAM Security",
        "dynamodb": "DynamoDB",
        "architecture": "Architecture",
        "security": "Security",
        "metric": "Analytics",
        "report": "Report",
        "chapter": "Documentation",
        "guide": "Guide",
        "invoice": "Finance",
        "budget": "Finance",
        "backup": "Backup",
        "diagram": "Diagram",
    }
    for kw, tag in keyword_map.items():
        if kw in combined and tag not in tags:
            tags.append(tag)

    if any(k in combined for k in ("iam", "security", "policy", "encryption", "otp")):
        ai_cat = "Security & Compliance"
    elif any(k in combined for k in ("architecture", "s3", "aws", "cloud", "guide", "chapter")):
        ai_cat = "Cloud Engineering"
    elif cat in {"excel"} or any(k in combined for k in ("metric", "q4", "revenue", "benchmark")):
        ai_cat = "Analytics & Data"
    elif cat in {"image"}:
        ai_cat = "Visual Media"
    elif cat in {"zip"}:
        ai_cat = "Compressed Archive"
    elif cat in {"pdf", "word", "powerpoint"}:
        ai_cat = "Business Document"
    else:
        ai_cat = "General Workspace"

    return ai_cat, tags[:6]


# ---------------------------------------------------------------------------
# Relational SQLite / PostgreSQL / MySQL Connection & Schema (12 Tables)
# ---------------------------------------------------------------------------
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    role_id INTEGER NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone_number TEXT DEFAULT '',
    role_label TEXT NOT NULL DEFAULT 'Cloud User',
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    s3_prefix TEXT NOT NULL UNIQUE,
    storage_quota_bytes INTEGER NOT NULL DEFAULT 274877906944,
    is_active INTEGER NOT NULL DEFAULT 1,
    session_version INTEGER NOT NULL DEFAULT 1,
    theme_pref TEXT NOT NULL DEFAULT 'dark',
    created_at REAL NOT NULL,
    FOREIGN KEY(role_id) REFERENCES roles(id)
);

CREATE TABLE IF NOT EXISTS user_verification (
    user_id TEXT PRIMARY KEY,
    email_verified INTEGER NOT NULL DEFAULT 0,
    phone_verified INTEGER NOT NULL DEFAULT 0,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS folders (
    folder_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    parent_path TEXT NOT NULL DEFAULT '/',
    is_team INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    UNIQUE(owner_id, path),
    FOREIGN KEY(owner_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS files (
    file_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    owner_email TEXT NOT NULL,
    folder_path TEXT NOT NULL DEFAULT '/',
    file_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    file_category TEXT NOT NULL DEFAULT 'other',
    ai_category TEXT NOT NULL DEFAULT 'General Workspace',
    ai_tags TEXT NOT NULL DEFAULT '[]',
    sha256_hash TEXT NOT NULL DEFAULT '',
    s3_key TEXT NOT NULL UNIQUE,
    s3_bucket TEXT NOT NULL,
    etag TEXT NOT NULL DEFAULT '',
    encryption_algo TEXT NOT NULL DEFAULT 'AES256',
    storage_class TEXT NOT NULL DEFAULT 'STANDARD',
    current_version_id TEXT NOT NULL DEFAULT '',
    is_starred INTEGER NOT NULL DEFAULT 0,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    deleted_at REAL DEFAULT NULL,
    expires_at REAL DEFAULT NULL,
    download_count INTEGER NOT NULL DEFAULT 0,
    last_accessed_at REAL DEFAULT NULL,
    upload_date REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY(owner_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS file_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id TEXT NOT NULL,
    version_id TEXT NOT NULL,
    version_number INTEGER NOT NULL DEFAULT 1,
    size_bytes INTEGER NOT NULL,
    etag TEXT NOT NULL DEFAULT '',
    sha256_hash TEXT NOT NULL DEFAULT '',
    storage_class TEXT NOT NULL DEFAULT 'STANDARD',
    created_at REAL NOT NULL,
    is_latest INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY(file_id) REFERENCES files(file_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS shared_files (
    token TEXT PRIMARY KEY,
    file_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    shared_with_user_id TEXT DEFAULT NULL,
    shared_with_email TEXT DEFAULT '',
    permission TEXT NOT NULL DEFAULT 'download',
    password_hash TEXT DEFAULT '',
    password_salt TEXT DEFAULT '',
    expires_at REAL NOT NULL,
    max_downloads INTEGER DEFAULT NULL,
    download_count INTEGER NOT NULL DEFAULT 0,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    FOREIGN KEY(file_id) REFERENCES files(file_id) ON DELETE CASCADE,
    FOREIGN KEY(owner_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS otp_records (
    otp_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    target TEXT NOT NULL,
    channel TEXT NOT NULL,
    purpose TEXT NOT NULL,
    salt TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    used INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    verified_at REAL DEFAULT NULL,
    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS login_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT DEFAULT NULL,
    email TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    user_agent TEXT NOT NULL DEFAULT '',
    device_label TEXT NOT NULL DEFAULT 'Web Browser',
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'SUCCESS',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    notif_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    is_announcement INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_name TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    status TEXT NOT NULL DEFAULT 'SUCCESS',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    file_ids_json TEXT NOT NULL DEFAULT '[]',
    role TEXT NOT NULL,
    message TEXT NOT NULL,
    sources_json TEXT NOT NULL DEFAULT '[]',
    session_mode TEXT NOT NULL DEFAULT 'general',
    tool_type TEXT NOT NULL DEFAULT '',
    attachments_json TEXT NOT NULL DEFAULT '[]',
    engine TEXT NOT NULL DEFAULT 'cloudvault-ai',
    created_at REAL NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_document_chunks (
    chunk_id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    version_id TEXT NOT NULL DEFAULT '',
    page_num INTEGER NOT NULL DEFAULT 1,
    chunk_index INTEGER NOT NULL DEFAULT 0,
    chunk_text TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    FOREIGN KEY(file_id) REFERENCES files(file_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS contact_messages (
    msg_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_orders (
    order_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    added_gb INTEGER NOT NULL,
    added_bytes INTEGER NOT NULL,
    amount_paid REAL NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    payment_method TEXT NOT NULL DEFAULT 'Card',
    payment_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PAID',
    created_at REAL NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_storage_orders_user ON storage_orders(user_id, created_at);

CREATE TABLE IF NOT EXISTS storage_plans (
    plan_id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    storage_gb INTEGER NOT NULL,
    storage_bytes INTEGER NOT NULL,
    price_inr REAL NOT NULL,
    duration_days INTEGER NOT NULL DEFAULT 30,
    description TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_transactions (
    txn_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL,
    user_email TEXT NOT NULL,
    user_name TEXT NOT NULL DEFAULT '',
    plan_code TEXT NOT NULL,
    plan_name TEXT NOT NULL,
    upgrade_type TEXT NOT NULL DEFAULT 'plan',
    target_quota_bytes INTEGER NOT NULL,
    added_gb INTEGER NOT NULL DEFAULT 0,
    amount_inr REAL NOT NULL,
    amount_paise INTEGER NOT NULL,
    currency TEXT NOT NULL DEFAULT 'INR',
    gateway_name TEXT NOT NULL DEFAULT 'Razorpay',
    gateway_order_id TEXT NOT NULL UNIQUE,
    gateway_payment_id TEXT DEFAULT NULL UNIQUE,
    gateway_signature TEXT NOT NULL DEFAULT '',
    payment_method TEXT NOT NULL DEFAULT 'upi',
    upi_app TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'created',
    gateway_fee_inr REAL NOT NULL DEFAULT 0.0,
    gst_inr REAL NOT NULL DEFAULT 0.0,
    net_settlement_inr REAL NOT NULL DEFAULT 0.0,
    settlement_status TEXT NOT NULL DEFAULT 'not_applicable',
    settlement_utr TEXT NOT NULL DEFAULT '',
    failure_reason TEXT NOT NULL DEFAULT '',
    refund_id TEXT NOT NULL DEFAULT '',
    refunded_at REAL DEFAULT NULL,
    quota_applied INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS payment_webhook_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    gateway_order_id TEXT NOT NULL DEFAULT '',
    gateway_payment_id TEXT NOT NULL DEFAULT '',
    payload_hash TEXT NOT NULL,
    processed_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_records (
    backup_id TEXT PRIMARY KEY,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256_checksum TEXT NOT NULL DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'READY',
    notes TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pay_txn_user ON payment_transactions(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_pay_txn_status ON payment_transactions(status, created_at);
CREATE INDEX IF NOT EXISTS idx_pay_txn_order ON payment_transactions(gateway_order_id);

CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id);
CREATE INDEX IF NOT EXISTS idx_files_owner_deleted_date ON files(owner_id, is_deleted, upload_date);
CREATE INDEX IF NOT EXISTS idx_files_owner_folder ON files(owner_id, folder_path, is_deleted);
CREATE INDEX IF NOT EXISTS idx_files_hash ON files(owner_id, sha256_hash);
CREATE INDEX IF NOT EXISTS idx_otps_target ON otp_records(target, purpose);
CREATE INDEX IF NOT EXISTS idx_login_email ON login_history(email, created_at);
CREATE INDEX IF NOT EXISTS idx_login_user_created ON login_history(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_owner ON audit_logs(owner_id, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_status_created ON audit_logs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_ai_chunks_owner_file ON ai_document_chunks(owner_id, file_id);
CREATE INDEX IF NOT EXISTS idx_ai_conv_user ON ai_conversations(user_id, created_at);
"""


_POSTGRES_ACTIVE_TARGET: Optional[str] = None
_SQLITE_SCHEMA_READY_PATHS: set[str] = set()
_SQLITE_WAL_READY_PATHS: set[str] = set()
_SCHEMA_INIT_LOCK = threading.Lock()

try:
    import psycopg2 as _psycopg2
    import psycopg2.extras as _psycopg2_extras
    import psycopg2.pool as _psycopg2_pool
except ImportError:
    _psycopg2 = None  # type: ignore[assignment]
    _psycopg2_extras = None  # type: ignore[assignment]
    _psycopg2_pool = None  # type: ignore[assignment]

_PG_POOL: Any = None
_PG_POOL_DSN: str = ""
_PG_POOL_LOCK = threading.Lock()


def _effective_postgres_url() -> str:
    raw = (Config.DATABASE_URL or Config.SUPABASE_DB_URL or "").strip()
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://") :]
    if raw and "sslmode=" not in raw and ("supabase" in raw.lower() or "pooler.supabase" in raw.lower()):
        sep = "&" if "?" in raw else "?"
        raw = f"{raw}{sep}sslmode=require"
    return raw


def is_postgres_mode() -> bool:
    return _effective_postgres_url().lower().startswith("postgresql://")


def _translate_sql_for_postgres(sql: str) -> Tuple[str, bool]:
    """Translate SQLite ? placeholders & INSERT OR IGNORE into PostgreSQL syntax."""
    text = sql.strip()
    has_insert_or_ignore = bool(re.match(r"^INSERT\s+OR\s+IGNORE\s+INTO\b", text, flags=re.IGNORECASE))
    if has_insert_or_ignore:
        text = re.sub(r"^INSERT\s+OR\s+IGNORE\s+INTO\b", "INSERT INTO", text, count=1, flags=re.IGNORECASE)

    # Escape literal '%' and replace '?' placeholders outside single-quoted literals
    out: List[str] = []
    in_single = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and text[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "%" and not in_single:
            out.append("%%")
        elif ch == "%" and in_single:
            out.append("%%")
        elif ch == "?" and not in_single:
            out.append("%s")
        else:
            out.append(ch)
        i += 1

    pg_sql = "".join(out)
    if has_insert_or_ignore and "ON CONFLICT" not in pg_sql.upper():
        if pg_sql.endswith(";"):
            pg_sql = pg_sql[:-1] + " ON CONFLICT DO NOTHING;"
        else:
            pg_sql = pg_sql + " ON CONFLICT DO NOTHING"

    needs_id = bool(re.match(r"^INSERT\s+INTO\s+ai_conversations\b", pg_sql, flags=re.IGNORECASE)) and "RETURNING" not in pg_sql.upper()
    if needs_id:
        if pg_sql.endswith(";"):
            pg_sql = pg_sql[:-1] + " RETURNING id;"
        else:
            pg_sql = pg_sql + " RETURNING id"
    return pg_sql, needs_id


class PgCompatCursor:
    def __init__(self, cur: Any, lastrowid: Optional[int] = None) -> None:
        self._cur = cur
        self.lastrowid = lastrowid

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> List[Any]:
        return self._cur.fetchall()

    def __getattr__(self, item: str) -> Any:
        return getattr(self._cur, item)


class PgCompatConnection:
    """Drop-in sqlite3.Connection-compatible wrapper over psycopg2 RealDictCursor + connection pool."""

    def __init__(self, pg_conn: Any, pool: Any = None) -> None:
        self._conn = pg_conn
        self._pool = pool

    def execute(self, sql: str, params: Any = ()) -> PgCompatCursor:
        stripped = sql.strip()
        if stripped.upper().startswith("PRAGMA "):
            cur = self._conn.cursor(cursor_factory=_psycopg2_extras.RealDictCursor)
            return PgCompatCursor(cur)

        pg_sql, needs_id = _translate_sql_for_postgres(sql)
        cur = self._conn.cursor(cursor_factory=_psycopg2_extras.RealDictCursor)
        cur.execute(pg_sql, params if params else None)
        last_id = None
        if needs_id:
            row = cur.fetchone()
            if row and "id" in row:
                last_id = int(row["id"])
        return PgCompatCursor(cur, lastrowid=last_id)

    def executescript(self, script_sql: str) -> None:
        cur = self._conn.cursor()
        cur.execute(script_sql)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        if self._pool is not None:
            try:
                self._pool.putconn(self._conn)
                return
            except Exception:
                pass
        self._conn.close()

    def __enter__(self) -> "PgCompatConnection":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type:
            self._conn.rollback()
        else:
            self._conn.commit()


class RestMirrorConnection:
    """sqlite3.Connection wrapper that mirrors committed writes to Supabase PostgREST in real time."""

    _WRITE_RE = re.compile(r"^\s*(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|UPDATE|REPLACE\s+INTO)\s+(?:public\.)?([a-zA-Z0-9_]+)", re.IGNORECASE)
    _DELETE_RE = re.compile(r"^\s*DELETE\s+FROM\s+(?:public\.)?([a-zA-Z0-9_]+)(?:\s+WHERE\s+(.+?))?;?\s*$", re.IGNORECASE)

    def __init__(self, conn: sqlite3.Connection, db_path: str) -> None:
        self._conn = conn
        self._db_path = db_path
        self._dirty_upserts: List[str] = []
        self._dirty_deletes: List[Tuple[str, Any, Any]] = []

    @property
    def row_factory(self) -> Any:
        return self._conn.row_factory

    @row_factory.setter
    def row_factory(self, val: Any) -> None:
        self._conn.row_factory = val

    def execute(self, sql: str, params: Any = ()) -> sqlite3.Cursor:
        cur = self._conn.execute(sql, params)
        m_del = self._DELETE_RE.match(sql)
        if m_del:
            tbl = m_del.group(1)
            where_clause = (m_del.group(2) or "").strip()
            filters: Dict[str, Any] = {}
            p_idx = 0
            if where_clause:
                parts = re.split(r"\s+AND\s+", where_clause, flags=re.IGNORECASE)
                for part in parts:
                    m_param = re.match(r"^([a-zA-Z0-9_]+)\s*=\s*\?$", part.strip())
                    m_lit = re.match(r"^([a-zA-Z0-9_]+)\s*=\s*'([^']*)'$", part.strip())
                    if m_param and params and p_idx < len(params):
                        filters[m_param.group(1)] = params[p_idx]
                        p_idx += 1
                    elif m_lit:
                        filters[m_lit.group(1)] = m_lit.group(2)
            if len(filters) == 1:
                col, val = next(iter(filters.items()))
                self._dirty_deletes.append((tbl, col, val))
            elif len(filters) > 1:
                self._dirty_deletes.append((tbl, filters, None))
            else:
                self._dirty_upserts.append(tbl)
        else:
            m_wr = self._WRITE_RE.match(sql)
            if m_wr:
                tbl = m_wr.group(1)
                if tbl not in self._dirty_upserts:
                    self._dirty_upserts.append(tbl)
        return cur

    def executescript(self, sql_script: str) -> sqlite3.Cursor:
        return self._conn.executescript(sql_script)

    def commit(self) -> None:
        self._conn.commit()
        if self._dirty_upserts or self._dirty_deletes:
            upserts = list(self._dirty_upserts)
            deletes = list(self._dirty_deletes)
            self._dirty_upserts.clear()
            self._dirty_deletes.clear()
            try:
                from supabase_service import mirror_commit_to_supabase_rest

                mirror_commit_to_supabase_rest(upserts, deletes, self._db_path)
            except Exception:
                pass

    def rollback(self) -> None:
        self._dirty_upserts.clear()
        self._dirty_deletes.clear()
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "RestMirrorConnection":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type:
            self.rollback()
        else:
            self.commit()

    def __getattr__(self, item: str) -> Any:
        return getattr(self._conn, item)


def _get_pg_pool(dsn: str) -> Any:
    global _PG_POOL, _PG_POOL_DSN
    if _psycopg2_pool is None:
        return None
    if _PG_POOL is not None and _PG_POOL_DSN == dsn:
        return _PG_POOL
    with _PG_POOL_LOCK:
        if _PG_POOL is None or _PG_POOL_DSN != dsn:
            if _PG_POOL is not None:
                try:
                    _PG_POOL.closeall()
                except Exception:
                    pass
            _PG_POOL = _psycopg2_pool.ThreadedConnectionPool(1, 16, dsn, connect_timeout=10)
            _PG_POOL_DSN = dsn
        return _PG_POOL


def get_conn() -> Any:
    if is_postgres_mode():
        if _psycopg2 is None:
            raise RuntimeError("PostgreSQL/Supabase URL is configured, but psycopg2-binary is not installed.")
        dsn = _effective_postgres_url()
        pool = _get_pg_pool(dsn)
        if pool is not None:
            pg_conn = pool.getconn()
            return PgCompatConnection(pg_conn, pool=pool)
        pg_conn = _psycopg2.connect(dsn, connect_timeout=10)
        return PgCompatConnection(pg_conn)

    db_path = Path(Config.LOCAL_DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_path = str(db_path.resolve())
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    if resolved_path not in _SQLITE_WAL_READY_PATHS:
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            _SQLITE_WAL_READY_PATHS.add(resolved_path)
        except sqlite3.Error:
            pass
    if Config.get_db_mode() == "supabase_rest" and not db_path.name.startswith("cloudvault_test"):
        return RestMirrorConnection(conn, str(db_path))
    return conn


def reconfigure_database_runtime() -> None:
    """Re-initialize schema and seed admin/plans after runtime Supabase Postgres switch."""
    global _POSTGRES_ACTIVE_TARGET
    _POSTGRES_ACTIVE_TARGET = None
    _SQLITE_SCHEMA_READY_PATHS.clear()
    _ensure_schema()
    ensure_admin_seeded()


def _ensure_postgres_schema() -> None:
    schema_file = Path(Config.LOCAL_DB_PATH).resolve().parent.parent / "supabase_schema.sql"
    pg_schema_path = Path(__file__).resolve().parent / "supabase_schema.sql"
    ddl_path = pg_schema_path if pg_schema_path.is_file() else schema_file
    if not ddl_path.is_file():
        raise RuntimeError("supabase_schema.sql not found for PostgreSQL initialization")
    ddl_sql = ddl_path.read_text(encoding="utf-8")

    with closing(get_conn()) as conn:
        for stmt in [s.strip() for s in ddl_sql.split(";") if s.strip()]:
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('total_storage_quota_bytes', ?, ?) ON CONFLICT DO NOTHING",
            (str(Config.TOTAL_STORAGE_QUOTA_BYTES), time.time()),
        )
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('storage_price_per_gb', ?, ?) ON CONFLICT DO NOTHING",
            (str(Config.EXTRA_STORAGE_PRICE_PER_GB), time.time()),
        )
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('storage_currency', ?, ?) ON CONFLICT DO NOTHING",
            (Config.EXTRA_STORAGE_CURRENCY, time.time()),
        )
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('s3_sse_mode', ?, ?) ON CONFLICT DO NOTHING",
            (Config.S3_SSE_MODE, time.time()),
        )
        now_ts = time.time()
        default_plans = [
            ("pln_free", "FREE", "Free Base Cloud", 256, 256 * 1024 * 1024 * 1024, 0.0, 0, "Starter 256 GB encrypted AWS S3 vault", 1, 1, now_ts),
            ("pln_premium", "PREMIUM", "Premium 512 GB", 512, 512 * 1024 * 1024 * 1024, 199.0, 30, "Upgrade total S3 vault to 512 GB + priority AI RAG", 1, 2, now_ts),
            ("pln_pro", "PRO", "Pro 1 TB", 1024, 1024 * 1024 * 1024 * 1024, 349.0, 30, "1 TB enterprise S3 storage + KMS encryption + versioning", 1, 3, now_ts),
            ("pln_business", "BUSINESS", "Business 2 TB", 2048, 2048 * 1024 * 1024 * 1024, 599.0, 30, "2 TB team & compliance vault with priority S3 throughput", 1, 4, now_ts),
        ]
        for pl in default_plans:
            conn.execute(
                """
                INSERT INTO storage_plans (
                    plan_id, code, name, storage_gb, storage_bytes, price_inr, duration_days, description, is_active, sort_order, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                """,
                pl,
            )
        conn.commit()


def _ensure_schema() -> None:
    global _POSTGRES_ACTIVE_TARGET
    if is_postgres_mode():
        target = _effective_postgres_url()
        if _POSTGRES_ACTIVE_TARGET == target:
            return
        _ensure_postgres_schema()
        _POSTGRES_ACTIVE_TARGET = target
        return

    resolved_path = str(Path(Config.LOCAL_DB_PATH).resolve())
    if resolved_path in _SQLITE_SCHEMA_READY_PATHS and Path(Config.LOCAL_DB_PATH).is_file():
        return

    with _SCHEMA_INIT_LOCK:
        resolved_path = str(Path(Config.LOCAL_DB_PATH).resolve())
        if resolved_path in _SQLITE_SCHEMA_READY_PATHS and Path(Config.LOCAL_DB_PATH).is_file():
            return
        with closing(get_conn()) as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute("INSERT OR IGNORE INTO roles (id, name, description) VALUES (1, 'admin', 'System Administrator')")
            conn.execute("INSERT OR IGNORE INTO roles (id, name, description) VALUES (2, 'user', 'Cloud Storage User')")
            # Migrate legacy hardcoded 2 GB default quotas to configurable 256 GB without altering existing files/buckets
            conn.execute(
                "UPDATE users SET storage_quota_bytes = ? WHERE storage_quota_bytes = 2147483648",
                (Config.DEFAULT_USER_QUOTA_BYTES,),
            )
            conn.execute(
                "INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES ('total_storage_quota_bytes', ?, ?)",
                (str(Config.TOTAL_STORAGE_QUOTA_BYTES), time.time()),
            )
            # Non-destructive column upgrades for ai_conversations on existing databases
            ai_cols = {r["name"] for r in conn.execute("PRAGMA table_info(ai_conversations)").fetchall()}
            if "session_mode" not in ai_cols:
                conn.execute("ALTER TABLE ai_conversations ADD COLUMN session_mode TEXT NOT NULL DEFAULT 'general'")
            if "tool_type" not in ai_cols:
                conn.execute("ALTER TABLE ai_conversations ADD COLUMN tool_type TEXT NOT NULL DEFAULT ''")
            if "attachments_json" not in ai_cols:
                conn.execute("ALTER TABLE ai_conversations ADD COLUMN attachments_json TEXT NOT NULL DEFAULT '[]'")
            if "engine" not in ai_cols:
                conn.execute("ALTER TABLE ai_conversations ADD COLUMN engine TEXT NOT NULL DEFAULT 'cloudvault-ai'")
            file_cols = {r["name"] for r in conn.execute("PRAGMA table_info(files)").fetchall()}
            if "expires_at" not in file_cols:
                conn.execute("ALTER TABLE files ADD COLUMN expires_at REAL DEFAULT NULL")
            user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "session_version" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_files_expires ON files(expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_files_owner_deleted_date ON files(owner_id, is_deleted, upload_date)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_files_owner_folder ON files(owner_id, folder_path, is_deleted)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_status_created ON audit_logs(status, created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_login_user_created ON login_history(user_id, created_at)")
            conn.execute(
                "INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES ('storage_price_per_gb', ?, ?)",
                (str(Config.EXTRA_STORAGE_PRICE_PER_GB), time.time()),
            )
            conn.execute(
                "INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES ('storage_currency', ?, ?)",
                (Config.EXTRA_STORAGE_CURRENCY, time.time()),
            )
            conn.execute(
                "INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES ('s3_sse_mode', ?, ?)",
                (Config.S3_SSE_MODE, time.time()),
            )
            now_ts = time.time()
            default_plans = [
                ("pln_free", "FREE", "Free Base Cloud", 256, 256 * 1024 * 1024 * 1024, 0.0, 0, "Starter 256 GB encrypted AWS S3 vault", 1, 1, now_ts),
                ("pln_premium", "PREMIUM", "Premium 512 GB", 512, 512 * 1024 * 1024 * 1024, 199.0, 30, "Upgrade total S3 vault to 512 GB + priority AI RAG", 1, 2, now_ts),
                ("pln_pro", "PRO", "Pro 1 TB", 1024, 1024 * 1024 * 1024 * 1024, 349.0, 30, "1 TB enterprise S3 storage + KMS encryption + versioning", 1, 3, now_ts),
                ("pln_business", "BUSINESS", "Business 2 TB", 2048, 2048 * 1024 * 1024 * 1024, 599.0, 30, "2 TB team & compliance vault with priority S3 throughput", 1, 4, now_ts),
            ]
            for pl in default_plans:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO storage_plans (
                        plan_id, code, name, storage_gb, storage_bytes, price_inr, duration_days, description, is_active, sort_order, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    pl,
                )
            conn.commit()
        _SQLITE_SCHEMA_READY_PATHS.add(resolved_path)


def get_app_storage_quota_bytes() -> int:
    """Return configured total application storage quota in bytes (default 256 GB)."""
    _ensure_schema()
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT value FROM system_settings WHERE key = 'total_storage_quota_bytes'").fetchone()
    if row:
        try:
            val = int(row["value"])
            if val > 0:
                return val
        except ValueError:
            pass
    return Config.TOTAL_STORAGE_QUOTA_BYTES


def set_app_storage_quota_bytes(quota_bytes: int) -> int:
    _ensure_schema()
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO system_settings (key, value, updated_at) VALUES ('total_storage_quota_bytes', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (str(int(quota_bytes)), time.time()),
        )
        conn.commit()
    return int(quota_bytes)


def get_global_used_storage_bytes() -> int:
    """Calculate actual total storage used across all uploaded objects in the database."""
    _ensure_schema()
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT COALESCE(SUM(size_bytes), 0) AS total_used FROM files WHERE is_deleted = 0").fetchone()
    return int(row["total_used"]) if row else 0


def get_storage_pricing() -> Dict[str, Any]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        r_price = conn.execute("SELECT value FROM system_settings WHERE key = 'storage_price_per_gb'").fetchone()
        r_curr = conn.execute("SELECT value FROM system_settings WHERE key = 'storage_currency'").fetchone()
    try:
        price = max(0.0, float(r_price["value"])) if r_price else Config.EXTRA_STORAGE_PRICE_PER_GB
    except ValueError:
        price = Config.EXTRA_STORAGE_PRICE_PER_GB
    curr = (r_curr["value"] if r_curr else Config.EXTRA_STORAGE_CURRENCY).strip().upper() or "USD"
    return {"price_per_gb": round(price, 4), "currency": curr}


def set_storage_pricing(price_per_gb: float, currency: str = "USD") -> Dict[str, Any]:
    _ensure_schema()
    now = time.time()
    curr = (currency or "USD").strip().upper()[:8] or "USD"
    price = round(max(0.0, float(price_per_gb)), 4)
    with closing(get_conn()) as conn:
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('storage_price_per_gb', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (str(price), now),
        )
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('storage_currency', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (curr, now),
        )
        conn.commit()
    return {"price_per_gb": price, "currency": curr}


def get_s3_sse_mode() -> str:
    _ensure_schema()
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT value FROM system_settings WHERE key = 's3_sse_mode'").fetchone()
    val = (row["value"] if row else Config.S3_SSE_MODE).strip()
    return "aws:kms" if val == "aws:kms" else "AES256"


def set_s3_sse_mode(mode: str) -> str:
    _ensure_schema()
    clean = "aws:kms" if mode == "aws:kms" else "AES256"
    with closing(get_conn()) as conn:
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('s3_sse_mode', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (clean, time.time()),
        )
        conn.commit()
    return clean


def get_google_oauth_config() -> Dict[str, str]:
    """Return Google OAuth Client ID and Secret (env vars take precedence over DB settings)."""
    _ensure_schema()
    db_id = ""
    db_secret = ""
    with closing(get_conn()) as conn:
        r_id = conn.execute("SELECT value FROM system_settings WHERE key = 'google_oauth_client_id'").fetchone()
        r_sec = conn.execute("SELECT value FROM system_settings WHERE key = 'google_oauth_client_secret'").fetchone()
        if r_id:
            db_id = str(r_id["value"] or "").strip()
        if r_sec:
            db_secret = str(r_sec["value"] or "").strip()
    if (not db_id or not db_secret) and Config.get_db_mode() == "supabase_rest" and not is_postgres_mode():
        try:
            from supabase_service import fetch_system_settings_from_supabase_rest

            remote = fetch_system_settings_from_supabase_rest(
                Config.LOCAL_DB_PATH,
                ["google_oauth_client_id", "google_oauth_client_secret"],
            )
            db_id = db_id or remote.get("google_oauth_client_id", "").strip()
            db_secret = db_secret or remote.get("google_oauth_client_secret", "").strip()
        except Exception:
            pass
    return {
        "client_id": (Config.GOOGLE_CLIENT_ID or db_id).strip(),
        "client_secret": (Config.GOOGLE_CLIENT_SECRET or db_secret).strip(),
    }


def set_google_oauth_config(client_id: str, client_secret: Optional[str] = None) -> Dict[str, Any]:
    """Persist Google OAuth Client ID (and optional secret) in system_settings."""
    _ensure_schema()
    now = time.time()
    clean_id = (client_id or "").strip()
    with closing(get_conn()) as conn:
        conn.execute(
            "INSERT INTO system_settings (key, value, updated_at) VALUES ('google_oauth_client_id', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (clean_id, now),
        )
        if client_secret is not None and client_secret.strip():
            conn.execute(
                "INSERT INTO system_settings (key, value, updated_at) VALUES ('google_oauth_client_secret', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (client_secret.strip(), now),
            )
        conn.commit()
    cur = get_google_oauth_config()
    return {"client_id": cur["client_id"], "has_client_secret": bool(cur["client_secret"])}


def create_storage_order(
    user_id: str,
    added_gb: int,
    added_bytes: int,
    amount_paid: float,
    currency: str = "USD",
    payment_method: str = "Card",
    payment_ref: str = "",
) -> Dict[str, Any]:
    order_id = f"ord_{secrets.token_hex(6).upper()}"
    now = time.time()
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO storage_orders (order_id, user_id, added_gb, added_bytes, amount_paid, currency, payment_method, payment_ref, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PAID', ?)
            """,
            (order_id, user_id, int(added_gb), int(added_bytes), round(float(amount_paid), 2), currency, payment_method, payment_ref, now),
        )
        conn.commit()
    return {
        "order_id": order_id,
        "user_id": user_id,
        "added_gb": int(added_gb),
        "added_bytes": int(added_bytes),
        "amount_paid": round(float(amount_paid), 2),
        "currency": currency,
        "payment_method": payment_method,
        "payment_ref": payment_ref,
        "status": "PAID",
        "created_at": now,
    }


def list_storage_orders(user_id: Optional[str] = None, limit: int = 40) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        if user_id:
            rows = conn.execute(
                "SELECT * FROM storage_orders WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT o.*, u.full_name, u.email
                FROM storage_orders o
                LEFT JOIN users u ON o.user_id = u.user_id
                ORDER BY o.created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Configurable Storage Plans & Enterprise Razorpay / UPI Payment Ledger
# ---------------------------------------------------------------------------
def list_storage_plans(include_inactive: bool = False) -> List[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        if include_inactive:
            rows = conn.execute("SELECT * FROM storage_plans ORDER BY sort_order ASC, storage_gb ASC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM storage_plans WHERE is_active = 1 ORDER BY sort_order ASC, storage_gb ASC").fetchall()
    return [{**dict(r), "is_active": bool(r["is_active"])} for r in rows]


def get_storage_plan_by_code(code: str) -> Optional[Dict[str, Any]]:
    _ensure_schema()
    clean = (code or "").strip().upper()
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM storage_plans WHERE code = ?", (clean,)).fetchone()
    return {**dict(row), "is_active": bool(row["is_active"])} if row else None


def upsert_storage_plan(
    code: str,
    name: str,
    storage_gb: int,
    price_inr: float,
    duration_days: int = 30,
    description: str = "",
    is_active: bool = True,
    sort_order: Optional[int] = None,
) -> Dict[str, Any]:
    _ensure_schema()
    clean_code = re.sub(r"[^A-Z0-9_]", "", (code or "").strip().upper())[:24]
    if not clean_code:
        raise ValueError("Valid plan code required")
    gb = int(storage_gb)
    if gb < 1 or gb > 50000:
        raise ValueError("Storage GB must be between 1 and 50,000")
    price = round(max(0.0, float(price_inr)), 2)
    dur = max(0, int(duration_days))
    storage_bytes = gb * 1024 * 1024 * 1024
    now = time.time()

    existing = get_storage_plan_by_code(clean_code)
    pid = existing["plan_id"] if existing else f"pln_{clean_code.lower()}"
    order_idx = sort_order if sort_order is not None else (existing["sort_order"] if existing else 10)
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO storage_plans (
                plan_id, code, name, storage_gb, storage_bytes, price_inr, duration_days, description, is_active, sort_order, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(code) DO UPDATE SET
                name = excluded.name,
                storage_gb = excluded.storage_gb,
                storage_bytes = excluded.storage_bytes,
                price_inr = excluded.price_inr,
                duration_days = excluded.duration_days,
                description = excluded.description,
                is_active = excluded.is_active,
                sort_order = excluded.sort_order,
                updated_at = excluded.updated_at
            """,
            (pid, clean_code, name.strip(), gb, storage_bytes, price, dur, description.strip(), int(bool(is_active)), order_idx, now),
        )
        conn.commit()
    return get_storage_plan_by_code(clean_code)  # type: ignore[return-value]


def check_payment_rate_limit(user_id: str) -> Tuple[bool, int]:
    cutoff = time.time() - Config.PAYMENT_RATE_LIMIT_WINDOW
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT created_at FROM payment_transactions WHERE user_id = ? AND created_at >= ? ORDER BY created_at ASC",
            (user_id, cutoff),
        ).fetchall()
    if len(rows) >= Config.PAYMENT_RATE_LIMIT_MAX:
        retry = max(1, int(rows[0]["created_at"] + Config.PAYMENT_RATE_LIMIT_WINDOW - time.time()))
        return False, retry
    return True, 0


def create_payment_transaction(
    *,
    user_id: str,
    user_email: str,
    user_name: str,
    plan_code: str,
    plan_name: str,
    upgrade_type: str,
    target_quota_bytes: int,
    added_gb: int,
    amount_inr: float,
    gateway_name: str,
    gateway_order_id: str,
    payment_method: str = "upi",
    upi_app: str = "",
    idempotency_key: str = "",
) -> Dict[str, Any]:
    now = time.time()
    txn_id = f"TXN_{secrets.token_hex(6).upper()}"
    idem = idempotency_key or f"idem_{secrets.token_hex(10)}"
    amt = round(float(amount_inr), 2)
    paise = int(round(amt * 100))
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO payment_transactions (
                txn_id, idempotency_key, user_id, user_email, user_name, plan_code, plan_name,
                upgrade_type, target_quota_bytes, added_gb, amount_inr, amount_paise, currency,
                gateway_name, gateway_order_id, payment_method, upi_app, status, settlement_status,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INR', ?, ?, ?, ?, 'created', 'not_applicable', ?, ?)
            """,
            (
                txn_id, idem, user_id, user_email, user_name, plan_code, plan_name,
                upgrade_type, int(target_quota_bytes), int(added_gb), amt, paise,
                gateway_name, gateway_order_id, payment_method, upi_app, now, now,
            ),
        )
        conn.commit()
    return get_payment_transaction_by_id(txn_id)  # type: ignore[return-value]


def _row_to_txn(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    d = dict(row)
    d["quota_applied"] = bool(d.get("quota_applied", 0))
    return d


def get_payment_transaction_by_id(txn_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE txn_id = ?", (txn_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_order_id(gateway_order_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE gateway_order_id = ?", (gateway_order_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_payment_id(gateway_payment_id: str) -> Optional[Dict[str, Any]]:
    if not gateway_payment_id:
        return None
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE gateway_payment_id = ?", (gateway_payment_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_idempotency(idempotency_key: str) -> Optional[Dict[str, Any]]:
    if not idempotency_key:
        return None
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
    return _row_to_txn(row)


def update_payment_transaction(txn_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
    if not fields:
        return get_payment_transaction_by_id(txn_id)
    allowed = {
        "gateway_payment_id", "gateway_signature", "payment_method", "upi_app", "status",
        "gateway_fee_inr", "gst_inr", "net_settlement_inr", "settlement_status", "settlement_utr",
        "failure_reason", "refund_id", "refunded_at", "quota_applied",
    }
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return get_payment_transaction_by_id(txn_id)
    if "quota_applied" in updates:
        updates["quota_applied"] = int(bool(updates["quota_applied"]))
    updates["updated_at"] = time.time()
    set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
    params = list(updates.values()) + [txn_id]
    with closing(get_conn()) as conn:
        conn.execute(f"UPDATE payment_transactions SET {set_clause} WHERE txn_id = ?", params)
        conn.commit()
    return get_payment_transaction_by_id(txn_id)


def record_webhook_event_once(
    event_id: str,
    event_type: str,
    gateway_order_id: str,
    gateway_payment_id: str,
    payload_hash: str,
) -> bool:
    """Record a gateway webhook event atomically; returns False if this event_id was already processed."""
    with closing(get_conn()) as conn:
        try:
            conn.execute(
                """
                INSERT INTO payment_webhook_events (event_id, event_type, gateway_order_id, gateway_payment_id, payload_hash, processed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_id, event_type, gateway_order_id, gateway_payment_id, payload_hash, time.time()),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def list_payment_transactions(
    user_id: Optional[str] = None,
    status: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 150,
) -> List[Dict[str, Any]]:
    _ensure_schema()
    sql = "SELECT * FROM payment_transactions WHERE 1=1"
    params: List[Any] = []
    if user_id:
        sql += " AND user_id = ?"
        params.append(user_id)
    if status and status != "all":
        sql += " AND status = ?"
        params.append(status.lower())
    if query:
        like = f"%{query.strip().lower()}%"
        sql += " AND (LOWER(txn_id) LIKE ? OR LOWER(user_email) LIKE ? OR LOWER(user_name) LIKE ? OR LOWER(plan_name) LIKE ? OR LOWER(gateway_order_id) LIKE ? OR LOWER(COALESCE(gateway_payment_id, '')) LIKE ? OR LOWER(payment_method) LIKE ? OR LOWER(upi_app) LIKE ?)"
        params.extend([like] * 8)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with closing(get_conn()) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [t for t in (_row_to_txn(r) for r in rows) if t]


def get_payment_dashboard_metrics() -> Dict[str, Any]:
    """Compute real database revenue, settlement, and transaction status aggregations."""
    _ensure_schema()
    txns = list_payment_transactions(limit=5000)
    from datetime import datetime as _dt
    now_dt = _dt.now()
    today_start = _dt(now_dt.year, now_dt.month, now_dt.day).timestamp()
    month_start = _dt(now_dt.year, now_dt.month, 1).timestamp()

    paid_txns = [t for t in txns if t["status"] == "paid"]
    total_revenue = round(sum(t["amount_inr"] for t in paid_txns), 2)
    today_revenue = round(sum(t["amount_inr"] for t in paid_txns if t["created_at"] >= today_start), 2)
    monthly_revenue = round(sum(t["amount_inr"] for t in paid_txns if t["created_at"] >= month_start), 2)
    total_fees = round(sum(t["gateway_fee_inr"] + t["gst_inr"] for t in paid_txns), 2)
    total_net_settled = round(sum(t["net_settlement_inr"] for t in paid_txns if t["settlement_status"] == "settled"), 2)
    pending_settlement_amt = round(sum(t["net_settlement_inr"] for t in paid_txns if t["settlement_status"] == "pending_settlement"), 2)
    refunded_txns = [t for t in txns if t["status"] == "refunded"]
    refund_total = round(sum(t["amount_inr"] for t in refunded_txns), 2)

    return {
        "total_revenue_inr": total_revenue,
        "today_revenue_inr": today_revenue,
        "monthly_revenue_inr": monthly_revenue,
        "total_gateway_fees_inr": total_fees,
        "settled_amount_inr": total_net_settled,
        "pending_settlement_inr": pending_settlement_amt,
        "refund_total_inr": refund_total,
        "successful_count": len(paid_txns),
        "failed_count": sum(1 for t in txns if t["status"] in {"failed", "cancelled"}),
        "pending_count": sum(1 for t in txns if t["status"] in {"pending", "created"}),
        "refunded_count": len(refunded_txns),
        "storage_upgrades_count": sum(1 for t in paid_txns if t["quota_applied"]),
        "total_transactions": len(txns),
    }


def _row_to_user(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    d = dict(row)
    clean_email = (d.get("email") or "").strip().lower()
    is_admin = (d.get("role_name") == "admin") and (clean_email == Config.MAIN_ADMIN_EMAIL)
    role_label = d.get("role_label", "Cloud User")
    if not is_admin and "admin" in str(role_label).lower():
        role_label = "Cloud User"
    return {
        "user_id": d["user_id"],
        "full_name": d["full_name"],
        "email": d["email"],
        "phone_number": d.get("phone_number") or "",
        "role": role_label,
        "role_type": "admin" if is_admin else "user",
        "is_admin": is_admin,
        "is_active": bool(d.get("is_active", 1)),
        "email_verified": bool(d.get("email_verified", 0)),
        "phone_verified": bool(d.get("phone_verified", 0)),
        "two_factor_enabled": bool(d.get("two_factor_enabled", 0)),
        "password_hash": d["password_hash"],
        "salt": d["salt"],
        "s3_prefix": d["s3_prefix"],
        "storage_quota_bytes": int(d["storage_quota_bytes"]),
        "session_version": int(d.get("session_version", 1) or 1),
        "theme_pref": d.get("theme_pref", "dark"),
        "created_at": d["created_at"],
    }


def _row_to_file(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    d = dict(row)
    try:
        tags = json.loads(d.get("ai_tags") or "[]")
    except Exception:
        tags = []
    return {
        "file_id": d["file_id"],
        "owner_id": d["owner_id"],
        "owner_email": d["owner_email"],
        "folder_path": d["folder_path"],
        "file_name": d["file_name"],
        "size_bytes": int(d["size_bytes"]),
        "mime_type": d["mime_type"],
        "file_category": d["file_category"],
        "ai_category": d.get("ai_category", "General Workspace"),
        "ai_tags": tags,
        "sha256_hash": d.get("sha256_hash", ""),
        "s3_key": d["s3_key"],
        "s3_bucket": d["s3_bucket"],
        "etag": d["etag"],
        "encryption_algo": d["encryption_algo"],
        "storage_class": d["storage_class"],
        "version_id": d["current_version_id"],
        "current_version_id": d["current_version_id"],
        "is_starred": bool(d["is_starred"]),
        "is_deleted": bool(d["is_deleted"]),
        "deleted_at": d["deleted_at"],
        "expires_at": d.get("expires_at"),
        "download_count": int(d.get("download_count", 0)),
        "last_accessed_at": d.get("last_accessed_at"),
        "upload_date": d["upload_date"],
        "updated_at": d["updated_at"],
    }


# ---------------------------------------------------------------------------
# Users & Roles
# ---------------------------------------------------------------------------
_USER_SELECT = """
    SELECT u.*, r.name AS role_name,
           COALESCE(uv.email_verified, 0) AS email_verified,
           COALESCE(uv.phone_verified, 0) AS phone_verified,
           COALESCE(uv.two_factor_enabled, 0) AS two_factor_enabled
    FROM users u
    JOIN roles r ON u.role_id = r.id
    LEFT JOIN user_verification uv ON uv.user_id = u.user_id
"""


def create_user(
    full_name: str,
    email: str,
    password: str,
    phone_number: str = "",
    role: str = "Cloud User",
    is_admin: bool = False,
    email_verified: bool = False,
    phone_verified: bool = False,
    two_factor_enabled: bool = False,
) -> Dict[str, Any]:
    _ensure_schema()
    user_id = f"usr_{secrets.token_hex(6)}"
    salt, pw_hash = hash_password(password)
    norm_phone = normalize_phone(phone_number)
    now = time.time()
    clean_email = email.strip().lower()
    allowed_admin = bool(is_admin) and (clean_email == Config.MAIN_ADMIN_EMAIL)
    role_id = 1 if allowed_admin else 2
    effective_role = "Main Admin" if allowed_admin else ("Cloud User" if is_admin else role)
    s3_prefix = f"users/{user_id}/"
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO users (
                user_id, role_id, full_name, email, phone_number, role_label,
                password_hash, salt, s3_prefix, storage_quota_bytes, is_active, theme_pref, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'dark', ?)
            """,
            (
                user_id, role_id, full_name.strip(), clean_email, norm_phone,
                effective_role, pw_hash, salt, s3_prefix, Config.DEFAULT_USER_QUOTA_BYTES, now,
            ),
        )
        conn.execute(
            """
            INSERT INTO user_verification (user_id, email_verified, phone_verified, two_factor_enabled, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, int(bool(email_verified)), int(bool(phone_verified)), int(bool(two_factor_enabled)), now),
        )
        conn.commit()
    return get_user_by_id(user_id)  # type: ignore[return-value]


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        row = conn.execute(f"{_USER_SELECT} WHERE u.user_id = ?", (user_id,)).fetchone()
    if not row and Config.get_db_mode() == "supabase_rest" and not is_postgres_mode():
        try:
            from supabase_service import fetch_user_from_supabase_rest

            if fetch_user_from_supabase_rest(Config.LOCAL_DB_PATH, user_id=user_id):
                with closing(get_conn()) as conn:
                    row = conn.execute(f"{_USER_SELECT} WHERE u.user_id = ?", (user_id,)).fetchone()
        except Exception:
            pass
    return _row_to_user(row)


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        row = conn.execute(f"{_USER_SELECT} WHERE LOWER(u.email) = ?", (email.strip().lower(),)).fetchone()
    if not row and Config.get_db_mode() == "supabase_rest" and not is_postgres_mode():
        try:
            from supabase_service import fetch_user_from_supabase_rest

            if fetch_user_from_supabase_rest(Config.LOCAL_DB_PATH, email=email):
                with closing(get_conn()) as conn:
                    row = conn.execute(f"{_USER_SELECT} WHERE LOWER(u.email) = ?", (email.strip().lower(),)).fetchone()
        except Exception:
            pass
    return _row_to_user(row)


def get_user_by_phone(phone_number: str) -> Optional[Dict[str, Any]]:
    norm = normalize_phone(phone_number)
    if not norm:
        return None
    _ensure_schema()
    with closing(get_conn()) as conn:
        row = conn.execute(f"{_USER_SELECT} WHERE u.phone_number = ?", (norm,)).fetchone()
    return _row_to_user(row)


def get_user_by_identifier(identifier: str) -> Optional[Dict[str, Any]]:
    ident = (identifier or "").strip()
    if "@" in ident:
        return get_user_by_email(ident)
    return get_user_by_phone(ident)


def update_user(user: Dict[str, Any]) -> Dict[str, Any]:
    _ensure_schema()
    clean_email = (user.get("email") or "").strip().lower()
    allowed_admin = bool(user.get("is_admin")) and (clean_email == Config.MAIN_ADMIN_EMAIL)
    role_id = 1 if allowed_admin else 2
    effective_role = user.get("role", "Cloud User")
    if not allowed_admin and "admin" in str(effective_role).lower():
        effective_role = "Cloud User"
    now = time.time()
    with closing(get_conn()) as conn:
        conn.execute(
            """
            UPDATE users SET
                role_id = ?, full_name = ?, phone_number = ?, role_label = ?,
                password_hash = ?, salt = ?, storage_quota_bytes = ?, is_active = ?, theme_pref = ?
            WHERE user_id = ?
            """,
            (
                role_id,
                user["full_name"],
                normalize_phone(user.get("phone_number", "")),
                effective_role,
                user["password_hash"],
                user["salt"],
                int(user.get("storage_quota_bytes", Config.DEFAULT_USER_QUOTA_BYTES)),
                int(bool(user.get("is_active", True))),
                user.get("theme_pref", "dark"),
                user["user_id"],
            ),
        )
        conn.execute(
            """
            INSERT INTO user_verification (user_id, email_verified, phone_verified, two_factor_enabled, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                email_verified = excluded.email_verified,
                phone_verified = excluded.phone_verified,
                two_factor_enabled = excluded.two_factor_enabled,
                updated_at = excluded.updated_at
            """,
            (
                user["user_id"],
                int(bool(user.get("email_verified", False))),
                int(bool(user.get("phone_verified", False))),
                int(bool(user.get("two_factor_enabled", False))),
                now,
            ),
        )
        conn.commit()
    return get_user_by_id(user["user_id"]) or user


def increment_user_session_version(user_id: str) -> int:
    """Increment session_version to immediately invalidate all active browser sessions for a user."""
    _ensure_schema()
    with closing(get_conn()) as conn:
        conn.execute("UPDATE users SET session_version = COALESCE(session_version, 1) + 1 WHERE user_id = ?", (user_id,))
        row = conn.execute("SELECT session_version FROM users WHERE user_id = ?", (user_id,)).fetchone()
        conn.commit()
    return int(row["session_version"]) if row else 1


def delete_user_record(user_id: str) -> None:
    with closing(get_conn()) as conn:
        conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
        conn.commit()


def list_all_users() -> List[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        rows = conn.execute(f"{_USER_SELECT} ORDER BY u.created_at DESC").fetchall()
    return [_row_to_user(r) for r in rows if r]  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Folders (Personal & Team)
# ---------------------------------------------------------------------------
def create_folder(owner_id: str, name: str, path: str, parent_path: str = "/", is_team: bool = False) -> Dict[str, Any]:
    folder_id = f"fld_{secrets.token_hex(6)}"
    now = time.time()
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO folders (folder_id, owner_id, name, path, parent_path, is_team, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (folder_id, owner_id, name, path, parent_path, int(bool(is_team)), now),
        )
        conn.commit()
    return {
        "folder_id": folder_id,
        "owner_id": owner_id,
        "name": name,
        "path": path,
        "parent_path": parent_path,
        "is_team": bool(is_team),
        "created_at": now,
    }


def is_restricted_admin_folder_path(path: str) -> bool:
    norm = "/" + "/".join(p for p in str(path or "/").replace("\\", "/").split("/") if p and p not in (".", ".."))
    low = norm.lower()
    return low == "/admin reports" or low.startswith("/admin reports/")


def list_user_folders(owner_id: str, include_admin_folders: bool = False) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT * FROM folders WHERE owner_id = ? ORDER BY LOWER(name) ASC",
            (owner_id,),
        ).fetchall()
    result = [{**dict(r), "is_team": bool(r["is_team"])} for r in rows]
    if not include_admin_folders:
        result = [f for f in result if not is_restricted_admin_folder_path(f.get("path", "/"))]
    return result


def list_team_folders(include_admin_folders: bool = False) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            """
            SELECT f.*, u.full_name AS owner_name, u.email AS owner_email, r.name AS owner_role_type
            FROM folders f
            JOIN users u ON f.owner_id = u.user_id
            LEFT JOIN roles r ON u.role_id = r.id
            WHERE f.is_team = 1
            ORDER BY LOWER(f.name) ASC
            """
        ).fetchall()
    result = [{**dict(r), "is_team": True} for r in rows]
    if not include_admin_folders:
        result = [
            f
            for f in result
            if not is_restricted_admin_folder_path(f.get("path", "/"))
            and str(f.get("owner_role_type") or "").lower() != "admin"
        ]
    return result


def get_folder(folder_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM folders WHERE folder_id = ?", (folder_id,)).fetchone()
    return {**dict(row), "is_team": bool(row["is_team"])} if row else None


def delete_folder_record(folder_id: str) -> None:
    with closing(get_conn()) as conn:
        conn.execute("DELETE FROM folders WHERE folder_id = ?", (folder_id,))
        conn.commit()


# ---------------------------------------------------------------------------
# Files & File Versions
# ---------------------------------------------------------------------------
def create_file_record(
    owner_id: str,
    owner_email: str,
    file_name: str,
    folder_path: str,
    size_bytes: int,
    mime_type: str,
    s3_key: str,
    s3_bucket: str,
    etag: str,
    version_id: str,
    storage_class: str = "STANDARD",
    upload_date: Optional[float] = None,
    is_starred: bool = False,
    sha256_hash: str = "",
    ai_category: Optional[str] = None,
    ai_tags: Optional[List[str]] = None,
    raw_bytes: bytes = b"",
    expires_at: Optional[float] = None,
    encryption_algo: str = "AES256",
) -> Dict[str, Any]:
    now = upload_date if upload_date is not None else time.time()
    file_id = f"fil_{secrets.token_hex(8)}"
    cat = classify_file(file_name, mime_type)
    inferred_cat, inferred_tags = infer_ai_metadata(file_name, mime_type, raw_bytes)
    final_ai_cat = ai_category or inferred_cat
    final_tags = ai_tags if ai_tags is not None else inferred_tags
    file_hash = sha256_hash or (sha256_hex(raw_bytes) if raw_bytes else "")
    enc = "aws:kms" if encryption_algo == "aws:kms" else "AES256"

    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO files (
                file_id, owner_id, owner_email, folder_path, file_name, size_bytes, mime_type,
                file_category, ai_category, ai_tags, sha256_hash, s3_key, s3_bucket, etag,
                encryption_algo, storage_class, current_version_id, is_starred, is_deleted,
                deleted_at, expires_at, download_count, last_accessed_at, upload_date, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, 0, ?, ?, ?)
            """,
            (
                file_id, owner_id, owner_email, folder_path, file_name, int(size_bytes), mime_type,
                cat, final_ai_cat, json.dumps(final_tags), file_hash, s3_key, s3_bucket, etag,
                enc, storage_class, version_id, int(bool(is_starred)), expires_at, now, now, now,
            ),
        )
        conn.execute(
            """
            INSERT INTO file_versions (
                file_id, version_id, version_number, size_bytes, etag, sha256_hash, storage_class, created_at, is_latest
            ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, 1)
            """,
            (file_id, version_id, int(size_bytes), etag, file_hash, storage_class, now),
        )
        conn.commit()
    return get_file_record(file_id)  # type: ignore[return-value]


def add_file_version(
    file_id: str,
    version_id: str,
    size_bytes: int,
    etag: str,
    sha256_hash: str = "",
    storage_class: str = "STANDARD",
    encryption_algo: Optional[str] = None,
) -> Dict[str, Any]:
    now = time.time()
    with closing(get_conn()) as conn:
        max_row = conn.execute("SELECT COALESCE(MAX(version_number), 0) AS mx FROM file_versions WHERE file_id = ?", (file_id,)).fetchone()
        next_num = int(max_row["mx"]) + 1
        conn.execute("UPDATE file_versions SET is_latest = 0 WHERE file_id = ?", (file_id,))
        conn.execute(
            """
            INSERT INTO file_versions (
                file_id, version_id, version_number, size_bytes, etag, sha256_hash, storage_class, created_at, is_latest
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (file_id, version_id, next_num, int(size_bytes), etag, sha256_hash, storage_class, now),
        )
        if encryption_algo:
            enc = "aws:kms" if encryption_algo == "aws:kms" else "AES256"
            conn.execute(
                """
                UPDATE files SET size_bytes = ?, etag = ?, sha256_hash = ?, storage_class = ?,
                                 encryption_algo = ?, current_version_id = ?, updated_at = ?
                WHERE file_id = ?
                """,
                (int(size_bytes), etag, sha256_hash, storage_class, enc, version_id, now, file_id),
            )
        else:
            conn.execute(
                """
                UPDATE files SET size_bytes = ?, etag = ?, sha256_hash = ?, storage_class = ?,
                                 current_version_id = ?, updated_at = ?
                WHERE file_id = ?
                """,
                (int(size_bytes), etag, sha256_hash, storage_class, version_id, now, file_id),
            )
        conn.commit()
    return get_file_record(file_id)  # type: ignore[return-value]


def list_expired_files(now_ts: Optional[float] = None, owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
    cutoff = now_ts if now_ts is not None else time.time()
    with closing(get_conn()) as conn:
        if owner_id:
            rows = conn.execute(
                "SELECT * FROM files WHERE owner_id = ? AND expires_at IS NOT NULL AND expires_at <= ?",
                (owner_id, cutoff),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM files WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (cutoff,),
            ).fetchall()
    return [f for f in (_row_to_file(r) for r in rows) if f]


def list_file_versions(file_id: str) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT * FROM file_versions WHERE file_id = ? ORDER BY version_number DESC",
            (file_id,),
        ).fetchall()
    return [{**dict(r), "is_latest": bool(r["is_latest"])} for r in rows]


def get_file_record(file_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM files WHERE file_id = ?", (file_id,)).fetchone()
    return _row_to_file(row)


def find_file_by_path_and_name(owner_id: str, folder_path: str, file_name: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE owner_id = ? AND folder_path = ? AND file_name = ? AND is_deleted = 0",
            (owner_id, folder_path, file_name),
        ).fetchone()
    return _row_to_file(row)


def find_duplicate_by_hash(owner_id: str, sha256_hash: str) -> Optional[Dict[str, Any]]:
    if not sha256_hash:
        return None
    with closing(get_conn()) as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE owner_id = ? AND sha256_hash = ? AND is_deleted = 0 LIMIT 1",
            (owner_id, sha256_hash),
        ).fetchone()
    return _row_to_file(row)


def list_user_files(owner_id: str) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute("SELECT * FROM files WHERE owner_id = ? ORDER BY upload_date DESC", (owner_id,)).fetchall()
    return [_row_to_file(r) for r in rows if r]  # type: ignore[misc]


def list_all_files() -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute("SELECT * FROM files ORDER BY upload_date DESC").fetchall()
    return [_row_to_file(r) for r in rows if r]  # type: ignore[misc]


def update_file_record(file_doc: Dict[str, Any]) -> Dict[str, Any]:
    cat = classify_file(file_doc["file_name"], file_doc.get("mime_type", ""))
    now = time.time()
    tags_json = json.dumps(file_doc.get("ai_tags", []))
    with closing(get_conn()) as conn:
        conn.execute(
            """
            UPDATE files SET
                file_name = ?, folder_path = ?, file_category = ?, ai_category = ?, ai_tags = ?,
                storage_class = ?, encryption_algo = ?, is_starred = ?, is_deleted = ?, deleted_at = ?, expires_at = ?, updated_at = ?
            WHERE file_id = ?
            """,
            (
                file_doc["file_name"],
                file_doc.get("folder_path", "/"),
                cat,
                file_doc.get("ai_category", "General Workspace"),
                tags_json,
                file_doc.get("storage_class", "STANDARD"),
                file_doc.get("encryption_algo", "AES256"),
                int(bool(file_doc.get("is_starred", False))),
                int(bool(file_doc.get("is_deleted", False))),
                file_doc.get("deleted_at"),
                file_doc.get("expires_at"),
                now,
                file_doc["file_id"],
            ),
        )
        conn.commit()
    return get_file_record(file_doc["file_id"]) or file_doc


def increment_file_download(file_id: str) -> None:
    now = time.time()
    with closing(get_conn()) as conn:
        conn.execute(
            "UPDATE files SET download_count = download_count + 1, last_accessed_at = ? WHERE file_id = ?",
            (now, file_id),
        )
        conn.commit()


def mark_file_accessed(file_id: str) -> None:
    with closing(get_conn()) as conn:
        conn.execute("UPDATE files SET last_accessed_at = ? WHERE file_id = ?", (time.time(), file_id))
        conn.commit()


def delete_file_record(file_id: str) -> None:
    with closing(get_conn()) as conn:
        conn.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
        conn.commit()


# ---------------------------------------------------------------------------
# Shared Files & Collaboration
# ---------------------------------------------------------------------------
def create_share_record(
    file_id: str,
    owner_id: str,
    expires_in_seconds: int = 86400,
    max_downloads: Optional[int] = None,
    shared_with_email: str = "",
    shared_with_user_id: Optional[str] = None,
    permission: str = "download",
    share_password: str = "",
) -> Dict[str, Any]:
    now = time.time()
    token = secrets.token_urlsafe(18)
    pw_salt, pw_hash = ("", "")
    if share_password:
        pw_salt, pw_hash = hash_password(share_password)
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO shared_files (
                token, file_id, owner_id, shared_with_user_id, shared_with_email,
                permission, password_hash, password_salt, expires_at, max_downloads,
                download_count, is_revoked, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
            """,
            (
                token, file_id, owner_id, shared_with_user_id, shared_with_email.strip().lower(),
                permission, pw_hash, pw_salt, now + max(60, int(expires_in_seconds)), max_downloads, now,
            ),
        )
        conn.commit()
    return get_share_record(token)  # type: ignore[return-value]


def _row_to_share(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    d = dict(row)
    d["is_revoked"] = bool(d.get("is_revoked", 0))
    d["has_password"] = bool(d.get("password_hash"))
    return d


def get_share_record(token: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM shared_files WHERE token = ?", (token,)).fetchone()
    return _row_to_share(row)


def verify_share_password(share: Dict[str, Any], candidate_password: str) -> bool:
    if not share.get("password_hash"):
        return True
    return verify_password(candidate_password or "", share["password_salt"], share["password_hash"])


def update_share_record(share: Dict[str, Any]) -> Dict[str, Any]:
    with closing(get_conn()) as conn:
        conn.execute(
            "UPDATE shared_files SET download_count = ?, is_revoked = ? WHERE token = ?",
            (int(share.get("download_count", 0)), int(bool(share.get("is_revoked", False))), share["token"]),
        )
        conn.commit()
    return get_share_record(share["token"]) or share


def delete_share_record(token: str) -> None:
    with closing(get_conn()) as conn:
        conn.execute("DELETE FROM shared_files WHERE token = ?", (token,))
        conn.commit()


def list_user_shares(owner_id: str) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT * FROM shared_files WHERE owner_id = ? ORDER BY created_at DESC",
            (owner_id,),
        ).fetchall()
    return [_row_to_share(r) for r in rows if r]  # type: ignore[misc]


def list_all_shares() -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            """
            SELECT s.*, f.file_name, f.size_bytes, u.email AS owner_email
            FROM shared_files s
            JOIN files f ON s.file_id = f.file_id
            JOIN users u ON s.owner_id = u.user_id
            ORDER BY s.created_at DESC
            """
        ).fetchall()
    return [_row_to_share(r) for r in rows if r]  # type: ignore[misc]


def list_shared_with_user(user_id: str, email: str) -> List[Dict[str, Any]]:
    now = time.time()
    with closing(get_conn()) as conn:
        rows = conn.execute(
            """
            SELECT s.*, f.file_name, f.size_bytes, f.mime_type, f.file_category, u.full_name AS owner_name, u.email AS owner_email
            FROM shared_files s
            JOIN files f ON s.file_id = f.file_id
            JOIN users u ON s.owner_id = u.user_id
            WHERE s.is_revoked = 0 AND s.expires_at > ? AND f.is_deleted = 0
              AND (s.shared_with_user_id = ? OR LOWER(s.shared_with_email) = ?)
            ORDER BY s.created_at DESC
            """,
            (now, user_id, email.strip().lower()),
        ).fetchall()
    return [_row_to_share(r) for r in rows if r]  # type: ignore[misc]


# ---------------------------------------------------------------------------
# OTP Records (Hashed, 5-min expiry, 60s cooldown, attempt & rate limits)
# ---------------------------------------------------------------------------
def _hash_otp_code(otp_code: str, salt: str) -> str:
    payload = f"{salt}:{otp_code.strip()}".encode("utf-8")
    return hmac.new(Config.SECRET_KEY.encode("utf-8"), payload, hashlib.sha256).hexdigest()


class OtpRateLimitError(Exception):
    def __init__(self, message: str, retry_after: int = 60) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def issue_otp(user_id: str, target: str, channel: str, purpose: str) -> tuple[str, Dict[str, Any]]:
    now = time.time()
    norm_target = target.strip().lower() if "@" in target else normalize_phone(target)
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT * FROM otp_records WHERE target = ? AND purpose = ? ORDER BY created_at DESC",
            (norm_target, purpose),
        ).fetchall()
        purpose_otps = [dict(r) for r in rows]

        if purpose_otps:
            elapsed = now - float(purpose_otps[0]["created_at"])
            if elapsed < Config.OTP_RESEND_COOLDOWN_SECONDS:
                wait_sec = int(Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed) + 1
                raise OtpRateLimitError(f"Please wait {wait_sec}s before requesting another OTP.", retry_after=wait_sec)

        recent_window = [o for o in purpose_otps if (now - float(o["created_at"])) <= Config.OTP_RATE_LIMIT_WINDOW]
        if len(recent_window) >= Config.OTP_RATE_LIMIT_MAX:
            raise OtpRateLimitError(
                "Too many OTP requests. Please wait 15 minutes before trying again.",
                retry_after=Config.OTP_RATE_LIMIT_WINDOW,
            )

        conn.execute("UPDATE otp_records SET used = 1 WHERE target = ? AND purpose = ? AND used = 0", (norm_target, purpose))

        plain_otp = f"{secrets.randbelow(1_000_000):06d}"
        salt = secrets.token_hex(8)
        otp_id = f"otp_{int(now * 1000)}_{secrets.token_hex(4)}"
        expires_at = now + Config.OTP_EXPIRY_SECONDS
        conn.execute(
            """
            INSERT INTO otp_records (
                otp_id, user_id, target, channel, purpose, salt, otp_hash,
                attempts, max_attempts, used, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
            """,
            (otp_id, user_id, norm_target, channel, purpose, salt, _hash_otp_code(plain_otp, salt), Config.OTP_MAX_ATTEMPTS, now, expires_at),
        )
        conn.commit()
    return plain_otp, {"otp_id": otp_id, "target": norm_target, "expires_at": expires_at}


def verify_otp(target: str, purpose: str, submitted_code: str) -> tuple[bool, str, Optional[Dict[str, Any]]]:
    now = time.time()
    norm_target = target.strip().lower() if "@" in target else normalize_phone(target)
    code = (submitted_code or "").strip()
    if not re.match(r"^\d{6}$", code):
        return False, "Please enter a valid 6-digit numeric OTP.", None

    with closing(get_conn()) as conn:
        row = conn.execute(
            "SELECT * FROM otp_records WHERE target = ? AND purpose = ? AND used = 0 ORDER BY created_at DESC LIMIT 1",
            (norm_target, purpose),
        ).fetchone()
        if not row:
            return False, "No active OTP found. Please request a new code.", None
        rec = dict(row)

        if float(rec["expires_at"]) < now:
            conn.execute("UPDATE otp_records SET used = 1 WHERE otp_id = ?", (rec["otp_id"],))
            conn.commit()
            return False, "This OTP has expired (5-minute limit). Please request a new code.", None

        attempts = int(rec["attempts"])
        max_attempts = int(rec["max_attempts"])
        if attempts >= max_attempts:
            conn.execute("UPDATE otp_records SET used = 1 WHERE otp_id = ?", (rec["otp_id"],))
            conn.commit()
            return False, "Maximum OTP verification attempts exceeded. Please request a new code.", None

        if not hmac.compare_digest(_hash_otp_code(code, rec["salt"]), rec["otp_hash"]):
            new_attempts = attempts + 1
            remaining = max(0, max_attempts - new_attempts)
            conn.execute(
                "UPDATE otp_records SET attempts = ?, used = ? WHERE otp_id = ?",
                (new_attempts, 1 if remaining == 0 else 0, rec["otp_id"]),
            )
            conn.commit()
            msg = (
                "Maximum OTP attempts exceeded. Please request a new OTP."
                if remaining == 0
                else f"Invalid OTP code. {remaining} attempt(s) remaining."
            )
            return False, msg, None

        conn.execute("UPDATE otp_records SET used = 1, verified_at = ? WHERE otp_id = ?", (now, rec["otp_id"]))
        conn.commit()
        return True, "OTP verified successfully.", rec


def delete_otp_record(otp_id: str) -> None:
    """Remove an unsent OTP record when gateway delivery fails so retries aren't rate-limited."""
    if not otp_id:
        return
    with closing(get_conn()) as conn:
        conn.execute("DELETE FROM otp_records WHERE otp_id = ?", (otp_id,))
        conn.commit()


def issue_admin_setup_otp(target_email: str) -> str:
    """Issue a hashed 6-digit OTP for one-time Main Admin setup stored in system_settings (pre-user safe)."""
    now = time.time()
    norm = target_email.strip().lower()
    plain_otp = f"{secrets.randbelow(1_000_000):06d}"
    salt = secrets.token_hex(8)
    payload = {
        "target": norm,
        "salt": salt,
        "otp_hash": _hash_otp_code(plain_otp, salt),
        "attempts": 0,
        "max_attempts": Config.OTP_MAX_ATTEMPTS,
        "created_at": now,
        "expires_at": now + Config.OTP_EXPIRY_SECONDS,
    }
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO system_settings (key, value, updated_at)
            VALUES ('pending_admin_setup_otp', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (json.dumps(payload), now),
        )
        conn.commit()
    return plain_otp


def verify_admin_setup_otp(target_email: str, submitted_code: str) -> tuple[bool, str]:
    now = time.time()
    norm = target_email.strip().lower()
    code = (submitted_code or "").strip()
    if not re.match(r"^\d{6}$", code):
        return False, "Please enter a valid 6-digit numeric OTP."
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT value FROM system_settings WHERE key = 'pending_admin_setup_otp'").fetchone()
        if not row:
            return False, "No active setup OTP found. Please request a new code."
        try:
            rec = json.loads(row["value"])
        except Exception:
            return False, "Invalid setup OTP state."
        if rec.get("target") != norm:
            return False, "Setup OTP target mismatch."
        if float(rec.get("expires_at", 0)) < now:
            conn.execute("DELETE FROM system_settings WHERE key = 'pending_admin_setup_otp'")
            conn.commit()
            return False, "This setup OTP has expired. Please request a new code."
        attempts = int(rec.get("attempts", 0))
        max_attempts = int(rec.get("max_attempts", Config.OTP_MAX_ATTEMPTS))
        if attempts >= max_attempts:
            return False, "Maximum OTP verification attempts exceeded. Request a new setup code."
        if not hmac.compare_digest(_hash_otp_code(code, rec["salt"]), rec["otp_hash"]):
            rec["attempts"] = attempts + 1
            conn.execute(
                "UPDATE system_settings SET value = ?, updated_at = ? WHERE key = 'pending_admin_setup_otp'",
                (json.dumps(rec), now),
            )
            conn.commit()
            rem = max(0, max_attempts - rec["attempts"])
            return False, f"Invalid setup OTP code. {rem} attempt(s) remaining."
        conn.execute("DELETE FROM system_settings WHERE key = 'pending_admin_setup_otp'")
        conn.commit()
    return True, "Setup OTP verified."


def delete_admin_setup_otp() -> None:
    with closing(get_conn()) as conn:
        conn.execute("DELETE FROM system_settings WHERE key = 'pending_admin_setup_otp'")
        conn.commit()


def mark_latest_otp_verified(target: str, purpose: str) -> None:
    """Mark the latest active local OTP record as verified (used alongside Twilio Verify)."""
    now = time.time()
    norm_target = target.strip().lower() if "@" in target else normalize_phone(target)
    with closing(get_conn()) as conn:
        conn.execute(
            "UPDATE otp_records SET used = 1, verified_at = ? WHERE target = ? AND purpose = ? AND used = 0",
            (now, norm_target, purpose),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Login History, Rate Limiting & Suspicious Device Detection
# ---------------------------------------------------------------------------
def _parse_device_label(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    if "mobile" in ua or "android" in ua or "iphone" in ua:
        return "Mobile Browser"
    if "edg" in ua:
        return "Microsoft Edge"
    if "chrome" in ua:
        return "Google Chrome"
    if "firefox" in ua:
        return "Mozilla Firefox"
    if "safari" in ua:
        return "Apple Safari"
    return "API / Web Client"


def check_login_rate_limit(email: str) -> Tuple[bool, int]:
    """Return (allowed, retry_after_seconds) blocking > 5 failed logins in 15 mins."""
    cutoff = time.time() - Config.LOGIN_RATE_LIMIT_WINDOW
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT created_at FROM login_history WHERE LOWER(email) = ? AND status = 'FAILED' AND created_at >= ? ORDER BY created_at ASC",
            (email.strip().lower(), cutoff),
        ).fetchall()
    if len(rows) >= Config.LOGIN_RATE_LIMIT_MAX:
        oldest = float(rows[0]["created_at"])
        retry = max(1, int((oldest + Config.LOGIN_RATE_LIMIT_WINDOW) - time.time()))
        return False, retry
    return True, 0


def is_new_device_login(user_id: str, user_agent: str, ip_address: str) -> bool:
    with closing(get_conn()) as conn:
        prev = conn.execute(
            "SELECT COUNT(*) AS cnt FROM login_history WHERE user_id = ? AND status = 'SUCCESS'",
            (user_id,),
        ).fetchone()
        if not prev or int(prev["cnt"]) == 0:
            return False
        seen = conn.execute(
            "SELECT COUNT(*) AS cnt FROM login_history WHERE user_id = ? AND status = 'SUCCESS' AND user_agent = ? AND ip_address = ?",
            (user_id, user_agent, ip_address),
        ).fetchone()
    return int(seen["cnt"]) == 0


def record_login_attempt(
    user_id: Optional[str],
    email: str,
    ip_address: str,
    user_agent: str,
    status: str = "SUCCESS",
    is_suspicious: bool = False,
) -> None:
    label = _parse_device_label(user_agent)
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO login_history (user_id, email, ip_address, user_agent, device_label, is_suspicious, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, email.strip().lower(), ip_address, (user_agent or "")[:240], label, int(bool(is_suspicious)), status, time.time()),
        )
        conn.commit()


def list_login_history(user_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        if user_id:
            rows = conn.execute(
                "SELECT * FROM login_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM login_history ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [{**dict(r), "is_suspicious": bool(r["is_suspicious"])} for r in rows]


# ---------------------------------------------------------------------------
# Notifications & Admin Announcements
# ---------------------------------------------------------------------------
def create_notification(
    user_id: str,
    kind: str,
    title: str,
    message: str,
    is_announcement: bool = False,
) -> Dict[str, Any]:
    notif_id = f"ntf_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
    now = time.time()
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO notifications (notif_id, user_id, kind, title, message, is_read, is_announcement, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (notif_id, user_id, kind, title, message, int(bool(is_announcement)), now),
        )
        conn.commit()
    return {"notif_id": notif_id, "user_id": user_id, "kind": kind, "title": title, "message": message, "is_read": False, "is_announcement": is_announcement, "created_at": now}


def create_admin_announcement(title: str, message: str) -> int:
    users = list_all_users()
    for u in users:
        create_notification(u["user_id"], "announcement", title, message, is_announcement=True)
    return len(users)


def list_user_notifications(user_id: str, limit: int = 30) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
    return [{**dict(r), "is_read": bool(r["is_read"]), "is_announcement": bool(r["is_announcement"])} for r in rows]


def mark_notifications_read(user_id: str, notif_id: Optional[str] = None) -> None:
    with closing(get_conn()) as conn:
        if notif_id:
            conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ? AND notif_id = ?", (user_id, notif_id))
        else:
            conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user_id,))
        conn.commit()


# ---------------------------------------------------------------------------
# Audit Logs, AI Conversations & Contacts
# ---------------------------------------------------------------------------
_SECRET_SCRUB_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|rzp_(?:live|test)_[A-Za-z0-9]+|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|AC[0-9a-f]{32}|SK[0-9a-f]{32}|otp=\d{6})",
    re.IGNORECASE,
)


def sanitize_log_text(text: str) -> str:
    """Mask accidental credentials, JWTs, or OTP digits before writing to audit logs."""
    return _SECRET_SCRUB_RE.sub("[REDACTED]", str(text or ""))


def log_activity(
    owner_id: Optional[str],
    action: str,
    target_name: str,
    details: str = "",
    ip_address: str = "127.0.0.1",
    status: str = "SUCCESS",
) -> Dict[str, Any]:
    log_id = f"log_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
    now = time.time()
    clean_owner = (owner_id or "").strip() or "system_anon"
    clean_target = sanitize_log_text(target_name)
    clean_details = sanitize_log_text(details)
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (log_id, owner_id, action, target_name, details, ip_address, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (log_id, clean_owner, action, clean_target, clean_details, ip_address, status, now),
        )
        conn.commit()
    return {
        "log_id": log_id,
        "owner_id": clean_owner,
        "action": action,
        "target_name": clean_target,
        "details": clean_details,
        "ip_address": ip_address,
        "status": status,
        "created_at": now,
    }


def list_user_logs(owner_id: str, limit: int = 50) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?",
            (owner_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Configurable Storage Plans & Enterprise Razorpay / UPI Payment Ledger
# ---------------------------------------------------------------------------
def list_storage_plans(include_inactive: bool = False) -> List[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        if include_inactive:
            rows = conn.execute("SELECT * FROM storage_plans ORDER BY sort_order ASC, storage_gb ASC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM storage_plans WHERE is_active = 1 ORDER BY sort_order ASC, storage_gb ASC").fetchall()
    return [{**dict(r), "is_active": bool(r["is_active"])} for r in rows]


def get_storage_plan_by_code(code: str) -> Optional[Dict[str, Any]]:
    _ensure_schema()
    clean = (code or "").strip().upper()
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM storage_plans WHERE code = ?", (clean,)).fetchone()
    return {**dict(row), "is_active": bool(row["is_active"])} if row else None


def upsert_storage_plan(
    code: str,
    name: str,
    storage_gb: int,
    price_inr: float,
    duration_days: int = 30,
    description: str = "",
    is_active: bool = True,
    sort_order: Optional[int] = None,
) -> Dict[str, Any]:
    _ensure_schema()
    clean_code = re.sub(r"[^A-Z0-9_]", "", (code or "").strip().upper())[:24]
    if not clean_code:
        raise ValueError("Valid plan code required")
    gb = int(storage_gb)
    if gb < 1 or gb > 50000:
        raise ValueError("Storage GB must be between 1 and 50,000")
    price = round(max(0.0, float(price_inr)), 2)
    dur = max(0, int(duration_days))
    storage_bytes = gb * 1024 * 1024 * 1024
    now = time.time()

    existing = get_storage_plan_by_code(clean_code)
    pid = existing["plan_id"] if existing else f"pln_{clean_code.lower()}"
    order_idx = sort_order if sort_order is not None else (existing["sort_order"] if existing else 10)
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO storage_plans (
                plan_id, code, name, storage_gb, storage_bytes, price_inr, duration_days, description, is_active, sort_order, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(code) DO UPDATE SET
                name = excluded.name,
                storage_gb = excluded.storage_gb,
                storage_bytes = excluded.storage_bytes,
                price_inr = excluded.price_inr,
                duration_days = excluded.duration_days,
                description = excluded.description,
                is_active = excluded.is_active,
                sort_order = excluded.sort_order,
                updated_at = excluded.updated_at
            """,
            (pid, clean_code, name.strip(), gb, storage_bytes, price, dur, description.strip(), int(bool(is_active)), order_idx, now),
        )
        conn.commit()
    return get_storage_plan_by_code(clean_code)  # type: ignore[return-value]


def check_payment_rate_limit(user_id: str) -> Tuple[bool, int]:
    cutoff = time.time() - Config.PAYMENT_RATE_LIMIT_WINDOW
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT created_at FROM payment_transactions WHERE user_id = ? AND created_at >= ? ORDER BY created_at ASC",
            (user_id, cutoff),
        ).fetchall()
    if len(rows) >= Config.PAYMENT_RATE_LIMIT_MAX:
        retry = max(1, int(rows[0]["created_at"] + Config.PAYMENT_RATE_LIMIT_WINDOW - time.time()))
        return False, retry
    return True, 0


def create_payment_transaction(
    *,
    user_id: str,
    user_email: str,
    user_name: str,
    plan_code: str,
    plan_name: str,
    upgrade_type: str,
    target_quota_bytes: int,
    added_gb: int,
    amount_inr: float,
    gateway_name: str,
    gateway_order_id: str,
    payment_method: str = "upi",
    upi_app: str = "",
    idempotency_key: str = "",
) -> Dict[str, Any]:
    now = time.time()
    txn_id = f"TXN_{secrets.token_hex(6).upper()}"
    idem = idempotency_key or f"idem_{secrets.token_hex(10)}"
    amt = round(float(amount_inr), 2)
    paise = int(round(amt * 100))
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO payment_transactions (
                txn_id, idempotency_key, user_id, user_email, user_name, plan_code, plan_name,
                upgrade_type, target_quota_bytes, added_gb, amount_inr, amount_paise, currency,
                gateway_name, gateway_order_id, payment_method, upi_app, status, settlement_status,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INR', ?, ?, ?, ?, 'created', 'not_applicable', ?, ?)
            """,
            (
                txn_id, idem, user_id, user_email, user_name, plan_code, plan_name,
                upgrade_type, int(target_quota_bytes), int(added_gb), amt, paise,
                gateway_name, gateway_order_id, payment_method, upi_app, now, now,
            ),
        )
        conn.commit()
    return get_payment_transaction_by_id(txn_id)  # type: ignore[return-value]


def _row_to_txn(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    d = dict(row)
    d["quota_applied"] = bool(d.get("quota_applied", 0))
    return d


def get_payment_transaction_by_id(txn_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE txn_id = ?", (txn_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_order_id(gateway_order_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE gateway_order_id = ?", (gateway_order_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_payment_id(gateway_payment_id: str) -> Optional[Dict[str, Any]]:
    if not gateway_payment_id:
        return None
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE gateway_payment_id = ?", (gateway_payment_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_idempotency(idempotency_key: str) -> Optional[Dict[str, Any]]:
    if not idempotency_key:
        return None
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
    return _row_to_txn(row)


def update_payment_transaction(txn_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
    if not fields:
        return get_payment_transaction_by_id(txn_id)
    allowed = {
        "gateway_payment_id", "gateway_signature", "payment_method", "upi_app", "status",
        "gateway_fee_inr", "gst_inr", "net_settlement_inr", "settlement_status", "settlement_utr",
        "failure_reason", "refund_id", "refunded_at", "quota_applied",
    }
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return get_payment_transaction_by_id(txn_id)
    if "quota_applied" in updates:
        updates["quota_applied"] = int(bool(updates["quota_applied"]))
    updates["updated_at"] = time.time()
    set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
    params = list(updates.values()) + [txn_id]
    with closing(get_conn()) as conn:
        conn.execute(f"UPDATE payment_transactions SET {set_clause} WHERE txn_id = ?", params)
        conn.commit()
    return get_payment_transaction_by_id(txn_id)


def record_webhook_event_once(
    event_id: str,
    event_type: str,
    gateway_order_id: str,
    gateway_payment_id: str,
    payload_hash: str,
) -> bool:
    """Record a gateway webhook event atomically; returns False if this event_id was already processed."""
    with closing(get_conn()) as conn:
        try:
            conn.execute(
                """
                INSERT INTO payment_webhook_events (event_id, event_type, gateway_order_id, gateway_payment_id, payload_hash, processed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_id, event_type, gateway_order_id, gateway_payment_id, payload_hash, time.time()),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def list_payment_transactions(
    user_id: Optional[str] = None,
    status: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 150,
) -> List[Dict[str, Any]]:
    _ensure_schema()
    sql = "SELECT * FROM payment_transactions WHERE 1=1"
    params: List[Any] = []
    if user_id:
        sql += " AND user_id = ?"
        params.append(user_id)
    if status and status != "all":
        sql += " AND status = ?"
        params.append(status.lower())
    if query:
        like = f"%{query.strip().lower()}%"
        sql += " AND (LOWER(txn_id) LIKE ? OR LOWER(user_email) LIKE ? OR LOWER(user_name) LIKE ? OR LOWER(plan_name) LIKE ? OR LOWER(gateway_order_id) LIKE ? OR LOWER(COALESCE(gateway_payment_id, '')) LIKE ? OR LOWER(payment_method) LIKE ? OR LOWER(upi_app) LIKE ?)"
        params.extend([like] * 8)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with closing(get_conn()) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [t for t in (_row_to_txn(r) for r in rows) if t]


def get_payment_dashboard_metrics() -> Dict[str, Any]:
    """Compute real database revenue, settlement, and transaction status aggregations."""
    _ensure_schema()
    txns = list_payment_transactions(limit=5000)
    from datetime import datetime as _dt
    now_dt = _dt.now()
    today_start = _dt(now_dt.year, now_dt.month, now_dt.day).timestamp()
    month_start = _dt(now_dt.year, now_dt.month, 1).timestamp()

    paid_txns = [t for t in txns if t["status"] == "paid"]
    total_revenue = round(sum(t["amount_inr"] for t in paid_txns), 2)
    today_revenue = round(sum(t["amount_inr"] for t in paid_txns if t["created_at"] >= today_start), 2)
    monthly_revenue = round(sum(t["amount_inr"] for t in paid_txns if t["created_at"] >= month_start), 2)
    total_fees = round(sum(t["gateway_fee_inr"] + t["gst_inr"] for t in paid_txns), 2)
    total_net_settled = round(sum(t["net_settlement_inr"] for t in paid_txns if t["settlement_status"] == "settled"), 2)
    pending_settlement_amt = round(sum(t["net_settlement_inr"] for t in paid_txns if t["settlement_status"] == "pending_settlement"), 2)
    refunded_txns = [t for t in txns if t["status"] == "refunded"]
    refund_total = round(sum(t["amount_inr"] for t in refunded_txns), 2)

    return {
        "total_revenue_inr": total_revenue,
        "today_revenue_inr": today_revenue,
        "monthly_revenue_inr": monthly_revenue,
        "total_gateway_fees_inr": total_fees,
        "settled_amount_inr": total_net_settled,
        "pending_settlement_inr": pending_settlement_amt,
        "refund_total_inr": refund_total,
        "successful_count": len(paid_txns),
        "failed_count": sum(1 for t in txns if t["status"] in {"failed", "cancelled"}),
        "pending_count": sum(1 for t in txns if t["status"] in {"pending", "created"}),
        "refunded_count": len(refunded_txns),
        "storage_upgrades_count": sum(1 for t in paid_txns if t["quota_applied"]),
        "total_transactions": len(txns),
    }


def list_all_logs(limit: int = 100) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Configurable Storage Plans & Enterprise Razorpay / UPI Payment Ledger
# ---------------------------------------------------------------------------
def list_storage_plans(include_inactive: bool = False) -> List[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        if include_inactive:
            rows = conn.execute("SELECT * FROM storage_plans ORDER BY sort_order ASC, storage_gb ASC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM storage_plans WHERE is_active = 1 ORDER BY sort_order ASC, storage_gb ASC").fetchall()
    return [{**dict(r), "is_active": bool(r["is_active"])} for r in rows]


def get_storage_plan_by_code(code: str) -> Optional[Dict[str, Any]]:
    _ensure_schema()
    clean = (code or "").strip().upper()
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM storage_plans WHERE code = ?", (clean,)).fetchone()
    return {**dict(row), "is_active": bool(row["is_active"])} if row else None


def upsert_storage_plan(
    code: str,
    name: str,
    storage_gb: int,
    price_inr: float,
    duration_days: int = 30,
    description: str = "",
    is_active: bool = True,
    sort_order: Optional[int] = None,
) -> Dict[str, Any]:
    _ensure_schema()
    clean_code = re.sub(r"[^A-Z0-9_]", "", (code or "").strip().upper())[:24]
    if not clean_code:
        raise ValueError("Valid plan code required")
    gb = int(storage_gb)
    if gb < 1 or gb > 50000:
        raise ValueError("Storage GB must be between 1 and 50,000")
    price = round(max(0.0, float(price_inr)), 2)
    dur = max(0, int(duration_days))
    storage_bytes = gb * 1024 * 1024 * 1024
    now = time.time()

    existing = get_storage_plan_by_code(clean_code)
    pid = existing["plan_id"] if existing else f"pln_{clean_code.lower()}"
    order_idx = sort_order if sort_order is not None else (existing["sort_order"] if existing else 10)
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO storage_plans (
                plan_id, code, name, storage_gb, storage_bytes, price_inr, duration_days, description, is_active, sort_order, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(code) DO UPDATE SET
                name = excluded.name,
                storage_gb = excluded.storage_gb,
                storage_bytes = excluded.storage_bytes,
                price_inr = excluded.price_inr,
                duration_days = excluded.duration_days,
                description = excluded.description,
                is_active = excluded.is_active,
                sort_order = excluded.sort_order,
                updated_at = excluded.updated_at
            """,
            (pid, clean_code, name.strip(), gb, storage_bytes, price, dur, description.strip(), int(bool(is_active)), order_idx, now),
        )
        conn.commit()
    return get_storage_plan_by_code(clean_code)  # type: ignore[return-value]


def check_payment_rate_limit(user_id: str) -> Tuple[bool, int]:
    cutoff = time.time() - Config.PAYMENT_RATE_LIMIT_WINDOW
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT created_at FROM payment_transactions WHERE user_id = ? AND created_at >= ? ORDER BY created_at ASC",
            (user_id, cutoff),
        ).fetchall()
    if len(rows) >= Config.PAYMENT_RATE_LIMIT_MAX:
        retry = max(1, int(rows[0]["created_at"] + Config.PAYMENT_RATE_LIMIT_WINDOW - time.time()))
        return False, retry
    return True, 0


def create_payment_transaction(
    *,
    user_id: str,
    user_email: str,
    user_name: str,
    plan_code: str,
    plan_name: str,
    upgrade_type: str,
    target_quota_bytes: int,
    added_gb: int,
    amount_inr: float,
    gateway_name: str,
    gateway_order_id: str,
    payment_method: str = "upi",
    upi_app: str = "",
    idempotency_key: str = "",
) -> Dict[str, Any]:
    now = time.time()
    txn_id = f"TXN_{secrets.token_hex(6).upper()}"
    idem = idempotency_key or f"idem_{secrets.token_hex(10)}"
    amt = round(float(amount_inr), 2)
    paise = int(round(amt * 100))
    with closing(get_conn()) as conn:
        conn.execute(
            """
            INSERT INTO payment_transactions (
                txn_id, idempotency_key, user_id, user_email, user_name, plan_code, plan_name,
                upgrade_type, target_quota_bytes, added_gb, amount_inr, amount_paise, currency,
                gateway_name, gateway_order_id, payment_method, upi_app, status, settlement_status,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INR', ?, ?, ?, ?, 'created', 'not_applicable', ?, ?)
            """,
            (
                txn_id, idem, user_id, user_email, user_name, plan_code, plan_name,
                upgrade_type, int(target_quota_bytes), int(added_gb), amt, paise,
                gateway_name, gateway_order_id, payment_method, upi_app, now, now,
            ),
        )
        conn.commit()
    return get_payment_transaction_by_id(txn_id)  # type: ignore[return-value]


def _row_to_txn(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    d = dict(row)
    d["quota_applied"] = bool(d.get("quota_applied", 0))
    return d


def get_payment_transaction_by_id(txn_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE txn_id = ?", (txn_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_order_id(gateway_order_id: str) -> Optional[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE gateway_order_id = ?", (gateway_order_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_payment_id(gateway_payment_id: str) -> Optional[Dict[str, Any]]:
    if not gateway_payment_id:
        return None
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE gateway_payment_id = ?", (gateway_payment_id,)).fetchone()
    return _row_to_txn(row)


def get_payment_transaction_by_idempotency(idempotency_key: str) -> Optional[Dict[str, Any]]:
    if not idempotency_key:
        return None
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM payment_transactions WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
    return _row_to_txn(row)


def update_payment_transaction(txn_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
    if not fields:
        return get_payment_transaction_by_id(txn_id)
    allowed = {
        "gateway_payment_id", "gateway_signature", "payment_method", "upi_app", "status",
        "gateway_fee_inr", "gst_inr", "net_settlement_inr", "settlement_status", "settlement_utr",
        "failure_reason", "refund_id", "refunded_at", "quota_applied",
    }
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return get_payment_transaction_by_id(txn_id)
    if "quota_applied" in updates:
        updates["quota_applied"] = int(bool(updates["quota_applied"]))
    updates["updated_at"] = time.time()
    set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
    params = list(updates.values()) + [txn_id]
    with closing(get_conn()) as conn:
        conn.execute(f"UPDATE payment_transactions SET {set_clause} WHERE txn_id = ?", params)
        conn.commit()
    return get_payment_transaction_by_id(txn_id)


def record_webhook_event_once(
    event_id: str,
    event_type: str,
    gateway_order_id: str,
    gateway_payment_id: str,
    payload_hash: str,
) -> bool:
    """Record a gateway webhook event atomically; returns False if this event_id was already processed."""
    with closing(get_conn()) as conn:
        try:
            conn.execute(
                """
                INSERT INTO payment_webhook_events (event_id, event_type, gateway_order_id, gateway_payment_id, payload_hash, processed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_id, event_type, gateway_order_id, gateway_payment_id, payload_hash, time.time()),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def list_payment_transactions(
    user_id: Optional[str] = None,
    status: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 150,
) -> List[Dict[str, Any]]:
    _ensure_schema()
    sql = "SELECT * FROM payment_transactions WHERE 1=1"
    params: List[Any] = []
    if user_id:
        sql += " AND user_id = ?"
        params.append(user_id)
    if status and status != "all":
        sql += " AND status = ?"
        params.append(status.lower())
    if query:
        like = f"%{query.strip().lower()}%"
        sql += " AND (LOWER(txn_id) LIKE ? OR LOWER(user_email) LIKE ? OR LOWER(user_name) LIKE ? OR LOWER(plan_name) LIKE ? OR LOWER(gateway_order_id) LIKE ? OR LOWER(COALESCE(gateway_payment_id, '')) LIKE ? OR LOWER(payment_method) LIKE ? OR LOWER(upi_app) LIKE ?)"
        params.extend([like] * 8)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with closing(get_conn()) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [t for t in (_row_to_txn(r) for r in rows) if t]


def get_payment_dashboard_metrics() -> Dict[str, Any]:
    """Compute real database revenue, settlement, and transaction status aggregations."""
    _ensure_schema()
    txns = list_payment_transactions(limit=5000)
    from datetime import datetime as _dt
    now_dt = _dt.now()
    today_start = _dt(now_dt.year, now_dt.month, now_dt.day).timestamp()
    month_start = _dt(now_dt.year, now_dt.month, 1).timestamp()

    paid_txns = [t for t in txns if t["status"] == "paid"]
    total_revenue = round(sum(t["amount_inr"] for t in paid_txns), 2)
    today_revenue = round(sum(t["amount_inr"] for t in paid_txns if t["created_at"] >= today_start), 2)
    monthly_revenue = round(sum(t["amount_inr"] for t in paid_txns if t["created_at"] >= month_start), 2)
    total_fees = round(sum(t["gateway_fee_inr"] + t["gst_inr"] for t in paid_txns), 2)
    total_net_settled = round(sum(t["net_settlement_inr"] for t in paid_txns if t["settlement_status"] == "settled"), 2)
    pending_settlement_amt = round(sum(t["net_settlement_inr"] for t in paid_txns if t["settlement_status"] == "pending_settlement"), 2)
    refunded_txns = [t for t in txns if t["status"] == "refunded"]
    refund_total = round(sum(t["amount_inr"] for t in refunded_txns), 2)

    return {
        "total_revenue_inr": total_revenue,
        "today_revenue_inr": today_revenue,
        "monthly_revenue_inr": monthly_revenue,
        "total_gateway_fees_inr": total_fees,
        "settled_amount_inr": total_net_settled,
        "pending_settlement_inr": pending_settlement_amt,
        "refund_total_inr": refund_total,
        "successful_count": len(paid_txns),
        "failed_count": sum(1 for t in txns if t["status"] in {"failed", "cancelled"}),
        "pending_count": sum(1 for t in txns if t["status"] in {"pending", "created"}),
        "refunded_count": len(refunded_txns),
        "storage_upgrades_count": sum(1 for t in paid_txns if t["quota_applied"]),
        "total_transactions": len(txns),
    }


def save_ai_message(
    user_id: str,
    file_ids: List[str],
    role: str,
    message: str,
    sources: Optional[List[Dict[str, Any]]] = None,
    session_mode: str = "general",
    tool_type: str = "",
    attachments: Optional[List[Dict[str, Any]]] = None,
    engine: str = "cloudvault-ai",
) -> Dict[str, Any]:
    now = time.time()
    with closing(get_conn()) as conn:
        cur = conn.execute(
            """
            INSERT INTO ai_conversations (
                user_id, file_ids_json, role, message, sources_json,
                session_mode, tool_type, attachments_json, engine, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                json.dumps(file_ids),
                role,
                message,
                json.dumps(sources or []),
                session_mode,
                tool_type,
                json.dumps(attachments or []),
                engine,
                now,
            ),
        )
        conn.commit()
        msg_id = cur.lastrowid
    return {
        "id": msg_id,
        "user_id": user_id,
        "file_ids": file_ids,
        "role": role,
        "message": message,
        "sources": sources or [],
        "session_mode": session_mode,
        "tool_type": tool_type,
        "attachments": attachments or [],
        "engine": engine,
        "created_at": now,
    }


def list_ai_messages(user_id: str, limit: int = 60, session_mode: Optional[str] = None) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        if session_mode:
            rows = conn.execute(
                """
                SELECT * FROM (
                    SELECT * FROM ai_conversations WHERE user_id = ? AND session_mode = ?
                    ORDER BY created_at DESC LIMIT ?
                ) sub ORDER BY created_at ASC
                """,
                (user_id, session_mode, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM (
                    SELECT * FROM ai_conversations WHERE user_id = ?
                    ORDER BY created_at DESC LIMIT ?
                ) sub ORDER BY created_at ASC
                """,
                (user_id, limit),
            ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        out.append({
            "id": d["id"],
            "role": d["role"],
            "message": d["message"],
            "file_ids": json.loads(d["file_ids_json"] or "[]"),
            "sources": json.loads(d["sources_json"] or "[]"),
            "session_mode": d.get("session_mode", "general"),
            "tool_type": d.get("tool_type", ""),
            "attachments": json.loads(d.get("attachments_json") or "[]"),
            "engine": d.get("engine", "cloudvault-ai"),
            "created_at": d["created_at"],
        })
    return out


def clear_ai_messages(user_id: str, session_mode: Optional[str] = None) -> None:
    with closing(get_conn()) as conn:
        if session_mode:
            conn.execute("DELETE FROM ai_conversations WHERE user_id = ? AND session_mode = ?", (user_id, session_mode))
        else:
            conn.execute("DELETE FROM ai_conversations WHERE user_id = ?", (user_id,))
        conn.commit()


def has_indexed_chunks(owner_id: str, file_id: str, version_id: str = "") -> bool:
    with closing(get_conn()) as conn:
        row = conn.execute(
            "SELECT 1 FROM ai_document_chunks WHERE owner_id = ? AND file_id = ? AND version_id = ? LIMIT 1",
            (owner_id, file_id, version_id or ""),
        ).fetchone()
    return bool(row)


def replace_document_chunks(
    file_id: str,
    owner_id: str,
    version_id: str,
    chunks: List[Dict[str, Any]],
) -> None:
    now = time.time()
    with closing(get_conn()) as conn:
        conn.execute("DELETE FROM ai_document_chunks WHERE file_id = ? AND owner_id = ?", (file_id, owner_id))
        for idx, ch in enumerate(chunks):
            conn.execute(
                """
                INSERT INTO ai_document_chunks (
                    chunk_id, file_id, owner_id, version_id, page_num, chunk_index, chunk_text, embedding_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"chk_{file_id}_{idx}_{uuid.uuid4().hex[:6]}",
                    file_id,
                    owner_id,
                    version_id or "",
                    int(ch.get("page", 1)),
                    idx,
                    ch["text"],
                    json.dumps(ch["embedding"]),
                    now,
                ),
            )
        conn.commit()


def list_document_chunks(owner_id: str, file_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    with closing(get_conn()) as conn:
        if file_ids:
            placeholders = ",".join("?" for _ in file_ids)
            rows = conn.execute(
                f"""
                SELECT c.*, f.file_name, f.file_category, f.is_deleted
                FROM ai_document_chunks c
                JOIN files f ON c.file_id = f.file_id
                WHERE c.owner_id = ? AND f.owner_id = ? AND f.is_deleted = 0 AND c.file_id IN ({placeholders})
                ORDER BY c.file_id, c.chunk_index ASC
                """,
                (owner_id, owner_id, *file_ids),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT c.*, f.file_name, f.file_category, f.is_deleted
                FROM ai_document_chunks c
                JOIN files f ON c.file_id = f.file_id
                WHERE c.owner_id = ? AND f.owner_id = ? AND f.is_deleted = 0
                ORDER BY c.file_id, c.chunk_index ASC
                """,
                (owner_id, owner_id),
            ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        out.append({
            "chunk_id": d["chunk_id"],
            "file_id": d["file_id"],
            "file_name": d["file_name"],
            "page": int(d["page_num"]),
            "chunk_index": int(d["chunk_index"]),
            "text": d["chunk_text"],
            "embedding": json.loads(d["embedding_json"] or "[]"),
        })
    return out


def save_contact_message(name: str, email: str, subject: str, message: str) -> Dict[str, Any]:
    msg_id = f"msg_{uuid.uuid4().hex[:12]}"
    now = time.time()
    with closing(get_conn()) as conn:
        conn.execute(
            "INSERT INTO contact_messages (msg_id, name, email, subject, message, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (msg_id, name.strip(), email.strip(), subject.strip(), message.strip(), now),
        )
        conn.commit()
    return {"msg_id": msg_id, "created_at": now}


# ---------------------------------------------------------------------------
# Real Database Analytics (No Hardcoded Fake Stats)
# ---------------------------------------------------------------------------
def compute_time_series_analytics(files: List[Dict[str, Any]], logs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute real daily uploads, monthly storage growth, download totals, and activity counts."""
    now_dt = datetime.now()
    daily_labels: List[str] = []
    daily_counts: Dict[str, int] = {}
    daily_bytes: Dict[str, int] = {}
    for offset in range(13, -1, -1):
        d = (now_dt - timedelta(days=offset)).strftime("%b %d")
        daily_labels.append(d)
        daily_counts[d] = 0
        daily_bytes[d] = 0

    monthly_bytes: Dict[str, int] = {}
    total_downloads = 0
    for f in files:
        if f.get("is_deleted"):
            continue
        total_downloads += int(f.get("download_count", 0))
        ts = float(f.get("upload_date") or time.time())
        dt = datetime.fromtimestamp(ts)
        d_key = dt.strftime("%b %d")
        if d_key in daily_counts:
            daily_counts[d_key] += 1
            daily_bytes[d_key] += int(f.get("size_bytes", 0))
        m_key = dt.strftime("%Y-%m")
        monthly_bytes[m_key] = monthly_bytes.get(m_key, 0) + int(f.get("size_bytes", 0))

    sorted_months = sorted(monthly_bytes.keys())[-6:]
    cumulative = 0
    monthly_series = []
    for m in sorted_months:
        cumulative += monthly_bytes[m]
        monthly_series.append({"month": m, "added_bytes": monthly_bytes[m], "cumulative_bytes": cumulative})

    return {
        "daily_uploads": [
            {"date": d, "uploads": daily_counts[d], "bytes": daily_bytes[d]}
            for d in daily_labels
        ],
        "monthly_storage": monthly_series,
        "total_downloads": total_downloads,
        "recent_activity_count": len(logs),
    }


# ---------------------------------------------------------------------------
# Sample PDF Generator & Initial Seeding
# ---------------------------------------------------------------------------
def _build_sample_pdf_bytes() -> bytes:
    """Create a valid multi-chapter PDF document in pure Python so pypdf extracts real text."""
    lines_page1 = [
        "CloudVault AWS Cloud Storage User Guide",
        "Chapter 1: System Architecture and Amazon S3",
        "CloudVault stores all user objects inside a private Amazon S3 bucket",
        "encrypted at rest using SSE-AES256 with per-user prefix isolation.",
        "Every upload creates an immutable version ID and SHA-256 checksum",
        "to detect duplicate files automatically and prevent accidental loss.",
    ]
    lines_page2 = [
        "Chapter 2: Security, OTP Verification and IAM",
        "CloudVault enforces role-based access control separating Admin and User.",
        "Admin login requires password plus a 6-digit OTP expiring in 5 minutes.",
        "Email OTPs are delivered via Amazon SES and SMS OTPs via Amazon SNS.",
        "Chapter 3: Lifecycle Policies and Pre-Signed URLs",
        "Downloads use time-limited pre-signed URLs without exposing AWS keys.",
        "S3 Lifecycle transitions older objects to Standard-IA and Glacier tiers.",
    ]

    def _stream(lines: List[str]) -> bytes:
        cmds = ["BT", "/F1 12 Tf", "50 750 Td", "18 TL"]
        for i, line in enumerate(lines):
            safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            cmds.append(f"({safe}) Tj" if i == 0 else f"T* ({safe}) Tj")
        cmds.append("ET")
        return "\n".join(cmds).encode("latin-1")

    s1 = _stream(lines_page1)
    s2 = _stream(lines_page2)

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 7 0 R >> >> >> endobj\n",
        b"4 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 6 0 R /Resources << /Font << /F1 7 0 R >> >> >> endobj\n",
        f"5 0 obj << /Length {len(s1)} >> stream\n".encode("latin-1") + s1 + b"\nendstream\nendobj\n",
        f"6 0 obj << /Length {len(s2)} >> stream\n".encode("latin-1") + s2 + b"\nendstream\nendobj\n",
        b"7 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1"))
    return bytes(out)


def ensure_admin_seeded() -> None:
    """Enforce single Main Admin policy for Config.MAIN_ADMIN_EMAIL without hardcoded credentials."""
    with closing(get_conn()) as conn:
        conn.execute(
            "UPDATE users SET role_id = 2, role_label = 'Cloud User' WHERE LOWER(email) != ? AND role_id = 1",
            (Config.MAIN_ADMIN_EMAIL,),
        )
        conn.commit()
    existing_main = get_user_by_email(Config.MAIN_ADMIN_EMAIL)
    if existing_main and (existing_main.get("is_admin") or existing_main.get("email_verified")):
        if not existing_main.get("is_admin"):
            existing_main["is_admin"] = True
            existing_main["role"] = "Main Admin"
            update_user(existing_main)
        folders = list_user_folders(existing_main["user_id"], include_admin_folders=True)
        if not any(is_restricted_admin_folder_path(f.get("path", "")) for f in folders):
            create_folder(existing_main["user_id"], "Admin Reports", "/Admin Reports", "/")


def init_db_and_seed() -> None:
    """Initialize all 12 relational tables and seed initial Admin & User workspaces on first run."""
    _ensure_schema()
    existing_users = list_all_users()
    if not existing_users and Config.IS_VERCEL and Config.get_db_mode() == "supabase_rest":
        try:
            from supabase_service import hydrate_sqlite_from_supabase_rest

            hydrate_sqlite_from_supabase_rest(Config.LOCAL_DB_PATH)
            existing_users = list_all_users()
        except Exception:
            pass
    if existing_users:
        ensure_admin_seeded()
        return

    s3 = get_s3_engine()
    s3.ensure_bucket_exists()
    ensure_admin_seeded()

    now = time.time()
    std_user = create_user(
        full_name="Aarav Sharma",
        email="aarav@cloudvault.io",
        password="Cloud@2026",
        phone_number="+919900000002",
        role="Cloud User",
        is_admin=False,
        email_verified=True,
        phone_verified=True,
        two_factor_enabled=False,
    )
    uid = std_user["user_id"]

    folders_to_seed = [
        ("Projects", "/Projects", "/", False),
        ("Documents", "/Documents", "/", False),
        ("Media", "/Media", "/", False),
        ("Team Workspace", "/Team Workspace", "/", True),
        ("AWS Architecture", "/Projects/AWS Architecture", "/Projects", False),
    ]
    for fname, fpath, fparent, is_team in folders_to_seed:
        create_folder(uid, fname, fpath, fparent, is_team=is_team)

    pdf_bytes = _build_sample_pdf_bytes()
    sample_files = [
        {
            "name": "CloudVault_AWS_User_Guide.pdf",
            "folder": "/Documents",
            "mime": "application/pdf",
            "age_days": 0,
            "starred": True,
            "data": pdf_bytes,
        },
        {
            "name": "CloudVault_AWS_Architecture.md",
            "folder": "/Projects/AWS Architecture",
            "mime": "text/markdown",
            "age_days": 1,
            "starred": True,
            "data": (
                "# CloudVault – AI-Powered AWS Cloud Storage System\n\n"
                "## System Overview\n"
                "- **Object Storage**: Amazon S3 private bucket (`AES256` encryption, versioning, lifecycle rules)\n"
                "- **Database**: Normalized 12-table relational schema\n"
                "- **AI Assistant**: Extracts text from uploaded PDFs for summarization and Q&A\n"
            ).encode("utf-8"),
        },
        {
            "name": "IAM_Security_Policy.json",
            "folder": "/Projects",
            "mime": "application/json",
            "age_days": 2,
            "starred": False,
            "data": (
                '{\n  "Version": "2012-10-17",\n  "Statement": [{\n'
                '    "Effect": "Allow",\n'
                '    "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:ListBucket"],\n'
                '    "Resource": "arn:aws:s3:::cloudvault-aws-storage-private/users/*"\n'
                '  }]\n}\n'
            ).encode("utf-8"),
        },
        {
            "name": "Q4_Cloud_Metrics.csv",
            "folder": "/Documents",
            "mime": "text/csv",
            "age_days": 4,
            "starred": False,
            "data": (
                "Month,Uploads,Downloads,Avg_Latency_ms,Encryption\n"
                "October,219,612,24.1,SSE-AES256\n"
                "November,305,890,21.7,SSE-AES256\n"
                "December,388,1045,19.3,SSE-AES256\n"
            ).encode("utf-8"),
        },
    ]

    for idx, item in enumerate(sample_files):
        s3_key = f"{std_user['s3_prefix']}{secrets.token_hex(4)}_{item['name']}"
        put_res = s3.put_object(s3_key=s3_key, data=item["data"], content_type=item["mime"])
        frec = create_file_record(
            owner_id=uid,
            owner_email=std_user["email"],
            file_name=item["name"],
            folder_path=item["folder"],
            size_bytes=put_res.size_bytes,
            mime_type=item["mime"],
            s3_key=s3_key,
            s3_bucket=s3.bucket_name,
            etag=put_res.etag,
            version_id=put_res.version_id,
            upload_date=now - 86400 * item["age_days"],
            is_starred=item["starred"],
            raw_bytes=item["data"],
        )
        if idx == 0:
            create_share_record(frec["file_id"], uid, expires_in_seconds=86400 * 3, max_downloads=25)

    create_notification(uid, "welcome", "Welcome to CloudVault AI", "Your private Amazon S3 workspace and AI PDF Assistant are ready.")
    log_activity(uid, "ACCOUNT_CREATED", std_user["email"], "Provisioned S3 prefix and relational user profile")


# ---------------------------------------------------------------------------
# Automated Database Hot Backups & Recovery Verification
# ---------------------------------------------------------------------------
BACKUP_DIR = INSTANCE_DIR / "backups"
_BACKUP_LOCK = threading.Lock()


def create_database_backup(notes: str = "Automated scheduled backup", max_keep: Optional[int] = None) -> Dict[str, Any]:
    """Create an online hot backup of the SQLite database (with SHA-256 verification and retention pruning)."""
    _ensure_schema()
    keep_n = max(1, int(max_keep or Config.BACKUP_RETENTION_COUNT))
    backup_id = f"bkp_{int(time.time() * 1000)}_{secrets.token_hex(3)}"
    now = time.time()
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    file_name = f"cloudvault_{datetime.fromtimestamp(now).strftime('%Y%m%d_%H%M%S')}_{backup_id}.db"
    dest_path = BACKUP_DIR / file_name

    with _BACKUP_LOCK:
        if is_postgres_mode():
            # Logical JSON snapshot backup when operating in external PostgreSQL mode
            file_name = f"cloudvault_pg_{datetime.fromtimestamp(now).strftime('%Y%m%d_%H%M%S')}_{backup_id}.json"
            dest_path = BACKUP_DIR / file_name
            snapshot: Dict[str, Any] = {}
            with closing(get_conn()) as conn:
                for tbl in ("roles", "users", "folders", "files", "system_settings", "storage_plans", "payment_transactions"):
                    try:
                        snapshot[tbl] = [dict(r) for r in conn.execute(f"SELECT * FROM {tbl}").fetchall()]
                    except Exception:
                        snapshot[tbl] = []
            payload_bytes = json.dumps(snapshot, default=str).encode("utf-8")
            dest_path.write_bytes(payload_bytes)
        else:
            src_path = Path(Config.LOCAL_DB_PATH)
            with closing(sqlite3.connect(str(src_path), timeout=15.0)) as src_conn:
                with closing(sqlite3.connect(str(dest_path), timeout=15.0)) as dst_conn:
                    src_conn.backup(dst_conn)
            payload_bytes = dest_path.read_bytes()

        checksum = sha256_hex(payload_bytes)
        size_bytes = len(payload_bytes)

        # Persist backup snapshot to active cloud object store (S3 / Supabase Storage / Local Vault)
        # so cross-container Vercel recovery checks can always download and verify it.
        try:
            ct = "application/json" if dest_path.suffix == ".json" else "application/octet-stream"
            get_s3_engine().put_object(f"system/backups/{file_name}", payload_bytes, content_type=ct)
        except Exception:
            pass

        with closing(get_conn()) as conn:
            conn.execute(
                """
                INSERT INTO backup_records (
                    backup_id, file_name, file_path, size_bytes, sha256_checksum, verified, status, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, 0, 'PROTECTED', ?, ?)
                """,
                (backup_id, file_name, str(dest_path), size_bytes, checksum, notes, now),
            )
            old_rows = conn.execute(
                "SELECT backup_id, file_name, file_path FROM backup_records ORDER BY created_at DESC LIMIT -1 OFFSET ?",
                (keep_n,),
            ).fetchall()
            for r in old_rows:
                try:
                    p = Path(r["file_path"])
                    if p.is_file():
                        p.unlink()
                except OSError:
                    pass
                try:
                    if r["file_name"]:
                        get_s3_engine().delete_object_completely(f"system/backups/{r['file_name']}")
                except Exception:
                    pass
                conn.execute("DELETE FROM backup_records WHERE backup_id = ?", (r["backup_id"],))
            conn.commit()

    return get_database_backup(backup_id) or {
        "backup_id": backup_id,
        "file_name": file_name,
        "size_bytes": size_bytes,
        "sha256_checksum": checksum,
        "verified": False,
        "status": "PROTECTED",
        "notes": notes,
        "created_at": now,
    }


def get_database_backup(backup_id: str) -> Optional[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        row = conn.execute("SELECT * FROM backup_records WHERE backup_id = ?", (backup_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["verified"] = bool(d.get("verified", 0))
    return d


def list_database_backups(limit: int = 20) -> List[Dict[str, Any]]:
    _ensure_schema()
    with closing(get_conn()) as conn:
        rows = conn.execute("SELECT * FROM backup_records ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["verified"] = bool(d.get("verified", 0))
        out.append(d)
    return out


def verify_database_backup(backup_id: str) -> Dict[str, Any]:
    """Restore a backup into an isolated temp directory and verify SHA-256 + SQLite PRAGMA integrity_check."""
    rec = get_database_backup(backup_id)
    if not rec:
        raise FileNotFoundError(f"Backup record '{backup_id}' not found.")

    file_name = rec.get("file_name") or Path(rec["file_path"]).name
    src_file = Path(rec["file_path"])
    if not src_file.is_file():
        alt_local = BACKUP_DIR / file_name
        if alt_local.is_file():
            src_file = alt_local
        else:
            # Fetch cloud-persisted backup snapshot (needed on ephemeral Vercel serverless containers)
            try:
                cloud_bytes, _ = get_s3_engine().get_object(f"system/backups/{file_name}")
                BACKUP_DIR.mkdir(parents=True, exist_ok=True)
                alt_local.write_bytes(cloud_bytes)
                src_file = alt_local
            except Exception:
                pass
    if not src_file.is_file():
        raise FileNotFoundError(
            f"Snapshot '{file_name}' exists only on its original local host and was not synced to cloud storage. Click 'Run Backup Now' to create a cloud-backed snapshot."
        )

    actual_bytes = src_file.read_bytes()
    actual_sha = sha256_hex(actual_bytes)
    checksum_match = hmac.compare_digest(actual_sha, rec.get("sha256_checksum", ""))

    integrity_ok = False
    restored_users = 0
    restored_files = 0

    with tempfile.TemporaryDirectory() as tmpdir:
        test_copy = Path(tmpdir) / src_file.name
        test_copy.write_bytes(actual_bytes)
        if src_file.suffix == ".json":
            parsed = json.loads(actual_bytes.decode("utf-8"))
            restored_users = len(parsed.get("users", []))
            restored_files = len(parsed.get("files", []))
            integrity_ok = checksum_match and isinstance(parsed, dict)
        else:
            with closing(sqlite3.connect(str(test_copy), timeout=10.0)) as chk_conn:
                chk_row = chk_conn.execute("PRAGMA integrity_check;").fetchone()
                integrity_ok = checksum_match and bool(chk_row and str(chk_row[0]).lower() == "ok")
                restored_users = int(chk_conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
                restored_files = int(chk_conn.execute("SELECT COUNT(*) FROM files").fetchone()[0])

    status = "VERIFIED" if integrity_ok else "CORRUPTED"
    with closing(get_conn()) as conn:
        conn.execute(
            "UPDATE backup_records SET verified = ?, status = ? WHERE backup_id = ?",
            (1 if integrity_ok else 0, status, backup_id),
        )
        conn.commit()
    return {
        "backup_id": backup_id,
        "file_name": rec["file_name"],
        "checksum_match": checksum_match,
        "integrity_ok": integrity_ok,
        "restored_users": restored_users,
        "restored_files": restored_files,
        "status": status,
    }
