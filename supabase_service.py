"""Supabase PostgreSQL & PostgREST Integration Service for CloudVault.

Supports:
1. Direct Supabase PostgreSQL via SUPABASE_DB_URL / DATABASE_URL (psycopg2).
2. Supabase REST API via SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY (std-lib urllib).
3. Runtime credential saving to .env and zero-loss SQLite -> Supabase data migration.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import BASE_DIR, Config

try:
    import psycopg2
    import psycopg2.extras

    PSYCOPG2_AVAILABLE = True
except ImportError:
    psycopg2 = None  # type: ignore[assignment]
    PSYCOPG2_AVAILABLE = False

CLOUDVAULT_TABLES_ORDER: List[Tuple[str, str]] = [
    ("roles", "id"),
    ("users", "user_id"),
    ("user_verification", "user_id"),
    ("folders", "folder_id"),
    ("files", "file_id"),
    ("file_versions", "id"),
    ("shared_files", "token"),
    ("otp_records", "otp_id"),
    ("login_history", "id"),
    ("notifications", "notif_id"),
    ("audit_logs", "log_id"),
    ("ai_conversations", "id"),
    ("ai_document_chunks", "chunk_id"),
    ("contact_messages", "msg_id"),
    ("system_settings", "key"),
    ("storage_orders", "order_id"),
    ("storage_plans", "plan_id"),
    ("payment_transactions", "txn_id"),
    ("payment_webhook_events", "event_id"),
    ("backup_records", "backup_id"),
]


def load_supabase_schema_sql() -> str:
    schema_file = BASE_DIR / "supabase_schema.sql"
    if schema_file.is_file():
        return schema_file.read_text(encoding="utf-8")
    return ""


def _normalize_pg_url(db_url: str) -> str:
    url = (db_url or "").strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    if url and "sslmode=" not in url and ("supabase" in url.lower() or "pooler.supabase" in url.lower()):
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}sslmode=require"
    return url


def _mask_secret(secret: str) -> str:
    s = (secret or "").strip()
    if not s:
        return ""
    if len(s) <= 10:
        return "***"
    return f"{s[:6]}...{s[-4:]}"


def persist_env_updates(updates: Dict[str, str]) -> Optional[Path]:
    """Safely update or insert KEY=VALUE entries in project .env without failing on read-only hosts."""
    for k, v in updates.items():
        os.environ[k] = v

    if Config.IS_VERCEL or "cloudvault_test" in str(Config.LOCAL_DB_PATH).lower():
        return None

    env_path = BASE_DIR / ".env"
    try:
        if env_path.is_file():
            lines = env_path.read_text(encoding="utf-8").splitlines()
        else:
            example_path = BASE_DIR / ".env.example"
            lines = example_path.read_text(encoding="utf-8").splitlines() if example_path.is_file() else []

        remaining = dict(updates)
        new_lines: List[str] = []
        for raw in lines:
            stripped = raw.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                k, _ = stripped.split("=", 1)
                key = k.strip()
                if key in remaining:
                    val = remaining.pop(key)
                    new_lines.append(f"{key}={val}")
                    continue
            new_lines.append(raw)

        if remaining:
            if new_lines and new_lines[-1].strip():
                new_lines.append("")
            new_lines.append("# Supabase Configuration (Saved via CloudVault)")
            for k, v in remaining.items():
                new_lines.append(f"{k}={v}")

        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        return env_path
    except OSError:
        return None


def verify_supabase_rest(supabase_url: str, service_role_key: str, timeout: int = 8) -> Dict[str, Any]:
    """Verify Supabase Project URL and Service Role API Key via PostgREST."""
    url = (supabase_url or "").strip().rstrip("/")
    key = (service_role_key or "").strip()
    if not url.startswith("https://") or ".supabase." not in url:
        if not url.startswith(("https://", "http://")):
            return {"ok": False, "error": "Supabase URL must start with https:// (e.g. https://xyz.supabase.co)", "tables": []}
    if not key:
        return {"ok": False, "error": "Supabase Service Role / Secret API key is required", "tables": []}

    req = urllib.request.Request(
        f"{url}/rest/v1/",
        method="GET",
        headers={
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Accept": "application/openapi+json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                spec = json.loads(raw)
                paths = spec.get("paths", {})
                tables = sorted(p.strip("/") for p in paths.keys() if p.strip("/") and "/" not in p.strip("/"))
            except Exception:
                tables = []
            expected = {name for name, _ in CLOUDVAULT_TABLES_ORDER}
            present = sorted(expected.intersection(tables))
            missing = sorted(expected - set(tables))
            return {
                "ok": True,
                "status_code": resp.status,
                "tables_found": present,
                "tables_missing": missing,
                "schema_ready": len(missing) == 0,
            }
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:240]
        return {"ok": False, "status_code": exc.code, "error": f"Supabase REST rejected credentials ({exc.code}): {body}", "tables_found": []}
    except Exception as exc:
        return {"ok": False, "error": f"Could not reach Supabase URL: {exc}", "tables_found": []}


def verify_supabase_postgres(db_url: str) -> Dict[str, Any]:
    """Verify PostgreSQL connectivity to Supabase DB URL."""
    if not PSYCOPG2_AVAILABLE:
        return {"ok": False, "error": "psycopg2-binary is not installed on server"}
    norm = _normalize_pg_url(db_url)
    if not norm.startswith("postgresql://"):
        return {"ok": False, "error": "Database URL must start with postgresql:// or postgres://"}
    try:
        conn = psycopg2.connect(norm, connect_timeout=8)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT version()")
                ver = cur.fetchone()[0]
                cur.execute(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                )
                tables = {r[0] for r in cur.fetchall()}
        finally:
            conn.close()
        expected = {name for name, _ in CLOUDVAULT_TABLES_ORDER}
        return {
            "ok": True,
            "pg_version": ver,
            "tables_found": sorted(expected.intersection(tables)),
            "tables_missing": sorted(expected - tables),
        }
    except Exception as exc:
        return {"ok": False, "error": f"PostgreSQL connection failed: {exc}"}


def sync_sqlite_to_supabase_postgres(db_url: str) -> Dict[str, Any]:
    """Migrate/upsert all existing records from local SQLite database into Supabase PostgreSQL."""
    sqlite_path = Path(Config.LOCAL_DB_PATH)
    if not sqlite_path.is_file():
        return {"ok": True, "migrated_rows": 0, "tables": {}}

    norm = _normalize_pg_url(db_url)
    pg_conn = psycopg2.connect(norm, connect_timeout=10)
    migrated: Dict[str, int] = {}
    total = 0
    try:
        with closing(sqlite3.connect(str(sqlite_path))) as sq_conn:
            sq_conn.row_factory = sqlite3.Row
            with pg_conn.cursor() as cur:
                for table, pk_col in CLOUDVAULT_TABLES_ORDER:
                    try:
                        rows = sq_conn.execute(f"SELECT * FROM {table}").fetchall()
                    except sqlite3.OperationalError:
                        continue
                    if not rows:
                        migrated[table] = 0
                        continue
                    cols = list(rows[0].keys())
                    col_list = ", ".join(cols)
                    placeholders = ", ".join(["%s"] * len(cols))
                    update_cols = [c for c in cols if c != pk_col]
                    if update_cols:
                        set_clause = ", ".join(f"{c} = EXCLUDED.{c}" for c in update_cols)
                        sql = f"INSERT INTO {table} ({col_list}) VALUES ({placeholders}) ON CONFLICT ({pk_col}) DO UPDATE SET {set_clause}"
                    else:
                        sql = f"INSERT INTO {table} ({col_list}) VALUES ({placeholders}) ON CONFLICT DO NOTHING"
                    values = [tuple(r[c] for c in cols) for r in rows]
                    psycopg2.extras.execute_batch(cur, sql, values, page_size=100)
                    migrated[table] = len(values)
                    total += len(values)
                # Keep SERIAL sequences ahead of migrated IDs
                for seq_table in ("roles", "file_versions", "login_history", "ai_conversations"):
                    cur.execute(
                        f"SELECT setval(pg_get_serial_sequence('{seq_table}', 'id'), COALESCE((SELECT MAX(id) FROM {seq_table}), 1))"
                    )
        pg_conn.commit()
        return {"ok": True, "migrated_rows": total, "tables": migrated}
    except Exception as exc:
        pg_conn.rollback()
        return {"ok": False, "error": str(exc), "migrated_rows": total, "tables": migrated}
    finally:
        pg_conn.close()


def sync_sqlite_to_supabase_rest(supabase_url: str, service_role_key: str) -> Dict[str, Any]:
    """Push/upsert all local SQLite records into Supabase via PostgREST API."""
    sqlite_path = Path(Config.LOCAL_DB_PATH)
    if not sqlite_path.is_file():
        return {"ok": True, "synced_rows": 0, "tables": {}}

    url = (supabase_url or "").strip().rstrip("/")
    key = (service_role_key or "").strip()
    synced: Dict[str, int] = {}
    total = 0
    errors: List[str] = []

    with closing(sqlite3.connect(str(sqlite_path))) as sq_conn:
        sq_conn.row_factory = sqlite3.Row
        for table, pk_col in CLOUDVAULT_TABLES_ORDER:
            try:
                rows = [dict(r) for r in sq_conn.execute(f"SELECT * FROM {table}").fetchall()]
            except sqlite3.OperationalError:
                continue
            if not rows:
                synced[table] = 0
                continue
            # Chunk into batches of 100 rows
            table_count = 0
            for idx in range(0, len(rows), 100):
                batch = rows[idx : idx + 100]
                endpoint = f"{url}/rest/v1/{table}?on_conflict={pk_col}"
                req = urllib.request.Request(
                    endpoint,
                    data=json.dumps(batch).encode("utf-8"),
                    method="POST",
                    headers={
                        "apikey": key,
                        "Authorization": f"Bearer {key}",
                        "Content-Type": "application/json",
                        "Prefer": "resolution=merge-duplicates,return=minimal",
                    },
                )
                try:
                    with urllib.request.urlopen(req, timeout=12) as _:
                        table_count += len(batch)
                except urllib.error.HTTPError as exc:
                    body = exc.read().decode("utf-8", errors="replace")[:200]
                    errors.append(f"{table}: HTTP {exc.code} {body}")
                    break
                except Exception as exc:
                    errors.append(f"{table}: {exc}")
                    break
            synced[table] = table_count
            total += table_count

    return {
        "ok": len(errors) == 0,
        "synced_rows": total,
        "tables": synced,
        "errors": errors,
    }


def upsert_rows_to_supabase_rest(table: str, conflict_col: str, rows: List[Dict[str, Any]]) -> bool:
    """Best-effort single-table upsert over PostgREST when running in supabase_rest mirror mode."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SERVICE_ROLE_KEY or not rows:
        return False
    url = Config.SUPABASE_URL.rstrip("/")
    key = Config.SUPABASE_SERVICE_ROLE_KEY
    endpoint = f"{url}/rest/v1/{table}?on_conflict={conflict_col}"
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(rows).encode("utf-8"),
        method="POST",
        headers={
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Prefer": "resolution=merge-duplicates,return=minimal",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as _:
            return True
    except Exception:
        return False


_TABLE_PK_MAP: Dict[str, str] = dict(CLOUDVAULT_TABLES_ORDER)
_TABLE_ORDER_INDEX: Dict[str, int] = {t: idx for idx, (t, _) in enumerate(CLOUDVAULT_TABLES_ORDER)}
_REST_SYNC_LOCK = threading.Lock()
_MIRROR_QUEUE_LOCK = threading.Lock()
_MIRROR_WAKE = threading.Event()
_PENDING_UPSERTS: Dict[str, set[str]] = {}
_PENDING_DELETES: Dict[str, List[Tuple[str, str, Any]]] = {}
_MIRROR_WORKER_STARTED = False


def _execute_mirror_batch(
    upsert_tables: List[str],
    delete_ops: List[Tuple[str, str, Any]],
    sqlite_path: str,
) -> None:
    if not Config.SUPABASE_URL or not Config.SUPABASE_SERVICE_ROLE_KEY:
        return
    url = Config.SUPABASE_URL.rstrip("/")
    key = Config.SUPABASE_SERVICE_ROLE_KEY
    ordered_upserts = sorted(
        {t for t in upsert_tables if t in _TABLE_PK_MAP},
        key=lambda t: _TABLE_ORDER_INDEX.get(t, 999),
    )

    with _REST_SYNC_LOCK:
        if ordered_upserts:
            try:
                with closing(sqlite3.connect(sqlite_path, timeout=10.0)) as sq_conn:
                    sq_conn.row_factory = sqlite3.Row
                    for table in ordered_upserts:
                        pk_col = _TABLE_PK_MAP[table]
                        rows = [dict(r) for r in sq_conn.execute(f"SELECT * FROM {table}").fetchall()]
                        if not rows:
                            continue
                        for idx in range(0, len(rows), 100):
                            batch = rows[idx : idx + 100]
                            endpoint = f"{url}/rest/v1/{table}?on_conflict={pk_col}"
                            req = urllib.request.Request(
                                endpoint,
                                data=json.dumps(batch).encode("utf-8"),
                                method="POST",
                                headers={
                                    "apikey": key,
                                    "Authorization": f"Bearer {key}",
                                    "Content-Type": "application/json",
                                    "Prefer": "resolution=merge-duplicates,return=minimal",
                                },
                            )
                            with urllib.request.urlopen(req, timeout=5) as _:
                                pass
            except Exception as exc:
                print(f"[Supabase REST Sync Warning] upsert error: {exc}", flush=True)

        for table, where_col, where_val in delete_ops:
            if table not in _TABLE_PK_MAP:
                continue
            try:
                if isinstance(where_col, dict):
                    filters = "&".join(
                        f"{urllib.parse.quote(str(col), safe='')}=eq.{urllib.parse.quote(str(val), safe='')}"
                        for col, val in where_col.items()
                    )
                else:
                    encoded_val = urllib.parse.quote(str(where_val), safe="")
                    encoded_col = urllib.parse.quote(str(where_col), safe="")
                    filters = f"{encoded_col}=eq.{encoded_val}"
                endpoint = f"{url}/rest/v1/{table}?{filters}"
                req = urllib.request.Request(
                    endpoint,
                    method="DELETE",
                    headers={
                        "apikey": key,
                        "Authorization": f"Bearer {key}",
                        "Prefer": "return=minimal",
                    },
                )
                with urllib.request.urlopen(req, timeout=5) as _:
                    pass
            except Exception as exc:
                print(f"[Supabase REST Sync Warning] delete error ({table}): {exc}", flush=True)


def _mirror_worker_loop() -> None:
    while True:
        _MIRROR_WAKE.wait(timeout=2.0)
        _MIRROR_WAKE.clear()
        while True:
            with _MIRROR_QUEUE_LOCK:
                paths = list(set(_PENDING_UPSERTS.keys()) | set(_PENDING_DELETES.keys()))
                if not paths:
                    break
                p = paths[0]
                upserts = list(_PENDING_UPSERTS.pop(p, set()))
                deletes = _PENDING_DELETES.pop(p, [])
            if upserts or deletes:
                _execute_mirror_batch(upserts, deletes, p)


def _ensure_mirror_worker() -> None:
    global _MIRROR_WORKER_STARTED
    if _MIRROR_WORKER_STARTED:
        return
    with _MIRROR_QUEUE_LOCK:
        if _MIRROR_WORKER_STARTED:
            return
        t = threading.Thread(target=_mirror_worker_loop, daemon=True, name="supabase-rest-mirror")
        t.start()
        _MIRROR_WORKER_STARTED = True


def mirror_commit_to_supabase_rest(
    upsert_tables: List[str],
    delete_ops: List[Tuple[str, str, Any]],
    sqlite_path: str,
    blocking: bool = False,
) -> None:
    """FK-ordered live PostgREST mirror for committed SQLite writes (non-blocking by default)."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SERVICE_ROLE_KEY:
        return
    if blocking or Config.IS_VERCEL:
        _execute_mirror_batch(upsert_tables, delete_ops, sqlite_path)
        return

    _ensure_mirror_worker()
    with _MIRROR_QUEUE_LOCK:
        if upsert_tables:
            bucket = _PENDING_UPSERTS.setdefault(sqlite_path, set())
            bucket.update(t for t in upsert_tables if t in _TABLE_PK_MAP)
        if delete_ops:
            del_bucket = _PENDING_DELETES.setdefault(sqlite_path, [])
            del_bucket.extend(delete_ops)
    _MIRROR_WAKE.set()


def hydrate_sqlite_from_supabase_rest(sqlite_path: str) -> int:
    """Populate ephemeral /tmp SQLite on Vercel cold start from Supabase PostgREST."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SERVICE_ROLE_KEY:
        return 0
    url = Config.SUPABASE_URL.rstrip("/")
    key = Config.SUPABASE_SERVICE_ROLE_KEY
    total = 0
    with _REST_SYNC_LOCK:
        with closing(sqlite3.connect(sqlite_path, timeout=15.0)) as sq_conn:
            sq_conn.execute("PRAGMA foreign_keys = OFF;")
            for table, _pk in CLOUDVAULT_TABLES_ORDER:
                endpoint = f"{url}/rest/v1/{table}?select=*"
                req = urllib.request.Request(
                    endpoint,
                    method="GET",
                    headers={"apikey": key, "Authorization": f"Bearer {key}"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=6) as resp:
                        rows = json.loads(resp.read().decode("utf-8", errors="ignore") or "[]")
                    if not isinstance(rows, list) or not rows:
                        continue
                    cols_info = sq_conn.execute(f"PRAGMA table_info({table})").fetchall()
                    valid_cols = [c[1] for c in cols_info]
                    row_cols = [c for c in valid_cols if c in rows[0]]
                    if not row_cols:
                        continue
                    placeholders = ", ".join(["?"] * len(row_cols))
                    col_list = ", ".join(row_cols)
                    sql = f"INSERT OR REPLACE INTO {table} ({col_list}) VALUES ({placeholders})"
                    sq_conn.executemany(sql, [[r.get(c) for c in row_cols] for r in rows])
                    total += len(rows)
                except Exception:
                    continue
            sq_conn.commit()
    return total


def fetch_user_from_supabase_rest(sqlite_path: str, *, user_id: str = "", email: str = "") -> bool:
    """Fetch a single user (+ verification row) from Supabase PostgREST and cache into local SQLite."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SERVICE_ROLE_KEY or (not user_id and not email):
        return False
    url = Config.SUPABASE_URL.rstrip("/")
    key = Config.SUPABASE_SERVICE_ROLE_KEY
    if user_id:
        filt = f"user_id=eq.{urllib.parse.quote(user_id, safe='')}"
    else:
        filt = f"email=eq.{urllib.parse.quote(email.strip().lower(), safe='')}"
    req = urllib.request.Request(
        f"{url}/rest/v1/users?select=*&{filt}&limit=1",
        method="GET",
        headers={"apikey": key, "Authorization": f"Bearer {key}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            users = json.loads(resp.read().decode("utf-8", errors="ignore") or "[]")
        if not isinstance(users, list) or not users:
            return False
        u_row = users[0]
        uid = u_row.get("user_id", "")
        v_row = None
        if uid:
            v_req = urllib.request.Request(
                f"{url}/rest/v1/user_verification?select=*&user_id=eq.{urllib.parse.quote(uid, safe='')}&limit=1",
                method="GET",
                headers={"apikey": key, "Authorization": f"Bearer {key}"},
            )
            try:
                with urllib.request.urlopen(v_req, timeout=5) as v_resp:
                    v_list = json.loads(v_resp.read().decode("utf-8", errors="ignore") or "[]")
                    if isinstance(v_list, list) and v_list:
                        v_row = v_list[0]
            except Exception:
                v_row = None

        with _REST_SYNC_LOCK:
            with closing(sqlite3.connect(sqlite_path, timeout=15.0)) as sq_conn:
                sq_conn.execute("PRAGMA foreign_keys = OFF;")
                for tbl, row_obj in (("users", u_row), ("user_verification", v_row)):
                    if not row_obj:
                        continue
                    cols_info = sq_conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                    valid_cols = [c[1] for c in cols_info]
                    row_cols = [c for c in valid_cols if c in row_obj]
                    if not row_cols:
                        continue
                    placeholders = ", ".join(["?"] * len(row_cols))
                    col_list = ", ".join(row_cols)
                    sql = f"INSERT OR REPLACE INTO {tbl} ({col_list}) VALUES ({placeholders})"
                    sq_conn.execute(sql, [row_obj.get(c) for c in row_cols])
                sq_conn.commit()
        return True
    except Exception:
        return False


def fetch_system_settings_from_supabase_rest(sqlite_path: str, keys: List[str]) -> Dict[str, str]:
    """Fetch specific system_settings keys from Supabase PostgREST and cache in local SQLite."""
    out: Dict[str, str] = {}
    if not Config.SUPABASE_URL or not Config.SUPABASE_SERVICE_ROLE_KEY or not keys:
        return out
    url = Config.SUPABASE_URL.rstrip("/")
    key = Config.SUPABASE_SERVICE_ROLE_KEY
    quoted_keys = ",".join(urllib.parse.quote(k, safe="") for k in keys)
    req = urllib.request.Request(
        f"{url}/rest/v1/system_settings?select=key,value,updated_at&key=in.({quoted_keys})",
        method="GET",
        headers={"apikey": key, "Authorization": f"Bearer {key}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            rows = json.loads(resp.read().decode("utf-8", errors="ignore") or "[]")
        if not isinstance(rows, list) or not rows:
            return out
        with _REST_SYNC_LOCK:
            with closing(sqlite3.connect(sqlite_path, timeout=15.0)) as sq_conn:
                for r in rows:
                    k = str(r.get("key") or "")
                    v = str(r.get("value") or "")
                    u = float(r.get("updated_at") or 0)
                    if k:
                        out[k] = v
                        sq_conn.execute(
                            "INSERT OR REPLACE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)",
                            (k, v, u),
                        )
                sq_conn.commit()
    except Exception:
        pass
    return out


def get_supabase_status(live_check: bool = True) -> Dict[str, Any]:
    url = Config.SUPABASE_URL
    key = Config.SUPABASE_SERVICE_ROLE_KEY
    db_url = Config.SUPABASE_DB_URL or (Config.DATABASE_URL if Config.DATABASE_URL.startswith("postgres") else "")
    db_mode = Config.get_db_mode()

    status: Dict[str, Any] = {
        "db_mode": db_mode,
        "storage_mode": "supabase_storage" if (url and key and Config.STORAGE_MODE != "aws_s3") else Config.STORAGE_MODE,
        "storage_bucket": Config.SUPABASE_STORAGE_BUCKET,
        "storage_ok": False,
        "psycopg2_available": PSYCOPG2_AVAILABLE,
        "supabase_url": url,
        "has_service_key": bool(key),
        "service_key_masked": _mask_secret(key),
        "has_anon_key": bool(Config.SUPABASE_ANON_KEY),
        "has_db_url": bool(db_url),
        "configured": bool((url and key) or db_url),
        "rest_ok": False,
        "postgres_ok": False,
        "tables_found": [],
        "tables_missing": [t for t, _ in CLOUDVAULT_TABLES_ORDER],
        "error": "",
    }

    if live_check and url and key:
        rest = verify_supabase_rest(url, key)
        status["rest_ok"] = bool(rest.get("ok"))
        if rest.get("tables_found"):
            status["tables_found"] = rest["tables_found"]
            status["tables_missing"] = rest.get("tables_missing", [])
        if not rest.get("ok") and rest.get("error"):
            status["error"] = rest["error"]
        try:
            sb_req = urllib.request.Request(
                f"{url.rstrip('/')}/storage/v1/bucket/{Config.SUPABASE_STORAGE_BUCKET}",
                method="GET",
                headers={"apikey": key, "Authorization": f"Bearer {key}"},
            )
            with urllib.request.urlopen(sb_req, timeout=5) as sb_resp:
                status["storage_ok"] = sb_resp.status == 200
        except Exception:
            status["storage_ok"] = False

    if live_check and db_url:
        pg = verify_supabase_postgres(db_url)
        status["postgres_ok"] = bool(pg.get("ok"))
        if pg.get("pg_version"):
            status["pg_version"] = pg["pg_version"]
        if pg.get("tables_found"):
            status["tables_found"] = pg["tables_found"]
            status["tables_missing"] = pg.get("tables_missing", [])
        if not pg.get("ok") and pg.get("error"):
            status["error"] = (status["error"] + " | " if status["error"] else "") + pg["error"]

    return status


def migrate_local_vault_to_supabase_storage(
    file_records: List[Dict[str, Any]],
    supabase_url: Optional[str] = None,
    service_role_key: Optional[str] = None,
    bucket_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Upload any objects present in local storage_vault into Supabase Storage bucket."""
    from s3_service import LocalS3Engine, SupabaseStorageEngine

    url = (supabase_url or Config.SUPABASE_URL or "").strip().rstrip("/")
    key = (service_role_key or Config.SUPABASE_SERVICE_ROLE_KEY or "").strip()
    bucket = (bucket_name or Config.SUPABASE_STORAGE_BUCKET or "cloudvault-files").strip()
    if not url or not key:
        return {"ok": False, "migrated": 0, "skipped": 0, "errors": ["Supabase URL or Service Role Key not set"]}

    local = LocalS3Engine(
        vault_dir=Config.LOCAL_S3_VAULT_DIR,
        bucket_name=Config.LOCAL_S3_BUCKET,
        secret_key=Config.SECRET_KEY,
    )
    sb = SupabaseStorageEngine(
        supabase_url=url,
        service_role_key=key,
        bucket_name=bucket,
        secret_key=Config.SECRET_KEY,
        fallback_vault_dir=Config.LOCAL_S3_VAULT_DIR,
        fallback_bucket_name=Config.LOCAL_S3_BUCKET,
    )
    sb.ensure_bucket_exists()

    migrated = 0
    already_in_sb = 0
    missing_local = 0
    errors: List[str] = []
    seen_keys: set[str] = set()

    for rec in file_records:
        s3_key = (rec.get("s3_key") or "").strip()
        if not s3_key or s3_key in seen_keys:
            continue
        seen_keys.add(s3_key)
        clean_key = sb._clean_key(s3_key)
        try:
            sb._download_raw(clean_key)
            already_in_sb += 1
            continue
        except Exception:
            pass
        try:
            data, meta = local.get_object(s3_key)
            mime = meta.get("content_type") or rec.get("mime_type") or "application/octet-stream"
            sb._upload_raw(clean_key, data, content_type=mime, upsert=True)
            migrated += 1
        except FileNotFoundError:
            missing_local += 1
        except Exception as exc:
            errors.append(f"{s3_key}: {exc}")

    return {
        "ok": len(errors) == 0,
        "bucket": bucket,
        "migrated": migrated,
        "already_in_supabase": already_in_sb,
        "missing_local": missing_local,
        "errors": errors,
    }
