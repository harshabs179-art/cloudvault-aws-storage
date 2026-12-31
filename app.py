"""CloudVault - Secure Cloud Storage System using Amazon AWS (Flask + Boto3 S3 + DynamoDB)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import mimetypes
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

from ai_service import answer_document_question, ensure_documents_indexed, handle_ai_assistant_query, run_document_tool
from config import Config
from payment_service import PaymentGatewayError, get_payment_gateway
from database import (
    OtpRateLimitError,
    add_file_version,
    check_login_rate_limit,
    check_payment_rate_limit,
    classify_file,
    clear_ai_messages,
    compute_time_series_analytics,
    create_admin_announcement,
    create_database_backup,
    create_file_record,
    create_folder,
    create_notification,
    create_payment_transaction,
    create_share_record,
    create_storage_order,
    create_user,
    delete_file_record,
    delete_folder_record,
    delete_otp_record,
    delete_admin_setup_otp,
    delete_share_record,
    delete_user_record,
    find_duplicate_by_hash,
    find_file_by_path_and_name,
    get_app_storage_quota_bytes,
    get_file_record,
    get_folder,
    get_global_used_storage_bytes,
    get_google_oauth_config,
    get_payment_dashboard_metrics,
    get_payment_transaction_by_id,
    get_payment_transaction_by_idempotency,
    get_payment_transaction_by_order_id,
    get_payment_transaction_by_payment_id,
    get_s3_sse_mode,
    get_share_record,
    get_storage_plan_by_code,
    get_storage_pricing,
    get_user_by_email,
    get_user_by_id,
    get_user_by_identifier,
    get_user_by_phone,
    hash_password,
    increment_file_download,
    increment_user_session_version,
    infer_ai_metadata,
    init_db_and_seed,
    is_new_device_login,
    is_valid_phone,
    issue_otp,
    issue_admin_setup_otp,
    list_ai_messages,
    list_all_files,
    list_all_logs,
    list_all_shares,
    list_all_users,
    list_database_backups,
    list_expired_files,
    list_file_versions,
    list_login_history,
    list_payment_transactions,
    list_shared_with_user,
    list_storage_orders,
    list_storage_plans,
    list_team_folders,
    list_user_files,
    list_user_folders,
    list_user_logs,
    list_user_notifications,
    list_user_shares,
    log_activity,
    mark_file_accessed,
    mark_latest_otp_verified,
    mark_notifications_read,
    normalize_phone,
    reconfigure_database_runtime,
    record_login_attempt,
    record_webhook_event_once,
    save_ai_message,
    save_contact_message,
    set_app_storage_quota_bytes,
    set_google_oauth_config,
    set_s3_sse_mode,
    set_storage_pricing,
    sha256_hex,
    update_file_record,
    update_payment_transaction,
    update_share_record,
    update_user,
    upsert_storage_plan,
    verify_database_backup,
    verify_otp,
    verify_admin_setup_otp,
    verify_password,
    verify_share_password,
)
from monitoring_service import get_database_health, get_monitoring_service, get_system_health
from notifications import NotificationDeliveryError, get_notification_service, mask_contact
from s3_service import BOTO3_AVAILABLE, LocalS3Engine, get_s3_engine
from supabase_service import (
    get_supabase_status,
    load_supabase_schema_sql,
    migrate_local_vault_to_supabase_storage,
    persist_env_updates,
    sync_sqlite_to_supabase_postgres,
    sync_sqlite_to_supabase_rest,
    verify_supabase_postgres,
    verify_supabase_rest,
)


def create_app() -> Flask:
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)  # type: ignore[method-assign]
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = Config.MAX_CONTENT_LENGTH
    app.config["PERMANENT_SESSION_LIFETIME"] = Config.PERMANENT_SESSION_LIFETIME
    app.config["SESSION_COOKIE_NAME"] = "cloudvault_session"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_PATH"] = "/"
    app.config["SESSION_REFRESH_EACH_REQUEST"] = True
    app.config["SESSION_COOKIE_SECURE"] = bool(
        Config.IS_VERCEL
        or (
            os.environ.get("HTTPS_ONLY", "false").lower() == "true"
            and os.environ.get("FLASK_HOST", "127.0.0.1") not in {"127.0.0.1", "localhost"}
        )
    )
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    _boot_asset_version = str(int(time.time()))
    _server_auth_epoch = hashlib.sha256(f"{Config.SECRET_KEY}::cloudvault_auth".encode("utf-8")).hexdigest()[:16]
    app.extensions["server_auth_epoch"] = _server_auth_epoch
    _quota_locks_guard = threading.Lock()
    _user_quota_locks: Dict[str, threading.Lock] = {}

    def _get_user_quota_lock(user_id: str) -> threading.Lock:
        with _quota_locks_guard:
            lock = _user_quota_locks.get(user_id)
            if lock is None:
                lock = threading.Lock()
                _user_quota_locks[user_id] = lock
            return lock

    init_db_and_seed()

    # ------------------------------------------------------------------
    # Template Filters & Global Context
    # ------------------------------------------------------------------
    @app.template_filter("fmt_bytes")
    def fmt_bytes(value: Any) -> str:
        b = float(value or 0)
        if b < 1024:
            return f"{int(b)} B"
        for unit in ("KB", "MB", "GB", "TB"):
            b /= 1024.0
            if b < 1024.0 or unit == "TB":
                if abs(b - round(b)) < 0.05 and b >= 1:
                    return f"{int(round(b))} {unit}"
                return f"{b:.1f} {unit}" if b >= 10 else f"{b:.2f} {unit}"
        return f"{b:.2f} TB"

    @app.template_filter("fmt_time")
    def fmt_time(ts: Any) -> str:
        if not ts:
            return "—"
        return datetime.fromtimestamp(float(ts)).strftime("%b %d, %Y %I:%M %p")

    @app.context_processor
    def inject_globals() -> Dict[str, Any]:
        if request.endpoint == "static" or request.path.startswith("/static/") or request.path == "/favicon.ico":
            return {}
        app_quota = get_app_storage_quota_bytes()
        return {
            "app_name": Config.APP_NAME,
            "current_user": getattr(g, "user_summary", None),
            "theme": session.get("theme", getattr(g, "user_theme", "dark")),
            "storage_mode": g.s3.mode if hasattr(g, "s3") else Config.STORAGE_MODE,
            "db_mode": Config.get_db_mode(),
            "bucket_name": g.s3.bucket_name if hasattr(g, "s3") else Config.LOCAL_S3_BUCKET,
            "aws_region": Config.AWS_REGION,
            "app_quota_bytes": app_quota,
            "app_quota_fmt": fmt_bytes(app_quota),
            "asset_version": _boot_asset_version,
        }

    @app.after_request
    def _prevent_stale_ui_cache(response: Response) -> Response:
        ct = response.content_type or ""
        if "text/html" in ct or "javascript" in ct or "css" in ct:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    # ------------------------------------------------------------------
    # Request Context & Auth Decorators
    # ------------------------------------------------------------------
    @app.before_request
    def _attach_context() -> None:
        if request.endpoint == "static" or request.path.startswith("/static/") or request.path == "/favicon.ico":
            return
        g.s3 = get_s3_engine()
        g.notify = get_notification_service()
        uid = session.get("user_id")
        g.user = None
        g.user_summary = None
        g.user_theme = "dark"
        g.session_expired = False
        if uid:
            now_ts = time.time()
            last_act = float(session.get("last_active_at") or now_ts)
            login_at = float(session.get("login_at") or now_ts)
            max_age = Config.PERMANENT_SESSION_LIFETIME.total_seconds() if session.permanent else Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
            if (
                session.get("server_epoch") != _server_auth_epoch
                or (now_ts - last_act) > Config.SESSION_IDLE_TIMEOUT_SECONDS
                or (now_ts - login_at) > max_age
            ):
                session.clear()
                g.session_expired = True
            else:
                user = get_user_by_id(uid)
                sess_ver = int(session.get("session_version", 1) or 1)
                if user and user.get("is_active", True) and sess_ver == int(user.get("session_version", 1) or 1):
                    portal_mode = session.get("portal_mode", "admin" if _is_authorized_main_admin(user) else "user")
                    effective_admin = _is_authorized_main_admin(user) and (portal_mode == "admin")
                    if user.get("is_admin") and not effective_admin:
                        user = {
                            **user,
                            "_actual_is_admin": _is_authorized_main_admin(user),
                            "_actual_role": user.get("role", "Main Admin") if _is_authorized_main_admin(user) else "Cloud User",
                            "is_admin": False,
                            "role": "Cloud User",
                            "role_type": "user",
                        }
                    g.user = user
                    g.user_theme = user.get("theme_pref", "dark")
                    if "theme" not in session:
                        session["theme"] = g.user_theme
                    session["last_active_at"] = now_ts
                    g.user_summary = _serialize_user(user)
                else:
                    session.clear()
                    g.session_expired = True

    def api_login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not g.user:
                msg = "Session expired. Please log in again." if getattr(g, "session_expired", False) else "Authentication required. Please log in."
                return jsonify({"error": msg, "session_expired": bool(getattr(g, "session_expired", False))}), 401
            return fn(*args, **kwargs)

        return wrapper

    def web_login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not g.user:
                msg = "Your session expired. Please sign in again." if getattr(g, "session_expired", False) else "Please sign in to access your CloudVault dashboard."
                flash(msg, "warning")
                return redirect(url_for("login_page"))
            return fn(*args, **kwargs)

        return wrapper

    def _is_authorized_main_admin(user: Optional[Dict[str, Any]]) -> bool:
        return bool(
            user
            and (user.get("email") or "").strip().lower() == Config.MAIN_ADMIN_EMAIL
            and bool(user.get("is_admin", False))
        )

    def _main_admin_setup_available() -> bool:
        main_u = get_user_by_email(Config.MAIN_ADMIN_EMAIL)
        return not bool(main_u and main_u.get("is_admin"))

    def admin_api_required(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not g.user:
                msg = "Admin session expired. Please log in again." if getattr(g, "session_expired", False) else "Admin authentication required."
                return jsonify({"error": msg, "session_expired": bool(getattr(g, "session_expired", False))}), 401
            if not _is_authorized_main_admin(g.user):
                log_activity(g.user["user_id"], "ADMIN_API_DENIED", request.path, "Unauthorized user blocked from admin API", _client_ip(), "BLOCKED")
                return jsonify({"error": "Forbidden: Main Administrator privileges required."}), 403
            return fn(*args, **kwargs)

        return wrapper

    def admin_web_required(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not g.user:
                msg = "Your session expired. Please sign in again." if getattr(g, "session_expired", False) else "Please sign in to continue."
                flash(msg, "warning")
                return redirect(url_for("login_page"))
            if not _is_authorized_main_admin(g.user):
                log_activity(g.user["user_id"], "ADMIN_ROUTE_DENIED", request.path, "Unauthorized user attempted direct admin console access", _client_ip(), "BLOCKED")
                return render_template(
                    "share.html",
                    error="Access Denied: You do not have permission to access the Main Admin Console.",
                    share=None,
                    file=None,
                ), 403
            return fn(*args, **kwargs)

        return wrapper

    # ------------------------------------------------------------------
    # Helpers & Validation
    # ------------------------------------------------------------------
    def _clean_folder_path(raw: str) -> str:
        raw = (raw or "/").strip().replace("\\", "/")
        if not raw.startswith("/"):
            raw = "/" + raw
        parts = [p for p in raw.split("/") if p and p not in (".", "..")]
        return "/" + "/".join(parts) if parts else "/"

    def _is_valid_email(email: str) -> bool:
        return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email.strip()))

    def _is_allowed_file(filename: str) -> bool:
        if "." not in filename:
            return False
        ext = filename.rsplit(".", 1)[-1].lower()
        return ext in Config.ALLOWED_EXTENSIONS

    def _is_suspicious_file_content(filename: str, data: bytes) -> Optional[str]:
        """Detect disguised Windows PE executables, shell scripts, or SVG script payloads."""
        if not data:
            return None
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        head = data[:512]
        if head.startswith(b"MZ") and ext not in {"zip", "7z"}:
            return "Executable binary signature (PE/MZ) is not permitted inside cloud document/media uploads."
        if ext != "sh" and head.lstrip().startswith((b"#!/bin/", b"#!/usr/bin/env")) and ext not in {"txt", "py", "md", "log", "sql"}:
            return "Disguised executable script header rejected."
        if ext == "svg" and b"<script" in data[:16384].lower():
            return "SVG files containing active <script> tags are blocked for XSS safety."
        return None

    def _start_user_session(user: Dict[str, Any], *, portal_mode: str, remember: bool = False) -> None:
        now_ts = time.time()
        session.clear()
        session["user_id"] = user["user_id"]
        session["server_epoch"] = _server_auth_epoch
        session["session_version"] = int(user.get("session_version", 1) or 1)
        session["portal_mode"] = portal_mode
        session["theme"] = user.get("theme_pref", "dark")
        session["login_at"] = now_ts
        session["last_active_at"] = now_ts
        session.permanent = remember

    def _client_ip() -> str:
        return request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()

    def _user_agent() -> str:
        return (request.headers.get("User-Agent") or "Web Browser")[:240]

    def _complete_user_login(user: Dict[str, Any], remember: bool = True) -> bool:
        """Finalize unified session using backend DB role check without relying on frontend claims."""
        ip = _client_ip()
        ua = _user_agent()
        is_main_admin = _is_authorized_main_admin(user)
        suspicious = is_new_device_login(user["user_id"], ua, ip)
        record_login_attempt(user["user_id"], user["email"], ip, ua, status="SUCCESS", is_suspicious=suspicious)
        if suspicious:
            create_notification(
                user["user_id"],
                "security",
                "New Device Login Detected",
                f"A new login occurred from IP {ip}. If this wasn't you, reset your password immediately.",
            )
        if is_main_admin:
            if not any(f["path"] == "/Admin Reports" for f in list_user_folders(user["user_id"], include_admin_folders=True)):
                create_folder(user["user_id"], "Admin Reports", "/Admin Reports", "/")
            _start_user_session(user, portal_mode="admin", remember=remember)
            log_activity(user["user_id"], "ADMIN_LOGIN", user["email"], "Signed in via common login portal (Main Admin)", ip)
        else:
            _start_user_session(user, portal_mode="user", remember=remember)
            log_activity(user["user_id"], "LOGIN", user["email"], f"Signed in (new_device={suspicious})", ip)
        return is_main_admin

    def _is_supabase_google_enabled(timeout: int = 3) -> bool:
        if not (Config.SUPABASE_URL and Config.SUPABASE_ANON_KEY):
            return False
        try:
            req = urllib.request.Request(
                f"{Config.SUPABASE_URL.rstrip('/')}/auth/v1/settings",
                headers={
                    "apikey": Config.SUPABASE_ANON_KEY,
                    "Authorization": f"Bearer {Config.SUPABASE_ANON_KEY}",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            return bool(payload.get("external", {}).get("google"))
        except Exception:
            return False

    def _complete_google_sign_in(email: str, full_name: str, *, provider: str = "google_oauth") -> Tuple[Dict[str, Any], str]:
        clean_email = (email or "").strip().lower()
        if not _is_valid_email(clean_email):
            raise ValueError("Google account did not return a valid email address.")
        clean_name = (full_name or "").strip() or clean_email.split("@", 1)[0].replace(".", " ").title()
        if len(clean_name) < 2:
            clean_name = "CloudVault User"

        user = get_user_by_email(clean_email)
        if user:
            if not user.get("is_active", True):
                raise PermissionError("This account has been suspended by an administrator.")
            if not user.get("email_verified"):
                user["email_verified"] = True
                user = update_user(user)
        else:
            user = create_user(
                full_name=clean_name[:80],
                email=clean_email,
                password=secrets.token_urlsafe(24),
                phone_number="",
                role="Cloud User",
                is_admin=False,
                email_verified=True,
                phone_verified=False,
            )
            create_folder(user["user_id"], "My Documents", "/My Documents", "/")
            log_activity(user["user_id"], "REGISTER_GOOGLE", clean_email, f"Created account via {provider}", _client_ip())

        is_admin_dest = _complete_user_login(user, remember=True)
        log_activity(user["user_id"], "GOOGLE_OAUTH_LOGIN", clean_email, f"Signed in via {provider}", _client_ip())
        dest = url_for("admin_dashboard_page") if is_admin_dest else url_for("dashboard_page")
        return user, dest

    def _update_self_user_safely(**updates: Any) -> Dict[str, Any]:
        """Persist self-service user changes onto the true DB row without ever overwriting DB admin role."""
        db_user = get_user_by_id(g.user["user_id"])
        if not db_user:
            raise KeyError("User not found")
        for k, v in updates.items():
            if k == "is_admin":
                continue
            if k == "role" and db_user.get("is_admin") and session.get("portal_mode", "admin") != "admin":
                continue
            db_user[k] = v
        saved = update_user(db_user)
        if saved.get("is_admin") and session.get("portal_mode", "admin") != "admin":
            g.user = {
                **saved,
                "_actual_is_admin": True,
                "_actual_role": saved.get("role", "System Administrator"),
                "is_admin": False,
                "role": "Cloud User",
                "role_type": "user",
            }
        else:
            g.user = saved
        return g.user

    def _quota_warning_level(pct: float) -> str:
        if pct >= 100.0:
            return "critical_100"
        if pct >= 90.0:
            return "danger_90"
        if pct >= 80.0:
            return "warning_80"
        return "normal"

    def _serialize_user(user: Dict[str, Any]) -> Dict[str, Any]:
        files = list_user_files(user["user_id"])
        active_files = [f for f in files if not f.get("is_deleted")]
        used_bytes = sum(int(f.get("size_bytes", 0)) for f in active_files)
        quota = int(user.get("storage_quota_bytes", Config.DEFAULT_USER_QUOTA_BYTES))
        available_bytes = max(0, quota - used_bytes)
        pct = 0.0 if (used_bytes == 0 or quota <= 0) else min(100.0, (used_bytes / quota) * 100.0)
        pct_display = round(pct, 2) if pct >= 0.01 or pct == 0 else round(pct, 4)

        app_quota = get_app_storage_quota_bytes()
        app_used = get_global_used_storage_bytes()
        app_available = max(0, app_quota - app_used)
        app_pct = 0.0 if (app_used == 0 or app_quota <= 0) else min(100.0, (app_used / app_quota) * 100.0)

        notifs = list_user_notifications(user["user_id"], limit=20)
        return {
            "user_id": user["user_id"],
            "full_name": user["full_name"],
            "email": user["email"],
            "phone_number": user.get("phone_number", ""),
            "role": user.get("role", "Cloud User"),
            "role_type": user.get("role_type", "admin" if user.get("is_admin") else "user"),
            "is_admin": bool(user.get("is_admin", False)),
            "is_active": bool(user.get("is_active", True)),
            "email_verified": bool(user.get("email_verified", False)),
            "phone_verified": bool(user.get("phone_verified", False)),
            "two_factor_enabled": bool(user.get("two_factor_enabled", False)),
            "s3_prefix": user["s3_prefix"],
            "storage_quota_bytes": quota,
            "quota_fmt": fmt_bytes(quota),
            "used_bytes": used_bytes,
            "used_fmt": fmt_bytes(used_bytes),
            "available_bytes": available_bytes,
            "available_fmt": fmt_bytes(available_bytes),
            "quota_pct": pct_display,
            "warning_level": _quota_warning_level(pct),
            "app_quota_bytes": app_quota,
            "app_quota_fmt": fmt_bytes(app_quota),
            "app_used_bytes": app_used,
            "app_used_fmt": fmt_bytes(app_used),
            "app_available_bytes": app_available,
            "app_available_fmt": fmt_bytes(app_available),
            "app_quota_pct": round(app_pct, 2),
            "file_count": len(active_files),
            "starred_count": sum(1 for f in active_files if f.get("is_starred")),
            "trash_count": sum(1 for f in files if f.get("is_deleted")),
            "unread_notifications": sum(1 for n in notifs if not n.get("is_read")),
            "theme_pref": user.get("theme_pref", "dark"),
            "storage_mode": g.s3.mode,
            "db_mode": Config.DB_MODE,
            "bucket_name": g.s3.bucket_name,
            "boto3_installed": BOTO3_AVAILABLE,
            "created_at": user.get("created_at"),
        }

    def _serialize_file(f: Dict[str, Any]) -> Dict[str, Any]:
        enc = f.get("encryption_algo", "AES256")
        exp = f.get("expires_at")
        return {
            "file_id": f["file_id"],
            "owner_id": f["owner_id"],
            "owner_email": f.get("owner_email", ""),
            "file_name": f["file_name"],
            "folder_path": f.get("folder_path", "/"),
            "size_bytes": int(f.get("size_bytes", 0)),
            "mime_type": f.get("mime_type", "application/octet-stream"),
            "file_category": f.get("file_category", classify_file(f["file_name"], f.get("mime_type", ""))),
            "ai_category": f.get("ai_category", "General Workspace"),
            "ai_tags": f.get("ai_tags", []),
            "sha256_hash": f.get("sha256_hash", ""),
            "s3_key": f["s3_key"],
            "s3_bucket": f.get("s3_bucket", g.s3.bucket_name),
            "etag": f.get("etag", ""),
            "encryption_algo": enc,
            "encryption_label": "SSE-KMS (AWS KMS)" if enc == "aws:kms" else "SSE-S3 (AES-256)",
            "storage_class": f.get("storage_class", "STANDARD"),
            "version_id": f.get("version_id", ""),
            "download_count": int(f.get("download_count", 0)),
            "last_accessed_at": f.get("last_accessed_at"),
            "is_starred": bool(f.get("is_starred", False)),
            "is_deleted": bool(f.get("is_deleted", False)),
            "expires_at": exp,
            "expires_at_fmt": fmt_time(exp) if exp else "",
            "is_expiring": bool(exp),
            "upload_date": f.get("upload_date"),
            "updated_at": f.get("updated_at"),
            "upload_date_fmt": fmt_time(f.get("upload_date")),
            "size_fmt": fmt_bytes(f.get("size_bytes", 0)),
        }

    def _purge_due_expired_files(owner_id: Optional[str] = None, s3_engine: Any = None) -> int:
        engine = s3_engine or getattr(g, "s3", None) or get_s3_engine()
        expired_items = list_expired_files(time.time(), owner_id=owner_id)
        purged = 0
        for item in expired_items:
            try:
                engine.delete_object_completely(item["s3_key"])
            except Exception:
                pass
            delete_file_record(item["file_id"])
            log_activity(
                item["owner_id"],
                "FILE_AUTO_EXPIRED",
                item["file_name"],
                f"Automatically deleted expired temporary file from S3 ({item['s3_key']})",
            )
            create_notification(
                item["owner_id"],
                "info",
                "Temporary File Expired & Removed",
                f"'{item['file_name']}' reached its automatic expiry date and was removed from Amazon S3.",
            )
            purged += 1
        return purged

    app.extensions["purge_expired_files"] = _purge_due_expired_files

    def _is_admin_folder_path(raw_path: str) -> bool:
        clean = _clean_folder_path(raw_path).lower()
        return clean == "/admin reports" or clean.startswith("/admin reports/")

    def _authorize_folder_path(
        raw_path: str,
        *,
        user: Optional[Dict[str, Any]] = None,
        require_exists: bool = False,
        action: str = "access",
    ) -> str:
        actor = user or g.user
        is_admin = bool(actor.get("is_admin"))
        clean = _clean_folder_path(raw_path)
        if _is_admin_folder_path(clean) and not is_admin:
            log_activity(
                actor["user_id"],
                "FOLDER_ACCESS_DENIED",
                clean,
                f"Blocked non-admin {action} attempt on restricted folder {clean}",
                _client_ip(),
                "BLOCKED",
            )
            raise PermissionError("Access denied: Admin Reports is restricted to administrators only")
        if require_exists and clean != "/":
            folders = list_user_folders(actor["user_id"], include_admin_folders=is_admin)
            if not any(fld["path"] == clean for fld in folders):
                raise ValueError(f"Target folder {clean} does not exist")
        return clean

    def _authorize_file(file_id: str) -> Dict[str, Any]:
        f = get_file_record(file_id)
        if not f:
            raise KeyError("File not found")
        is_admin = bool(g.user.get("is_admin"))
        is_restricted_folder = _is_admin_folder_path(f.get("folder_path", "/")) and not is_admin
        if f["owner_id"] != g.user["user_id"] or not f["s3_key"].startswith(g.user["s3_prefix"]) or is_restricted_folder:
            log_activity(
                g.user["user_id"],
                "ACCESS_DENIED",
                f.get("file_name", file_id),
                f"Blocked unauthorized cross-user or restricted folder access attempt to {f.get('s3_key')}",
                _client_ip(),
                "BLOCKED",
            )
            raise PermissionError("Access denied: you do not own or lack role permission for this file")
        return f

    def _compute_dashboard_stats(user: Dict[str, Any]) -> Dict[str, Any]:
        is_admin = bool(user.get("is_admin"))
        all_files = list_user_files(user["user_id"])
        if not is_admin:
            all_files = [f for f in all_files if not _is_admin_folder_path(f.get("folder_path", "/"))]
        active_files = [f for f in all_files if not f.get("is_deleted")]
        trashed_files = [f for f in all_files if f.get("is_deleted")]
        folders = list_user_folders(user["user_id"], include_admin_folders=is_admin)
        logs = list_user_logs(user["user_id"], limit=30)
        shares = list_user_shares(user["user_id"])

        category_totals: Dict[str, Dict[str, Any]] = {
            "pdf": {"label": "PDF Docs", "count": 0, "bytes": 0, "color": "#f43f5e"},
            "image": {"label": "Images", "count": 0, "bytes": 0, "color": "#06b6d4"},
            "word": {"label": "Word Docs", "count": 0, "bytes": 0, "color": "#3b82f6"},
            "excel": {"label": "Excel / CSV", "count": 0, "bytes": 0, "color": "#10b981"},
            "powerpoint": {"label": "PowerPoint", "count": 0, "bytes": 0, "color": "#f59e0b"},
            "text": {"label": "Text & Code", "count": 0, "bytes": 0, "color": "#a855f7"},
            "zip": {"label": "ZIP Archives", "count": 0, "bytes": 0, "color": "#ec4899"},
            "other": {"label": "Other Files", "count": 0, "bytes": 0, "color": "#64748b"},
        }
        for f in active_files:
            cat = f.get("file_category") or classify_file(f["file_name"], f.get("mime_type", ""))
            if cat not in category_totals:
                cat = "other"
            category_totals[cat]["count"] += 1
            category_totals[cat]["bytes"] += int(f.get("size_bytes", 0))

        recent_files = sorted(active_files, key=lambda x: x.get("upload_date", 0), reverse=True)[:8]
        shared_with_me = list_shared_with_user(user["user_id"], user["email"])
        analytics = compute_time_series_analytics(all_files, logs)
        return {
            "user": _serialize_user(user),
            "total_files": len(active_files),
            "total_folders": len(folders),
            "starred_count": sum(1 for f in active_files if f.get("is_starred")),
            "trash_count": len(trashed_files),
            "active_shares": sum(1 for s in shares if not s.get("is_revoked") and s.get("expires_at", 0) > time.time()),
            "shared_with_me_count": len(shared_with_me),
            "categories": category_totals,
            "recent_files": [_serialize_file(f) for f in recent_files],
            "folders": folders,
            "drive_label": "Root Drive" if is_admin else "Personal Drive",
            "logs": logs,
            "analytics": analytics,
            "login_history": list_login_history(user["user_id"], limit=15),
        }

    # ------------------------------------------------------------------
    # Public Web Pages (Landing, Auth, Forgot Password, Share)
    # ------------------------------------------------------------------
    @app.route("/favicon.ico")
    def favicon() -> Any:
        return ("", 204)

    @app.route("/")
    def landing_page() -> Any:
        return render_template("landing.html")

    def _login_requires_email_otp() -> bool:
        """Require email OTP on login only when a working Email OTP provider (or local_sandbox) is active."""
        return bool(getattr(g, "notify", None) and g.notify.has_email_provider)

    def _deliver_otp(user: Dict[str, Any], target: str, channel: str, purpose: str) -> Dict[str, Any]:
        """Issue a hashed 6-digit OTP using Email (SMTP/SES/Sandbox) or optional SMS without letting Twilio block login."""
        plain_otp, otp_rec = issue_otp(user["user_id"], target, channel, purpose)
        try:
            if channel == "sms":
                delivery = g.notify.send_sms_otp(target, plain_otp, purpose)
            else:
                # Login OTPs (admin_login, user_2fa) and email verification use Email ONLY (never Twilio SMS)
                delivery = g.notify.send_email_otp(target, plain_otp, purpose)
                if delivery.get("status") == "skipped":
                    raise NotificationDeliveryError(
                        "Email OTP provider (SMTP or Amazon SES) is not configured yet."
                    )
        except NotificationDeliveryError:
            delete_otp_record(otp_rec["otp_id"])
            raise
        log_activity(
            user["user_id"],
            f"OTP_SENT_{purpose.upper()}",
            mask_contact(target),
            f"Sent 6-digit OTP via {delivery['channel']}",
            _client_ip(),
        )
        return {"otp_id": otp_rec["otp_id"], "expires_at": otp_rec["expires_at"], **delivery}

    def _verify_submitted_otp(
        target: str,
        purpose: str,
        submitted_code: str,
        phone_number: str = "",
    ) -> tuple[bool, str, Optional[Dict[str, Any]]]:
        """Verify submitted 6-digit OTP against DB hash (or optional Twilio Verify for mobile phone checks only)."""
        sms_only = purpose == "verify_phone" or (purpose == "forgot_password" and "@" not in target)
        if (
            sms_only
            and Config.NOTIFY_MODE == "twilio"
            and g.notify.use_twilio_verify
            and phone_number
        ):
            ok, msg = g.notify.verify_twilio_otp(phone_number, submitted_code)
            if ok:
                mark_latest_otp_verified(target, purpose)
                return True, msg, None
            return False, msg, None
        return verify_otp(target, purpose, submitted_code)

    @app.route("/login", methods=["GET", "POST"])
    def login_page() -> Any:
        if g.user:
            return redirect(url_for("admin_dashboard_page") if g.user.get("is_admin") else url_for("dashboard_page"))
        now = time.time()
        pending_uid = session.get("pending_user_uid")
        stage = "otp" if pending_uid else "credentials"
        if request.method == "POST":
            step = request.form.get("step", "credentials")
            if step == "cancel":
                session.pop("pending_user_uid", None)
                session.pop("pending_user_remember", None)
                return redirect(url_for("login_page"))

            if step == "verify_otp":
                u = get_user_by_id(pending_uid) if pending_uid else None
                if not u:
                    session.pop("pending_user_uid", None)
                    flash("2FA session expired. Please sign in again.", "error")
                    return redirect(url_for("login_page"))
                code = request.form.get("otp_code", "")
                ok, msg, _ = _verify_submitted_otp(u["email"], "user_2fa", code, phone_number=u.get("phone_number", ""))
                if not ok:
                    flash(msg, "error")
                    return render_template("auth.html", mode="login", stage="otp", masked_email=mask_contact(u["email"]), cooldown=max(0, int(session.get("user_2fa_cooldown", 0) - now))), 401
                remember = bool(session.get("pending_user_remember", True))
                is_admin_dest = _complete_user_login(u, remember=remember)
                flash(f"Welcome back to CloudVault, {u['full_name']}!", "success")
                return redirect(url_for("admin_dashboard_page") if is_admin_dest else url_for("dashboard_page"))

            if step == "resend":
                u = get_user_by_id(pending_uid) if pending_uid else None
                if not u:
                    return redirect(url_for("login_page"))
                try:
                    info = _deliver_otp(u, u["email"], "email", "user_2fa")
                    session["user_2fa_cooldown"] = time.time() + Config.OTP_RESEND_COOLDOWN_SECONDS
                    flash(f"New 2FA OTP sent to {info['masked_target']}.", "success")
                except (OtpRateLimitError, NotificationDeliveryError) as exc:
                    flash(str(exc), "warning")
                return redirect(url_for("login_page"))

            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            remember = True if "remember_me" not in request.form else bool(request.form.get("remember_me"))

            allowed, retry_after = check_login_rate_limit(email)
            if not allowed:
                flash(f"Too many failed login attempts. Try again in {retry_after}s.", "error")
                return render_template("auth.html", mode="login", stage="credentials", email=email), 429

            user = get_user_by_email(email)
            if not user:
                record_login_attempt(None, email, _client_ip(), _user_agent(), status="FAILED")
                flash(f"No registered account found for '{email}'. Only registered emails can sign in — create a new account below.", "error")
                return render_template("auth.html", mode="login", stage="credentials", email=email, unregistered_email=True, sandbox_mode=(Config.NOTIFY_MODE == "local_sandbox")), 401
            if not verify_password(password, user["salt"], user["password_hash"]):
                record_login_attempt(user["user_id"], email, _client_ip(), _user_agent(), status="FAILED")
                log_activity(user["user_id"], "LOGIN_FAILED", email, "Invalid password attempt", _client_ip(), "BLOCKED")
                flash(f"Incorrect password for {email}. Check Caps Lock or click Forgot password?.", "error")
                return render_template("auth.html", mode="login", stage="credentials", email=email, sandbox_mode=(Config.NOTIFY_MODE == "local_sandbox")), 401
            if not user.get("is_active", True):
                flash("This account has been suspended by an administrator.", "error")
                return render_template("auth.html", mode="login", stage="credentials", email=email), 403

            if user.get("two_factor_enabled") and _login_requires_email_otp():
                try:
                    info = _deliver_otp(user, user["email"], "email", "user_2fa")
                except (OtpRateLimitError, NotificationDeliveryError) as exc:
                    flash(str(exc), "warning")
                    return render_template("auth.html", mode="login", stage="credentials", email=email), 429 if isinstance(exc, OtpRateLimitError) else 503
                session["pending_user_uid"] = user["user_id"]
                session["pending_user_remember"] = remember
                session["user_2fa_cooldown"] = time.time() + Config.OTP_RESEND_COOLDOWN_SECONDS
                flash(f"2FA enabled: 6-digit OTP sent to {info['masked_target']}.", "info")
                return redirect(url_for("login_page"))

            is_admin_dest = _complete_user_login(user, remember=remember)
            if is_admin_dest:
                flash(f"Signed in as Main Administrator ({user['full_name']}).", "success")
                return redirect(url_for("admin_dashboard_page"))
            flash(f"Welcome back to CloudVault, {user['full_name']}!", "success")
            return redirect(url_for("dashboard_page"))

        masked = ""
        if pending_uid:
            pu = get_user_by_id(pending_uid)
            masked = mask_contact(pu["email"]) if pu else ""
        return render_template(
            "auth.html",
            mode="login",
            stage=stage,
            masked_email=masked,
            cooldown=max(0, int(session.get("user_2fa_cooldown", 0) - now)),
            sandbox_mode=(Config.NOTIFY_MODE == "local_sandbox"),
        )

    @app.route("/register", methods=["GET", "POST"])
    def register_page() -> Any:
        if g.user:
            return redirect(url_for("dashboard_page"))
        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            phone_raw = (request.form.get("phone_number") or "").strip()
            phone_number = normalize_phone(phone_raw)
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            if len(full_name) < 2:
                flash("Please enter your full name (at least 2 characters).", "error")
                return render_template("auth.html", mode="register", full_name=full_name, email=email, phone_number=phone_raw), 400
            if not _is_valid_email(email):
                flash("Please enter a valid email address.", "error")
                return render_template("auth.html", mode="register", full_name=full_name, email=email, phone_number=phone_raw), 400
            if not is_valid_phone(phone_number):
                flash("Please enter a valid mobile number (e.g., +919876543210 or 10-digit number).", "error")
                return render_template("auth.html", mode="register", full_name=full_name, email=email, phone_number=phone_raw), 400
            if len(password) < 8:
                flash("Password must be at least 8 characters long.", "error")
                return render_template("auth.html", mode="register", full_name=full_name, email=email, phone_number=phone_raw), 400
            if password != confirm_password:
                flash("Passwords do not match.", "error")
                return render_template("auth.html", mode="register", full_name=full_name, email=email, phone_number=phone_raw), 400
            if get_user_by_email(email):
                flash("An account with this email already exists.", "error")
                return render_template("auth.html", mode="register", full_name=full_name, email=email, phone_number=phone_raw), 409
            phone_match = get_user_by_phone(phone_number)
            if phone_match:
                flash(
                    f"Mobile number {mask_contact(phone_number)} is already registered to {mask_contact(phone_match['email'])}. Sign in with that email or use another mobile number.",
                    "error",
                )
                return render_template("auth.html", mode="register", full_name=full_name, email=email, phone_number=phone_raw), 409

            user = create_user(
                full_name=full_name,
                email=email,
                password=password,
                phone_number=phone_number,
                role="Cloud User",
                is_admin=False,
                email_verified=False,
                phone_verified=False,
            )
            create_folder(user["user_id"], "My Documents", "/My Documents", "/")
            log_activity(user["user_id"], "REGISTER", email, f"Linked email & phone {mask_contact(phone_number)} to {user['s3_prefix']}", _client_ip())

            _start_user_session(user, portal_mode="user", remember=True)

            # Only send optional Email OTP if an email provider is configured; never call Twilio SMS during registration
            if g.notify.has_email_provider:
                try:
                    _deliver_otp(user, email, "email", "verify_email")
                    session["verify_cooldown_email"] = time.time() + Config.OTP_RESEND_COOLDOWN_SECONDS
                except (OtpRateLimitError, NotificationDeliveryError):
                    pass
                flash("Account created! Your personal CloudVault workspace is ready (optional Email OTP sent).", "success")
                return redirect(url_for("verify_contact_page"))

            flash("Account created! Welcome to your CloudVault workspace.", "success")
            return redirect(url_for("dashboard_page"))
        prefill_email = (request.args.get("email") or "").strip().lower()
        return render_template("auth.html", mode="register", email=prefill_email)

    @app.route("/verify-contact", methods=["GET", "POST"])
    @web_login_required
    def verify_contact_page() -> Any:
        if request.method == "POST":
            action = request.form.get("action", "")
            if action == "send_email":
                try:
                    info = _deliver_otp(g.user, g.user["email"], "email", "verify_email")
                    session["verify_cooldown_email"] = time.time() + Config.OTP_RESEND_COOLDOWN_SECONDS
                    flash(f"6-digit Email OTP sent to {info['masked_target']} via {info['channel']}.", "success")
                except (OtpRateLimitError, NotificationDeliveryError) as exc:
                    flash(str(exc), "warning")
            elif action == "send_phone":
                if not g.user.get("phone_number"):
                    flash("No mobile number linked to this account.", "error")
                else:
                    try:
                        info = _deliver_otp(g.user, g.user["phone_number"], "sms", "verify_phone")
                        session["verify_cooldown_phone"] = time.time() + Config.OTP_RESEND_COOLDOWN_SECONDS
                        flash(f"6-digit SMS OTP sent to {info['masked_target']} via {info['channel']}.", "success")
                    except OtpRateLimitError as exc:
                        flash(str(exc), "warning")
                    except NotificationDeliveryError:
                        flash("Optional SMS verification is currently unavailable on this server. You can use Email & Dashboard normally.", "info")
            elif action == "verify_email":
                code = request.form.get("otp_code", "")
                ok, msg, _ = verify_otp(g.user["email"], "verify_email", code)
                if ok:
                    _update_self_user_safely(email_verified=True)
                    log_activity(g.user["user_id"], "EMAIL_VERIFIED", g.user["email"], "Verified email via OTP", _client_ip())
                    flash("Email address verified successfully!", "success")
                else:
                    flash(msg, "error")
            elif action == "verify_phone":
                code = request.form.get("otp_code", "")
                ok, msg, _ = _verify_submitted_otp(
                    g.user.get("phone_number", ""),
                    "verify_phone",
                    code,
                    phone_number=g.user.get("phone_number", ""),
                )
                if ok:
                    _update_self_user_safely(phone_verified=True)
                    log_activity(g.user["user_id"], "PHONE_VERIFIED", mask_contact(g.user.get("phone_number", "")), "Verified mobile via OTP", _client_ip())
                    flash("Mobile number verified successfully!", "success")
                else:
                    flash(msg, "error")
            return redirect(url_for("verify_contact_page"))

        now = time.time()
        email_cd = max(0, int(session.get("verify_cooldown_email", 0) - now))
        phone_cd = max(0, int(session.get("verify_cooldown_phone", 0) - now))
        return render_template(
            "verify_contact.html",
            user=g.user,
            masked_email=mask_contact(g.user["email"]),
            masked_phone=mask_contact(g.user.get("phone_number", "")),
            email_cooldown=email_cd,
            phone_cooldown=phone_cd,
            sandbox_mode=(g.notify.mode == "local_sandbox"),
        )

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password_page() -> Any:
        now = time.time()
        stage = "request"
        if session.get("fp_reset_success"):
            stage = "success"
            session.pop("fp_reset_success", None)
        elif session.get("fp_verified") and session.get("fp_user_id"):
            stage = "reset"
        elif session.get("fp_target") and session.get("fp_user_id"):
            stage = "verify_otp"

        if request.method == "POST":
            step = request.form.get("step", "request")
            if step == "restart":
                for k in ("fp_target", "fp_channel", "fp_user_id", "fp_verified", "fp_cooldown_until", "fp_reset_success"):
                    session.pop(k, None)
                return redirect(url_for("forgot_password_page"))

            if step == "request":
                identifier = (request.form.get("identifier") or "").strip()
                user = get_user_by_identifier(identifier)
                if not user:
                    flash("No registered account matches that email or mobile number.", "error")
                    return render_template("forgot_password.html", stage="request", identifier=identifier), 404
                if not user.get("is_active", True):
                    flash("This account is suspended. Contact an administrator.", "error")
                    return render_template("forgot_password.html", stage="request", identifier=identifier), 403

                channel = "email" if "@" in identifier else "sms"
                target = user["email"] if channel == "email" else user.get("phone_number", "")
                if not target:
                    flash("No phone number is linked to this account.", "error")
                    return render_template("forgot_password.html", stage="request", identifier=identifier), 400
                try:
                    info = _deliver_otp(user, target, channel, "forgot_password")
                except (OtpRateLimitError, NotificationDeliveryError) as exc:
                    flash(str(exc), "warning")
                    return render_template("forgot_password.html", stage="request", identifier=identifier), 429 if isinstance(exc, OtpRateLimitError) else 503

                session["fp_user_id"] = user["user_id"]
                session["fp_target"] = target
                session["fp_channel"] = channel
                session["fp_verified"] = False
                session["fp_cooldown_until"] = time.time() + Config.OTP_RESEND_COOLDOWN_SECONDS
                flash(f"6-digit OTP sent to {info['masked_target']} via {info['channel']}. Valid for 5 minutes.", "success")
                return redirect(url_for("forgot_password_page"))

            elif step == "resend":
                uid = session.get("fp_user_id")
                target = session.get("fp_target")
                channel = session.get("fp_channel", "email")
                user = get_user_by_id(uid) if uid else None
                if not user or not target:
                    flash("Password reset session expired. Please start again.", "error")
                    return redirect(url_for("forgot_password_page"))
                try:
                    info = _deliver_otp(user, target, channel, "forgot_password")
                    session["fp_cooldown_until"] = time.time() + Config.OTP_RESEND_COOLDOWN_SECONDS
                    flash(f"New 6-digit OTP sent to {info['masked_target']} via {info['channel']}.", "success")
                except (OtpRateLimitError, NotificationDeliveryError) as exc:
                    flash(str(exc), "warning")
                return redirect(url_for("forgot_password_page"))

            elif step == "verify_otp":
                target = session.get("fp_target", "")
                code = request.form.get("otp_code", "")
                ok, msg, _ = _verify_submitted_otp(
                    target,
                    "forgot_password",
                    code,
                    phone_number=(target if "@" not in target else ""),
                )
                if not ok:
                    flash(msg, "error")
                    return render_template(
                        "forgot_password.html",
                        stage="verify_otp",
                        masked_target=mask_contact(target),
                        channel=session.get("fp_channel", "email"),
                        cooldown=max(0, int(session.get("fp_cooldown_until", 0) - now)),
                        sandbox_mode=(Config.NOTIFY_MODE == "local_sandbox"),
                    ), 400
                session["fp_verified"] = True
                flash("OTP verified! Create your new password below.", "success")
                return redirect(url_for("forgot_password_page"))

            elif step == "reset":
                if not session.get("fp_verified") or not session.get("fp_user_id"):
                    flash("Please verify your OTP before resetting your password.", "error")
                    return redirect(url_for("forgot_password_page"))
                new_password = request.form.get("new_password") or ""
                confirm_password = request.form.get("confirm_password") or ""
                if len(new_password) < 8:
                    flash("New password must be at least 8 characters.", "error")
                    return render_template("forgot_password.html", stage="reset"), 400
                if new_password != confirm_password:
                    flash("Passwords do not match.", "error")
                    return render_template("forgot_password.html", stage="reset"), 400
                user = get_user_by_id(session["fp_user_id"])
                if not user:
                    flash("Account not found.", "error")
                    return redirect(url_for("forgot_password_page"))
                salt, pw_hash = hash_password(new_password)
                user["salt"] = salt
                user["password_hash"] = pw_hash
                update_user(user)
                increment_user_session_version(user["user_id"])
                log_activity(user["user_id"], "PASSWORD_RESET", user["email"], "Password reset completed via OTP verification", _client_ip())
                for k in ("fp_target", "fp_channel", "fp_user_id", "fp_verified", "fp_cooldown_until"):
                    session.pop(k, None)
                session["fp_reset_success"] = True
                flash("Your password has been reset successfully!", "success")
                return redirect(url_for("forgot_password_page"))

        return render_template(
            "forgot_password.html",
            stage=stage,
            masked_target=mask_contact(session.get("fp_target", "")),
            channel=session.get("fp_channel", "email"),
            cooldown=max(0, int(session.get("fp_cooldown_until", 0) - now)),
            sandbox_mode=(Config.NOTIFY_MODE == "local_sandbox"),
        )

    @app.route("/logout", methods=["GET", "POST"])
    def logout() -> Any:
        if g.user:
            log_activity(g.user["user_id"], "LOGOUT", g.user["email"], "User signed out", _client_ip())
        theme = session.get("theme", "dark")
        session.clear()
        session["theme"] = theme
        flash("You have been signed out securely.", "info")
        return redirect(url_for("landing_page"))

    @app.route("/dashboard")
    @web_login_required
    def dashboard_page() -> Any:
        _purge_due_expired_files(g.user["user_id"])
        active_view = request.args.get("view", "dashboard")
        if active_view not in {"dashboard", "files", "upload", "ai", "shared", "recent", "starred", "duplicates", "trash", "storage", "settings"}:
            active_view = "dashboard"
        stats = _compute_dashboard_stats(g.user)
        return render_template(
            "dashboard.html",
            stats=stats,
            initial_view=active_view,
            storage_pricing=get_storage_pricing(),
            default_sse_mode=get_s3_sse_mode(),
        )

    @app.route("/ai-assistant")
    @web_login_required
    def ai_assistant_page() -> Any:
        stats = _compute_dashboard_stats(g.user)
        return render_template(
            "ai_assistant.html",
            stats=stats,
            ai_external_enabled=bool(Config.AI_API_KEY),
            ai_max_attachment_mb=Config.AI_MAX_ATTACHMENT_MB,
        )

    # ------------------------------------------------------------------
    # Private Admin Portal Routes (Main Admin Login + OTP + One-Time Setup + Console)
    # ------------------------------------------------------------------
    @app.route("/admin/setup", methods=["GET", "POST"])
    def admin_setup_page() -> Any:
        if not _main_admin_setup_available():
            flash("Main Admin setup is already locked.", "error")
            return redirect(url_for("login_page")), 403

        existing_acct = get_user_by_email(Config.MAIN_ADMIN_EMAIL)
        stage = "verify" if session.get("pending_admin_setup_email") else "request"
        if request.method == "POST":
            step = request.form.get("step", "send_otp")
            if step == "cancel":
                session.pop("pending_admin_setup_email", None)
                return redirect(url_for("admin_setup_page"))

            if step == "send_otp":
                email = (request.form.get("email") or "").strip().lower()
                if email != Config.MAIN_ADMIN_EMAIL:
                    log_activity(None, "ADMIN_SETUP_DENIED", email, "Unauthorized email attempted one-time admin setup", _client_ip(), "BLOCKED")
                    flash("Access denied: this email is not authorized for Main Admin setup.", "error")
                    return render_template("admin_setup.html", stage="request", existing_account=bool(existing_acct)), 403
                if existing_acct:
                    pw = request.form.get("password") or ""
                    if not verify_password(pw, existing_acct["salt"], existing_acct["password_hash"]):
                        flash("Incorrect existing account password.", "error")
                        return render_template("admin_setup.html", stage="request", existing_account=True), 401
                try:
                    plain_otp = issue_admin_setup_otp(email)
                    delivery = g.notify.send_email_otp(email, plain_otp, "admin_setup")
                    if delivery.get("status") == "skipped":
                        delete_admin_setup_otp()
                        raise NotificationDeliveryError("Email OTP provider is not configured.")
                    info = {"masked_target": mask_contact(email), **delivery}
                except NotificationDeliveryError as exc:
                    flash(str(exc), "warning")
                    return render_template("admin_setup.html", stage="request", existing_account=bool(existing_acct)), 503
                session["pending_admin_setup_email"] = email
                flash(f"Ownership verification OTP sent to {info['masked_target']}.", "info")
                return redirect(url_for("admin_setup_page"))

            if step == "complete":
                setup_email = session.get("pending_admin_setup_email")
                if setup_email != Config.MAIN_ADMIN_EMAIL:
                    session.pop("pending_admin_setup_email", None)
                    return redirect(url_for("admin_setup_page"))
                code = request.form.get("otp_code", "")
                ok, msg = verify_admin_setup_otp(setup_email, code)
                if not ok:
                    flash(msg, "error")
                    return render_template(
                        "admin_setup.html",
                        stage="verify",
                        masked_email=mask_contact(setup_email),
                        existing_account=bool(existing_acct),
                    ), 401
                if existing_acct:
                    existing_acct["is_admin"] = True
                    existing_acct["role"] = "Main Admin"
                    existing_acct["email_verified"] = True
                    admin_user = update_user(existing_acct)
                else:
                    full_name = (request.form.get("full_name") or "Main Administrator").strip()
                    phone_raw = (request.form.get("phone_number") or "").strip()
                    pw = request.form.get("password") or ""
                    cpw = request.form.get("confirm_password") or ""
                    if len(pw) < 8 or pw != cpw:
                        flash("Password must be at least 8 characters and match confirmation.", "error")
                        return render_template("admin_setup.html", stage="verify", masked_email=mask_contact(setup_email), existing_account=False), 400
                    admin_user = create_user(
                        full_name=full_name,
                        email=Config.MAIN_ADMIN_EMAIL,
                        password=pw,
                        phone_number=phone_raw,
                        role="Main Admin",
                        is_admin=True,
                        email_verified=True,
                        phone_verified=bool(phone_raw),
                        two_factor_enabled=True,
                    )
                if not any(f["path"] == "/Admin Reports" for f in list_user_folders(admin_user["user_id"], include_admin_folders=True)):
                    create_folder(admin_user["user_id"], "Admin Reports", "/Admin Reports", "/")
                session.pop("pending_admin_setup_email", None)
                _start_user_session(admin_user, portal_mode="admin", remember=True)
                log_activity(admin_user["user_id"], "MAIN_ADMIN_ACTIVATED", admin_user["email"], "Completed verified one-time Main Admin setup", _client_ip())
                flash("Main Admin role verified and activated.", "success")
                return redirect(url_for("admin_dashboard_page"))

        return render_template(
            "admin_setup.html",
            stage=stage,
            masked_email=mask_contact(Config.MAIN_ADMIN_EMAIL) if stage == "verify" else "",
            existing_account=bool(existing_acct),
        )

    @app.route("/api/admin/setup", methods=["POST"])
    def api_admin_setup() -> Any:
        if not _main_admin_setup_available():
            return jsonify({"error": "Main Admin setup is already locked."}), 403
        data = request.get_json(silent=True) or {}
        step = (data.get("step") or "send_otp").strip().lower()
        email = (data.get("email") or "").strip().lower()
        existing_acct = get_user_by_email(Config.MAIN_ADMIN_EMAIL)
        if step == "send_otp":
            if email != Config.MAIN_ADMIN_EMAIL:
                return jsonify({"error": "Access denied: unauthorized account."}), 403
            if existing_acct:
                pw = data.get("password") or ""
                if not verify_password(pw, existing_acct["salt"], existing_acct["password_hash"]):
                    return jsonify({"error": "Incorrect existing account password."}), 401
            plain_otp = issue_admin_setup_otp(email)
            delivery = g.notify.send_email_otp(email, plain_otp, "admin_setup")
            if delivery.get("status") == "skipped":
                delete_admin_setup_otp()
                return jsonify({"error": "Email OTP provider not configured."}), 503
            session["pending_admin_setup_email"] = email
            return jsonify({"ok": True, "masked_target": mask_contact(email), "existing_account": bool(existing_acct)})
        if step == "complete":
            setup_email = session.get("pending_admin_setup_email") or email
            if setup_email != Config.MAIN_ADMIN_EMAIL:
                return jsonify({"error": "Access denied: unauthorized account."}), 403
            ok, msg = verify_admin_setup_otp(setup_email, str(data.get("otp_code") or ""))
            if not ok:
                return jsonify({"error": msg}), 401
            if existing_acct:
                existing_acct["is_admin"] = True
                existing_acct["role"] = "Main Admin"
                existing_acct["email_verified"] = True
                admin_user = update_user(existing_acct)
            else:
                pw = data.get("password") or ""
                cpw = data.get("confirm_password") or ""
                if len(pw) < 8 or pw != cpw:
                    return jsonify({"error": "Valid strong password (>=8 chars) and confirmation required."}), 400
                admin_user = create_user(
                    full_name=(data.get("full_name") or "Main Administrator").strip(),
                    email=Config.MAIN_ADMIN_EMAIL,
                    password=pw,
                    phone_number=(data.get("phone_number") or "").strip(),
                    role="Main Admin",
                    is_admin=True,
                    email_verified=True,
                    phone_verified=False,
                    two_factor_enabled=True,
                )
            if not any(f["path"] == "/Admin Reports" for f in list_user_folders(admin_user["user_id"], include_admin_folders=True)):
                create_folder(admin_user["user_id"], "Admin Reports", "/Admin Reports", "/")
            session.pop("pending_admin_setup_email", None)
            _start_user_session(admin_user, portal_mode="admin", remember=bool(data.get("remember_me", False)))
            g.user = admin_user
            log_activity(admin_user["user_id"], "MAIN_ADMIN_ACTIVATED", admin_user["email"], "Completed verified one-time Main Admin setup via API", _client_ip())
            return jsonify({"ok": True, "user": _serialize_user(admin_user)}), 201
        return jsonify({"error": "Unsupported setup step"}), 400

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login_page() -> Any:
        if g.user and _is_authorized_main_admin(g.user):
            return redirect(url_for("admin_dashboard_page"))
        if g.user:
            return redirect(url_for("dashboard_page"))
        return redirect(url_for("login_page"))

    @app.route("/admin")
    @admin_web_required
    def admin_dashboard_page() -> Any:
        return render_template("admin.html")

    @app.route("/share/<token>", methods=["GET", "POST"])
    def public_share_page(token: str) -> Any:
        share = get_share_record(token)
        if not share:
            return render_template("share.html", error="Share link not found.", share=None, file=None), 404
        file_doc = get_file_record(share["file_id"])
        if not file_doc or file_doc.get("is_deleted"):
            return render_template("share.html", error="The shared file is no longer available.", share=None, file=None), 404
        expired = share.get("expires_at", 0) < time.time()
        revoked = bool(share.get("is_revoked"))
        limit_hit = share.get("max_downloads") is not None and share.get("download_count", 0) >= share["max_downloads"]
        error = None
        if revoked:
            error = "This share link was revoked by the owner."
        elif expired:
            error = "This time-limited pre-signed share link has expired."
        elif limit_hit:
            error = "Maximum download limit reached for this share link."

        unlocked = not share.get("has_password") or session.get(f"share_unlocked_{token}") is True
        if request.method == "POST" and share.get("has_password") and not error:
            cand = request.form.get("share_password") or ""
            if verify_share_password(share, cand):
                session[f"share_unlocked_{token}"] = True
                unlocked = True
            else:
                flash("Incorrect share password.", "error")

        return render_template("share.html", error=error, share=share, file=_serialize_file(file_doc), unlocked=unlocked)

    @app.route("/share/<token>/download")
    def public_share_download(token: str) -> Any:
        share = get_share_record(token)
        if not share:
            return jsonify({"error": "Share link not found"}), 404
        file_doc = get_file_record(share["file_id"])
        if not file_doc or file_doc.get("is_deleted"):
            return jsonify({"error": "File unavailable"}), 404
        if share.get("is_revoked") or share.get("expires_at", 0) < time.time():
            return jsonify({"error": "Share link expired or revoked"}), 403
        if share.get("max_downloads") is not None and share.get("download_count", 0) >= share["max_downloads"]:
            return jsonify({"error": "Download limit exceeded"}), 403
        if share.get("has_password") and session.get(f"share_unlocked_{token}") is not True:
            cand = request.args.get("password") or ""
            if not verify_share_password(share, cand):
                return jsonify({"error": "Share password required"}), 403
        if share.get("permission") == "view" and request.args.get("inline") != "1":
            return jsonify({"error": "Owner restricted this link to view-only permission"}), 403

        share["download_count"] = int(share.get("download_count", 0)) + 1
        update_share_record(share)
        increment_file_download(file_doc["file_id"])
        log_activity(file_doc["owner_id"], "SHARE_DOWNLOAD", file_doc["file_name"], f"Public share downloaded ({share['download_count']})", _client_ip())

        url = g.s3.generate_presigned_get_url(
            s3_key=file_doc["s3_key"],
            filename=file_doc["file_name"],
            version_id=file_doc.get("version_id"),
            expires_in=120,
            base_url=request.host_url.rstrip("/"),
            inline=(request.args.get("inline") == "1"),
        )
        return redirect(url)

    # ------------------------------------------------------------------
    # REST API: Health, Contact & Theme
    # ------------------------------------------------------------------
    @app.route("/api/health", methods=["GET"])
    def api_health() -> Any:
        db_h = get_database_health()
        sys_h = get_system_health()
        return jsonify(
            {
                "status": "ok" if db_h["status"] == "Healthy" else "degraded",
                "app": Config.APP_NAME,
                "storage_mode": g.s3.mode,
                "db_mode": Config.get_db_mode(),
                "supabase_configured": bool(Config.SUPABASE_URL or Config.SUPABASE_DB_URL or Config.DATABASE_URL.startswith("postgres")),
                "bucket_name": g.s3.bucket_name,
                "aws_region": Config.AWS_REGION,
                "boto3_available": BOTO3_AVAILABLE,
                "wsgi_server": os.environ.get("CLOUDVAULT_WSGI_SERVER", "waitress"),
                "uptime_seconds": sys_h["uptime_seconds"],
                "db_health": {"status": db_h["status"], "latency_ms": db_h["latency_ms"], "journal_mode": db_h["journal_mode"]},
            }
        )

    @app.route("/api/contact", methods=["POST"])
    def api_contact() -> Any:
        data = request.get_json(silent=True) or request.form
        name = (data.get("name") or "").strip()
        email = (data.get("email") or "").strip()
        subject = (data.get("subject") or "General Inquiry").strip()
        message = (data.get("message") or "").strip()
        if len(name) < 2 or not _is_valid_email(email) or len(message) < 5:
            return jsonify({"error": "Please provide a valid name, email, and message."}), 400
        saved = save_contact_message(name, email, subject, message)
        return jsonify({"message": "Thank you! Your message has been received.", "id": saved["msg_id"]}), 201

    @app.route("/api/theme", methods=["POST"])
    def api_toggle_theme() -> Any:
        data = request.get_json(silent=True) or {}
        requested = data.get("theme")
        current = session.get("theme", "dark")
        new_theme = requested if requested in ("dark", "light") else ("light" if current == "dark" else "dark")
        session["theme"] = new_theme
        if g.user:
            g.user["theme_pref"] = new_theme
            update_user(g.user)
        return jsonify({"theme": new_theme})

    # ------------------------------------------------------------------
    # REST API: Authentication & User Settings
    # ------------------------------------------------------------------
    @app.route("/api/auth/register", methods=["POST"])
    def api_register() -> Any:
        data = request.get_json(silent=True) or {}
        full_name = (data.get("full_name") or "").strip()
        email = (data.get("email") or "").strip().lower()
        phone_number = normalize_phone(data.get("phone_number") or "")
        password = data.get("password") or ""
        confirm_password = data.get("confirm_password", password)

        if len(full_name) < 2:
            return jsonify({"error": "Full name must be at least 2 characters"}), 400
        if not _is_valid_email(email):
            return jsonify({"error": "Valid email address required"}), 400
        if not is_valid_phone(phone_number):
            return jsonify({"error": "Valid mobile number required (e.g., +919876543210)"}), 400
        if len(password) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400
        if password != confirm_password:
            return jsonify({"error": "Passwords do not match"}), 400
        if get_user_by_email(email):
            return jsonify({"error": "Email already registered"}), 409
        if get_user_by_phone(phone_number):
            return jsonify({"error": "Mobile number already registered"}), 409

        user = create_user(
            full_name=full_name,
            email=email,
            password=password,
            phone_number=phone_number,
            role="Cloud User",
            is_admin=False,
            email_verified=False,
            phone_verified=False,
        )
        create_folder(user["user_id"], "My Documents", "/My Documents", "/")
        log_activity(user["user_id"], "REGISTER", email, f"Linked email & mobile {mask_contact(phone_number)}", _client_ip())

        _start_user_session(user, portal_mode="user", remember=False)
        g.user = user
        return jsonify({"user": _serialize_user(user)}), 201

    @app.route("/auth/google/login", methods=["GET"])
    def google_oauth_login() -> Any:
        if g.user:
            return redirect(url_for("admin_dashboard_page") if g.user.get("is_admin") else url_for("dashboard_page"))

        creds = get_google_oauth_config()
        callback_url = url_for("google_oauth_callback", _external=True)

        if creds.get("client_id") and creds.get("client_secret"):
            state = secrets.token_urlsafe(24)
            session["google_oauth_state"] = state
            params = urllib.parse.urlencode({
                "client_id": creds["client_id"],
                "redirect_uri": callback_url,
                "response_type": "code",
                "scope": "openid email profile",
                "state": state,
                "prompt": "select_account",
                "access_type": "online",
            })
            return redirect(f"https://accounts.google.com/o/oauth2/v2/auth?{params}")

        if _is_supabase_google_enabled():
            params = urllib.parse.urlencode({
                "provider": "google",
                "redirect_to": callback_url,
            })
            return redirect(f"{Config.SUPABASE_URL.rstrip('/')}/auth/v1/authorize?{params}")

        flash(
            "Google Sign-In requires Google OAuth credentials (GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET) or enabling the Google provider in Supabase Auth.",
            "warning",
        )
        return redirect(url_for("login_page"))

    @app.route("/auth/google/callback", methods=["GET"])
    def google_oauth_callback() -> Any:
        err = (request.args.get("error_description") or request.args.get("error") or "").strip()
        if err:
            flash(f"Google sign-in was cancelled or denied: {err}", "warning")
            return redirect(url_for("login_page"))

        code = (request.args.get("code") or "").strip()
        state = (request.args.get("state") or "").strip()
        expected_state = session.pop("google_oauth_state", None)

        if code and expected_state:
            if not state or not secrets.compare_digest(state, expected_state):
                flash("Invalid Google OAuth state token. Please try signing in again.", "error")
                return redirect(url_for("login_page")), 400

            creds = get_google_oauth_config()
            if not (creds.get("client_id") and creds.get("client_secret")):
                flash("Google OAuth credentials are not configured.", "error")
                return redirect(url_for("login_page")), 503

            callback_url = url_for("google_oauth_callback", _external=True)
            token_body = urllib.parse.urlencode({
                "code": code,
                "client_id": creds["client_id"],
                "client_secret": creds["client_secret"],
                "redirect_uri": callback_url,
                "grant_type": "authorization_code",
            }).encode("utf-8")
            try:
                tok_req = urllib.request.Request(
                    "https://oauth2.googleapis.com/token",
                    data=token_body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    method="POST",
                )
                with urllib.request.urlopen(tok_req, timeout=12) as tok_resp:
                    tok_data = json.loads(tok_resp.read().decode("utf-8"))
                access_token = (tok_data.get("access_token") or "").strip()
                if not access_token:
                    raise ValueError("Missing Google access token")

                info_req = urllib.request.Request(
                    "https://openidconnect.googleapis.com/v1/userinfo",
                    headers={"Authorization": f"Bearer {access_token}"},
                )
                with urllib.request.urlopen(info_req, timeout=10) as info_resp:
                    profile = json.loads(info_resp.read().decode("utf-8"))
                if not profile.get("email_verified"):
                    flash("Google account email must be verified before signing in.", "error")
                    return redirect(url_for("login_page")), 403

                user, dest = _complete_google_sign_in(
                    profile.get("email", ""),
                    profile.get("name", ""),
                    provider="google_oauth",
                )
                flash(f"Signed in with Google as {user['full_name']}.", "success")
                return redirect(dest)
            except PermissionError as exc:
                flash(str(exc), "error")
                return redirect(url_for("login_page")), 403
            except Exception as exc:
                flash(f"Google sign-in failed: {exc}", "error")
                return redirect(url_for("login_page")), 400

        # Fallback for Supabase Auth implicit fragment (#access_token=...) redirect
        return render_template("oauth_callback.html")

    @app.route("/api/auth/supabase-oauth", methods=["POST"])
    def api_supabase_oauth_verify() -> Any:
        data = request.get_json(silent=True) or {}
        access_token = (data.get("access_token") or "").strip()
        if not access_token:
            return jsonify({"error": "Missing OAuth access token"}), 400
        if not (Config.SUPABASE_URL and Config.SUPABASE_ANON_KEY):
            return jsonify({"error": "Supabase Auth is not configured"}), 503

        try:
            req = urllib.request.Request(
                f"{Config.SUPABASE_URL.rstrip('/')}/auth/v1/user",
                headers={
                    "apikey": Config.SUPABASE_ANON_KEY,
                    "Authorization": f"Bearer {access_token}",
                },
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                sb_user = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return jsonify({"error": f"Invalid or expired Google session ({exc.code})"}), 401
        except Exception as exc:
            return jsonify({"error": f"Could not verify Google session with Supabase: {exc}"}), 502

        email = (sb_user.get("email") or "").strip().lower()
        meta = sb_user.get("user_metadata") or {}
        confirmed = bool(sb_user.get("email_confirmed_at") or meta.get("email_verified"))
        if not email or not confirmed:
            return jsonify({"error": "Verified Google email address is required."}), 403

        full_name = meta.get("full_name") or meta.get("name") or ""
        try:
            user, dest = _complete_google_sign_in(email, full_name, provider="supabase_google")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify({"user": _serialize_user(user), "redirect_to": dest})

    @app.route("/api/auth/check-email", methods=["POST"])
    def api_check_email() -> Any:
        data = request.get_json(silent=True) or {}
        email = (data.get("email") or "").strip().lower()
        if not email or not _is_valid_email(email):
            return jsonify({"valid": False, "registered": False, "is_admin": False, "dual_portal": False, "email": email}), 200
        user = get_user_by_email(email)
        return jsonify({
            "valid": True,
            "registered": bool(user),
            "is_admin": False,
            "dual_portal": False,
            "email": email,
        })

    @app.route("/api/auth/login", methods=["POST"])
    def api_login() -> Any:
        data = request.get_json(silent=True) or {}
        email = (data.get("email") or "").strip().lower()
        password = data.get("password") or ""
        remember = bool(data.get("remember_me", True))

        allowed, retry_after = check_login_rate_limit(email)
        if not allowed:
            return jsonify({"error": f"Too many failed login attempts. Try again in {retry_after}s.", "retry_after": retry_after}), 429

        user = get_user_by_email(email)
        if not user:
            record_login_attempt(None, email, _client_ip(), _user_agent(), status="FAILED")
            return jsonify({
                "error": "Email is not registered. Please create an account first.",
                "code": "EMAIL_NOT_REGISTERED",
                "registered": False,
            }), 401
        if not verify_password(password, user["salt"], user["password_hash"]):
            record_login_attempt(user["user_id"], email, _client_ip(), _user_agent(), status="FAILED")
            log_activity(user["user_id"], "LOGIN_FAILED", email, "Invalid credentials via API", _client_ip(), "BLOCKED")
            return jsonify({"error": "Invalid email or password", "registered": True}), 401
        if not user.get("is_active", True):
            return jsonify({"error": "Account suspended by administrator"}), 403

        if user.get("two_factor_enabled") and _login_requires_email_otp():
            try:
                info = _deliver_otp(user, user["email"], "email", "user_2fa")
            except OtpRateLimitError as exc:
                return jsonify({"error": str(exc), "retry_after": exc.retry_after}), 429
            except NotificationDeliveryError as exc:
                return jsonify({"error": str(exc)}), 503
            session["pending_user_uid"] = user["user_id"]
            session["pending_user_remember"] = remember
            return jsonify({"two_factor_required": True, "channel": info["channel"], "masked_target": info["masked_target"]})

        is_admin_dest = _complete_user_login(user, remember=remember)
        user_view = user if is_admin_dest else ({**user, "is_admin": False, "role": "Cloud User", "role_type": "user"} if user.get("is_admin") else user)
        g.user = user_view
        return jsonify({"user": _serialize_user(user_view), "redirect_to": "/admin" if is_admin_dest else "/dashboard"})

    @app.route("/api/auth/verify-2fa", methods=["POST"])
    def api_verify_user_2fa() -> Any:
        pending_uid = session.get("pending_user_uid")
        if not pending_uid:
            return jsonify({"error": "No pending 2FA session"}), 400
        u = get_user_by_id(pending_uid)
        if not u:
            return jsonify({"error": "User not found"}), 404
        data = request.get_json(silent=True) or {}
        ok, msg, _ = _verify_submitted_otp(u["email"], "user_2fa", data.get("otp_code", ""), phone_number=u.get("phone_number", ""))
        if not ok:
            return jsonify({"error": msg}), 401
        remember = bool(session.get("pending_user_remember", True))
        is_admin_dest = _complete_user_login(u, remember=remember)
        user_view = u if is_admin_dest else ({**u, "is_admin": False, "role": "Cloud User", "role_type": "user"} if u.get("is_admin") else u)
        g.user = user_view
        return jsonify({"user": _serialize_user(user_view), "redirect_to": "/admin" if is_admin_dest else "/dashboard"})

    @app.route("/api/admin/auth/login", methods=["POST"])
    def api_admin_login_step1() -> Any:
        data = request.get_json(silent=True) or {}
        email = (data.get("email") or "").strip().lower()
        password = data.get("password") or ""
        remember = bool(data.get("remember_me", True))

        allowed, retry_after = check_login_rate_limit(f"admin:{email}")
        if not allowed:
            return jsonify({"error": f"Too many failed administrator login attempts. Try again in {retry_after}s.", "retry_after": retry_after}), 429

        user = get_user_by_email(email)
        if email != Config.MAIN_ADMIN_EMAIL or not _is_authorized_main_admin(user):
            if user:
                record_login_attempt(user["user_id"], email, _client_ip(), _user_agent(), status="FAILED")
                log_activity(user["user_id"], "ADMIN_LOGIN_DENIED", email, "Non-authorized account attempted admin API login", _client_ip(), "BLOCKED")
            else:
                record_login_attempt(None, email, _client_ip(), _user_agent(), status="FAILED")
            return jsonify({"error": "Forbidden: unauthorized account"}), 403
        if not verify_password(password, user["salt"], user["password_hash"]):
            record_login_attempt(user["user_id"], email, _client_ip(), _user_agent(), status="FAILED")
            log_activity(user["user_id"], "ADMIN_LOGIN_FAILED", email, "Invalid admin password via API", _client_ip(), "BLOCKED")
            return jsonify({"error": "Invalid administrator credentials"}), 401
        if not user.get("is_active", True):
            return jsonify({"error": "Administrator account inactive"}), 403

        if _login_requires_email_otp():
            try:
                info = _deliver_otp(user, user["email"], "email", "admin_login")
            except OtpRateLimitError as exc:
                return jsonify({"error": str(exc), "retry_after": exc.retry_after}), 429
            except NotificationDeliveryError as exc:
                return jsonify({"error": str(exc)}), 503

            session["pending_admin_uid"] = user["user_id"]
            session["pending_admin_remember"] = remember
            return jsonify({"otp_required": True, "channel": info["channel"], "masked_target": info["masked_target"]})

        if not any(f["path"] == "/Admin Reports" for f in list_user_folders(user["user_id"], include_admin_folders=True)):
            create_folder(user["user_id"], "Admin Reports", "/Admin Reports", "/")
        _start_user_session(user, portal_mode="admin", remember=remember)
        g.user = user
        log_activity(user["user_id"], "ADMIN_LOGIN", user["email"], "Admin signed in via API credentials", _client_ip())
        return jsonify({"otp_required": False, "user": _serialize_user(user)})

    @app.route("/api/admin/auth/verify-otp", methods=["POST"])
    def api_admin_verify_otp() -> Any:
        pending_uid = session.get("pending_admin_uid")
        if not pending_uid:
            return jsonify({"error": "No pending admin login session"}), 400
        admin_user = get_user_by_id(pending_uid)
        if not _is_authorized_main_admin(admin_user):
            return jsonify({"error": "Invalid admin session"}), 403

        data = request.get_json(silent=True) or {}
        code = data.get("otp_code", "")
        ok, msg, _ = _verify_submitted_otp(
            admin_user["email"],
            "admin_login",
            code,
            phone_number=admin_user.get("phone_number", ""),
        )
        if not ok:
            log_activity(admin_user["user_id"], "ADMIN_OTP_FAILED", admin_user["email"], msg, _client_ip(), "BLOCKED")
            return jsonify({"error": msg}), 401

        remember = bool(session.get("pending_admin_remember", False))
        if not any(f["path"] == "/Admin Reports" for f in list_user_folders(admin_user["user_id"], include_admin_folders=True)):
            create_folder(admin_user["user_id"], "Admin Reports", "/Admin Reports", "/")
        _start_user_session(admin_user, portal_mode="admin", remember=remember)
        g.user = admin_user
        log_activity(admin_user["user_id"], "ADMIN_LOGIN", admin_user["email"], "Admin signed in via API with OTP", _client_ip())
        return jsonify({"user": _serialize_user(admin_user)})

    @app.route("/api/auth/send-verification-otp", methods=["POST"])
    @api_login_required
    def api_send_verification_otp() -> Any:
        data = request.get_json(silent=True) or {}
        channel = (data.get("channel") or "email").lower()
        if channel == "sms":
            target = g.user.get("phone_number", "")
            if not target:
                return jsonify({"error": "No mobile number linked to your account"}), 400
            purpose = "verify_phone"
        else:
            channel = "email"
            target = g.user["email"]
            purpose = "verify_email"
        try:
            info = _deliver_otp(g.user, target, channel, purpose)
        except OtpRateLimitError as exc:
            return jsonify({"error": str(exc), "retry_after": exc.retry_after}), 429
        except NotificationDeliveryError as exc:
            return jsonify({"error": str(exc)}), 503
        return jsonify({"message": f"6-digit OTP sent to {info['masked_target']} via {info['channel']}", **info})

    @app.route("/api/auth/verify-contact-otp", methods=["POST"])
    @api_login_required
    def api_verify_contact_otp() -> Any:
        data = request.get_json(silent=True) or {}
        channel = (data.get("channel") or "email").lower()
        code = data.get("otp_code", "")
        if channel == "sms":
            target = g.user.get("phone_number", "")
            purpose = "verify_phone"
        else:
            target = g.user["email"]
            purpose = "verify_email"

        ok, msg, _ = _verify_submitted_otp(
            target,
            purpose,
            code,
            phone_number=(target if channel == "sms" else ""),
        )
        if not ok:
            return jsonify({"error": msg}), 400

        if channel == "sms":
            _update_self_user_safely(phone_verified=True)
            create_notification(g.user["user_id"], "security", "Mobile Number Verified", "Your mobile number was verified via OTP.")
            log_activity(g.user["user_id"], "PHONE_VERIFIED", mask_contact(target), "Verified mobile via OTP", _client_ip())
        else:
            _update_self_user_safely(email_verified=True)
            create_notification(g.user["user_id"], "security", "Email Verified", "Your email address was verified via OTP.")
            log_activity(g.user["user_id"], "EMAIL_VERIFIED", target, "Verified email via OTP", _client_ip())
        return jsonify({"message": msg, "user": _serialize_user(g.user)})

    @app.route("/api/auth/logout", methods=["POST"])
    def api_logout() -> Any:
        if g.user:
            log_activity(g.user["user_id"], "LOGOUT", g.user["email"], "Signed out via API", _client_ip())
        session.clear()
        return jsonify({"ok": True})

    @app.route("/api/auth/logout-all", methods=["POST"])
    @api_login_required
    def api_logout_all_sessions() -> Any:
        new_ver = increment_user_session_version(g.user["user_id"])
        log_activity(
            g.user["user_id"],
            "LOGOUT_ALL_SESSIONS",
            g.user["email"],
            f"Revoked all active sessions (session_version={new_ver})",
            _client_ip(),
        )
        session.clear()
        return jsonify({"ok": True, "message": "Signed out from all active devices and sessions.", "session_version": new_ver})

    @app.route("/api/auth/me", methods=["GET"])
    @api_login_required
    def api_me() -> Any:
        _purge_due_expired_files(g.user["user_id"])
        return jsonify({"user": _serialize_user(g.user)})

    @app.route("/api/auth/forgot-password/request", methods=["POST"])
    def api_forgot_password_request() -> Any:
        data = request.get_json(silent=True) or {}
        identifier = (data.get("identifier") or data.get("email") or "").strip()
        user = get_user_by_identifier(identifier)
        if not user:
            return jsonify({"error": "No account found for that email or mobile number"}), 404
        channel = "email" if "@" in identifier else "sms"
        target = user["email"] if channel == "email" else user.get("phone_number", "")
        if not target:
            return jsonify({"error": "No mobile number linked to this account"}), 400
        try:
            info = _deliver_otp(user, target, channel, "forgot_password")
        except OtpRateLimitError as exc:
            return jsonify({"error": str(exc), "retry_after": exc.retry_after}), 429
        except NotificationDeliveryError as exc:
            return jsonify({"error": str(exc)}), 503

        session["fp_user_id"] = user["user_id"]
        session["fp_target"] = target
        session["fp_channel"] = channel
        session["fp_verified"] = False
        return jsonify({"message": f"OTP sent to {info['masked_target']} via {info['channel']}", "channel": info["channel"], "masked_target": info["masked_target"]})

    @app.route("/api/auth/forgot-password/verify", methods=["POST"])
    def api_forgot_password_verify() -> Any:
        target = session.get("fp_target")
        if not target:
            return jsonify({"error": "No active password reset session"}), 400
        data = request.get_json(silent=True) or {}
        code = data.get("otp_code", "")
        ok, msg, _ = _verify_submitted_otp(
            target,
            "forgot_password",
            code,
            phone_number=(target if "@" not in target else ""),
        )
        if not ok:
            return jsonify({"error": msg}), 400
        session["fp_verified"] = True
        return jsonify({"verified": True, "message": msg})

    @app.route("/api/auth/forgot-password/reset", methods=["POST"])
    def api_forgot_password_reset() -> Any:
        if not session.get("fp_verified") or not session.get("fp_user_id"):
            return jsonify({"error": "OTP verification required before resetting password"}), 403
        data = request.get_json(silent=True) or {}
        new_pw = data.get("new_password") or ""
        confirm_pw = data.get("confirm_password", new_pw)
        if len(new_pw) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400
        if new_pw != confirm_pw:
            return jsonify({"error": "Passwords do not match"}), 400
        user = get_user_by_id(session["fp_user_id"])
        if not user:
            return jsonify({"error": "User not found"}), 404
        salt, pw_hash = hash_password(new_pw)
        user["salt"] = salt
        user["password_hash"] = pw_hash
        update_user(user)
        increment_user_session_version(user["user_id"])
        log_activity(user["user_id"], "PASSWORD_RESET", user["email"], "Password reset via OTP API", _client_ip())
        for k in ("fp_target", "fp_channel", "fp_user_id", "fp_verified"):
            session.pop(k, None)
        return jsonify({"message": "Password reset successfully."})

    @app.route("/api/settings/profile", methods=["PATCH"])
    @api_login_required
    def api_update_profile() -> Any:
        data = request.get_json(silent=True) or {}
        full_name = (data.get("full_name") or g.user["full_name"]).strip()
        role = (data.get("role") or g.user.get("role", "Cloud User")).strip()
        theme_pref = data.get("theme_pref", g.user.get("theme_pref", "dark"))
        if len(full_name) < 2:
            return jsonify({"error": "Full name must be at least 2 characters"}), 400
        fields: Dict[str, Any] = {"full_name": full_name, "role": role[:60]}
        if "phone_number" in data and data["phone_number"]:
            new_phone = normalize_phone(data["phone_number"])
            if not is_valid_phone(new_phone):
                return jsonify({"error": "Valid mobile number required"}), 400
            if new_phone != g.user.get("phone_number", ""):
                other = get_user_by_phone(new_phone)
                if other and other["user_id"] != g.user["user_id"]:
                    return jsonify({"error": "Mobile number already linked to another account"}), 409
                fields["phone_number"] = new_phone
                fields["phone_verified"] = False
        if "two_factor_enabled" in data:
            fields["two_factor_enabled"] = bool(data["two_factor_enabled"])
        if theme_pref in ("dark", "light"):
            fields["theme_pref"] = theme_pref
            session["theme"] = theme_pref
        _update_self_user_safely(**fields)
        log_activity(g.user["user_id"], "PROFILE_UPDATED", g.user["email"], "Updated profile settings", _client_ip())
        return jsonify({"user": _serialize_user(g.user)})

    @app.route("/api/settings/password", methods=["POST"])
    @api_login_required
    def api_change_password() -> Any:
        data = request.get_json(silent=True) or {}
        current_pw = data.get("current_password") or ""
        new_pw = data.get("new_password") or ""
        confirm_pw = data.get("confirm_password", new_pw)
        if not verify_password(current_pw, g.user["salt"], g.user["password_hash"]):
            return jsonify({"error": "Current password is incorrect"}), 400
        if len(new_pw) < 8:
            return jsonify({"error": "New password must be at least 8 characters"}), 400
        if new_pw != confirm_pw:
            return jsonify({"error": "New passwords do not match"}), 400
        salt, pw_hash = hash_password(new_pw)
        _update_self_user_safely(salt=salt, password_hash=pw_hash)
        session["session_version"] = increment_user_session_version(g.user["user_id"])
        create_notification(g.user["user_id"], "security", "Password Changed", "Your CloudVault account password was updated.")
        log_activity(g.user["user_id"], "PASSWORD_CHANGED", g.user["email"], "Account password changed", _client_ip())
        return jsonify({"message": "Password updated successfully."})

    # ------------------------------------------------------------------
    # REST API: Dashboard Summary
    # ------------------------------------------------------------------
    @app.route("/api/dashboard", methods=["GET"])
    @api_login_required
    def api_dashboard() -> Any:
        return jsonify(_compute_dashboard_stats(g.user))

    # ------------------------------------------------------------------
    # REST API: Folders
    # ------------------------------------------------------------------
    @app.route("/api/folders", methods=["GET"])
    @api_login_required
    def api_list_folders() -> Any:
        is_admin = bool(g.user.get("is_admin"))
        folders = list_user_folders(g.user["user_id"], include_admin_folders=is_admin)
        team_folders = list_team_folders(include_admin_folders=is_admin)
        return jsonify({
            "folders": folders,
            "team_folders": team_folders,
            "is_admin": is_admin,
            "drive_label": "Root Drive" if is_admin else "Personal Drive",
        })

    @app.route("/api/folders", methods=["POST"])
    @api_login_required
    def api_create_folder() -> Any:
        is_admin = bool(g.user.get("is_admin"))
        data = request.get_json(silent=True) or {}
        raw_name = (data.get("name") or "").strip()
        try:
            parent_path = _authorize_folder_path(data.get("parent_path", "/"), require_exists=True, action="create_subfolder")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        is_team = bool(data.get("is_team", False))
        clean_name = re.sub(r'[\\/:*?"<>|]', "", raw_name).strip()
        if not clean_name or len(clean_name) > 80:
            return jsonify({"error": "Valid folder name required (1-80 chars)"}), 400

        full_path = f"/{clean_name}" if parent_path == "/" else f"{parent_path}/{clean_name}"
        try:
            _authorize_folder_path(full_path, require_exists=False, action="create_folder")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        existing = list_user_folders(g.user["user_id"], include_admin_folders=is_admin)
        if any(f["path"].lower() == full_path.lower() for f in existing):
            return jsonify({"error": "Folder already exists at this location"}), 409

        folder = create_folder(g.user["user_id"], clean_name, full_path, parent_path, is_team=is_team)
        log_activity(g.user["user_id"], "FOLDER_CREATED", full_path, f"Created {'team ' if is_team else ''}folder", _client_ip())
        return jsonify({"folder": folder}), 201

    @app.route("/api/folders/<folder_id>", methods=["DELETE"])
    @api_login_required
    def api_delete_folder(folder_id: str) -> Any:
        is_admin = bool(g.user.get("is_admin"))
        folder = get_folder(folder_id)
        if not folder:
            return jsonify({"error": "Folder not found"}), 404
        if folder["owner_id"] != g.user["user_id"] or (_is_admin_folder_path(folder["path"]) and not is_admin):
            log_activity(
                g.user["user_id"],
                "FOLDER_ACCESS_DENIED",
                folder.get("path", folder_id),
                "Blocked unauthorized folder delete attempt",
                _client_ip(),
                "BLOCKED",
            )
            return jsonify({"error": "Access denied"}), 403

        target_path = folder["path"]
        all_folders = list_user_folders(g.user["user_id"], include_admin_folders=is_admin)
        has_sub = any(f["parent_path"] == target_path for f in all_folders)
        all_files = list_user_files(g.user["user_id"])
        has_files = any(not fi.get("is_deleted") and fi.get("folder_path") == target_path for fi in all_files)
        if has_sub or has_files:
            return jsonify({"error": "Folder is not empty. Move or delete its contents first."}), 400

        delete_folder_record(folder_id)
        log_activity(g.user["user_id"], "FOLDER_DELETED", target_path, "Removed empty folder", _client_ip())
        return jsonify({"ok": True})

    # ------------------------------------------------------------------
    # REST API: Files (List, Search, Sort, Filter, Upload, Download, Preview, Rename, Move, Star, Trash)
    # ------------------------------------------------------------------
    @app.route("/api/files", methods=["GET"])
    @api_login_required
    def api_list_files() -> Any:
        _purge_due_expired_files(g.user["user_id"])
        is_admin = bool(g.user.get("is_admin"))
        view = request.args.get("view", "all")
        folder = request.args.get("folder", "/")
        category = request.args.get("category", "all").lower()
        query = (request.args.get("q") or "").strip().lower()
        sort_by = request.args.get("sort", "date_desc")

        try:
            clean_requested_folder = _authorize_folder_path(folder, require_exists=False, action="list_files")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        files = list_user_files(g.user["user_id"])
        if not is_admin:
            files = [f for f in files if not _is_admin_folder_path(f.get("folder_path", "/"))]
        if view == "trash":
            filtered = [f for f in files if f.get("is_deleted")]
        else:
            filtered = [f for f in files if not f.get("is_deleted")]
            if view == "starred":
                filtered = [f for f in filtered if f.get("is_starred")]
            elif view == "duplicates":
                counts: Dict[str, int] = {}
                for f in filtered:
                    h = f.get("sha256_hash") or ""
                    if h:
                        counts[h] = counts.get(h, 0) + 1
                filtered = [f for f in filtered if counts.get(f.get("sha256_hash") or "", 0) > 1]
            elif view == "recent":
                filtered.sort(key=lambda x: x.get("last_accessed_at") or x.get("upload_date", 0), reverse=True)
            elif view == "files" and not query and category == "all":
                filtered = [f for f in filtered if f.get("folder_path", "/") == clean_requested_folder]

        if category != "all":
            filtered = [f for f in filtered if f.get("file_category") == category]

        if query:
            filtered = [
                f for f in filtered
                if query in f["file_name"].lower()
                or query in f.get("file_category", "").lower()
                or query in f.get("ai_category", "").lower()
                or any(query in t.lower() for t in f.get("ai_tags", []))
                or query in f.get("folder_path", "").lower()
            ]

        sort_map = {
            "date_desc": (lambda x: x.get("upload_date", 0), True),
            "date_asc": (lambda x: x.get("upload_date", 0), False),
            "name_asc": (lambda x: x["file_name"].lower(), False),
            "name_desc": (lambda x: x["file_name"].lower(), True),
            "size_desc": (lambda x: int(x.get("size_bytes", 0)), True),
            "size_asc": (lambda x: int(x.get("size_bytes", 0)), False),
        }
        key_fn, rev = sort_map.get(sort_by, sort_map["date_desc"])
        filtered.sort(key=key_fn, reverse=rev)

        total_count = len(filtered)
        page_raw = request.args.get("page")
        per_page_raw = request.args.get("per_page")
        if page_raw is not None:
            try:
                page = max(1, int(page_raw))
            except ValueError:
                page = 1
            try:
                per_page = min(200, max(1, int(per_page_raw or 50)))
            except ValueError:
                per_page = 50
            pages = max(1, (total_count + per_page - 1) // per_page)
            page = min(page, pages)
            start = (page - 1) * per_page
            paged_items = filtered[start : start + per_page]
        else:
            page = 1
            per_page = max(1, total_count)
            pages = 1
            paged_items = filtered

        return jsonify({
            "files": [_serialize_file(f) for f in paged_items],
            "pagination": {"page": page, "per_page": per_page, "total": total_count, "pages": pages},
        })

    def _parse_expiry_timestamp(raw_hours: Any = None, raw_ts: Any = None) -> Optional[float]:
        if raw_ts not in (None, "", "null"):
            try:
                val = float(raw_ts)
                if val > time.time() - 86400 * 3650:
                    return val
            except (TypeError, ValueError):
                try:
                    dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                    return dt.timestamp()
                except ValueError:
                    pass
        if raw_hours not in (None, "", "0", 0, "never"):
            try:
                hrs = float(raw_hours)
                if hrs > 0:
                    return time.time() + (hrs * 3600.0)
            except (TypeError, ValueError):
                pass
        return None

    @app.route("/api/files/check-duplicate", methods=["POST"])
    @api_login_required
    def api_check_duplicates() -> Any:
        _purge_due_expired_files(g.user["user_id"])
        data = request.get_json(silent=True) or {}
        candidates = data.get("files") or []
        if not isinstance(candidates, list):
            return jsonify({"error": "Invalid duplicate check payload"}), 400
        matches: List[Dict[str, Any]] = []
        total_wasted = 0
        for item in candidates[:50]:
            h = (item.get("sha256_hash") or "").strip().lower()
            if not h:
                continue
            dup = find_duplicate_by_hash(g.user["user_id"], h)
            if dup:
                sz = int(item.get("size_bytes") or dup.get("size_bytes") or 0)
                total_wasted += sz
                matches.append({
                    "filename": item.get("filename") or dup["file_name"],
                    "sha256_hash": h,
                    "size_bytes": sz,
                    "size_fmt": fmt_bytes(sz),
                    "existing_file_id": dup["file_id"],
                    "existing_file_name": dup["file_name"],
                    "existing_folder_path": dup.get("folder_path", "/"),
                })
        return jsonify({
            "duplicates": matches,
            "has_duplicates": bool(matches),
            "total_duplicate_bytes": total_wasted,
            "total_duplicate_fmt": fmt_bytes(total_wasted),
        })

    @app.route("/api/files/upload", methods=["POST"])
    @api_login_required
    def api_upload_files() -> Any:
        _purge_due_expired_files(g.user["user_id"])
        uploaded = request.files.getlist("files") or request.files.getlist("file")
        if not uploaded:
            return jsonify({"error": "No files provided"}), 400

        try:
            folder_path = _authorize_folder_path(request.form.get("folder_path", "/"), require_exists=True, action="upload")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        skip_dups_flag = str(request.form.get("skip_duplicates", "")).lower() in {"1", "true", "yes"}
        raw_skip_hashes = request.form.get("skip_hashes", "")
        skip_hashes = {h.strip().lower() for h in raw_skip_hashes.split(",") if h.strip()}
        expires_at = _parse_expiry_timestamp(request.form.get("expires_in_hours"), request.form.get("expires_at"))
        requested_sse = (request.form.get("sse_mode") or get_s3_sse_mode()).strip()
        sse_mode = "aws:kms" if requested_sse == "aws:kms" else "AES256"

        saved_files: List[Dict[str, Any]] = []
        duplicates_detected: List[Dict[str, str]] = []
        skipped_duplicates: List[Dict[str, str]] = []
        prepared_items: List[Dict[str, Any]] = []
        for fs in uploaded:
            if not fs or not fs.filename:
                continue
            safe_name = secure_filename(fs.filename) or f"upload_{secrets.token_hex(3)}"
            if not _is_allowed_file(safe_name):
                create_notification(g.user["user_id"], "error", "Upload Failed", f"Disallowed file type rejected: {fs.filename}")
                return jsonify({"error": f"File type not permitted: {fs.filename}"}), 400

            data = fs.read()
            if len(data) == 0:
                create_notification(g.user["user_id"], "error", "Upload Failed", f"Empty file rejected: {safe_name}")
                return jsonify({"error": f"Cannot upload empty file: {safe_name}"}), 400
            suspect_reason = _is_suspicious_file_content(safe_name, data)
            if suspect_reason:
                create_notification(g.user["user_id"], "error", "Malicious File Blocked", suspect_reason)
                log_activity(g.user["user_id"], "UPLOAD_SECURITY_BLOCKED", safe_name, suspect_reason, _client_ip(), "BLOCKED")
                return jsonify({"error": suspect_reason}), 400

            file_hash = sha256_hex(data)
            dup = find_duplicate_by_hash(g.user["user_id"], file_hash)
            if dup and (skip_dups_flag or file_hash.lower() in skip_hashes):
                skipped_duplicates.append({"file_name": safe_name, "matches": dup["file_name"]})
                log_activity(g.user["user_id"], "DUPLICATE_SKIPPED", safe_name, f"Skipped duplicate of {dup['file_name']} before S3 write", _client_ip())
                continue
            prepared_items.append({
                "safe_name": safe_name,
                "data": data,
                "file_hash": file_hash,
                "dup": dup,
                "mime_type": fs.mimetype or mimetypes.guess_type(safe_name)[0] or "application/octet-stream",
            })

        # Serialize quota checks + S3 writes per user to prevent concurrent uploads from exceeding quota
        with _get_user_quota_lock(g.user["user_id"]):
            user_summary = _serialize_user(g.user)
            remaining_quota = user_summary["available_bytes"]
            app_remaining = user_summary["app_available_bytes"]
            for item in prepared_items:
                safe_name = item["safe_name"]
                data = item["data"]
                file_hash = item["file_hash"]
                dup = item["dup"]
                mime_type = item["mime_type"]

                if len(data) > remaining_quota or len(data) > app_remaining:
                    create_notification(
                        g.user["user_id"],
                        "warning",
                        "Storage Quota Exceeded (100% Limit)",
                        f"Upload blocked for {safe_name}: exceeds remaining storage quota ({fmt_bytes(min(remaining_quota, app_remaining))} available).",
                    )
                    log_activity(g.user["user_id"], "UPLOAD_QUOTA_EXCEEDED", safe_name, f"Blocked {fmt_bytes(len(data))} upload (exceeds quota)", _client_ip(), "BLOCKED")
                    return jsonify({"error": "Storage quota exceeded. Please delete files or purchase extra storage."}), 413

                remaining_quota -= len(data)
                app_remaining -= len(data)
                existing_same_name = find_file_by_path_and_name(g.user["user_id"], folder_path, safe_name)

                if existing_same_name:
                    s3_key = existing_same_name["s3_key"]
                    put_res = g.s3.put_object(s3_key=s3_key, data=data, content_type=mime_type, storage_class="STANDARD", encryption=sse_mode)
                    rec = add_file_version(
                        existing_same_name["file_id"],
                        version_id=put_res.version_id,
                        size_bytes=put_res.size_bytes,
                        etag=put_res.etag,
                        sha256_hash=file_hash,
                        encryption_algo=put_res.encryption,
                    )
                    if expires_at is not None:
                        rec["expires_at"] = expires_at
                        rec = update_file_record(rec)
                else:
                    s3_key = f"{g.user['s3_prefix']}{secrets.token_hex(4)}_{safe_name}"
                    put_res = g.s3.put_object(s3_key=s3_key, data=data, content_type=mime_type, storage_class="STANDARD", encryption=sse_mode)
                    rec = create_file_record(
                        owner_id=g.user["user_id"],
                        owner_email=g.user["email"],
                        file_name=safe_name,
                        folder_path=folder_path,
                        size_bytes=put_res.size_bytes,
                        mime_type=mime_type,
                        s3_key=s3_key,
                        s3_bucket=g.s3.bucket_name,
                        etag=put_res.etag,
                        version_id=put_res.version_id,
                        sha256_hash=file_hash,
                        raw_bytes=data,
                        expires_at=expires_at,
                        encryption_algo=put_res.encryption,
                    )

                serialized = _serialize_file(rec)
                if dup and dup["file_id"] != rec["file_id"]:
                    serialized["duplicate_of"] = dup["file_name"]
                    duplicates_detected.append({"file_name": safe_name, "matches": dup["file_name"]})
                saved_files.append(serialized)
                log_activity(
                    g.user["user_id"],
                    "FILE_UPLOADED",
                    safe_name,
                    f"Uploaded to S3 key {s3_key} ({fmt_bytes(put_res.size_bytes)}, sse={put_res.encryption}, v={put_res.version_id})",
                    _client_ip(),
                )
        get_monitoring_service().publish_metric("FileUploads", float(len(saved_files)))

        if not saved_files and skipped_duplicates:
            return jsonify({
                "files": [],
                "count": 0,
                "duplicates": [],
                "skipped_duplicates": skipped_duplicates,
                "storage": _serialize_user(g.user),
                "message": f"Skipped {len(skipped_duplicates)} duplicate file(s) to save S3 storage.",
            }), 200
        if not saved_files:
            return jsonify({"error": "No valid files were uploaded"}), 400

        create_notification(
            g.user["user_id"],
            "success",
            "Upload Complete",
            f"Uploaded {len(saved_files)} file(s) to Amazon S3 ({folder_path}) with {sse_mode} encryption."
            + (f" Duplicate detected: {duplicates_detected[0]['file_name']}." if duplicates_detected else ""),
        )
        updated_user = _serialize_user(g.user)
        pct_now = updated_user["quota_pct"]
        if pct_now >= 100:
            create_notification(
                g.user["user_id"],
                "warning",
                "Storage Limit Reached (100%)",
                f"You have reached 100% ({updated_user['used_fmt']} of {updated_user['quota_fmt']}) of your S3 storage quota.",
            )
        elif pct_now >= 90:
            create_notification(
                g.user["user_id"],
                "warning",
                "Critical Storage Warning (90%+)",
                f"You have used {pct_now}% ({updated_user['used_fmt']} of {updated_user['quota_fmt']}) of your S3 storage quota.",
            )
        elif pct_now >= 80:
            create_notification(
                g.user["user_id"],
                "warning",
                "Storage Warning (80%+)",
                f"You have used {pct_now}% ({updated_user['used_fmt']} of {updated_user['quota_fmt']}) of your S3 storage quota.",
            )

        return jsonify({
            "files": saved_files,
            "count": len(saved_files),
            "duplicates": duplicates_detected,
            "skipped_duplicates": skipped_duplicates,
            "storage": updated_user,
        }), 201

    @app.route("/api/files/presign-upload", methods=["POST"])
    @api_login_required
    def api_presign_upload() -> Any:
        data = request.get_json(silent=True) or {}
        raw_name = (data.get("filename") or "").strip()
        safe_name = secure_filename(raw_name)
        size_bytes = int(data.get("size_bytes") or 0)
        content_type = data.get("content_type") or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"

        if not safe_name or not _is_allowed_file(safe_name):
            return jsonify({"error": "Unsupported or invalid filename"}), 400
        try:
            _authorize_folder_path(data.get("folder_path", "/"), require_exists=True, action="presign_upload")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if size_bytes <= 0:
            return jsonify({"error": "File size must be positive"}), 400

        user_summary = _serialize_user(g.user)
        if size_bytes > user_summary["available_bytes"] or size_bytes > user_summary["app_available_bytes"]:
            return jsonify({"error": "Storage quota exceeded. Upload rejected."}), 413
        sha_hash = (data.get("sha256_hash") or "").strip().lower()
        dup = find_duplicate_by_hash(g.user["user_id"], sha_hash) if sha_hash else None
        requested_sse = (data.get("sse_mode") or get_s3_sse_mode()).strip()
        sse_mode = "aws:kms" if requested_sse == "aws:kms" else "AES256"

        s3_key = f"{g.user['s3_prefix']}{secrets.token_hex(4)}_{safe_name}"
        presigned_url = g.s3.generate_presigned_put_url(
            s3_key=s3_key,
            user_id=g.user["user_id"],
            content_type=content_type,
            expires_in=300,
            base_url=request.host_url.rstrip("/"),
        )
        return jsonify({
            "presigned_url": presigned_url,
            "s3_key": s3_key,
            "expires_in": 300,
            "sse_mode": sse_mode,
            "duplicate_warning": (
                {"existing_file_id": dup["file_id"], "existing_file_name": dup["file_name"], "existing_folder_path": dup.get("folder_path", "/")}
                if dup else None
            ),
        })

    @app.route("/api/files/confirm-upload", methods=["POST"])
    @api_login_required
    def api_confirm_upload() -> Any:
        data = request.get_json(silent=True) or {}
        s3_key = data.get("s3_key", "")
        if not s3_key.startswith(g.user["s3_prefix"]):
            return jsonify({"error": "Invalid S3 prefix"}), 403
        size_bytes = int(data.get("size_bytes") or 0)
        safe_name = secure_filename(data.get("filename") or "file")
        if not _is_allowed_file(safe_name):
            return jsonify({"error": "Unsupported or invalid filename"}), 400
        try:
            folder_path = _authorize_folder_path(data.get("folder_path", "/"), require_exists=True, action="confirm_upload")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        expires_at = _parse_expiry_timestamp(data.get("expires_in_hours"), data.get("expires_at"))
        requested_sse = (data.get("sse_mode") or get_s3_sse_mode()).strip()
        sse_mode = "aws:kms" if requested_sse == "aws:kms" else "AES256"
        with _get_user_quota_lock(g.user["user_id"]):
            user_summary = _serialize_user(g.user)
            if size_bytes > user_summary["available_bytes"] or size_bytes > user_summary["app_available_bytes"]:
                return jsonify({"error": "Storage quota exceeded"}), 413
            rec = create_file_record(
                owner_id=g.user["user_id"],
                owner_email=g.user["email"],
                file_name=safe_name,
                folder_path=folder_path,
                size_bytes=size_bytes,
                mime_type=data.get("content_type") or "application/octet-stream",
                s3_key=s3_key,
                s3_bucket=g.s3.bucket_name,
                etag=data.get("etag", ""),
                version_id=data.get("version_id", ""),
                sha256_hash=(data.get("sha256_hash") or "").strip().lower(),
                expires_at=expires_at,
                encryption_algo=sse_mode,
            )
            log_activity(g.user["user_id"], "UPLOAD_PRESIGNED", safe_name, f"Confirmed S3 PUT {s3_key} (sse={sse_mode})", _client_ip())
        return jsonify({"file": _serialize_file(rec)}), 201

    @app.route("/api/files/multipart/init", methods=["POST"])
    @api_login_required
    def api_multipart_init() -> Any:
        data = request.get_json(silent=True) or {}
        safe_name = secure_filename((data.get("filename") or "").strip())
        size_bytes = int(data.get("size_bytes") or 0)
        if not safe_name or not _is_allowed_file(safe_name):
            return jsonify({"error": "Unsupported or invalid filename"}), 400
        if size_bytes <= 0:
            return jsonify({"error": "File size must be positive"}), 400
        try:
            _authorize_folder_path(data.get("folder_path", "/"), require_exists=True, action="multipart_init")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        user_summary = _serialize_user(g.user)
        if size_bytes > user_summary["available_bytes"] or size_bytes > user_summary["app_available_bytes"]:
            return jsonify({"error": "Storage quota exceeded. Upload rejected."}), 413
        content_type = data.get("content_type") or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
        requested_sse = (data.get("sse_mode") or get_s3_sse_mode()).strip()
        sse_mode = "aws:kms" if requested_sse == "aws:kms" else "AES256"
        s3_key = f"{g.user['s3_prefix']}{secrets.token_hex(4)}_{safe_name}"
        upload_id = g.s3.initiate_multipart_upload(
            s3_key=s3_key,
            content_type=content_type,
            storage_class="STANDARD",
            encryption=sse_mode,
        )
        return jsonify({"upload_id": upload_id, "s3_key": s3_key, "sse_mode": sse_mode, "part_size_bytes": Config.MULTIPART_THRESHOLD_BYTES})

    @app.route("/api/files/multipart/part", methods=["POST"])
    @api_login_required
    def api_multipart_part() -> Any:
        s3_key = (request.form.get("s3_key") or "").strip()
        upload_id = (request.form.get("upload_id") or "").strip()
        part_number = int(request.form.get("part_number") or 0)
        chunk_fs = request.files.get("chunk")
        if not s3_key.startswith(g.user["s3_prefix"]):
            return jsonify({"error": "Invalid S3 prefix"}), 403
        if not upload_id or part_number < 1 or not chunk_fs:
            return jsonify({"error": "upload_id, part_number, and chunk are required"}), 400
        chunk_bytes = chunk_fs.read()
        if part_number == 1:
            suspect_reason = _is_suspicious_file_content(s3_key.rsplit("/", 1)[-1], chunk_bytes)
            if suspect_reason:
                g.s3.abort_multipart_upload(s3_key, upload_id)
                return jsonify({"error": suspect_reason}), 400
        part_info = g.s3.upload_part(s3_key=s3_key, upload_id=upload_id, part_number=part_number, data=chunk_bytes)
        return jsonify(part_info)

    @app.route("/api/files/multipart/complete", methods=["POST"])
    @api_login_required
    def api_multipart_complete() -> Any:
        data = request.get_json(silent=True) or {}
        s3_key = (data.get("s3_key") or "").strip()
        upload_id = (data.get("upload_id") or "").strip()
        parts = data.get("parts") or []
        safe_name = secure_filename((data.get("filename") or "upload").strip())
        if not s3_key.startswith(g.user["s3_prefix"]):
            return jsonify({"error": "Invalid S3 prefix"}), 403
        if not upload_id or not parts:
            return jsonify({"error": "upload_id and parts are required"}), 400
        try:
            folder_path = _authorize_folder_path(data.get("folder_path", "/"), require_exists=True, action="multipart_complete")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        size_bytes = int(data.get("size_bytes") or 0)
        expires_at = _parse_expiry_timestamp(data.get("expires_in_hours"), data.get("expires_at"))
        requested_sse = (data.get("sse_mode") or get_s3_sse_mode()).strip()
        sse_mode = "aws:kms" if requested_sse == "aws:kms" else "AES256"
        with _get_user_quota_lock(g.user["user_id"]):
            user_summary = _serialize_user(g.user)
            if size_bytes > user_summary["available_bytes"] or size_bytes > user_summary["app_available_bytes"]:
                g.s3.abort_multipart_upload(s3_key, upload_id)
                return jsonify({"error": "Storage quota exceeded. Multipart upload aborted."}), 413
            put_res = g.s3.complete_multipart_upload(s3_key=s3_key, upload_id=upload_id, parts=parts)
            rec = create_file_record(
                owner_id=g.user["user_id"],
                owner_email=g.user["email"],
                file_name=safe_name,
                folder_path=folder_path,
                size_bytes=put_res.size_bytes,
                mime_type=data.get("content_type") or "application/octet-stream",
                s3_key=s3_key,
                s3_bucket=g.s3.bucket_name,
                etag=put_res.etag,
                version_id=put_res.version_id,
                sha256_hash=(data.get("sha256_hash") or "").strip().lower(),
                expires_at=expires_at,
                encryption_algo=put_res.encryption or sse_mode,
            )
            log_activity(
                g.user["user_id"],
                "UPLOAD_MULTIPART",
                safe_name,
                f"Completed S3 multipart upload {s3_key} ({fmt_bytes(put_res.size_bytes)}, parts={len(parts)})",
                _client_ip(),
            )
        return jsonify({"file": _serialize_file(rec), "storage": _serialize_user(g.user)}), 201

    @app.route("/api/files/multipart/abort", methods=["POST"])
    @api_login_required
    def api_multipart_abort() -> Any:
        data = request.get_json(silent=True) or {}
        s3_key = (data.get("s3_key") or "").strip()
        upload_id = (data.get("upload_id") or "").strip()
        if not s3_key.startswith(g.user["s3_prefix"]):
            return jsonify({"error": "Invalid S3 prefix"}), 403
        if upload_id:
            g.s3.abort_multipart_upload(s3_key, upload_id)
        return jsonify({"ok": True})

    @app.route("/api/files/<file_id>/download", methods=["GET"])
    @api_login_required
    def api_download_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        if f.get("is_deleted"):
            return jsonify({"error": "Cannot download a file in Trash. Restore it first."}), 400

        increment_file_download(file_id)
        url = g.s3.generate_presigned_get_url(
            s3_key=f["s3_key"],
            filename=f["file_name"],
            version_id=f.get("version_id"),
            expires_in=Config.PRESIGNED_DEFAULT_EXPIRY,
            base_url=request.host_url.rstrip("/"),
            inline=False,
        )
        log_activity(g.user["user_id"], "FILE_DOWNLOADED", f["file_name"], "Generated pre-signed S3 download URL", _client_ip())
        if request.args.get("redirect") == "1":
            return redirect(url)
        return jsonify({"presigned_url": url, "file_name": f["file_name"], "expires_in": Config.PRESIGNED_DEFAULT_EXPIRY})

    @app.route("/api/files/<file_id>/versions", methods=["GET"])
    @api_login_required
    def api_file_versions(file_id: str) -> Any:
        try:
            _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        versions = list_file_versions(file_id)
        for v in versions:
            v["created_at_fmt"] = fmt_time(v.get("created_at"))
            v["size_fmt"] = fmt_bytes(v.get("size_bytes", 0))
        return jsonify({"versions": versions})

    @app.route("/api/files/<file_id>/versions/<version_id>/restore", methods=["POST"])
    @api_login_required
    def api_restore_file_version(file_id: str, version_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        try:
            put_res = g.s3.restore_version(f["s3_key"], version_id)
        except FileNotFoundError:
            return jsonify({"error": "Requested version not found in S3"}), 404
        updated = add_file_version(file_id, put_res.version_id, put_res.size_bytes, put_res.etag, f.get("sha256_hash", ""), put_res.storage_class)
        log_activity(g.user["user_id"], "VERSION_RESTORED", f["file_name"], f"Restored version {version_id}", _client_ip())
        return jsonify({"file": _serialize_file(updated)})

    @app.route("/api/files/<file_id>/expiry", methods=["PATCH"])
    @api_login_required
    def api_set_file_expiry(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        data = request.get_json(silent=True) or {}
        if data.get("clear"):
            f["expires_at"] = None
            updated = update_file_record(f)
            log_activity(g.user["user_id"], "FILE_EXPIRY_CLEARED", f["file_name"], "Removed automatic file expiry", _client_ip())
            return jsonify({"file": _serialize_file(updated)})
        new_exp = _parse_expiry_timestamp(data.get("expires_in_hours"), data.get("expires_at"))
        if new_exp is None:
            return jsonify({"error": "Provide a valid expiry duration or timestamp"}), 400
        f["expires_at"] = new_exp
        updated = update_file_record(f)
        log_activity(g.user["user_id"], "FILE_EXPIRY_SET", f["file_name"], f"Set automatic S3 expiry to {fmt_time(new_exp)}", _client_ip())
        return jsonify({"file": _serialize_file(updated)})

    @app.route("/api/files/<file_id>/storage-class", methods=["PATCH"])
    @api_login_required
    def api_update_storage_class(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        data = request.get_json(silent=True) or {}
        new_class = (data.get("storage_class") or "STANDARD").upper()
        if new_class not in {"STANDARD", "STANDARD_IA", "GLACIER"}:
            return jsonify({"error": "Invalid S3 storage class"}), 400
        g.s3.update_storage_class(f["s3_key"], f.get("version_id", ""), new_class)
        f["storage_class"] = new_class
        updated = update_file_record(f)
        log_activity(g.user["user_id"], "STORAGE_CLASS_UPDATED", f["file_name"], f"Transitioned S3 object to {new_class}", _client_ip())
        return jsonify({"file": _serialize_file(updated)})

    @app.route("/api/files/bulk-download", methods=["POST"])
    @api_login_required
    def api_bulk_download() -> Any:
        data = request.get_json(silent=True) or {}
        file_ids = data.get("file_ids") or []
        if not isinstance(file_ids, list) or not file_ids:
            return jsonify({"error": "Select at least one file to download as ZIP"}), 400

        buf = io.BytesIO()
        added = 0
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            used_names = set()
            for fid in file_ids[:50]:
                try:
                    f = _authorize_file(str(fid))
                except (KeyError, PermissionError):
                    return jsonify({"error": "Unauthorized or missing file in bulk download selection"}), 403
                if f.get("is_deleted"):
                    continue
                try:
                    raw_bytes, _ = g.s3.get_object(f["s3_key"], f.get("version_id"))
                except FileNotFoundError:
                    continue
                arcname = f["file_name"]
                if arcname in used_names:
                    arcname = f"{f['file_id'][:6]}_{arcname}"
                used_names.add(arcname)
                zf.writestr(arcname, raw_bytes)
                increment_file_download(f["file_id"])
                added += 1

        if added == 0:
            return jsonify({"error": "No valid files available for ZIP export"}), 400
        buf.seek(0)
        log_activity(g.user["user_id"], "BULK_ZIP_DOWNLOAD", f"{added} files", "Exported S3 objects as ZIP archive", _client_ip())
        return Response(
            buf.getvalue(),
            mimetype="application/zip",
            headers={"Content-Disposition": 'attachment; filename="cloudvault_files.zip"'},
        )

    @app.route("/api/files/<file_id>/preview", methods=["GET"])
    @api_login_required
    def api_preview_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        if f.get("is_deleted"):
            return jsonify({"error": "Cannot preview a file in Trash. Restore it first."}), 400

        try:
            raw_bytes, _ = g.s3.get_object(f["s3_key"], f.get("version_id"))
        except FileNotFoundError:
            return jsonify({"error": "Object missing from S3 bucket"}), 404

        mark_file_accessed(file_id)
        cat = f.get("file_category") or classify_file(f["file_name"], f.get("mime_type", ""))
        if request.args.get("raw") == "1":
            mt = f.get("mime_type") or "application/octet-stream"
            return Response(
                raw_bytes,
                mimetype=mt,
                headers={"Content-Disposition": f'inline; filename="{f["file_name"]}"'},
            )

        if cat == "text" or f.get("mime_type", "").startswith("text/") or f["file_name"].endswith((".json", ".md", ".csv", ".py", ".sql", ".xml", ".yaml", ".yml")):
            preview_text = raw_bytes[:100_000].decode("utf-8", errors="replace")
            return jsonify({"kind": "text", "content": preview_text, "file": _serialize_file(f)})
        if cat == "image":
            return jsonify({"kind": "image", "url": url_for("api_preview_file", file_id=file_id, raw=1), "file": _serialize_file(f)})
        if cat == "pdf":
            return jsonify({"kind": "pdf", "url": url_for("api_preview_file", file_id=file_id, raw=1), "file": _serialize_file(f)})

        return jsonify({"kind": "unsupported", "file": _serialize_file(f)})

    @app.route("/api/files/<file_id>/rename", methods=["PATCH"])
    @api_login_required
    def api_rename_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        data = request.get_json(silent=True) or {}
        new_name = secure_filename((data.get("file_name") or "").strip())
        if not new_name:
            return jsonify({"error": "Valid file name required"}), 400
        old_name = f["file_name"]
        f["file_name"] = new_name
        updated = update_file_record(f)
        log_activity(g.user["user_id"], "FILE_RENAMED", new_name, f"Renamed from {old_name}", _client_ip())
        return jsonify({"file": _serialize_file(updated)})

    @app.route("/api/files/<file_id>/move", methods=["PATCH"])
    @api_login_required
    def api_move_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        data = request.get_json(silent=True) or {}
        try:
            target_folder = _authorize_folder_path(data.get("folder_path", "/"), require_exists=True, action="move")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": "Destination folder does not exist"}), 400

        old_folder = f.get("folder_path", "/")
        f["folder_path"] = target_folder
        updated = update_file_record(f)
        log_activity(g.user["user_id"], "FILE_MOVED", f["file_name"], f"Moved {old_folder} -> {target_folder}", _client_ip())
        return jsonify({"file": _serialize_file(updated)})

    @app.route("/api/files/<file_id>/star", methods=["POST"])
    @api_login_required
    def api_star_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        f["is_starred"] = not bool(f.get("is_starred", False))
        updated = update_file_record(f)
        action = "FILE_STARRED" if updated["is_starred"] else "FILE_UNSTARRED"
        log_activity(g.user["user_id"], action, f["file_name"], "Updated important flag in DynamoDB", _client_ip())
        return jsonify({"file": _serialize_file(updated)})

    @app.route("/api/files/<file_id>", methods=["DELETE"])
    @api_login_required
    def api_trash_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        if not f.get("is_deleted"):
            f["is_deleted"] = True
            f["deleted_at"] = time.time()
            f = update_file_record(f)
            log_activity(g.user["user_id"], "FILE_TRASHED", f["file_name"], "Moved file to Trash", _client_ip())
        trash_count = sum(1 for item in list_user_files(g.user["user_id"]) if item.get("is_deleted"))
        return jsonify({"ok": True, "file": _serialize_file(f), "trash_count": trash_count})

    @app.route("/api/files/<file_id>/restore", methods=["POST"])
    @api_login_required
    def api_restore_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        f["is_deleted"] = False
        f["deleted_at"] = None
        updated = update_file_record(f)
        log_activity(g.user["user_id"], "FILE_RESTORED", f["file_name"], "Restored file from Trash", _client_ip())
        return jsonify({"file": _serialize_file(updated)})

    @app.route("/api/files/<file_id>/permanent", methods=["DELETE"])
    @api_login_required
    def api_permanent_delete_file(file_id: str) -> Any:
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        g.s3.delete_object_completely(f["s3_key"])
        delete_file_record(file_id)
        log_activity(g.user["user_id"], "FILE_PURGED", f["file_name"], f"Permanently deleted S3 object {f['s3_key']}", _client_ip())
        return jsonify({"ok": True})

    @app.route("/api/trash/empty", methods=["POST"])
    @api_login_required
    def api_empty_trash() -> Any:
        trashed = [f for f in list_user_files(g.user["user_id"]) if f.get("is_deleted")]
        for f in trashed:
            g.s3.delete_object_completely(f["s3_key"])
            delete_file_record(f["file_id"])
        log_activity(g.user["user_id"], "TRASH_EMPTIED", f"{len(trashed)} files", "Purged all trashed objects from S3", _client_ip())
        return jsonify({"purged": len(trashed)})

    # ------------------------------------------------------------------
    # REST API: Share Links
    # ------------------------------------------------------------------
    @app.route("/api/shares", methods=["GET", "POST"])
    @api_login_required
    def api_shares() -> Any:
        if request.method == "GET":
            shares = list_user_shares(g.user["user_id"])
            files_map = {f["file_id"]: f for f in list_user_files(g.user["user_id"])}
            enriched = []
            for s in shares:
                f = files_map.get(s["file_id"])
                if not f:
                    continue
                enriched.append({**s, "file_name": f["file_name"], "share_url": url_for("public_share_page", token=s["token"], _external=True)})
            return jsonify({"shares": enriched})

        data = request.get_json(silent=True) or {}
        file_id = data.get("file_id", "")
        try:
            f = _authorize_file(file_id)
        except KeyError:
            return jsonify({"error": "File not found"}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403

        expires_in = int(data.get("expires_in_seconds") or 86400)
        max_dl = data.get("max_downloads")
        shared_with_email = (data.get("shared_with_email") or "").strip().lower()
        permission = data.get("permission", "download")
        if permission not in ("view", "download"):
            permission = "download"
        share_password = data.get("share_password") or ""
        recipient = get_user_by_email(shared_with_email) if shared_with_email else None

        share = create_share_record(
            file_id,
            g.user["user_id"],
            expires_in_seconds=expires_in,
            max_downloads=max_dl,
            shared_with_email=shared_with_email,
            shared_with_user_id=recipient["user_id"] if recipient else None,
            permission=permission,
            share_password=share_password,
        )
        share_url = url_for("public_share_page", token=share["token"], _external=True)
        create_notification(g.user["user_id"], "info", "File Shared", f"Created share link for {f['file_name']}.")
        if recipient:
            create_notification(
                recipient["user_id"],
                "info",
                "File Shared With You",
                f"{g.user['full_name']} shared '{f['file_name']}' with you ({permission} access).",
            )
        log_activity(g.user["user_id"], "SHARE_CREATED", f["file_name"], f"Created pre-signed share link ({expires_in}s, perm={permission})", _client_ip())
        return jsonify({"share": {**share, "share_url": share_url}}), 201

    @app.route("/api/shares/shared-with-me", methods=["GET"])
    @api_login_required
    def api_shared_with_me() -> Any:
        items = list_shared_with_user(g.user["user_id"], g.user["email"])
        for it in items:
            it["size_fmt"] = fmt_bytes(it.get("size_bytes", 0))
            it["share_url"] = url_for("public_share_page", token=it["token"], _external=True)
        return jsonify({"shared_files": items})

    @app.route("/api/shares/<token>/revoke", methods=["POST"])
    @api_login_required
    def api_revoke_share(token: str) -> Any:
        share = get_share_record(token)
        if not share:
            return jsonify({"error": "Share not found"}), 404
        if share["owner_id"] != g.user["user_id"]:
            return jsonify({"error": "Access denied"}), 403
        share["is_revoked"] = True
        update_share_record(share)
        return jsonify({"ok": True})

    # ------------------------------------------------------------------
    # REST API: CloudVault AI (Chat, PDF RAG, Document Tools & Storage AI)
    # ------------------------------------------------------------------
    def _build_user_storage_context(user: Dict[str, Any]) -> Dict[str, Any]:
        is_admin = bool(user.get("is_admin"))
        u_summary = _serialize_user(user)
        all_files = list_user_files(user["user_id"])
        if not is_admin:
            all_files = [f for f in all_files if not _is_admin_folder_path(f.get("folder_path", "/"))]
        active_files = [f for f in all_files if not f.get("is_deleted")]
        trashed_files = [f for f in all_files if f.get("is_deleted")]
        folders = list_user_folders(user["user_id"], include_admin_folders=is_admin)

        cats: Dict[str, Dict[str, Any]] = {
            "pdf": {"label": "PDF Docs", "count": 0, "bytes": 0},
            "image": {"label": "Images", "count": 0, "bytes": 0},
            "word": {"label": "Word Docs", "count": 0, "bytes": 0},
            "excel": {"label": "Excel / CSV", "count": 0, "bytes": 0},
            "powerpoint": {"label": "PowerPoint", "count": 0, "bytes": 0},
            "text": {"label": "Text & Code", "count": 0, "bytes": 0},
            "zip": {"label": "ZIP Archives", "count": 0, "bytes": 0},
            "other": {"label": "Other Files", "count": 0, "bytes": 0},
        }
        hash_groups: Dict[str, List[Dict[str, Any]]] = {}
        for f in active_files:
            c = f.get("file_category") or classify_file(f["file_name"], f.get("mime_type", ""))
            if c not in cats:
                c = "other"
            cats[c]["count"] += 1
            cats[c]["bytes"] += int(f.get("size_bytes", 0))
            h = f.get("sha256_hash", "")
            if h:
                hash_groups.setdefault(h, []).append(f)

        largest = sorted(active_files, key=lambda x: int(x.get("size_bytes", 0)), reverse=True)[:5]
        root_files = [f for f in active_files if f.get("folder_path", "/") == "/"]
        dup_groups = [
            {
                "sha256_hash": h,
                "count": len(items),
                "reclaim_fmt": fmt_bytes(sum(int(i.get("size_bytes", 0)) for i in items[1:])),
                "files": [i["file_name"] for i in items],
            }
            for h, items in hash_groups.items()
            if len(items) > 1
        ]
        return {
            **u_summary,
            "total_files": len(active_files),
            "trashed_files": len(trashed_files),
            "total_folders": len(folders),
            "categories": cats,
            "largest_files": [_serialize_file(f) for f in largest],
            "root_files": [{"file_id": f["file_id"], "file_name": f["file_name"]} for f in root_files[:10]],
            "duplicate_groups": dup_groups,
            "bucket_name": g.s3.bucket_name,
            "storage_mode": g.s3.mode,
            "aws_region": Config.AWS_REGION,
        }

    def _ingest_ai_attachment(fs: Any) -> Dict[str, Any]:
        """Validate, quota-check, upload to S3, and return metadata + raw bytes for a chat file attachment."""
        safe_name = secure_filename(fs.filename or "") or f"ai_doc_{secrets.token_hex(3)}.pdf"
        if not _is_allowed_file(safe_name):
            raise ValueError(f"File type not permitted for AI analysis: {fs.filename}")
        data = fs.read()
        if not data:
            raise ValueError("Cannot analyze an empty attached file")
        if len(data) > Config.AI_MAX_ATTACHMENT_BYTES:
            raise ValueError(f"AI attachment exceeds the {Config.AI_MAX_ATTACHMENT_MB} MB limit")

        u_summary = _serialize_user(g.user)
        if len(data) > u_summary["available_bytes"] or len(data) > u_summary["app_available_bytes"]:
            raise OverflowError("Storage quota exceeded. Please free up S3 space before attaching files.")

        mime_type = fs.mimetype or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
        file_hash = sha256_hex(data)
        existing_same = find_file_by_path_and_name(g.user["user_id"], "/", safe_name)
        if existing_same:
            s3_key = existing_same["s3_key"]
            put_res = g.s3.put_object(s3_key=s3_key, data=data, content_type=mime_type, storage_class="STANDARD")
            rec = add_file_version(
                existing_same["file_id"],
                version_id=put_res.version_id,
                size_bytes=put_res.size_bytes,
                etag=put_res.etag,
                sha256_hash=file_hash,
            )
        else:
            s3_key = f"{g.user['s3_prefix']}{secrets.token_hex(4)}_{safe_name}"
            put_res = g.s3.put_object(s3_key=s3_key, data=data, content_type=mime_type, storage_class="STANDARD")
            rec = create_file_record(
                owner_id=g.user["user_id"],
                owner_email=g.user["email"],
                file_name=safe_name,
                folder_path="/",
                size_bytes=put_res.size_bytes,
                mime_type=mime_type,
                s3_key=s3_key,
                s3_bucket=g.s3.bucket_name,
                etag=put_res.etag,
                version_id=put_res.version_id,
                sha256_hash=file_hash,
                raw_bytes=data,
            )
        log_activity(g.user["user_id"], "AI_ATTACHMENT_UPLOADED", safe_name, f"Uploaded {fmt_bytes(len(data))} via CloudVault AI to S3", _client_ip())
        return {
            "record": rec,
            "doc_payload": {
                "file_id": rec["file_id"],
                "file_name": rec["file_name"],
                "mime_type": rec.get("mime_type", mime_type),
                "version_id": rec.get("version_id", ""),
                "raw_bytes": data,
            },
        }

    def _load_authorized_documents(file_ids: List[str], fallback_user_docs: bool = False) -> List[Dict[str, Any]]:
        target_ids = [str(fid).strip() for fid in file_ids if str(fid).strip()]
        if not target_ids and fallback_user_docs:
            active = [
                f for f in list_user_files(g.user["user_id"])
                if not f.get("is_deleted") and f.get("file_category") in {"pdf", "text"}
            ]
            target_ids = [f["file_id"] for f in active[:8]]

        docs_payload: List[Dict[str, Any]] = []
        for fid in target_ids[:10]:
            f = _authorize_file(fid)
            if f.get("is_deleted"):
                continue
            try:
                raw_bytes, _ = g.s3.get_object(f["s3_key"], f.get("version_id"))
            except FileNotFoundError:
                continue
            docs_payload.append({
                "file_id": f["file_id"],
                "file_name": f["file_name"],
                "mime_type": f.get("mime_type", ""),
                "version_id": f.get("version_id", ""),
                "raw_bytes": raw_bytes,
            })
        return docs_payload

    @app.route("/api/ai/history", methods=["GET", "DELETE"])
    @api_login_required
    def api_ai_history() -> Any:
        mode_filter = (request.args.get("mode") or "").strip() or None
        if request.method == "DELETE":
            clear_ai_messages(g.user["user_id"], session_mode=mode_filter)
            return jsonify({"ok": True})
        return jsonify({"history": list_ai_messages(g.user["user_id"], session_mode=mode_filter)})

    @app.route("/api/ai/storage-insights", methods=["GET"])
    @api_login_required
    def api_ai_storage_insights() -> Any:
        return jsonify({"storage": _build_user_storage_context(g.user)})

    @app.route("/api/ai/categorize", methods=["POST"])
    @api_login_required
    def api_ai_categorize() -> Any:
        active = [f for f in list_user_files(g.user["user_id"]) if not f.get("is_deleted")]
        updated_items: List[Dict[str, Any]] = []
        hash_map: Dict[str, List[Dict[str, Any]]] = {}
        for f in active:
            raw_bytes = b""
            if f.get("file_category") in {"pdf", "text"}:
                try:
                    raw_bytes, _ = g.s3.get_object(f["s3_key"], f.get("version_id"))
                except FileNotFoundError:
                    raw_bytes = b""
            ai_cat, ai_tags = infer_ai_metadata(f["file_name"], f.get("mime_type", ""), raw_bytes)
            f["ai_category"] = ai_cat
            f["ai_tags"] = ai_tags
            saved = update_file_record(f)
            updated_items.append(_serialize_file(saved))
            if saved.get("sha256_hash"):
                hash_map.setdefault(saved["sha256_hash"], []).append(saved)

        duplicates = [
            {
                "sha256_hash": h,
                "count": len(items),
                "files": [{"file_id": i["file_id"], "file_name": i["file_name"], "size_fmt": fmt_bytes(i.get("size_bytes", 0)), "folder_path": i.get("folder_path", "/")} for i in items],
            }
            for h, items in hash_map.items()
            if len(items) > 1
        ]
        log_activity(g.user["user_id"], "AI_CATEGORIZE_FILES", f"{len(updated_items)} files", f"Found {len(duplicates)} duplicate group(s)", _client_ip())
        return jsonify({"files": updated_items, "duplicates": duplicates, "categorized_count": len(updated_items)})

    @app.route("/api/ai/tools", methods=["POST"])
    @api_login_required
    def api_ai_tools() -> Any:
        is_multipart = bool(request.files)
        if is_multipart:
            tool = (request.form.get("tool") or "summarize").strip().lower()
            query = (request.form.get("query") or "").strip()
            target_language = (request.form.get("target_language") or "Spanish").strip()
            raw_ids = request.form.get("file_ids") or ""
            file_ids = [x.strip() for x in raw_ids.split(",") if x.strip()]
        else:
            data = request.get_json(silent=True) or {}
            tool = (data.get("tool") or "summarize").strip().lower()
            query = (data.get("query") or "").strip()
            target_language = (data.get("target_language") or "Spanish").strip()
            file_ids = data.get("file_ids") or []

        if tool == "categorize":
            return api_ai_categorize()
        if tool == "duplicates":
            sc = _build_user_storage_context(g.user)
            return jsonify({"duplicates": sc["duplicate_groups"], "engine": "cloudvault-sha256"})

        attached_record: Optional[Dict[str, Any]] = None
        docs_payload: List[Dict[str, Any]] = []
        if is_multipart and request.files.get("file"):
            try:
                ing = _ingest_ai_attachment(request.files["file"])
                attached_record = _serialize_file(ing["record"])
                docs_payload.append(ing["doc_payload"])
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except OverflowError as exc:
                return jsonify({"error": str(exc)}), 413

        try:
            extra_docs = _load_authorized_documents(
                file_ids,
                fallback_user_docs=(tool == "search" or (not file_ids and not docs_payload)),
            )
            docs_payload.extend(extra_docs)
        except (KeyError, PermissionError):
            return jsonify({"error": "Unauthorized or missing document selected"}), 403

        if not docs_payload:
            return jsonify({"error": "Please upload or select at least one readable PDF or text document first."}), 400

        result = run_document_tool(tool, docs_payload, g.user["user_id"], query=query, target_language=target_language)
        prompt_label = query or f"[Tool: {tool.upper()}] {', '.join(d['file_name'] for d in docs_payload[:3])}"
        atts = [{"file_id": attached_record["file_id"], "file_name": attached_record["file_name"]}] if attached_record else []
        save_ai_message(g.user["user_id"], [d["file_id"] for d in docs_payload], "user", prompt_label, session_mode="tool", tool_type=tool, attachments=atts)
        save_ai_message(g.user["user_id"], [d["file_id"] for d in docs_payload], "assistant", result["answer"], result.get("sources"), session_mode="tool", tool_type=tool, engine=result.get("engine", "cloudvault-doc-tools"))
        log_activity(g.user["user_id"], "AI_DOCUMENT_TOOL", f"{tool}: {', '.join(d['file_name'] for d in docs_payload[:3])}", prompt_label[:120], _client_ip())
        return jsonify({
            **result,
            "attached_file": attached_record,
            "history": list_ai_messages(g.user["user_id"]),
        })

    @app.route("/api/ai/ask", methods=["POST"])
    @api_login_required
    def api_ai_ask() -> Any:
        is_multipart = bool(request.files)
        if is_multipart:
            question = (request.form.get("question") or "").strip()
            mode = (request.form.get("mode") or "auto").strip().lower()
            tool = (request.form.get("tool") or "").strip().lower()
            target_language = (request.form.get("target_language") or "Spanish").strip()
            raw_ids = request.form.get("file_ids") or ""
            file_ids = [x.strip() for x in raw_ids.split(",") if x.strip()]
        else:
            data = request.get_json(silent=True) or {}
            question = (data.get("question") or "").strip()
            mode = (data.get("mode") or "auto").strip().lower()
            tool = (data.get("tool") or "").strip().lower()
            target_language = (data.get("target_language") or "Spanish").strip()
            file_ids = data.get("file_ids") or []

        if not question and not tool:
            return jsonify({"error": "Please enter a question or choose a document tool"}), 400

        attached_record: Optional[Dict[str, Any]] = None
        docs_payload: List[Dict[str, Any]] = []
        if is_multipart and request.files.get("file"):
            try:
                ing = _ingest_ai_attachment(request.files["file"])
                attached_record = _serialize_file(ing["record"])
                docs_payload.append(ing["doc_payload"])
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            except OverflowError as exc:
                return jsonify({"error": str(exc)}), 413

        explicit_selected = bool(file_ids) or bool(attached_record)
        try:
            loaded_docs = _load_authorized_documents(
                file_ids,
                fallback_user_docs=(mode in {"pdf", "tool"} and not docs_payload),
            )
            docs_payload.extend(loaded_docs)
        except (KeyError, PermissionError):
            return jsonify({"error": "Unauthorized or missing document selected"}), 403

        if mode in {"pdf", "tool"} and not docs_payload:
            return jsonify({"error": "Please upload, attach, or select at least one readable PDF or text document first."}), 400

        storage_context = _build_user_storage_context(g.user)
        prior_history = list_ai_messages(g.user["user_id"], limit=16)

        result = handle_ai_assistant_query(
            question=question,
            user=g.user,
            storage_context=storage_context,
            documents=docs_payload,
            history=prior_history,
            mode=mode,
            tool=tool,
            target_language=target_language,
            explicit_files_selected=explicit_selected,
        )

        atts = [{"file_id": attached_record["file_id"], "file_name": attached_record["file_name"]}] if attached_record else []
        used_file_ids = [d["file_id"] for d in docs_payload]
        save_ai_message(g.user["user_id"], used_file_ids, "user", question or f"[{tool}]", session_mode=mode, tool_type=tool, attachments=atts)
        save_ai_message(
            g.user["user_id"],
            used_file_ids,
            "assistant",
            result["answer"],
            result.get("sources"),
            session_mode=mode,
            tool_type=tool,
            engine=result.get("engine", "cloudvault-ai"),
        )
        log_activity(
            g.user["user_id"],
            "AI_ASSISTANT_QUERY",
            ", ".join(d["file_name"] for d in docs_payload[:3]) or result.get("intent", mode),
            (question or tool)[:120],
            _client_ip(),
        )
        return jsonify({
            **result,
            "attached_file": attached_record,
            "storage": storage_context,
            "history": list_ai_messages(g.user["user_id"]),
        })

    # ------------------------------------------------------------------
    # REST API: Notifications & User Analytics
    # ------------------------------------------------------------------
    @app.route("/api/notifications", methods=["GET"])
    @api_login_required
    def api_notifications() -> Any:
        items = list_user_notifications(g.user["user_id"], limit=30)
        for n in items:
            n["created_at_fmt"] = fmt_time(n.get("created_at"))
        return jsonify({"notifications": items, "unread_count": sum(1 for n in items if not n.get("is_read"))})

    @app.route("/api/notifications/read", methods=["POST"])
    @api_login_required
    def api_notifications_read() -> Any:
        data = request.get_json(silent=True) or {}
        mark_notifications_read(g.user["user_id"], data.get("notif_id"))
        return jsonify({"ok": True})

    @app.route("/api/analytics/user", methods=["GET"])
    @api_login_required
    def api_user_analytics() -> Any:
        _purge_due_expired_files(g.user["user_id"])
        stats = _compute_dashboard_stats(g.user)
        return jsonify({
            "analytics": stats["analytics"],
            "categories": stats["categories"],
            "login_history": [
                {**lh, "created_at_fmt": fmt_time(lh.get("created_at"))}
                for lh in stats["login_history"]
            ],
            "s3_lifecycle_policy": g.s3.get_lifecycle_policy(),
        })

    # ------------------------------------------------------------------
    # REST API: Razorpay + Smart UPI Payment Gateway & Storage Upgrades
    # ------------------------------------------------------------------
    def _serialize_txn(t: Dict[str, Any]) -> Dict[str, Any]:
        return {
            **t,
            "created_at_fmt": fmt_time(t.get("created_at")),
            "updated_at_fmt": fmt_time(t.get("updated_at")),
            "refunded_at_fmt": fmt_time(t.get("refunded_at")) if t.get("refunded_at") else "",
            "target_quota_fmt": fmt_bytes(t.get("target_quota_bytes", 0)),
        }

    def _activate_paid_transaction(
        txn: Dict[str, Any],
        *,
        gateway_payment_id: str,
        gateway_signature: str,
        payment_method: str = "upi",
        upi_app: str = "",
        live_fee_paise: Optional[int] = None,
        live_tax_paise: Optional[int] = None,
        source_label: str = "checkout",
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Idempotently verify, mark PAID, calculate gateway fees, upgrade S3 quota, and notify customer + owner."""
        owner_user = get_user_by_id(txn["user_id"])
        if not owner_user:
            raise KeyError("Account linked to this payment no longer exists")

        if txn["status"] == "paid" and txn["quota_applied"]:
            return txn, owner_user

        dup_pay = get_payment_transaction_by_payment_id(gateway_payment_id)
        if dup_pay and dup_pay["txn_id"] != txn["txn_id"]:
            log_activity(owner_user["user_id"], "DUPLICATE_PAYMENT_BLOCKED", gateway_payment_id, f"Rejected duplicate payment ID against {txn['gateway_order_id']}", _client_ip(), "BLOCKED")
            raise PermissionError("Duplicate payment transaction ID rejected")

        gw = get_payment_gateway()
        fee_inr, gst_inr, net_inr = gw.compute_gateway_fees(txn["amount_inr"], payment_method, live_fee_paise, live_tax_paise)

        old_quota = int(owner_user.get("storage_quota_bytes", Config.DEFAULT_USER_QUOTA_BYTES))
        if txn.get("upgrade_type") == "addon" and int(txn.get("added_gb") or 0) > 0:
            delta_bytes = int(txn["added_gb"]) * 1024 * 1024 * 1024
            new_quota = old_quota + delta_bytes
        else:
            target_bytes = int(txn.get("target_quota_bytes") or old_quota)
            new_quota = max(old_quota, target_bytes)
            delta_bytes = max(0, new_quota - old_quota)

        updated_txn = update_payment_transaction(
            txn["txn_id"],
            gateway_payment_id=gateway_payment_id,
            gateway_signature=gateway_signature,
            payment_method=(payment_method or txn.get("payment_method") or "upi").lower(),
            upi_app=upi_app or txn.get("upi_app") or "",
            status="paid",
            gateway_fee_inr=fee_inr,
            gst_inr=gst_inr,
            net_settlement_inr=net_inr,
            settlement_status="pending_settlement",
            quota_applied=True,
        ) or txn

        if delta_bytes > 0:
            owner_user["storage_quota_bytes"] = new_quota
            update_user(owner_user)
            current_app_quota = get_app_storage_quota_bytes()
            if new_quota > current_app_quota or txn.get("upgrade_type") == "addon":
                set_app_storage_quota_bytes(max(current_app_quota + delta_bytes, new_quota))

        added_gb_num = max(1, round(delta_bytes / (1024 * 1024 * 1024))) if delta_bytes > 0 else int(txn.get("added_gb") or 0)
        create_storage_order(
            user_id=owner_user["user_id"],
            added_gb=added_gb_num,
            added_bytes=delta_bytes,
            amount_paid=txn["amount_inr"],
            currency=txn.get("currency", "INR"),
            payment_method=f"{updated_txn['payment_method'].upper()}{(' (' + updated_txn['upi_app'] + ')') if updated_txn.get('upi_app') else ''}",
            payment_ref=gateway_payment_id,
        )

        # Customer Notifications (In-app + SES/SNS)
        create_notification(
            owner_user["user_id"],
            "success",
            "Payment Successful & Storage Upgraded",
            f"INR {txn['amount_inr']:.2f} paid via {updated_txn['payment_method'].upper()} ({txn['plan_name']}, TXN {updated_txn['txn_id']}). Total S3 Quota is now {fmt_bytes(new_quota)}.",
        )
        notifier = get_notification_service()
        notifier.send_transactional_alert(
            owner_user["email"],
            owner_user.get("phone_number", ""),
            f"CloudVault Payment Confirmed – {txn['plan_name']}",
            f"Hi {owner_user['full_name']}, your payment of INR {txn['amount_inr']:.2f} (TXN: {updated_txn['txn_id']}) succeeded. Your S3 storage quota is now {fmt_bytes(new_quota)}.",
            purpose="payment_success_customer",
        )

        # Owner / Merchant Notifications (SES/SNS + Admin Alert)
        owner_msg = (
            f"New Payment Received: INR {txn['amount_inr']:.2f} | Customer: {owner_user['full_name']} ({owner_user['email']}) | "
            f"Plan: {txn['plan_name']} ({fmt_bytes(new_quota)}) | TXN: {updated_txn['txn_id']} | "
            f"Method: {updated_txn['payment_method'].upper()} {updated_txn.get('upi_app', '')} | Settlement: pending_settlement (Net INR {net_inr:.2f})"
        )
        notifier.send_transactional_alert(
            Config.OWNER_CONTACT_EMAIL,
            Config.OWNER_CONTACT_PHONE,
            f"CloudVault Merchant Payment Alert – INR {txn['amount_inr']:.2f}",
            owner_msg,
            purpose="payment_success_owner",
        )
        admin_acct = get_user_by_email(Config.OWNER_CONTACT_EMAIL)
        if admin_acct:
            create_notification(admin_acct["user_id"], "success", f"New Merchant Payment (INR {txn['amount_inr']:.2f})", owner_msg)

        log_activity(
            owner_user["user_id"],
            "PAYMENT_CAPTURED_AND_UPGRADED",
            updated_txn["txn_id"],
            f"Verified {source_label} INR {txn['amount_inr']:.2f} ({updated_txn['payment_method']}); quota upgraded from {fmt_bytes(old_quota)} to {fmt_bytes(new_quota)}",
            _client_ip(),
        )
        return updated_txn, owner_user

    @app.route("/api/storage/plans", methods=["GET"])
    @api_login_required
    def api_storage_plans() -> Any:
        _purge_due_expired_files(g.user["user_id"])
        gw = get_payment_gateway()
        pricing = get_storage_pricing()
        plans = list_storage_plans(include_inactive=False)
        for p in plans:
            p["storage_fmt"] = fmt_bytes(p["storage_bytes"])
        txns = [_serialize_txn(t) for t in list_payment_transactions(user_id=g.user["user_id"], limit=30)]
        orders = list_storage_orders(g.user["user_id"], limit=25)
        for o in orders:
            o["created_at_fmt"] = fmt_time(o.get("created_at"))
            o["added_fmt"] = fmt_bytes(o.get("added_bytes", 0))
        preset_gb_packs = [10, 50, 100, 250, 500, 1024]
        addon_bundle_prices = {100: 99.0, 250: 220.0, 1024: 999.0}
        return jsonify({
            "plans": plans,
            "pricing": pricing,
            "preset_gb_packs": preset_gb_packs,
            "addon_bundle_prices": {str(k): v for k, v in addon_bundle_prices.items()},
            "transactions": txns,
            "orders": orders,
            "gateway": {
                "name": "Razorpay",
                "mode": gw.mode,
                "configured": gw.is_configured,
                "warning": gw.config_error or "",
                "key_id": gw.public_key_id,
                "merchant_name": Config.RAZORPAY_MERCHANT_NAME,
                "supported_methods": ["upi", "card", "netbanking"],
                "supported_upi_apps": ["Google Pay", "PhonePe", "Paytm", "BHIM UPI", "UPI QR"],
            },
            "user": _serialize_user(g.user),
        })

    @app.route("/api/payments/create-order", methods=["POST"])
    @api_login_required
    def api_payments_create_order() -> Any:
        allowed, retry_after = check_payment_rate_limit(g.user["user_id"])
        if not allowed:
            return jsonify({"error": f"Too many payment attempts. Retry after {retry_after}s.", "retry_after": retry_after}), 429

        data = request.get_json(silent=True) or {}
        idem_key = (data.get("idempotency_key") or "").strip()[:64]
        if idem_key:
            existing_idem = get_payment_transaction_by_idempotency(idem_key)
            if existing_idem and existing_idem["user_id"] == g.user["user_id"] and existing_idem["status"] in {"created", "pending"}:
                gw = get_payment_gateway()
                return jsonify({
                    "txn_id": existing_idem["txn_id"],
                    "order_id": existing_idem["gateway_order_id"],
                    "amount_inr": existing_idem["amount_inr"],
                    "amount_paise": existing_idem["amount_paise"],
                    "currency": existing_idem["currency"],
                    "gateway_mode": gw.mode,
                    "key_id": gw.public_key_id,
                    "merchant_name": Config.RAZORPAY_MERCHANT_NAME,
                    "upi_intent_uri": gw.build_upi_intent_uri(existing_idem["amount_inr"], existing_idem["gateway_order_id"], existing_idem["plan_name"]),
                    "customer": {"name": g.user["full_name"], "email": g.user["email"], "contact": g.user.get("phone_number", "")},
                    "plan_name": existing_idem["plan_name"],
                    "target_quota_fmt": fmt_bytes(existing_idem["target_quota_bytes"]),
                    "idempotent_replay": True,
                }), 200

        upgrade_type = (data.get("upgrade_type") or "plan").strip().lower()
        payment_method = (data.get("payment_method") or "upi").strip().lower()
        if payment_method not in {"upi", "card", "netbanking"}:
            payment_method = "upi"
        upi_app = (data.get("upi_app") or "").strip()[:40]

        current_quota = int(g.user.get("storage_quota_bytes", Config.DEFAULT_USER_QUOTA_BYTES))
        if upgrade_type == "addon":
            try:
                extra_gb = int(data.get("extra_gb") or 0)
            except (TypeError, ValueError):
                extra_gb = 0
            if extra_gb < 1 or extra_gb > 10000:
                return jsonify({"error": "Choose between 1 GB and 10,000 GB to add."}), 400
            pricing = get_storage_pricing()
            addon_bundles = {100: 99.0, 250: 220.0, 1024: 999.0}
            if extra_gb in addon_bundles:
                amount_inr = round(addon_bundles[extra_gb], 2)
            else:
                amount_inr = round(max(1.0, extra_gb * float(pricing["price_per_gb"])), 2)
            plan_code = f"ADDON_{extra_gb}GB"
            plan_name = f"Extra Storage (+{extra_gb} GB)"
            target_quota_bytes = current_quota + (extra_gb * 1024 * 1024 * 1024)
            added_gb = extra_gb
        else:
            plan_code = (data.get("plan_code") or "").strip().upper()
            plan = get_storage_plan_by_code(plan_code)
            if not plan or not plan.get("is_active"):
                return jsonify({"error": "Selected storage plan is unavailable"}), 404
            if float(plan["price_inr"]) <= 0:
                return jsonify({"error": "Base FREE 256 GB plan does not require payment."}), 400
            amount_inr = round(float(plan["price_inr"]), 2)
            plan_name = plan["name"]
            target_quota_bytes = int(plan["storage_bytes"])
            added_gb = max(0, int(plan["storage_gb"]) - int(round(current_quota / (1024 * 1024 * 1024))))

        gw = get_payment_gateway()
        receipt_id = f"cv_{g.user['user_id'][:10]}_{secrets.token_hex(4)}"
        try:
            gw_order = gw.create_order(
                amount_inr=amount_inr,
                receipt_id=receipt_id,
                notes={"user_id": g.user["user_id"], "plan_code": plan_code, "email": g.user["email"]},
            )
        except PaymentGatewayError as exc:
            status_code = 503 if not gw.is_configured else 502
            return jsonify({"error": str(exc)}), status_code

        txn = create_payment_transaction(
            user_id=g.user["user_id"],
            user_email=g.user["email"],
            user_name=g.user["full_name"],
            plan_code=plan_code,
            plan_name=plan_name,
            upgrade_type=upgrade_type,
            target_quota_bytes=target_quota_bytes,
            added_gb=added_gb,
            amount_inr=amount_inr,
            gateway_name="Razorpay",
            gateway_order_id=gw_order["id"],
            payment_method=payment_method,
            upi_app=upi_app,
            idempotency_key=idem_key,
        )
        log_activity(g.user["user_id"], "PAYMENT_ORDER_CREATED", txn["txn_id"], f"Created {gw.mode} order {gw_order['id']} for {plan_name} (INR {amount_inr:.2f})", _client_ip())
        return jsonify({
            "txn_id": txn["txn_id"],
            "order_id": gw_order["id"],
            "amount_inr": txn["amount_inr"],
            "amount_paise": txn["amount_paise"],
            "currency": "INR",
            "gateway_mode": gw.mode,
            "key_id": gw.public_key_id,
            "merchant_name": Config.RAZORPAY_MERCHANT_NAME,
            "upi_intent_uri": gw.build_upi_intent_uri(amount_inr, gw_order["id"], plan_name),
            "customer": {"name": g.user["full_name"], "email": g.user["email"], "contact": g.user.get("phone_number", "")},
            "plan_name": plan_name,
            "target_quota_fmt": fmt_bytes(target_quota_bytes),
        }), 201

    @app.route("/api/payments/verify", methods=["POST"])
    @api_login_required
    def api_payments_verify() -> Any:
        data = request.get_json(silent=True) or {}
        order_id = (data.get("razorpay_order_id") or data.get("order_id") or "").strip()
        payment_id = (data.get("razorpay_payment_id") or data.get("payment_id") or "").strip()
        signature = (data.get("razorpay_signature") or data.get("signature") or "").strip()
        payment_method = (data.get("payment_method") or "upi").strip().lower()
        upi_app = (data.get("upi_app") or "").strip()[:40]

        if not order_id or not payment_id or not signature:
            return jsonify({"error": "Missing gateway order ID, payment ID, or HMAC signature."}), 400

        txn = get_payment_transaction_by_order_id(order_id)
        if not txn:
            return jsonify({"error": "Payment order not found"}), 404
        if txn["user_id"] != g.user["user_id"]:
            log_activity(g.user["user_id"], "PAYMENT_OWNERSHIP_VIOLATION", order_id, "User attempted to verify another user's payment order", _client_ip(), "BLOCKED")
            return jsonify({"error": "Unauthorized payment order access"}), 403

        if txn["status"] == "paid" and txn["quota_applied"]:
            return jsonify({"ok": True, "already_processed": True, "transaction": _serialize_txn(txn), "user": _serialize_user(g.user)})

        gw = get_payment_gateway()
        if not gw.verify_payment_signature(order_id, payment_id, signature):
            update_payment_transaction(txn["txn_id"], status="failed", failure_reason="HMAC signature verification failed")
            create_notification(g.user["user_id"], "error", "Payment Verification Failed", f"Signature verification failed for order {order_id}.")
            log_activity(g.user["user_id"], "PAYMENT_SIGNATURE_FAILED", order_id, f"Rejected forged/invalid signature for payment {payment_id}", _client_ip(), "BLOCKED")
            return jsonify({"error": "Payment signature verification failed. Storage was not modified."}), 400

        live_fee_paise = None
        live_tax_paise = None
        if gw.is_live_api:
            try:
                gw_pay = gw.fetch_payment(payment_id)
            except PaymentGatewayError as exc:
                return jsonify({"error": str(exc)}), 502
            if gw_pay.get("order_id") != order_id or int(gw_pay.get("amount") or 0) != int(txn["amount_paise"]):
                update_payment_transaction(txn["txn_id"], status="failed", failure_reason="Gateway amount/order mismatch")
                return jsonify({"error": "Gateway payment amount or order mismatch detected."}), 400
            if gw_pay.get("status") not in {"captured", "authorized"}:
                update_payment_transaction(txn["txn_id"], status="pending" if gw_pay.get("status") == "created" else "failed", failure_reason=f"Gateway status: {gw_pay.get('status')}")
                return jsonify({"error": f"Payment not captured (status: {gw_pay.get('status')})."}), 400
            payment_method = gw_pay.get("method") or payment_method
            live_fee_paise = gw_pay.get("fee")
            live_tax_paise = gw_pay.get("tax")

        try:
            updated_txn, updated_user = _activate_paid_transaction(
                txn,
                gateway_payment_id=payment_id,
                gateway_signature=signature,
                payment_method=payment_method,
                upi_app=upi_app,
                live_fee_paise=live_fee_paise,
                live_tax_paise=live_tax_paise,
                source_label="api_verify",
            )
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 409

        return jsonify({
            "ok": True,
            "transaction": _serialize_txn(updated_txn),
            "user": _serialize_user(updated_user),
        })

    @app.route("/api/payments/sandbox/complete", methods=["POST"])
    @api_login_required
    def api_payments_sandbox_complete() -> Any:
        gw = get_payment_gateway()
        if gw.is_live_api:
            return jsonify({"error": "Sandbox payment completion is disabled in live Razorpay mode"}), 403

        data = request.get_json(silent=True) or {}
        order_id = (data.get("order_id") or "").strip()
        outcome = (data.get("outcome") or "success").strip().lower()
        payment_method = (data.get("payment_method") or "upi").strip().lower()
        upi_app = (data.get("upi_app") or "").strip()[:40]

        txn = get_payment_transaction_by_order_id(order_id)
        if not txn or txn["user_id"] != g.user["user_id"]:
            return jsonify({"error": "Payment order not found"}), 404

        if outcome == "pending":
            updated = update_payment_transaction(txn["txn_id"], status="pending", payment_method=payment_method, upi_app=upi_app, failure_reason="Awaiting UPI / bank server confirmation")
            create_notification(g.user["user_id"], "warning", "Payment Pending", f"Payment for {txn['plan_name']} (Order {order_id}) is awaiting bank confirmation. Use 'Check / Recover Status' anytime.")
            log_activity(g.user["user_id"], "PAYMENT_PENDING", txn["txn_id"], f"Sandbox payment pending for {order_id}", _client_ip())
            return jsonify({"ok": True, "status": "pending", "transaction": _serialize_txn(updated or txn)})

        if outcome in {"failed", "cancelled"}:
            reason = (data.get("failure_reason") or ("Customer cancelled checkout" if outcome == "cancelled" else "Bank server declined UPI transaction")).strip()
            updated = update_payment_transaction(txn["txn_id"], status=outcome, payment_method=payment_method, upi_app=upi_app, failure_reason=reason)
            create_notification(g.user["user_id"], "error", "Payment Failed" if outcome == "failed" else "Checkout Cancelled", f"{reason} (Order {order_id}). No storage changes made.")
            log_activity(g.user["user_id"], f"PAYMENT_{outcome.upper()}", txn["txn_id"], reason, _client_ip(), "BLOCKED")
            return jsonify({"ok": False, "status": outcome, "error": reason, "transaction": _serialize_txn(updated or txn)}), 402 if outcome == "failed" else 200

        # Authorized sandbox success -> generate genuine HMAC signature and run exact verification flow
        payment_id = f"pay_sbx_{secrets.token_hex(6).upper()}"
        sig = gw.sign_sandbox_payment(order_id, payment_id)
        if not gw.verify_payment_signature(order_id, payment_id, sig):
            return jsonify({"error": "Signature generation mismatch"}), 500
        updated_txn, updated_user = _activate_paid_transaction(
            txn,
            gateway_payment_id=payment_id,
            gateway_signature=sig,
            payment_method=payment_method,
            upi_app=upi_app,
            source_label="sandbox_checkout",
        )
        return jsonify({
            "ok": True,
            "status": "paid",
            "transaction": _serialize_txn(updated_txn),
            "user": _serialize_user(updated_user),
        })

    @app.route("/api/payments/fail-or-cancel", methods=["POST"])
    @api_login_required
    def api_payments_fail_or_cancel() -> Any:
        data = request.get_json(silent=True) or {}
        order_id = (data.get("order_id") or "").strip()
        status_val = "failed" if (data.get("status") or "").lower() == "failed" else "cancelled"
        reason = (data.get("reason") or ("Payment failed at gateway" if status_val == "failed" else "Customer cancelled checkout")).strip()[:200]
        txn = get_payment_transaction_by_order_id(order_id)
        if not txn or txn["user_id"] != g.user["user_id"]:
            return jsonify({"error": "Order not found"}), 404
        if txn["status"] == "paid":
            return jsonify({"error": "Cannot cancel an already completed payment"}), 400
        updated = update_payment_transaction(txn["txn_id"], status=status_val, failure_reason=reason)
        create_notification(g.user["user_id"], "warning" if status_val == "cancelled" else "error", f"Payment {status_val.title()}", f"{reason} (Order {order_id}).")
        log_activity(g.user["user_id"], f"PAYMENT_{status_val.upper()}", txn["txn_id"], reason, _client_ip())
        return jsonify({"ok": True, "transaction": _serialize_txn(updated or txn)})

    @app.route("/api/payments/status", methods=["POST"])
    @api_login_required
    def api_payments_recover_status() -> Any:
        """Recover pending/browser-closed payment status cleanly from Razorpay or DB ledger."""
        data = request.get_json(silent=True) or {}
        order_id = (data.get("order_id") or "").strip()
        txn_id = (data.get("txn_id") or "").strip()
        txn = get_payment_transaction_by_order_id(order_id) if order_id else (get_payment_transaction_by_id(txn_id) if txn_id else None)
        if not txn or txn["user_id"] != g.user["user_id"]:
            return jsonify({"error": "Payment transaction not found"}), 404

        gw = get_payment_gateway()
        if txn["status"] in {"created", "pending"} and gw.is_live_api:
            try:
                coll = gw.fetch_order_payments(txn["gateway_order_id"])
                for item in coll.get("items", []):
                    if item.get("status") == "captured" and int(item.get("amount") or 0) == int(txn["amount_paise"]):
                        sig = f"recovered_{secrets.token_hex(8)}"
                        txn, owner_user = _activate_paid_transaction(
                            txn,
                            gateway_payment_id=item["id"],
                            gateway_signature=sig,
                            payment_method=item.get("method", "upi"),
                            live_fee_paise=item.get("fee"),
                            live_tax_paise=item.get("tax"),
                            source_label="gateway_recovery",
                        )
                        return jsonify({"ok": True, "recovered": True, "transaction": _serialize_txn(txn), "user": _serialize_user(owner_user)})
            except PaymentGatewayError as exc:
                return jsonify({"error": str(exc), "transaction": _serialize_txn(txn)}), 502

        return jsonify({"ok": True, "recovered": False, "transaction": _serialize_txn(txn), "user": _serialize_user(g.user)})

    @app.route("/api/payments/razorpay/webhook", methods=["POST"])
    def api_razorpay_webhook() -> Any:
        """Authoritative Razorpay webhook receiver with raw HMAC-SHA256 validation & duplicate event deduplication."""
        raw_body = request.get_data()
        sig_header = request.headers.get("X-Razorpay-Signature", "")
        gw = get_payment_gateway()
        if not gw.verify_webhook_signature(raw_body, sig_header):
            log_activity("system", "WEBHOOK_SIGNATURE_INVALID", "razorpay", "Rejected webhook with invalid X-Razorpay-Signature", _client_ip(), "BLOCKED")
            return jsonify({"error": "Invalid webhook signature"}), 400

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except ValueError:
            return jsonify({"error": "Malformed JSON payload"}), 400

        event_type = payload.get("event", "")
        pay_entity = payload.get("payload", {}).get("payment", {}).get("entity", {})
        ord_entity = payload.get("payload", {}).get("order", {}).get("entity", {})
        ref_entity = payload.get("payload", {}).get("refund", {}).get("entity", {})

        order_id = pay_entity.get("order_id") or ord_entity.get("id") or ""
        payment_id = pay_entity.get("id") or ref_entity.get("payment_id") or ""
        payload_hash = hashlib.sha256(raw_body).hexdigest()
        event_id = request.headers.get("X-Razorpay-Event-Id") or f"{event_type}:{order_id}:{payment_id}:{payload_hash[:12]}"

        if not record_webhook_event_once(event_id, event_type, order_id, payment_id, payload_hash):
            return jsonify({"ok": True, "duplicate_ignored": True, "event_id": event_id}), 200

        txn = get_payment_transaction_by_order_id(order_id) if order_id else (get_payment_transaction_by_payment_id(payment_id) if payment_id else None)
        if not txn:
            return jsonify({"ok": True, "ignored": "Order not registered"}), 200

        if event_type in {"payment.captured", "order.paid"}:
            amt_paise = int(pay_entity.get("amount") or ord_entity.get("amount_paid") or txn["amount_paise"])
            if amt_paise != int(txn["amount_paise"]):
                update_payment_transaction(txn["txn_id"], status="failed", failure_reason="Webhook amount mismatch")
                return jsonify({"error": "Amount mismatch"}), 400
            _activate_paid_transaction(
                txn,
                gateway_payment_id=payment_id or f"pay_wh_{secrets.token_hex(5)}",
                gateway_signature=sig_header,
                payment_method=pay_entity.get("method", txn.get("payment_method", "upi")),
                upi_app=pay_entity.get("vpa", ""),
                live_fee_paise=pay_entity.get("fee"),
                live_tax_paise=pay_entity.get("tax"),
                source_label=f"webhook:{event_type}",
            )
        elif event_type == "payment.failed":
            reason = pay_entity.get("error_description") or "Payment failed via webhook"
            if txn["status"] != "paid":
                update_payment_transaction(txn["txn_id"], gateway_payment_id=payment_id or None, status="failed", failure_reason=reason)
                create_notification(txn["user_id"], "error", "Payment Failed", f"{reason} (Order {order_id}).")
        elif event_type in {"refund.processed", "refund.created"}:
            update_payment_transaction(
                txn["txn_id"],
                status="refunded",
                settlement_status="refunded",
                refund_id=ref_entity.get("id") or f"rfnd_{secrets.token_hex(5)}",
                refunded_at=time.time(),
            )
            create_notification(txn["user_id"], "info", "Payment Refunded", f"Refund processed for TXN {txn['txn_id']} (INR {txn['amount_inr']:.2f}).")

        return jsonify({"ok": True, "event_type": event_type, "txn_id": txn["txn_id"]}), 200

    @app.route("/api/storage/upgrade", methods=["POST"])
    @api_login_required
    def api_storage_upgrade_guard() -> Any:
        data = request.get_json(silent=True) or {}
        if not (data.get("razorpay_order_id") and data.get("razorpay_payment_id") and data.get("razorpay_signature")):
            return jsonify({"error": "Direct unverified quota upgrade disabled. Complete checkout via /api/payments/create-order and /api/payments/verify."}), 400
        return api_payments_verify()

    # ------------------------------------------------------------------
    # Local S3 Pre-signed URL Simulator Handlers
    # ------------------------------------------------------------------
    @app.route("/api/s3-presigned/put", methods=["PUT"])
    def api_local_s3_presigned_put() -> Any:
        if not hasattr(g.s3, "verify_presigned_request"):
            return jsonify({"error": "Endpoint active only when server handles presigned PUTs"}), 400
        args = request.args.to_dict()
        ok, msg = g.s3.verify_presigned_request("PUT", args)
        if not ok:
            return jsonify({"error": msg}), 403
        s3_key = args.get("key", "")
        uid = args.get("uid", "")
        if not s3_key.startswith(f"users/{uid}/"):
            return jsonify({"error": "Prefix violation"}), 403
        res = g.s3.put_object(s3_key=s3_key, data=request.get_data(), content_type=args.get("ct", "application/octet-stream"))
        return jsonify({"s3_key": res.s3_key, "version_id": res.version_id, "etag": res.etag, "size_bytes": res.size_bytes})

    @app.route("/api/s3-presigned/get", methods=["GET"])
    def api_local_s3_presigned_get() -> Any:
        if not hasattr(g.s3, "verify_presigned_request"):
            return jsonify({"error": "Endpoint active only when server handles presigned GETs"}), 400
        args = request.args.to_dict()
        ok, msg = g.s3.verify_presigned_request("GET", args)
        if not ok:
            return jsonify({"error": msg}), 403
        try:
            data, meta = g.s3.get_object(args.get("key", ""), args.get("vid") or None)
        except FileNotFoundError:
            return jsonify({"error": "Object not found"}), 404
        disp = "inline" if args.get("inline") == "1" else "attachment"
        fn = args.get("fn") or "download"
        return Response(
            data,
            mimetype=meta.get("content_type", "application/octet-stream"),
            headers={"Content-Disposition": f'{disp}; filename="{fn}"', "ETag": f'"{meta.get("etag", "")}"'},
        )

    # ------------------------------------------------------------------
    # REST API: Admin Console (Users, Files, Storage & Security Logs)
    # ------------------------------------------------------------------
    @app.route("/api/admin/overview", methods=["GET"])
    @admin_api_required
    def api_admin_overview() -> Any:
        _purge_due_expired_files()
        all_users = list_all_users()
        all_files = list_all_files()
        all_logs = list_all_logs(limit=100)

        files_by_owner: Dict[str, List[Dict[str, Any]]] = {}
        for f in all_files:
            files_by_owner.setdefault(f["owner_id"], []).append(f)

        users_out = []
        for u in all_users:
            u_files = [f for f in files_by_owner.get(u["user_id"], []) if not f.get("is_deleted")]
            used_bytes = sum(int(f.get("size_bytes", 0)) for f in u_files)
            quota = int(u.get("storage_quota_bytes", Config.DEFAULT_USER_QUOTA_BYTES))
            available = max(0, quota - used_bytes)
            u_pct = 0.0 if (used_bytes == 0 or quota <= 0) else min(100.0, round((used_bytes / quota) * 100.0, 2))
            users_out.append(
                {
                    "user_id": u["user_id"],
                    "full_name": u["full_name"],
                    "email": u["email"],
                    "phone_number": u.get("phone_number", ""),
                    "role": u.get("role", "Cloud User"),
                    "role_type": u.get("role_type", "admin" if u.get("is_admin") else "user"),
                    "is_admin": bool(u.get("is_admin", False)),
                    "is_active": bool(u.get("is_active", True)),
                    "email_verified": bool(u.get("email_verified", False)),
                    "phone_verified": bool(u.get("phone_verified", False)),
                    "s3_prefix": u["s3_prefix"],
                    "file_count": len(u_files),
                    "used_bytes": used_bytes,
                    "used_fmt": fmt_bytes(used_bytes),
                    "storage_quota_bytes": quota,
                    "quota_fmt": fmt_bytes(quota),
                    "available_bytes": available,
                    "available_fmt": fmt_bytes(available),
                    "quota_pct": u_pct,
                    "warning_level": _quota_warning_level(u_pct),
                    "created_at_fmt": fmt_time(u.get("created_at")),
                }
            )

        active_files = [f for f in all_files if not f.get("is_deleted")]
        trashed_files = [f for f in all_files if f.get("is_deleted")]
        total_used_bytes = sum(int(f.get("size_bytes", 0)) for f in active_files)
        app_quota_bytes = get_app_storage_quota_bytes()
        app_available_bytes = max(0, app_quota_bytes - total_used_bytes)
        app_quota_pct = 0.0 if (total_used_bytes == 0 or app_quota_bytes <= 0) else min(100.0, round((total_used_bytes / app_quota_bytes) * 100.0, 4))
        blocked_count = sum(1 for l in all_logs if l.get("status") == "BLOCKED")
        global_analytics = compute_time_series_analytics(all_files, all_logs)
        recent_logins = list_login_history(limit=30)
        for lh in recent_logins:
            lh["created_at_fmt"] = fmt_time(lh.get("created_at"))
        all_shares = list_all_shares()
        for sh in all_shares:
            sh["expires_at_fmt"] = fmt_time(sh.get("expires_at"))
        all_orders = list_storage_orders(limit=40)
        for o in all_orders:
            o["created_at_fmt"] = fmt_time(o.get("created_at"))
            o["added_fmt"] = fmt_bytes(o.get("added_bytes", 0))
        pricing = get_storage_pricing()
        sse_mode = get_s3_sse_mode()
        pay_q = (request.args.get("pay_q") or "").strip()
        pay_status = (request.args.get("pay_status") or "all").strip().lower()
        payment_metrics = get_payment_dashboard_metrics()
        payment_txns = [_serialize_txn(t) for t in list_payment_transactions(status=pay_status, query=pay_q, limit=150)]
        plans = list_storage_plans(include_inactive=True)
        for p in plans:
            p["storage_fmt"] = fmt_bytes(p["storage_bytes"])
        mon = get_monitoring_service()
        monitoring_data = mon.analyze_security_posture(
            all_logs=all_logs,
            login_history=recent_logins,
            total_used_bytes=total_used_bytes,
            total_files=len(active_files),
            total_downloads=global_analytics["total_downloads"],
        )
        backups = list_database_backups(limit=15)
        for b in backups:
            b["size_fmt"] = fmt_bytes(b.get("size_bytes", 0))
            b["created_at_fmt"] = fmt_time(b.get("created_at"))
        sys_health = get_system_health()
        db_health = get_database_health()

        return jsonify(
            {
                "summary": {
                    "total_users": len(all_users),
                    "active_users": sum(1 for u in all_users if u.get("is_active", True)),
                    "admin_users": sum(1 for u in all_users if u.get("is_admin", False)),
                    "total_active_files": len(active_files),
                    "total_trashed_files": len(trashed_files),
                    "app_quota_bytes": app_quota_bytes,
                    "app_quota_fmt": fmt_bytes(app_quota_bytes),
                    "total_used_bytes": total_used_bytes,
                    "total_used_fmt": fmt_bytes(total_used_bytes),
                    "app_available_bytes": app_available_bytes,
                    "app_available_fmt": fmt_bytes(app_available_bytes),
                    "app_quota_pct": round(app_quota_pct, 2) if app_quota_pct >= 0.01 or app_quota_pct == 0 else app_quota_pct,
                    "total_downloads": global_analytics["total_downloads"],
                    "blocked_events": blocked_count,
                    "storage_mode": g.s3.mode,
                    "db_mode": Config.get_db_mode(),
                    "bucket_name": g.s3.bucket_name,
                    "aws_region": Config.AWS_REGION,
                    "s3_sse_mode": sse_mode,
                    "expiring_files_count": sum(1 for f in active_files if f.get("expires_at")),
                },
                "payment_metrics": payment_metrics,
                "payment_transactions": payment_txns,
                "storage_plans": plans,
                "storage_pricing": pricing,
                "storage_orders": all_orders,
                "s3_sse_mode": sse_mode,
                "s3_bucket_info": g.s3.get_bucket_info(),
                "s3_lifecycle_policy": g.s3.get_lifecycle_policy(),
                "system_health": sys_health,
                "db_health": db_health,
                "monitoring": monitoring_data,
                "backups": backups,
                "retention_days": Config.TRASH_RETENTION_DAYS,
                "analytics": global_analytics,
                "login_history": recent_logins,
                "shares": all_shares[:50],
                "users": users_out,
                "files": [_serialize_file(f) for f in all_files[:150]],
                "logs": [
                    {**l, "created_at_fmt": fmt_time(l.get("created_at"))}
                    for l in all_logs
                ],
            }
        )

    @app.route("/api/admin/storage-quota", methods=["PATCH"])
    @admin_api_required
    def api_admin_update_total_quota() -> Any:
        data = request.get_json(silent=True) or {}
        if "total_quota_gb" in data:
            gb = float(data["total_quota_gb"])
            if gb < 1 or gb > 10240:
                return jsonify({"error": "Total storage quota must be between 1 GB and 10,240 GB"}), 400
            new_bytes = int(gb * 1024 * 1024 * 1024)
        elif "total_quota_bytes" in data:
            new_bytes = int(data["total_quota_bytes"])
            if new_bytes < 1024 * 1024:
                return jsonify({"error": "Total quota must be at least 1 MB"}), 400
        else:
            return jsonify({"error": "Provide total_quota_gb or total_quota_bytes"}), 400

        set_app_storage_quota_bytes(new_bytes)
        log_activity(g.user["user_id"], "ADMIN_APP_QUOTA_UPDATED", fmt_bytes(new_bytes), f"Configured total application storage quota to {fmt_bytes(new_bytes)}", _client_ip())
        return jsonify({"ok": True, "app_quota_bytes": new_bytes, "app_quota_fmt": fmt_bytes(new_bytes)})

    @app.route("/api/admin/notifications/gateway", methods=["GET", "POST"])
    @admin_api_required
    def api_admin_notification_gateway() -> Any:
        if request.method == "GET":
            return jsonify({
                "notify": {
                    "notify_mode": Config.NOTIFY_MODE,
                    "effective_mode": g.notify.mode,
                    "aws_region": Config.AWS_REGION,
                    "has_aws_keys": bool(Config.AWS_ACCESS_KEY_ID and Config.AWS_SECRET_ACCESS_KEY),
                    "ses_sender_email": Config.SES_SENDER_EMAIL,
                    "has_twilio": bool(
                        Config.TWILIO_ACCOUNT_SID
                        and Config.TWILIO_AUTH_TOKEN
                        and (Config.TWILIO_VERIFY_SERVICE_SID or Config.TWILIO_FROM_NUMBER)
                    ),
                    "twilio_from_number": Config.TWILIO_FROM_NUMBER,
                    "twilio_verify_service_sid": Config.TWILIO_VERIFY_SERVICE_SID,
                    "has_fast2sms": bool(Config.FAST2SMS_API_KEY),
                    "has_smtp": bool(Config.SMTP_USER and Config.SMTP_PASSWORD),
                    "smtp_user": Config.SMTP_USER,
                }
            })

        data = request.get_json(silent=True) or {}
        mode = (data.get("notify_mode") or Config.NOTIFY_MODE or "local_sandbox").strip().lower()
        if mode not in {"local_sandbox", "email", "aws", "twilio", "fast2sms", "smtp"}:
            return jsonify({"error": "Invalid notify_mode"}), 400

        updates: Dict[str, str] = {"NOTIFY_MODE": mode}
        for key_name, cfg_attr in (
            ("aws_access_key_id", "AWS_ACCESS_KEY_ID"),
            ("aws_secret_access_key", "AWS_SECRET_ACCESS_KEY"),
            ("ses_sender_email", "SES_SENDER_EMAIL"),
            ("twilio_account_sid", "TWILIO_ACCOUNT_SID"),
            ("twilio_auth_token", "TWILIO_AUTH_TOKEN"),
            ("twilio_from_number", "TWILIO_FROM_NUMBER"),
            ("twilio_verify_service_sid", "TWILIO_VERIFY_SERVICE_SID"),
            ("fast2sms_api_key", "FAST2SMS_API_KEY"),
            ("smtp_user", "SMTP_USER"),
            ("smtp_password", "SMTP_PASSWORD"),
        ):
            val = (data.get(key_name) or "").strip()
            if val:
                updates[cfg_attr] = val
                setattr(Config, cfg_attr, val)

        persist_env_updates(updates)
        Config.NOTIFY_MODE = mode
        log_activity(g.user["user_id"], "ADMIN_SMS_GATEWAY_UPDATED", mode, f"Updated OTP SMS/Email gateway mode to {mode}", _client_ip())
        return jsonify({"ok": True, "notify_mode": Config.NOTIFY_MODE})

    @app.route("/api/admin/payments/gateway", methods=["GET", "POST"])
    @admin_api_required
    def api_admin_razorpay_gateway() -> Any:
        gw = get_payment_gateway()
        if request.method == "GET":
            return jsonify({
                "gateway": {
                    "mode": gw.mode,
                    "requested_mode": Config.PAYMENT_MODE,
                    "configured": gw.is_configured,
                    "warning": gw.config_error or "",
                    "key_id": Config.RAZORPAY_KEY_ID,
                    "has_key_secret": bool(Config.RAZORPAY_KEY_SECRET),
                    "has_webhook_secret": bool(Config.RAZORPAY_WEBHOOK_SECRET),
                    "merchant_name": Config.RAZORPAY_MERCHANT_NAME,
                    "merchant_upi_vpa": Config.RAZORPAY_MERCHANT_UPI_VPA,
                }
            })

        data = request.get_json(silent=True) or {}
        mode = (data.get("payment_mode") or Config.PAYMENT_MODE or "razorpay_sandbox").strip().lower()
        if mode not in {"razorpay_sandbox", "razorpay_test", "razorpay_live"}:
            return jsonify({"error": "Payment mode must be razorpay_sandbox, razorpay_test, or razorpay_live"}), 400
        key_id = (data.get("key_id") if "key_id" in data else Config.RAZORPAY_KEY_ID).strip()
        key_secret = (data.get("key_secret") or Config.RAZORPAY_KEY_SECRET).strip()
        webhook_secret = (data.get("webhook_secret") or Config.RAZORPAY_WEBHOOK_SECRET).strip()
        merchant_upi_vpa = (data.get("merchant_upi_vpa") if "merchant_upi_vpa" in data else Config.RAZORPAY_MERCHANT_UPI_VPA).strip()

        if mode in {"razorpay_test", "razorpay_live"}:
            if not key_id or not key_secret:
                return jsonify({"error": "RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET are required for Test/Live Razorpay mode."}), 400
            if mode == "razorpay_live" and not key_id.startswith("rzp_live_"):
                return jsonify({"error": "Live mode requires a rzp_live_... Key ID."}), 400
            if mode == "razorpay_test" and not key_id.startswith("rzp_test_"):
                return jsonify({"error": "Test mode requires a rzp_test_... Key ID."}), 400

        env_updates = {
            "PAYMENT_MODE": mode,
            "RAZORPAY_KEY_ID": key_id,
            "RAZORPAY_MERCHANT_UPI_VPA": merchant_upi_vpa,
        }
        if key_secret:
            env_updates["RAZORPAY_KEY_SECRET"] = key_secret
        if webhook_secret:
            env_updates["RAZORPAY_WEBHOOK_SECRET"] = webhook_secret
        persist_env_updates(env_updates)

        Config.PAYMENT_MODE = mode
        Config.RAZORPAY_KEY_ID = key_id
        Config.RAZORPAY_KEY_SECRET = key_secret
        Config.RAZORPAY_WEBHOOK_SECRET = webhook_secret
        Config.RAZORPAY_MERCHANT_UPI_VPA = merchant_upi_vpa

        updated_gw = get_payment_gateway()
        log_activity(
            g.user["user_id"],
            "ADMIN_RAZORPAY_UPDATED",
            mode,
            f"Updated Razorpay gateway config (key_id={key_id or 'sandbox'})",
            _client_ip(),
        )
        return jsonify({
            "ok": True,
            "gateway": {
                "mode": updated_gw.mode,
                "requested_mode": Config.PAYMENT_MODE,
                "configured": updated_gw.is_configured,
                "key_id": Config.RAZORPAY_KEY_ID,
                "has_key_secret": bool(Config.RAZORPAY_KEY_SECRET),
                "has_webhook_secret": bool(Config.RAZORPAY_WEBHOOK_SECRET),
                "merchant_upi_vpa": Config.RAZORPAY_MERCHANT_UPI_VPA,
            },
        })

    @app.route("/api/admin/storage-pricing", methods=["PATCH"])
    @admin_api_required
    def api_admin_storage_pricing() -> Any:
        data = request.get_json(silent=True) or {}
        try:
            price = float(data.get("price_per_gb", 2.0))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid price per GB"}), 400
        if price < 0 or price > 10000:
            return jsonify({"error": "Price per GB must be between 0 and 10,000"}), 400
        currency = (data.get("currency") or "USD").strip().upper()
        saved = set_storage_pricing(price, currency)
        log_activity(g.user["user_id"], "ADMIN_PRICING_UPDATED", f"{saved['currency']} {saved['price_per_gb']}/GB", "Updated extra storage pricing", _client_ip())
        return jsonify({"ok": True, "pricing": saved})

    @app.route("/api/admin/encryption", methods=["PATCH"])
    @admin_api_required
    def api_admin_encryption() -> Any:
        data = request.get_json(silent=True) or {}
        mode = (data.get("sse_mode") or "AES256").strip()
        if mode not in {"AES256", "aws:kms"}:
            return jsonify({"error": "Encryption mode must be AES256 (SSE-S3) or aws:kms (SSE-KMS)"}), 400
        saved = set_s3_sse_mode(mode)
        log_activity(g.user["user_id"], "ADMIN_SSE_UPDATED", saved, f"Set default S3 Server-Side Encryption to {saved}", _client_ip())
        return jsonify({"ok": True, "s3_sse_mode": saved})

    @app.route("/api/admin/plans", methods=["POST"])
    @admin_api_required
    def api_admin_upsert_plan() -> Any:
        data = request.get_json(silent=True) or {}
        try:
            plan = upsert_storage_plan(
                code=data.get("code", ""),
                name=data.get("name", ""),
                storage_gb=int(data.get("storage_gb") or 256),
                price_inr=float(data.get("price_inr") or 0),
                duration_days=int(data.get("duration_days") if data.get("duration_days") is not None else 30),
                description=data.get("description", ""),
                is_active=bool(data.get("is_active", True)),
            )
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        log_activity(g.user["user_id"], "ADMIN_PLAN_UPDATED", plan["code"], f"Configured plan {plan['name']} ({plan['storage_gb']} GB, INR {plan['price_inr']})", _client_ip())
        return jsonify({"ok": True, "plan": plan})

    @app.route("/api/admin/payments/<txn_id>/refund", methods=["POST"])
    @admin_api_required
    def api_admin_refund_payment(txn_id: str) -> Any:
        txn = get_payment_transaction_by_id(txn_id)
        if not txn:
            return jsonify({"error": "Transaction not found"}), 404
        if txn["status"] != "paid":
            return jsonify({"error": f"Only paid transactions can be refunded (current status: {txn['status']})"}), 400

        gw = get_payment_gateway()
        try:
            ref = gw.create_refund(txn["gateway_payment_id"] or txn["gateway_order_id"], txn["amount_inr"], notes={"admin_id": g.user["user_id"]})
        except PaymentGatewayError as exc:
            status_code = 503 if not gw.is_configured else 502
            return jsonify({"error": str(exc)}), status_code

        updated = update_payment_transaction(
            txn_id,
            status="refunded",
            settlement_status="refunded",
            refund_id=ref["id"],
            refunded_at=time.time(),
            failure_reason="Refunded by Administrator",
        )
        # Revert upgraded storage quota safely (never dropping below base 256 GB or active usage)
        cust = get_user_by_id(txn["user_id"])
        if cust:
            files = list_user_files(cust["user_id"])
            used_bytes = sum(int(f.get("size_bytes", 0)) for f in files if not f.get("is_deleted"))
            min_safe = max(Config.DEFAULT_USER_QUOTA_BYTES, used_bytes)
            if txn.get("upgrade_type") == "addon" and int(txn.get("added_gb") or 0) > 0:
                reverted = max(min_safe, int(cust["storage_quota_bytes"]) - int(txn["added_gb"]) * 1024 * 1024 * 1024)
            else:
                reverted = min_safe
            cust["storage_quota_bytes"] = reverted
            update_user(cust)
            create_notification(
                cust["user_id"],
                "warning",
                "Payment Refunded",
                f"INR {txn['amount_inr']:.2f} for {txn['plan_name']} (TXN {txn_id}) was refunded ({ref['id']}).",
            )

        log_activity(g.user["user_id"], "ADMIN_PAYMENT_REFUNDED", txn_id, f"Issued refund {ref['id']} for INR {txn['amount_inr']:.2f}", _client_ip())
        return jsonify({"ok": True, "transaction": _serialize_txn(updated or txn)})

    @app.route("/api/admin/payments/<txn_id>/settle", methods=["POST"])
    @admin_api_required
    def api_admin_mark_settled(txn_id: str) -> Any:
        txn = get_payment_transaction_by_id(txn_id)
        if not txn or txn["status"] != "paid":
            return jsonify({"error": "Only paid transactions can be marked settled"}), 400
        data = request.get_json(silent=True) or {}
        utr = (data.get("settlement_utr") or f"UTR{secrets.token_hex(5).upper()}").strip()[:40]
        updated = update_payment_transaction(txn_id, settlement_status="settled", settlement_utr=utr)
        log_activity(g.user["user_id"], "ADMIN_SETTLEMENT_CONFIRMED", txn_id, f"Settled INR {txn['net_settlement_inr']:.2f} (UTR {utr})", _client_ip())
        return jsonify({"ok": True, "transaction": _serialize_txn(updated or txn)})

    @app.route("/api/admin/payments/export", methods=["GET"])
    @admin_api_required
    def api_admin_export_payments_csv() -> Any:
        txns = list_payment_transactions(
            status=(request.args.get("status") or "all").strip().lower(),
            query=(request.args.get("q") or "").strip(),
            limit=2000,
        )
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow([
            "TXN ID", "Customer Name", "Customer Email", "Plan", "Amount (INR)", "Gateway Fee (INR)",
            "GST (INR)", "Net Settlement (INR)", "Method", "UPI App", "Status", "Settlement Status",
            "Settlement UTR", "Gateway Order ID", "Gateway Payment ID", "Refund ID", "Created At",
        ])
        for t in txns:
            writer.writerow([
                t["txn_id"], t["user_name"], t["user_email"], t["plan_name"], f"{t['amount_inr']:.2f}",
                f"{t['gateway_fee_inr']:.2f}", f"{t['gst_inr']:.2f}", f"{t['net_settlement_inr']:.2f}",
                t["payment_method"], t.get("upi_app", ""), t["status"], t["settlement_status"],
                t.get("settlement_utr", ""), t["gateway_order_id"], t.get("gateway_payment_id", ""),
                t.get("refund_id", ""), fmt_time(t["created_at"]),
            ])
        return Response(
            out.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": 'attachment; filename="cloudvault_payments_report.csv"'},
        )

    @app.route("/api/admin/announcements", methods=["POST"])
    @admin_api_required
    def api_admin_announcement() -> Any:
        data = request.get_json(silent=True) or {}
        title = (data.get("title") or "System Announcement").strip()
        message = (data.get("message") or "").strip()
        if len(message) < 3:
            return jsonify({"error": "Announcement message cannot be empty"}), 400
        count = create_admin_announcement(title, message)
        log_activity(g.user["user_id"], "ADMIN_ANNOUNCEMENT", title, f"Broadcasted to {count} users", _client_ip())
        return jsonify({"ok": True, "recipients": count}), 201

    @app.route("/api/admin/users", methods=["POST"])
    @admin_api_required
    def api_admin_create_user() -> Any:
        data = request.get_json(silent=True) or {}
        full_name = (data.get("full_name") or "").strip()
        email = (data.get("email") or "").strip().lower()
        phone_number = normalize_phone(data.get("phone_number") or "")
        password = data.get("password") or ""
        if data.get("is_admin"):
            return jsonify({"error": "Administrator role is restricted to the authorized Main Admin account only."}), 403
        if len(full_name) < 2 or not _is_valid_email(email) or len(password) < 8:
            return jsonify({"error": "Valid name, email, and password (8+ chars) required"}), 400
        if phone_number and not is_valid_phone(phone_number):
            return jsonify({"error": "Invalid mobile number format"}), 400
        if get_user_by_email(email):
            return jsonify({"error": "Email already exists"}), 409
        if phone_number and get_user_by_phone(phone_number):
            return jsonify({"error": "Mobile number already exists"}), 409
        new_u = create_user(
            full_name=full_name,
            email=email,
            password=password,
            phone_number=phone_number,
            role="Cloud User",
            is_admin=False,
            email_verified=True,
            phone_verified=bool(phone_number),
        )
        create_folder(new_u["user_id"], "My Documents", "/My Documents", "/")
        log_activity(g.user["user_id"], "ADMIN_USER_CREATED", email, "Created Cloud User account", _client_ip())
        return jsonify({"ok": True, "user_id": new_u["user_id"]}), 201

    @app.route("/api/admin/users/<user_id>", methods=["PATCH"])
    @admin_api_required
    def api_admin_update_user(user_id: str) -> Any:
        target = get_user_by_id(user_id)
        if not target:
            return jsonify({"error": "User not found"}), 404

        data = request.get_json(silent=True) or {}
        if "storage_quota_bytes" in data:
            new_quota = int(data["storage_quota_bytes"])
            if new_quota < 1024 * 1024:
                return jsonify({"error": "Quota must be at least 1 MB"}), 400
            target["storage_quota_bytes"] = new_quota

        if "is_active" in data:
            new_active = bool(data["is_active"])
            if user_id == g.user["user_id"] and not new_active:
                return jsonify({"error": "Cannot suspend your own administrator account"}), 400
            target["is_active"] = new_active

        if "is_admin" in data:
            return jsonify({"error": "Main Admin role cannot be assigned or revoked for other accounts."}), 403

        update_user(target)
        log_activity(
            g.user["user_id"],
            "ADMIN_USER_UPDATED",
            target["email"],
            f"Updated active={target.get('is_active', True)}, admin={target.get('is_admin', False)}, quota={fmt_bytes(target['storage_quota_bytes'])}",
            _client_ip(),
        )
        return jsonify({"ok": True, "user_id": user_id})

    @app.route("/api/admin/users/<user_id>", methods=["DELETE"])
    @admin_api_required
    def api_admin_delete_user(user_id: str) -> Any:
        if user_id == g.user["user_id"]:
            return jsonify({"error": "Cannot delete your own administrator account"}), 400
        target = get_user_by_id(user_id)
        if not target:
            return jsonify({"error": "User not found"}), 404
        for f in list_user_files(user_id):
            g.s3.delete_object_completely(f["s3_key"])
            delete_file_record(f["file_id"])
        for fld in list_user_folders(user_id, include_admin_folders=True):
            delete_folder_record(fld["folder_id"])
        for sh in list_user_shares(user_id):
            delete_share_record(sh["token"])
        delete_user_record(user_id)
        log_activity(g.user["user_id"], "ADMIN_USER_DELETED", target["email"], f"Deleted user & purged all S3 objects", _client_ip())
        return jsonify({"ok": True})

    @app.route("/api/admin/files/<file_id>/download", methods=["GET"])
    @admin_api_required
    def api_admin_download_file(file_id: str) -> Any:
        f = get_file_record(file_id)
        if not f:
            return jsonify({"error": "File not found"}), 404
        url = g.s3.generate_presigned_get_url(
            s3_key=f["s3_key"],
            filename=f["file_name"],
            version_id=f.get("version_id"),
            expires_in=300,
            base_url=request.host_url.rstrip("/"),
            inline=False,
        )
        log_activity(g.user["user_id"], "ADMIN_FILE_DOWNLOAD", f["file_name"], f"Admin generated pre-signed download for {f['s3_key']}", _client_ip())
        return jsonify({"presigned_url": url, "file_name": f["file_name"]})

    @app.route("/api/admin/files/<file_id>/trash", methods=["POST"])
    @admin_api_required
    def api_admin_trash_file(file_id: str) -> Any:
        f = get_file_record(file_id)
        if not f:
            return jsonify({"error": "File not found"}), 404
        if not f.get("is_deleted"):
            f["is_deleted"] = True
            f["deleted_at"] = time.time()
            f = update_file_record(f)
            log_activity(g.user["user_id"], "ADMIN_FILE_TRASHED", f["file_name"], f"Admin moved {f['s3_key']} to Trash", _client_ip())
        return jsonify({"ok": True, "file": _serialize_file(f)})

    @app.route("/api/admin/files/<file_id>/restore", methods=["POST"])
    @admin_api_required
    def api_admin_restore_file(file_id: str) -> Any:
        f = get_file_record(file_id)
        if not f:
            return jsonify({"error": "File not found"}), 404
        if f.get("is_deleted"):
            f["is_deleted"] = False
            f["deleted_at"] = None
            f = update_file_record(f)
            log_activity(g.user["user_id"], "ADMIN_FILE_RESTORED", f["file_name"], f"Admin restored {f['s3_key']} from Trash", _client_ip())
        return jsonify({"ok": True, "file": _serialize_file(f)})

    @app.route("/api/admin/files/<file_id>", methods=["DELETE"])
    @admin_api_required
    def api_admin_delete_file(file_id: str) -> Any:
        f = get_file_record(file_id)
        if not f:
            return jsonify({"error": "File not found"}), 404
        g.s3.delete_object_completely(f["s3_key"])
        delete_file_record(file_id)
        log_activity(
            g.user["user_id"],
            "ADMIN_FILE_PURGED",
            f["file_name"],
            f"Admin removed {f['s3_key']} (owner {f.get('owner_email', f['owner_id'])})",
            _client_ip(),
        )
        return jsonify({"ok": True})

    # ------------------------------------------------------------------
    # REST API: Runtime Supabase Database Integration
    # ------------------------------------------------------------------
    @app.route("/api/admin/supabase/status", methods=["GET"])
    @admin_api_required
    def api_admin_supabase_status() -> Any:
        live = request.args.get("live", "1") != "0"
        return jsonify({"supabase": get_supabase_status(live_check=live)})

    @app.route("/api/admin/auth/google", methods=["GET", "POST"])
    @admin_api_required
    def api_admin_google_oauth() -> Any:
        if request.method == "GET":
            creds = get_google_oauth_config()
            sb_google = _is_supabase_google_enabled()
            return jsonify({
                "google_oauth": {
                    "direct_configured": bool(creds.get("client_id") and creds.get("client_secret")),
                    "supabase_google_enabled": sb_google,
                    "client_id": creds.get("client_id", ""),
                    "has_client_secret": bool(creds.get("client_secret")),
                    "redirect_uri": url_for("google_oauth_callback", _external=True),
                }
            })

        data = request.get_json(silent=True) or {}
        client_id = (data.get("client_id") or "").strip()
        client_secret = (data.get("client_secret") or "").strip()
        if not client_id:
            return jsonify({"error": "Google Client ID is required"}), 400
        saved = set_google_oauth_config(client_id, client_secret if client_secret else None)
        Config.GOOGLE_CLIENT_ID = saved["client_id"]
        if client_secret:
            Config.GOOGLE_CLIENT_SECRET = client_secret
            persist_env_updates({"GOOGLE_CLIENT_ID": saved["client_id"], "GOOGLE_CLIENT_SECRET": client_secret})
        else:
            persist_env_updates({"GOOGLE_CLIENT_ID": saved["client_id"]})
        log_activity(g.user["user_id"], "ADMIN_GOOGLE_OAUTH_UPDATED", saved["client_id"][:24], "Updated Google OAuth 2.0 configuration", _client_ip())
        return jsonify({
            "ok": True,
            "google_oauth": {
                "direct_configured": bool(saved["client_id"] and saved["has_client_secret"]),
                "client_id": saved["client_id"],
                "has_client_secret": saved["has_client_secret"],
                "redirect_uri": url_for("google_oauth_callback", _external=True),
            },
        })

    @app.route("/api/admin/supabase/schema.sql", methods=["GET"])
    @admin_api_required
    def api_admin_supabase_schema() -> Any:
        sql_text = load_supabase_schema_sql()
        return Response(
            sql_text,
            mimetype="application/sql",
            headers={"Content-Disposition": 'attachment; filename="supabase_schema.sql"'},
        )

    @app.route("/api/admin/supabase/configure", methods=["POST"])
    @admin_api_required
    def api_admin_supabase_configure() -> Any:
        data = request.get_json(silent=True) or {}
        supabase_url = (data.get("supabase_url") or Config.SUPABASE_URL or "").strip().rstrip("/")
        service_role_key = (data.get("service_role_key") or Config.SUPABASE_SERVICE_ROLE_KEY or "").strip()
        anon_key = (data.get("anon_key") or Config.SUPABASE_ANON_KEY or "").strip()
        db_url = (data.get("db_url") or Config.SUPABASE_DB_URL or "").strip()
        migrate_existing = bool(data.get("migrate_existing", True))

        if not (supabase_url and service_role_key) and not db_url:
            return jsonify({
                "error": "Provide Supabase Project URL + Service Role API Key (and optionally PostgreSQL DB URL)."
            }), 400

        rest_check: Optional[Dict[str, Any]] = None
        if supabase_url or service_role_key:
            rest_check = verify_supabase_rest(supabase_url, service_role_key)
            if not rest_check.get("ok"):
                return jsonify({"error": rest_check.get("error", "Supabase REST verification failed")}), 400

        pg_check: Optional[Dict[str, Any]] = None
        if db_url:
            pg_check = verify_supabase_postgres(db_url)
            if not pg_check.get("ok"):
                return jsonify({"error": pg_check.get("error", "Supabase PostgreSQL connection failed")}), 400

        env_updates: Dict[str, str] = {}
        if supabase_url:
            env_updates["SUPABASE_URL"] = supabase_url
            Config.SUPABASE_URL = supabase_url
        if service_role_key:
            env_updates["SUPABASE_SERVICE_ROLE_KEY"] = service_role_key
            Config.SUPABASE_SERVICE_ROLE_KEY = service_role_key
        if anon_key:
            env_updates["SUPABASE_ANON_KEY"] = anon_key
            Config.SUPABASE_ANON_KEY = anon_key
        if db_url:
            env_updates["SUPABASE_DB_URL"] = db_url
            env_updates["DATABASE_URL"] = db_url
            Config.SUPABASE_DB_URL = db_url
            Config.DATABASE_URL = db_url

        persist_env_updates(env_updates)
        Config.DB_MODE = Config.get_db_mode()

        migration_result: Dict[str, Any] = {}
        if db_url:
            reconfigure_database_runtime()
            if migrate_existing:
                migration_result = sync_sqlite_to_supabase_postgres(db_url)
        elif supabase_url and service_role_key and rest_check and rest_check.get("schema_ready") and migrate_existing:
            migration_result = sync_sqlite_to_supabase_rest(supabase_url, service_role_key)

        log_activity(
            g.user["user_id"],
            "SUPABASE_CONNECTED",
            supabase_url or "supabase_postgres",
            f"Connected Supabase DB mode={Config.DB_MODE}, migrated={migration_result.get('migrated_rows') or migration_result.get('synced_rows', 0)}",
            _client_ip(),
        )
        return jsonify({
            "ok": True,
            "supabase": get_supabase_status(live_check=True),
            "rest_check": rest_check,
            "pg_check": pg_check,
            "migration": migration_result,
        })

    @app.route("/api/admin/supabase/sync", methods=["POST"])
    @admin_api_required
    def api_admin_supabase_sync() -> Any:
        db_url = Config.SUPABASE_DB_URL or (Config.DATABASE_URL if Config.DATABASE_URL.startswith("postgres") else "")
        storage_sync = migrate_local_vault_to_supabase_storage(list_all_files()) if (Config.SUPABASE_URL and Config.SUPABASE_SERVICE_ROLE_KEY) else {"ok": False, "migrated": 0}
        if db_url:
            reconfigure_database_runtime()
            res = sync_sqlite_to_supabase_postgres(db_url)
            if not res.get("ok"):
                return jsonify({"error": res.get("error", "Postgres sync failed"), "details": res, "storage": storage_sync}), 500
            return jsonify({"ok": True, "mode": "supabase_postgres", "storage": storage_sync, **res})
        if Config.SUPABASE_URL and Config.SUPABASE_SERVICE_ROLE_KEY:
            res = sync_sqlite_to_supabase_rest(Config.SUPABASE_URL, Config.SUPABASE_SERVICE_ROLE_KEY)
            if not res.get("ok"):
                return jsonify({"error": "; ".join(res.get("errors", [])) or "Supabase REST sync failed", "details": res, "storage": storage_sync}), 400
            return jsonify({"ok": True, "mode": "supabase_rest", "storage": storage_sync, **res})
        return jsonify({"error": "Supabase is not configured yet. Provide URL and API key first."}), 400

    @app.route("/api/admin/supabase/sync-storage", methods=["POST"])
    @admin_api_required
    def api_admin_supabase_sync_storage() -> Any:
        if not Config.SUPABASE_URL or not Config.SUPABASE_SERVICE_ROLE_KEY:
            return jsonify({"error": "Supabase URL and Service Role Key must be configured first."}), 400
        all_files = list_all_files()
        res = migrate_local_vault_to_supabase_storage(all_files)
        log_activity(
            g.user["user_id"],
            "SUPABASE_STORAGE_SYNC",
            res.get("bucket", Config.SUPABASE_STORAGE_BUCKET),
            f"Synced {res.get('migrated', 0)} files to Supabase Storage (already={res.get('already_in_supabase', 0)})",
            _client_ip(),
        )
        return jsonify(res), (200 if res.get("ok") else 500)

    @app.route("/api/admin/backups", methods=["GET"])
    @admin_api_required
    def api_admin_list_backups() -> Any:
        items = list_database_backups(limit=25)
        for b in items:
            b["size_fmt"] = fmt_bytes(b.get("size_bytes", 0))
            b["created_at_fmt"] = fmt_time(b.get("created_at"))
        return jsonify({"backups": items})

    @app.route("/api/admin/backups/run", methods=["POST"])
    @admin_api_required
    def api_admin_run_backup() -> Any:
        data = request.get_json(silent=True) or {}
        notes = (data.get("notes") or f"Manual admin backup by {g.user['email']}").strip()[:160]
        rec = create_database_backup(notes=notes)
        rec["size_fmt"] = fmt_bytes(rec.get("size_bytes", 0))
        rec["created_at_fmt"] = fmt_time(rec.get("created_at"))
        log_activity(g.user["user_id"], "ADMIN_DB_BACKUP", rec["file_name"], f"Created SHA-256 verified backup ({rec['size_fmt']})", _client_ip())
        return jsonify({"ok": True, "backup": rec}), 201

    @app.route("/api/admin/backups/<backup_id>/verify", methods=["POST"])
    @admin_api_required
    def api_admin_verify_backup(backup_id: str) -> Any:
        try:
            report = verify_database_backup(backup_id)
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        log_activity(
            g.user["user_id"],
            "ADMIN_DB_BACKUP_VERIFY",
            report["file_name"],
            f"Recovery integrity={report['integrity_ok']} (users={report['restored_users']}, files={report['restored_files']})",
            _client_ip(),
            "SUCCESS" if report["integrity_ok"] else "ERROR",
        )
        return jsonify({"ok": report["integrity_ok"], "verification": report})

    @app.route("/api/admin/reports/storage.csv", methods=["GET"])
    @admin_api_required
    def api_admin_storage_report_csv() -> Any:
        all_users = list_all_users()
        all_files = list_all_files()
        files_by_owner: Dict[str, List[Dict[str, Any]]] = {}
        for f in all_files:
            files_by_owner.setdefault(f["owner_id"], []).append(f)

        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["User ID", "Full Name", "Email", "Role", "Status", "Active Files", "Trashed Files", "Used Bytes", "Used Human", "Quota Bytes", "Quota Human", "Usage %"])
        for u in all_users:
            u_all = files_by_owner.get(u["user_id"], [])
            u_act = [f for f in u_all if not f.get("is_deleted")]
            u_tr = [f for f in u_all if f.get("is_deleted")]
            used_b = sum(int(f.get("size_bytes", 0)) for f in u_act)
            quota_b = int(u.get("storage_quota_bytes", Config.DEFAULT_USER_QUOTA_BYTES))
            pct = round((used_b / quota_b) * 100.0, 2) if quota_b > 0 else 0.0
            writer.writerow([
                u["user_id"],
                u["full_name"],
                u["email"],
                u.get("role", "Cloud User"),
                "Active" if u.get("is_active", True) else "Suspended",
                len(u_act),
                len(u_tr),
                used_b,
                fmt_bytes(used_b),
                quota_b,
                fmt_bytes(quota_b),
                pct,
            ])
        log_activity(g.user["user_id"], "ADMIN_STORAGE_REPORT_EXPORT", "storage_report.csv", f"Exported storage report for {len(all_users)} users", _client_ip())
        return Response(
            out.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": 'attachment; filename="cloudvault_storage_report.csv"'},
        )

    return app


def _start_expiry_reaper(application: Flask) -> None:
    """Background worker that automatically purges expired temporary S3 files every 30 seconds."""
    def _worker() -> None:
        while True:
            time.sleep(30)
            try:
                with application.app_context():
                    fn = application.extensions.get("purge_expired_files")
                    if fn:
                        fn(None, get_s3_engine())
            except Exception:
                pass

    t = threading.Thread(target=_worker, daemon=True, name="cloudvault-expiry-reaper")
    t.start()


def _start_backup_scheduler(application: Flask) -> None:
    """Background automated database backup worker + initial verified snapshot at boot."""
    def _worker() -> None:
        interval = max(60, int(Config.BACKUP_INTERVAL_MINUTES) * 60)
        while True:
            try:
                with application.app_context():
                    if not list_database_backups(limit=1):
                        rec = create_database_backup("Initial boot automated backup")
                        verify_database_backup(rec["backup_id"])
            except Exception:
                pass
            time.sleep(interval)
            try:
                with application.app_context():
                    rec = create_database_backup("Scheduled automated backup")
                    verify_database_backup(rec["backup_id"])
            except Exception:
                pass

    t = threading.Thread(target=_worker, daemon=True, name="cloudvault-db-backup")
    t.start()


app = create_app() if os.environ.get("CLOUDVAULT_NO_AUTO_APP") != "1" else None  # type: ignore[assignment]


if __name__ == "__main__":
    application = app or create_app()
    _start_expiry_reaper(application)
    _start_backup_scheduler(application)
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    use_waitress = os.environ.get("CLOUDVAULT_WSGI", "waitress").lower() == "waitress" and not debug
    if use_waitress:
        try:
            from waitress import serve  # type: ignore

            os.environ["CLOUDVAULT_WSGI_SERVER"] = "waitress"
            print(f"[CloudVault] Production Waitress WSGI listening on http://{host}:{port} (threads=12)", flush=True)
            serve(application, host=host, port=port, threads=12, connection_limit=256)
        except ImportError:
            os.environ["CLOUDVAULT_WSGI_SERVER"] = "werkzeug"
            application.run(host=host, port=port, debug=debug, threaded=True)
    else:
        os.environ["CLOUDVAULT_WSGI_SERVER"] = "werkzeug"
        application.run(host=host, port=port, debug=debug, threaded=True)
