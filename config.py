"""Application configuration for CloudVault - Secure Cloud Storage System using Amazon AWS."""

import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
INSTANCE_DIR = Path("/tmp/cloudvault_instance") if IS_VERCEL else (BASE_DIR / "instance")
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)


def _load_dotenv_if_present() -> None:
    """Load simple KEY=VALUE pairs from .env if present."""
    env_file = BASE_DIR / ".env"
    if not env_file.is_file():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        os.environ.setdefault(key, val)


_load_dotenv_if_present()


def _load_or_create_secret_key() -> str:
    """Persist a local development secret key so sessions and pre-signed URLs survive restarts."""
    key_file = INSTANCE_DIR / ".secret_key"
    if key_file.is_file():
        saved = key_file.read_text(encoding="utf-8").strip()
        if saved:
            return saved
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


class Config:
    APP_NAME = "CloudVault"
    IS_VERCEL = IS_VERCEL
    SECRET_KEY = os.environ.get("SECRET_KEY") or _load_or_create_secret_key()
    PERMANENT_SESSION_LIFETIME = timedelta(days=14)
    SESSION_IDLE_TIMEOUT_SECONDS = int(os.environ.get("SESSION_IDLE_TIMEOUT_SECONDS", "86400"))  # 24 hours
    SESSION_ABSOLUTE_TIMEOUT_SECONDS = int(os.environ.get("SESSION_ABSOLUTE_TIMEOUT_SECONDS", "86400"))  # 24 hours
    TRASH_RETENTION_DAYS = int(os.environ.get("TRASH_RETENTION_DAYS", "30"))
    BACKUP_INTERVAL_MINUTES = int(os.environ.get("BACKUP_INTERVAL_MINUTES", "60"))
    BACKUP_RETENTION_COUNT = int(os.environ.get("BACKUP_RETENTION_COUNT", "10"))
    MONTHLY_COST_ALERT_USD = float(os.environ.get("MONTHLY_COST_ALERT_USD", "10.0"))

    # Relational Database & Supabase Integration:
    # - SQLite (zero-config default)
    # - Supabase PostgreSQL (via SUPABASE_DB_URL / DATABASE_URL)
    # - Supabase REST API sync/verify (via SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY)
    SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
    SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "").strip()
    SUPABASE_SERVICE_ROLE_KEY = (
        os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        or os.environ.get("SUPABASE_KEY", "").strip()
    )
    SUPABASE_DB_URL = os.environ.get("SUPABASE_DB_URL", "").strip()
    SUPABASE_STORAGE_BUCKET = os.environ.get("SUPABASE_STORAGE_BUCKET", "cloudvault-files").strip() or "cloudvault-files"
    DATABASE_URL = (os.environ.get("DATABASE_URL", "").strip() or SUPABASE_DB_URL)
    _raw_db_path = os.environ.get("LOCAL_DB_PATH", "instance/cloudvault.db")
    if IS_VERCEL and not os.path.isabs(_raw_db_path):
        LOCAL_DB_PATH = str(INSTANCE_DIR / Path(_raw_db_path).name)
    else:
        LOCAL_DB_PATH = str(Path(_raw_db_path) if os.path.isabs(_raw_db_path) else BASE_DIR / _raw_db_path)

    @classmethod
    def get_db_mode(cls) -> str:
        db_url = (cls.DATABASE_URL or cls.SUPABASE_DB_URL or "").strip().lower()
        if db_url.startswith("postgres"):
            return "supabase_postgres" if ("supabase" in db_url or cls.SUPABASE_URL) else "postgres"
        if cls.SUPABASE_URL and cls.SUPABASE_SERVICE_ROLE_KEY:
            return "supabase_rest"
        if db_url.startswith("mysql"):
            return "mysql"
        return "sqlite"

    DB_MODE = (
        "supabase_postgres"
        if (DATABASE_URL.startswith("postgres") and ("supabase" in DATABASE_URL.lower() or SUPABASE_URL))
        else ("postgres" if DATABASE_URL.startswith("postgres") else ("supabase_rest" if (SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY) else ("mysql" if DATABASE_URL.startswith("mysql") else "sqlite")))
    )

    # Storage: "local_s3" or "aws_s3"
    STORAGE_MODE = os.environ.get("STORAGE_MODE", "local_s3").lower()
    LOCAL_S3_BUCKET = os.environ.get("LOCAL_S3_BUCKET", "cloudvault-aws-storage-private")
    _raw_vault_dir = os.environ.get("LOCAL_S3_VAULT_DIR", "storage_vault")
    if IS_VERCEL and not os.path.isabs(_raw_vault_dir):
        LOCAL_S3_VAULT_DIR = "/tmp/cloudvault_storage"
    else:
        LOCAL_S3_VAULT_DIR = str(Path(_raw_vault_dir) if os.path.isabs(_raw_vault_dir) else BASE_DIR / _raw_vault_dir)

    # AWS Credentials & S3 Config (Never exposed to frontend)
    AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
    AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
    AWS_REGION = os.environ.get("AWS_REGION", "ap-south-1").strip()
    AWS_S3_BUCKET = os.environ.get("AWS_S3_BUCKET", "cloudvault-aws-storage-private").strip()
    S3_SSE_MODE = os.environ.get("S3_SSE_MODE", "AES256").strip()  # "AES256" (SSE-S3) or "aws:kms" (SSE-KMS)
    AWS_KMS_KEY_ID = os.environ.get("AWS_KMS_KEY_ID", "").strip()

    PRESIGNED_DEFAULT_EXPIRY = int(os.environ.get("PRESIGNED_DEFAULT_EXPIRY", "3600"))
    MULTIPART_THRESHOLD_BYTES = 5 * 1024 * 1024  # 5 MB
    TOTAL_STORAGE_QUOTA_GB = int(os.environ.get("TOTAL_STORAGE_QUOTA_GB", "256"))
    TOTAL_STORAGE_QUOTA_BYTES = TOTAL_STORAGE_QUOTA_GB * 1024 * 1024 * 1024  # 256 GB
    DEFAULT_USER_QUOTA_BYTES = int(os.environ.get("DEFAULT_USER_QUOTA_BYTES", str(TOTAL_STORAGE_QUOTA_BYTES)))
    EXTRA_STORAGE_PRICE_PER_GB = float(os.environ.get("EXTRA_STORAGE_PRICE_PER_GB", "0.99"))
    EXTRA_STORAGE_CURRENCY = os.environ.get("EXTRA_STORAGE_CURRENCY", "INR").strip().upper()
    MAX_CONTENT_LENGTH = 250 * 1024 * 1024  # 250 MB upload cap

    # Razorpay + Smart UPI Payment Gateway (Never expose KEY_SECRET or WEBHOOK_SECRET to frontend)
    PAYMENT_MODE = os.environ.get("PAYMENT_MODE", "razorpay_sandbox").lower()  # razorpay_sandbox | razorpay_test | razorpay_live
    RAZORPAY_KEY_ID = os.environ.get("RAZORPAY_KEY_ID", "").strip()
    RAZORPAY_KEY_SECRET = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
    RAZORPAY_WEBHOOK_SECRET = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "").strip()
    RAZORPAY_MERCHANT_NAME = os.environ.get("RAZORPAY_MERCHANT_NAME", "CloudVault Storage Technologies").strip()
    RAZORPAY_MERCHANT_UPI_VPA = os.environ.get("RAZORPAY_MERCHANT_UPI_VPA", "").strip()
    MAIN_ADMIN_EMAIL = os.environ.get("MAIN_ADMIN_EMAIL", "harshabs179@gmail.com").strip().lower() or "harshabs179@gmail.com"
    PRIVATE_ADMIN_LOGIN_PATH = "/admin/login"
    OWNER_CONTACT_EMAIL = os.environ.get("OWNER_CONTACT_EMAIL", MAIN_ADMIN_EMAIL).strip()
    OWNER_CONTACT_PHONE = os.environ.get("OWNER_CONTACT_PHONE", "+919900000001").strip()
    PAYMENT_RATE_LIMIT_MAX = int(os.environ.get("PAYMENT_RATE_LIMIT_MAX", "20"))
    PAYMENT_RATE_LIMIT_WINDOW = int(os.environ.get("PAYMENT_RATE_LIMIT_WINDOW", "600"))

    # Email & Optional SMS Notification Settings (Never exposed to frontend)
    NOTIFY_MODE = os.environ.get("NOTIFY_MODE", "local_sandbox").lower()  # local_sandbox | email | smtp | aws | twilio | fast2sms
    SES_SENDER_EMAIL = os.environ.get("SES_SENDER_EMAIL", "").strip()
    SNS_SENDER_ID = os.environ.get("SNS_SENDER_ID", "CloudVault").strip()
    TWILIO_ACCOUNT_SID = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    TWILIO_AUTH_TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    TWILIO_FROM_NUMBER = os.environ.get("TWILIO_FROM_NUMBER", "").strip()
    TWILIO_VERIFY_SERVICE_SID = os.environ.get("TWILIO_VERIFY_SERVICE_SID", "").strip()
    FAST2SMS_API_KEY = os.environ.get("FAST2SMS_API_KEY", "").strip()
    SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
    SMTP_USER = os.environ.get("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "").strip()
    OTP_EXPIRY_SECONDS = int(os.environ.get("OTP_EXPIRY_SECONDS", "300"))  # 5 minutes
    OTP_RESEND_COOLDOWN_SECONDS = int(os.environ.get("OTP_RESEND_COOLDOWN_SECONDS", "60"))  # 60s cooldown
    OTP_MAX_ATTEMPTS = int(os.environ.get("OTP_MAX_ATTEMPTS", "5"))
    OTP_RATE_LIMIT_MAX = int(os.environ.get("OTP_RATE_LIMIT_MAX", "5"))
    OTP_RATE_LIMIT_WINDOW = int(os.environ.get("OTP_RATE_LIMIT_WINDOW", "900"))  # 15 minutes
    LOGIN_RATE_LIMIT_MAX = int(os.environ.get("LOGIN_RATE_LIMIT_MAX", "5"))
    LOGIN_RATE_LIMIT_WINDOW = int(os.environ.get("LOGIN_RATE_LIMIT_WINDOW", "900"))  # 15 minutes

    # CloudVault AI Assistant (Optional OpenAI-compatible API; falls back to built-in RAG + NLP engine)
    AI_API_KEY = os.environ.get("AI_API_KEY", "").strip()
    AI_API_BASE = os.environ.get("AI_API_BASE", "https://api.openai.com/v1").strip()
    AI_MODEL = os.environ.get("AI_MODEL", "gpt-4o-mini").strip()
    AI_EMBEDDING_MODEL = os.environ.get("AI_EMBEDDING_MODEL", "text-embedding-3-small").strip()
    AI_MAX_ATTACHMENT_MB = int(os.environ.get("AI_MAX_ATTACHMENT_MB", "25"))
    AI_MAX_ATTACHMENT_BYTES = AI_MAX_ATTACHMENT_MB * 1024 * 1024

    # Google Sign-In OAuth 2.0 (Optional direct credentials; also supports Supabase Auth Google provider)
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()

    ALLOWED_EXTENSIONS = {
        # Documents
        "pdf", "doc", "docx", "odt", "rtf",
        # Spreadsheets & Presentations
        "xls", "xlsx", "csv", "ppt", "pptx", "odp", "ods",
        # Images
        "png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico",
        # Text & Code
        "txt", "md", "json", "xml", "yaml", "yml", "log", "py", "js", "html", "css", "sql",
        # Archives & Other permitted formats
        "zip", "tar", "gz", "7z", "mp3", "wav", "mp4", "webm",
    }
