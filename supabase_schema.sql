-- CloudVault Supabase PostgreSQL Schema (19 Normalized Tables)
-- Run this in Supabase Dashboard -> SQL Editor if connecting solely via Project URL + Service Role API Key.
-- If you also supply SUPABASE_DB_URL (PostgreSQL connection string), CloudVault runs this automatically.

CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    role_id INTEGER NOT NULL REFERENCES roles(id),
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone_number TEXT DEFAULT '',
    role_label TEXT NOT NULL DEFAULT 'Cloud User',
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    s3_prefix TEXT NOT NULL UNIQUE,
    storage_quota_bytes BIGINT NOT NULL DEFAULT 274877906944,
    is_active INTEGER NOT NULL DEFAULT 1,
    session_version INTEGER NOT NULL DEFAULT 1,
    theme_pref TEXT NOT NULL DEFAULT 'dark',
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS user_verification (
    user_id TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    email_verified INTEGER NOT NULL DEFAULT 0,
    phone_verified INTEGER NOT NULL DEFAULT 0,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS folders (
    folder_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    parent_path TEXT NOT NULL DEFAULT '/',
    is_team INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    UNIQUE(owner_id, path)
);

CREATE TABLE IF NOT EXISTS files (
    file_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    owner_email TEXT NOT NULL,
    folder_path TEXT NOT NULL DEFAULT '/',
    file_name TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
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
    deleted_at DOUBLE PRECISION DEFAULT NULL,
    expires_at DOUBLE PRECISION DEFAULT NULL,
    download_count INTEGER NOT NULL DEFAULT 0,
    last_accessed_at DOUBLE PRECISION DEFAULT NULL,
    upload_date DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS file_versions (
    id SERIAL PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    version_id TEXT NOT NULL,
    version_number INTEGER NOT NULL DEFAULT 1,
    size_bytes BIGINT NOT NULL,
    etag TEXT NOT NULL DEFAULT '',
    sha256_hash TEXT NOT NULL DEFAULT '',
    storage_class TEXT NOT NULL DEFAULT 'STANDARD',
    created_at DOUBLE PRECISION NOT NULL,
    is_latest INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS shared_files (
    token TEXT PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    shared_with_user_id TEXT DEFAULT NULL,
    shared_with_email TEXT DEFAULT '',
    permission TEXT NOT NULL DEFAULT 'download',
    password_hash TEXT DEFAULT '',
    password_salt TEXT DEFAULT '',
    expires_at DOUBLE PRECISION NOT NULL,
    max_downloads INTEGER DEFAULT NULL,
    download_count INTEGER NOT NULL DEFAULT 0,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS otp_records (
    otp_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    channel TEXT NOT NULL,
    purpose TEXT NOT NULL,
    salt TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    verified_at DOUBLE PRECISION DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS login_history (
    id SERIAL PRIMARY KEY,
    user_id TEXT DEFAULT NULL,
    email TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    user_agent TEXT NOT NULL DEFAULT '',
    device_label TEXT NOT NULL DEFAULT 'Web Browser',
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'SUCCESS',
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    notif_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    is_announcement INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_name TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    status TEXT NOT NULL DEFAULT 'SUCCESS',
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_conversations (
    id SERIAL PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    file_ids_json TEXT NOT NULL DEFAULT '[]',
    role TEXT NOT NULL,
    message TEXT NOT NULL,
    sources_json TEXT NOT NULL DEFAULT '[]',
    session_mode TEXT NOT NULL DEFAULT 'general',
    tool_type TEXT NOT NULL DEFAULT '',
    attachments_json TEXT NOT NULL DEFAULT '[]',
    engine TEXT NOT NULL DEFAULT 'cloudvault-ai',
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_document_chunks (
    chunk_id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    version_id TEXT NOT NULL DEFAULT '',
    page_num INTEGER NOT NULL DEFAULT 1,
    chunk_index INTEGER NOT NULL DEFAULT 0,
    chunk_text TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS contact_messages (
    msg_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_orders (
    order_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    added_gb INTEGER NOT NULL,
    added_bytes BIGINT NOT NULL,
    amount_paid DOUBLE PRECISION NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    payment_method TEXT NOT NULL DEFAULT 'Card',
    payment_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PAID',
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_plans (
    plan_id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    storage_gb INTEGER NOT NULL,
    storage_bytes BIGINT NOT NULL,
    price_inr DOUBLE PRECISION NOT NULL,
    duration_days INTEGER NOT NULL DEFAULT 30,
    description TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 1,
    updated_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_transactions (
    txn_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    user_email TEXT NOT NULL,
    user_name TEXT NOT NULL DEFAULT '',
    plan_code TEXT NOT NULL,
    plan_name TEXT NOT NULL,
    upgrade_type TEXT NOT NULL DEFAULT 'plan',
    target_quota_bytes BIGINT NOT NULL,
    added_gb INTEGER NOT NULL DEFAULT 0,
    amount_inr DOUBLE PRECISION NOT NULL,
    amount_paise BIGINT NOT NULL,
    currency TEXT NOT NULL DEFAULT 'INR',
    gateway_name TEXT NOT NULL DEFAULT 'Razorpay',
    gateway_order_id TEXT NOT NULL UNIQUE,
    gateway_payment_id TEXT DEFAULT NULL UNIQUE,
    gateway_signature TEXT NOT NULL DEFAULT '',
    payment_method TEXT NOT NULL DEFAULT 'upi',
    upi_app TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'created',
    gateway_fee_inr DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    gst_inr DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    net_settlement_inr DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    settlement_status TEXT NOT NULL DEFAULT 'not_applicable',
    settlement_utr TEXT NOT NULL DEFAULT '',
    failure_reason TEXT NOT NULL DEFAULT '',
    refund_id TEXT NOT NULL DEFAULT '',
    refunded_at DOUBLE PRECISION DEFAULT NULL,
    quota_applied INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_webhook_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    gateway_order_id TEXT NOT NULL DEFAULT '',
    gateway_payment_id TEXT NOT NULL DEFAULT '',
    payload_hash TEXT NOT NULL,
    processed_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_records (
    backup_id TEXT PRIMARY KEY,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    sha256_checksum TEXT NOT NULL DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'READY',
    notes TEXT NOT NULL DEFAULT '',
    created_at DOUBLE PRECISION NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users(role_id);
CREATE INDEX IF NOT EXISTS idx_file_versions_file ON file_versions(file_id);
CREATE INDEX IF NOT EXISTS idx_shared_files_file ON shared_files(file_id);
CREATE INDEX IF NOT EXISTS idx_shared_files_owner ON shared_files(owner_id);
CREATE INDEX IF NOT EXISTS idx_otp_records_user ON otp_records(user_id);
CREATE INDEX IF NOT EXISTS idx_ai_chunks_file ON ai_document_chunks(file_id);
CREATE INDEX IF NOT EXISTS idx_storage_orders_user ON storage_orders(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_pay_txn_user ON payment_transactions(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_pay_txn_status ON payment_transactions(status, created_at);
CREATE INDEX IF NOT EXISTS idx_pay_txn_order ON payment_transactions(gateway_order_id);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id);
CREATE INDEX IF NOT EXISTS idx_files_hash ON files(owner_id, sha256_hash);
CREATE INDEX IF NOT EXISTS idx_files_expires ON files(expires_at);
CREATE INDEX IF NOT EXISTS idx_otps_target ON otp_records(target, purpose);
CREATE INDEX IF NOT EXISTS idx_login_email ON login_history(email, created_at);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_owner ON audit_logs(owner_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ai_chunks_owner_file ON ai_document_chunks(owner_id, file_id);
CREATE INDEX IF NOT EXISTS idx_ai_conv_user ON ai_conversations(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_files_owner_deleted_date ON files(owner_id, is_deleted, upload_date);
CREATE INDEX IF NOT EXISTS idx_files_owner_folder ON files(owner_id, folder_path, is_deleted);
CREATE INDEX IF NOT EXISTS idx_logs_status_created ON audit_logs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_login_user_created ON login_history(user_id, created_at);

INSERT INTO roles (id, name, description) VALUES (1, 'admin', 'System Administrator') ON CONFLICT DO NOTHING;
INSERT INTO roles (id, name, description) VALUES (2, 'user', 'Cloud Storage User') ON CONFLICT DO NOTHING;
SELECT setval(pg_get_serial_sequence('roles', 'id'), COALESCE((SELECT MAX(id) FROM roles), 2));

ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_verification ENABLE ROW LEVEL SECURITY;
ALTER TABLE folders ENABLE ROW LEVEL SECURITY;
ALTER TABLE files ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE shared_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE otp_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE login_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_conversations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE contact_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE system_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_records ENABLE ROW LEVEL SECURITY;
