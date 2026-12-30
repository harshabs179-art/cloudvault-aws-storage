# CloudVault Backup & Disaster Recovery Procedure

## 1. Backup & Retention Policy
- **Amazon S3 Versioning:** Enabled across all user prefixes (`users/<user_id>/...`). Overwriting a file retains previous immutable versions (`file_versions`) for instant rollback via `/api/files/<file_id>/versions/<version_id>/restore`.
- **Recycle Bin Retention:** Soft-deleted files (`is_deleted = 1`) remain recoverable for **30 days** (`TRASH_RETENTION_DAYS=30`) before permanent purge.
- **Database Hot Backups:** Automated background worker (`_start_backup_scheduler`) creates online snapshots every `BACKUP_INTERVAL_MINUTES` (default `60`) using `sqlite3.Connection.backup()` (safe under active WAL concurrency) or JSON logical snapshots in PostgreSQL mode.
- **Retention & Tamper Protection:** Last `BACKUP_RETENTION_COUNT` (default `10`) verified snapshots are retained in `instance/backups/` with SHA-256 checksums recorded in `backup_records`. Backups have no unauthenticated or normal-user delete endpoints.
- **Quota Exhaustion Safety:** Reaching 100% of the 256 GB quota **blocks new uploads**; CloudVault **never** automatically deletes existing user files to reclaim space.

## 2. Automated & Manual Verification
Administrators can trigger and verify recovery at any time from **Admin Console -> Security, Health & Backups**:
1. Click **Run Backup Now** (`POST /api/admin/backups/run`) to generate a snapshot + SHA-256 checksum.
2. Click **Verify Recovery** (`POST /api/admin/backups/<backup_id>/verify`), which copies the snapshot into an isolated temp directory, checks SHA-256 digest match, runs SQLite `PRAGMA integrity_check;`, and validates `users` & `files` row counts.

## 3. Full Disaster Recovery Runbook
1. **Stop the application server** (`waitress` / `app.py`) to stop incoming writes.
2. **Identify latest `VERIFIED` snapshot** in `instance/backups/` (matching `backup_records.sha256_checksum`).
3. **Verify SHA-256 & integrity** before restoring:
   ```powershell
   Get-FileHash instance\backups\<backup_file>.db -Algorithm SHA256
   ```
4. **Restore SQLite database** (removing stale `-wal`/`-shm` sidecars first):
   ```powershell
   Copy-Item instance\backups\<backup_file>.db instance\cloudvault.db -Force
   ```
5. **Re-sync to Supabase (if enabled):** Start CloudVault and click **Sync Data to Supabase Now** in Admin Console (`POST /api/admin/supabase/sync`).
6. **Verify health & S3 consistency:** Confirm `GET /api/health` returns `"status": "ok"` and run `python -m unittest discover -s tests -v`.

## 4. Production AWS Configuration Checklist
- Set `STORAGE_MODE=aws_s3`, `AWS_S3_BUCKET`, `AWS_REGION=ap-south-1`, `S3_SSE_MODE=AES256` (or `aws:kms` + `AWS_KMS_KEY_ID`).
- Enable S3 **Block All Public Access**, **Bucket Versioning**, and **Default Encryption** on the AWS bucket.
- Attach a **least-privilege IAM policy** restricting S3 (`s3:PutObject`, `s3:GetObject`, `s3:DeleteObject`, `s3:ListBucket`), SES (`ses:SendEmail`), SNS (`sns:Publish`), CloudWatch (`cloudwatch:PutMetricData`), and CloudTrail (`cloudtrail:LookupEvents`).
- Serve behind an HTTPS reverse proxy (e.g., Nginx / AWS ALB with ACM TLS certificate) and set `HTTPS_ONLY=true`.
