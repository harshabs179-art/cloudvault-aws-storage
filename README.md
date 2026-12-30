# CloudVault AI – AI-Powered AWS Cloud Storage Management System

A complete, full-stack Cloud Storage & AI Workspace built with **Python Flask, Boto3 (Amazon S3, SES, SNS), Normalized Relational Database + Vector RAG (`ai_document_chunks`, `ai_conversations`), `pypdf`, Chart.js Analytics, and Responsive Glassmorphism UI**.

## Core Modules & Features
- **Two Types of Authentication & RBAC**:
  - **Admin Login (`/admin/login`)**: Admin email + password + mandatory 6-digit OTP (`5-min` expiry, `5` attempt limit, `60s` resend cooldown) protecting `/admin` and `/api/admin/*`.
  - **User Auth (`/login`, `/register`, `/verify-contact`)**: Full name, email, and mobile number registration; email OTP (Amazon SES) & SMS OTP (Amazon SNS) verification; optional User 2FA; login rate limiting & suspicious new-device notifications.
  - **Forgot Password with OTP (`/forgot-password`)**: 3-step recovery via registered email or mobile number with 6-digit OTP verification and confirmed reset.
- **Amazon S3 Integration, Encryption & 256 GB Configurable Quota (`s3_service.py`)**: Private bucket provisioning, **Server-Side Encryption (`SSE-S3 AES256` & `SSE-KMS`)**, pre-signed PUT/GET URLs, immutable **S3 versioning & 1-click version restore**, **lifecycle policies** (`STANDARD` -> `STANDARD_IA` 30d -> `GLACIER` 90d), **Bulk ZIP download**, **Pre-upload SHA-256 Duplicate File Detection & Skip Warning**, **Automatic Temporary File Expiry & S3 Purge**, 80%/90%/100% quota warnings, and Admin quota management.
- **Enterprise Razorpay + Smart UPI Payment Ecosystem (`payment_service.py`)**:
  - Configurable tiered plans (`FREE 256 GB`, `PREMIUM 512 GB`, `PRO 1 TB`, `BUSINESS 2 TB`) + customizable extra GB add-ons in **INR** (`₹`).
  - Official **Razorpay Checkout & UPI Intent** supporting Google Pay, PhonePe, Paytm, BHIM UPI, UPI QR, Debit/Credit Cards, and NetBanking (with zero UPI PIN collection).
  - **Cryptographic Security**: Backend HMAC-SHA256 payment signature verification (`/api/payments/verify`), raw `X-Razorpay-Signature` webhook verification + atomic event deduplication (`/api/payments/razorpay/webhook`), idempotency keys, rate limiting, and failure/browser-closed recovery (`/api/payments/status`).
  - **Owner & Admin Payment Console (`/admin`)**: Real-time Total/Today/Monthly revenue, gateway fees & GST, net merchant bank settlement ledger, refunds (`/api/admin/payments/<txn_id>/refund`), SES/SNS customer + owner alerts, searchable transactions, and CSV report export (`/api/admin/payments/export`).
- **Complete CloudVault AI Assistant (`/ai-assistant` + Floating Chatbot + Dashboard Tab)**:
  - **AI Chat Assistant**: Answers general questions, cloud computing concepts, AWS S3 workflows, and CloudVault website help with persistent per-user history (`ai_conversations`).
  - **Hybrid RAG PDF Assistant**: Extracts & chunks PDFs (`pypdf`) and text/code files into `ai_document_chunks` with vector cosine + BM25 retrieval, citing exact file names and page numbers (`[file p.X]`), plus direct file attachment into S3.
  - **AI Document Tools (`/api/ai/tools`, `/api/ai/categorize`)**: PDF Summarizer, Notes Generator, Quiz & Q&A Generator, Document Translator, Smart Document Search, Automatic File Categorization, and SHA-256 Duplicate Detection.
  - **AI Storage Assistant (`/api/ai/storage-insights`)**: Retrieves live used storage, remaining quota, largest files, file counts, and organization recommendations strictly from the backend DB and S3.
  - **AI Security**: Strictly authenticated `@api_login_required` routes, per-user `owner_id` file & chunk isolation (`403` cross-user access guard), file-extension & size validation, and zero exposed API keys in frontend code.
- **Real Analytics & Notifications**: Daily upload stats, monthly storage growth, download counts, login activity history, storage quota warnings, and Admin Announcements.

## Local Setup & Run
```powershell
py -m pip install -r requirements.txt
py app.py
```
Open `http://127.0.0.1:5000`:
- **Admin Login (`/admin/login`)**: `admin@cloudvault.io` / `Admin@2026` (sandbox OTPs logged to `instance/otp_sandbox.log`)
- **User Login (`/login`)**: `aarav@cloudvault.io` / `Cloud@2026` (or register a new account at `/register`)
- **Dedicated AI Assistant (`/ai-assistant`)**: Accessible after login via the sidebar or Floating CloudVault AI button.

## Environment Variables & Live AWS / LLM Deployment
1. Copy `.env.example` to `.env` and configure:
   - **AWS Storage & Identity**: `STORAGE_MODE=aws_s3`, `AWS_S3_BUCKET=<your-private-bucket>`, `AWS_REGION=ap-south-1`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (or attach an EC2 IAM Role with least-privilege permissions for `s3:*Object`, `s3:ListBucket`, `s3:PutBucketVersioning`, `s3:PutLifecycleConfiguration`, `ses:SendEmail`, `sns:Publish`).
   - **Notifications**: `NOTIFY_MODE=aws`, `SES_SENDER_EMAIL=<verified-ses-email>`, `SNS_SENDER_ID=CloudVault`.
   - **Quota**: `TOTAL_STORAGE_QUOTA_GB=256`.
   - **Optional External AI LLM**: `AI_API_KEY=<your-openai-compatible-key>`, `AI_API_BASE=https://api.openai.com/v1`, `AI_MODEL=gpt-4o-mini`, `AI_EMBEDDING_MODEL=text-embedding-3-small`, `AI_MAX_ATTACHMENT_MB=25` (if `AI_API_KEY` is blank, the built-in Hybrid Vector RAG + Storage + Document Tools engine runs zero-config).
2. Production EC2 deployment (behind Nginx + HTTPS reverse proxy with `HTTPS_ONLY=true`):
   ```bash
   gunicorn -w 4 -b 127.0.0.1:5000 "app:create_app()"
   ```

## Running Complete Tests
```powershell
py -m unittest discover -s tests -v
```
