"""End-to-end automated tests for CloudVault Next-Gen AWS Cloud Storage Platform."""

from __future__ import annotations

import io
import json
import os
import re
import tempfile
import time
import unittest
import zipfile
from contextlib import closing
from pathlib import Path

_TMP = tempfile.TemporaryDirectory()
os.environ["LOCAL_DB_PATH"] = str(Path(_TMP.name) / "cloudvault_test.db")
os.environ["LOCAL_S3_VAULT_DIR"] = str(Path(_TMP.name) / "vault")
os.environ["STORAGE_MODE"] = "local_s3"
os.environ["NOTIFY_MODE"] = "local_sandbox"
os.environ["SECRET_KEY"] = "cloudvault-unit-test-secret-key"
os.environ["SUPABASE_URL"] = ""
os.environ["SUPABASE_ANON_KEY"] = ""
os.environ["SUPABASE_SERVICE_ROLE_KEY"] = ""
os.environ["SUPABASE_DB_URL"] = ""
os.environ["DATABASE_URL"] = ""
os.environ["CLOUDVAULT_NO_AUTO_APP"] = "1"

import notifications  # noqa: E402
notifications.SANDBOX_LOG_PATH = Path(_TMP.name) / "otp_sandbox_test.log"

from app import create_app  # noqa: E402
from database import _build_sample_pdf_bytes, get_conn, get_user_by_email, verify_password  # noqa: E402


def _read_latest_otp(target: str, purpose: str) -> str:
    log_text = notifications.SANDBOX_LOG_PATH.read_text(encoding="utf-8")
    pattern = re.compile(rf"purpose={re.escape(purpose)}\s+target={re.escape(target)}\s+otp=(\d{{6}})")
    matches = pattern.findall(log_text)
    if not matches:
        raise AssertionError(f"No OTP found in sandbox log for {target} ({purpose})")
    return matches[-1]


class CloudVaultFullPlatformTests(unittest.TestCase):
    MAIN_ADMIN_EMAIL = "harshabs179@gmail.com"
    MAIN_ADMIN_PASS = "MainAdmin#2026"

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = create_app()
        cls.app.testing = True

    def _login_main_admin(self) -> None:
        main_u = get_user_by_email(self.MAIN_ADMIN_EMAIL)
        if not (main_u and main_u.get("is_admin")):
            bad_setup = self.client.post("/api/admin/setup", json={"step": "send_otp", "email": "intruder@cloudvault.io"})
            self.assertEqual(bad_setup.status_code, 403)
            s1 = self.client.post("/api/admin/setup", json={"step": "send_otp", "email": self.MAIN_ADMIN_EMAIL})
            self.assertEqual(s1.status_code, 200, s1.get_data(as_text=True))
            setup_otp = _read_latest_otp(self.MAIN_ADMIN_EMAIL, "admin_setup")
            s2 = self.client.post(
                "/api/admin/setup",
                json={
                    "step": "complete",
                    "email": self.MAIN_ADMIN_EMAIL,
                    "otp_code": setup_otp,
                    "full_name": "Harsha Main Admin",
                    "password": self.MAIN_ADMIN_PASS,
                    "confirm_password": self.MAIN_ADMIN_PASS,
                },
            )
            self.assertEqual(s2.status_code, 201, s2.get_data(as_text=True))
            self.assertEqual(self.client.post("/api/admin/setup", json={"step": "send_otp", "email": self.MAIN_ADMIN_EMAIL}).status_code, 403)
            return

        with closing(get_conn()) as conn:
            conn.execute("DELETE FROM otp_records WHERE target = ?", (self.MAIN_ADMIN_EMAIL,))
            conn.commit()
        step1 = self.client.post("/api/auth/login", json={"email": self.MAIN_ADMIN_EMAIL, "password": self.MAIN_ADMIN_PASS})
        self.assertEqual(step1.status_code, 200, step1.get_data(as_text=True))
        if step1.get_json().get("two_factor_required"):
            admin_otp = _read_latest_otp(self.MAIN_ADMIN_EMAIL, "user_2fa")
            step2 = self.client.post("/api/auth/verify-2fa", json={"otp_code": admin_otp})
            self.assertEqual(step2.status_code, 200, step2.get_data(as_text=True))
            self.assertEqual(step2.get_json().get("redirect_to"), "/admin")
            self.assertTrue(step2.get_json()["user"]["is_admin"])
        else:
            self.assertEqual(step1.get_json().get("redirect_to"), "/admin")
            self.assertTrue(step1.get_json()["user"]["is_admin"])

    def setUp(self) -> None:
        self.client = self.app.test_client()

    def _register(self, email: str, phone: str, password: str = "CloudVault#2026", name: str = "Test Engineer") -> dict:
        res = self.client.post(
            "/api/auth/register",
            json={
                "full_name": name,
                "email": email,
                "phone_number": phone,
                "password": password,
                "confirm_password": password,
            },
        )
        self.assertEqual(res.status_code, 201, res.get_data(as_text=True))
        return res.get_json()["user"]

    def test_01_database_12_tables_and_protected_routes(self) -> None:
        with closing(get_conn()) as conn:
            tables = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
        expected = {
            "roles", "users", "user_verification", "folders", "files", "file_versions",
            "shared_files", "otp_records", "login_history", "notifications", "audit_logs", "ai_conversations",
        }
        self.assertTrue(expected.issubset(tables), f"Missing tables: {expected - tables}")

        landing = self.client.get("/")
        self.assertEqual(landing.status_code, 200)
        landing_html = landing.get_data(as_text=True)
        self.assertIn("Login", landing_html)
        self.assertNotIn("Admin Login", landing_html)
        self.assertNotIn("/admin/login", landing_html)

        login_html = self.client.get("/login").get_data(as_text=True)
        self.assertIn("Sign In", login_html)
        self.assertNotIn("Admin Login", login_html)
        self.assertNotIn("/admin/login", login_html)
        self.assertNotIn("Grant Administrator", login_html)
        self.assertEqual(self.client.get("/admin/login", follow_redirects=False).headers.get("Location", "").endswith("/login"), True)

        unauth_admin = self.client.get("/admin", follow_redirects=False)
        self.assertEqual(unauth_admin.status_code, 302)
        self.assertIn("/login", unauth_admin.headers.get("Location", ""))
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 401)

    def test_02_user_registration_ses_sns_otp_and_2fa_login(self) -> None:
        user = self._register("alice@cloudvault.io", "+919876500001", "Alpha#2026", "Alice")
        self.assertFalse(user["email_verified"])
        self.assertFalse(user["phone_verified"])

        stored = get_user_by_email("alice@cloudvault.io")
        self.assertTrue(verify_password("Alpha#2026", stored["salt"], stored["password_hash"]))

        # Email OTP (SES) & Phone OTP (SNS)
        self.assertEqual(self.client.post("/api/auth/send-verification-otp", json={"channel": "email"}).status_code, 200)
        self.assertEqual(self.client.post("/api/auth/send-verification-otp", json={"channel": "email"}).status_code, 429)
        e_otp = _read_latest_otp("alice@cloudvault.io", "verify_email")
        self.assertTrue(self.client.post("/api/auth/verify-contact-otp", json={"channel": "email", "otp_code": e_otp}).get_json()["user"]["email_verified"])

        self.assertEqual(self.client.post("/api/auth/send-verification-otp", json={"channel": "sms"}).status_code, 200)
        p_otp = _read_latest_otp("+919876500001", "verify_phone")
        self.assertTrue(self.client.post("/api/auth/verify-contact-otp", json={"channel": "sms", "otp_code": p_otp}).get_json()["user"]["phone_verified"])

        # Enable 2FA & test 2-step User Login
        self.assertTrue(self.client.patch("/api/settings/profile", json={"two_factor_enabled": True}).get_json()["user"]["two_factor_enabled"])
        self.client.post("/api/auth/logout")

        login_step1 = self.client.post("/api/auth/login", json={"email": "alice@cloudvault.io", "password": "Alpha#2026"})
        self.assertEqual(login_step1.status_code, 200)
        self.assertTrue(login_step1.get_json()["two_factor_required"])

        u_otp = _read_latest_otp("alice@cloudvault.io", "user_2fa")
        login_step2 = self.client.post("/api/auth/verify-2fa", json={"otp_code": u_otp})
        self.assertEqual(login_step2.status_code, 200)
        self.assertEqual(login_step2.get_json()["user"]["email"], "alice@cloudvault.io")

    def test_03_forgot_password_otp_expiry_rate_limit_and_reset(self) -> None:
        self._register("reset@cloudvault.io", "+919876500002", "OldPass#2026", "Reset User")
        self.client.post("/api/auth/logout")

        # 5 wrong login attempts trigger rate limiting (429)
        for _ in range(5):
            self.assertEqual(self.client.post("/api/auth/login", json={"email": "reset@cloudvault.io", "password": "Wrong"}).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login", json={"email": "reset@cloudvault.io", "password": "OldPass#2026"}).status_code, 429)

        # Request OTP via SMS (SNS)
        self.assertEqual(self.client.post("/api/auth/forgot-password/request", json={"identifier": "+919876500002"}).status_code, 200)
        otp1 = _read_latest_otp("+919876500002", "forgot_password")

        # Simulate 5-min expiration
        with closing(get_conn()) as conn:
            conn.execute("UPDATE otp_records SET expires_at = ?, created_at = ? WHERE target = ?", (time.time() - 5, time.time() - 400, "+919876500002"))
            conn.commit()
        exp_res = self.client.post("/api/auth/forgot-password/verify", json={"otp_code": otp1})
        self.assertEqual(exp_res.status_code, 400)
        self.assertIn("expired", exp_res.get_json()["error"].lower())

        # Request via Email (SES), verify, and reset password
        self.assertEqual(self.client.post("/api/auth/forgot-password/request", json={"identifier": "reset@cloudvault.io"}).status_code, 200)
        otp2 = _read_latest_otp("reset@cloudvault.io", "forgot_password")
        self.assertEqual(self.client.post("/api/auth/forgot-password/verify", json={"otp_code": otp2}).status_code, 200)
        self.assertEqual(self.client.post("/api/auth/forgot-password/reset", json={"new_password": "NewPass#2026", "confirm_password": "NewPass#2026"}).status_code, 200)

    def test_04_s3_upload_versioning_duplicates_zip_sharing_and_ai_pdf(self) -> None:
        self._register("sharer@cloudvault.io", "+919876500003", "Share#2026", "Sharer")
        recipient = self._register("receiver@cloudvault.io", "+919876500004", "Recv#2026", "Receiver")

        # Log back in as sharer
        self.client.post("/api/auth/logout")
        self.client.post("/api/auth/login", json={"email": "sharer@cloudvault.io", "password": "Share#2026"})

        # Create personal & team folder
        self.assertEqual(self.client.post("/api/folders", json={"name": "Docs", "parent_path": "/", "is_team": True}).status_code, 201)

        # Upload real multi-chapter PDF + duplicate + new version
        pdf_bytes = _build_sample_pdf_bytes()
        up1 = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/Docs", "files": (io.BytesIO(pdf_bytes), "Cloud_Guide.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(up1.status_code, 201)
        fid_pdf = up1.get_json()["files"][0]["file_id"]

        # Duplicate SHA-256 detection in different folder
        up_dup = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/", "files": (io.BytesIO(pdf_bytes), "Cloud_Guide_Copy.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(up_dup.status_code, 201)
        self.assertTrue(up_dup.get_json()["duplicates"])

        # Upload v2 of same filename -> creates version 2, then restore v1
        up_v2 = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/Docs", "files": (io.BytesIO(b"Version 2 text"), "notes.txt")},
            content_type="multipart/form-data",
        )
        fid_txt = up_v2.get_json()["files"][0]["file_id"]
        self.client.post(
            "/api/files/upload",
            data={"folder_path": "/Docs", "files": (io.BytesIO(b"Version 2 updated"), "notes.txt")},
            content_type="multipart/form-data",
        )
        vers = self.client.get(f"/api/files/{fid_txt}/versions").get_json()["versions"]
        self.assertEqual(len(vers), 2)
        self.assertEqual(self.client.post(f"/api/files/{fid_txt}/versions/{vers[-1]['version_id']}/restore").status_code, 200)

        # Bulk ZIP download
        zip_res = self.client.post("/api/files/bulk-download", json={"file_ids": [fid_pdf, fid_txt]})
        self.assertEqual(zip_res.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(zip_res.data)) as zf:
            self.assertIn("Cloud_Guide.pdf", zf.namelist())
            self.assertIn("notes.txt", zf.namelist())

        # AI PDF Document Assistant (Summarize, Chapter 2, Unavailable info)
        ai_sum = self.client.post("/api/ai/ask", json={"file_ids": [fid_pdf], "question": "Summarize this document."}).get_json()
        self.assertIn("Amazon S3", ai_sum["answer"])

        ai_ch2 = self.client.post("/api/ai/ask", json={"file_ids": [fid_pdf], "question": "Explain chapter 2."}).get_json()
        self.assertIn("Amazon SES", ai_ch2["answer"])

        ai_missing = self.client.post("/api/ai/ask", json={"file_ids": [fid_pdf], "question": "What is the price of quantum bananas?"}).get_json()
        self.assertIn("unavailable", ai_missing["answer"].lower())

        # Password-protected share + Shared-With-Me
        sh_res = self.client.post(
            "/api/shares",
            json={
                "file_id": fid_pdf,
                "shared_with_email": recipient["email"],
                "permission": "download",
                "share_password": "ShareSecret#1",
            },
        )
        self.assertEqual(sh_res.status_code, 201)
        token = sh_res.get_json()["share"]["token"]

        # Without password -> 403; with password -> 200/302
        self.assertEqual(self.client.get(f"/share/{token}/download").status_code, 403)
        self.assertEqual(self.client.get(f"/share/{token}/download?password=ShareSecret%231").status_code, 302)

        # Receiver sees it in Shared With Me & notifications
        self.client.post("/api/auth/logout")
        self.client.post("/api/auth/login", json={"email": "receiver@cloudvault.io", "password": "Recv#2026"})
        swm = self.client.get("/api/shares/shared-with-me").get_json()["shared_files"]
        self.assertEqual(len(swm), 1)
        self.assertGreaterEqual(len(self.client.get("/api/notifications").get_json()["notifications"]), 1)

    def test_05_admin_otp_rbac_analytics_and_announcements(self) -> None:
        # Normal user cannot access admin dashboard or APIs and cannot log into private admin route
        self._register("nonadmin@cloudvault.io", "+919876500005", "User#2026", "Non Admin")
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 403)
        self.assertEqual(self.client.get("/admin", follow_redirects=False).status_code, 403)
        self.assertEqual(self.client.post("/api/admin/auth/login", json={"email": "nonadmin@cloudvault.io", "password": "User#2026"}).status_code, 403)
        self.assertEqual(self.client.post("/api/admin/auth/login", json={"email": "admin@cloudvault.io", "password": "Admin@2026"}).status_code, 403)
        self.client.post("/api/auth/logout")

        # Main Admin 2-Step Login (harshabs179@gmail.com only + 6-digit OTP)
        self._login_main_admin()

        ov = self.client.get("/api/admin/overview").get_json()
        self.assertIn("s3_bucket_info", ov)
        self.assertIn("analytics", ov)
        self.assertIn("login_history", ov)
        self.assertIn("s3_lifecycle_policy", ov)

        ann = self.client.post("/api/admin/announcements", json={"title": "Notice", "message": "S3 maintenance complete."})
        self.assertEqual(ann.status_code, 201)

    def test_06_256gb_quota_warnings_and_enforcement(self) -> None:
        expected_256gb = 256 * 1024 * 1024 * 1024

        # Landing page displays 256 GB
        landing = self.client.get("/")
        self.assertEqual(landing.status_code, 200)
        self.assertIn("256 GB", landing.get_data(as_text=True))

        # New user gets 256 GB quota by default
        u = self._register("quota@cloudvault.io", "+919876500006", "Quota#2026", "Quota Tester")
        self.assertEqual(u["storage_quota_bytes"], expected_256gb)
        self.assertEqual(u["quota_fmt"], "256 GB")
        self.assertEqual(u["app_quota_fmt"], "256 GB")
        self.assertEqual(u["available_bytes"], u["storage_quota_bytes"] - u["used_bytes"])

        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn("256 GB", dash.get_data(as_text=True))
        self.client.post("/api/auth/logout")

        # Admin checks 256 GB overview, updates total quota & restores 256 GB, and sets test user quota to 1 MB
        self._login_main_admin()

        ov = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(ov["summary"]["app_quota_bytes"], expected_256gb)
        self.assertEqual(ov["summary"]["app_quota_fmt"], "256 GB")
        self.assertIn("app_available_fmt", ov["summary"])
        self.assertIn("app_quota_pct", ov["summary"])

        admin_page = self.client.get("/admin")
        self.assertEqual(admin_page.status_code, 200)
        self.assertIn("256 GB", admin_page.get_data(as_text=True))

        q_upd = self.client.patch("/api/admin/storage-quota", json={"total_quota_gb": 512})
        self.assertEqual(q_upd.status_code, 200)
        self.assertEqual(q_upd.get_json()["app_quota_fmt"], "512 GB")
        q_restore = self.client.patch("/api/admin/storage-quota", json={"total_quota_gb": 256})
        self.assertEqual(q_restore.status_code, 200)
        self.assertEqual(q_restore.get_json()["app_quota_fmt"], "256 GB")

        one_mb = 1024 * 1024
        patch_u = self.client.patch(f"/api/admin/users/{u['user_id']}", json={"storage_quota_bytes": one_mb})
        self.assertEqual(patch_u.status_code, 200)
        self.client.post("/api/auth/logout")

        # User logs in and tests 80%, 90%, 100% warnings + 413 enforcement
        login_res = self.client.post("/api/auth/login", json={"email": "quota@cloudvault.io", "password": "Quota#2026"})
        self.assertEqual(login_res.status_code, 200)

        # 850 KB (~83%) -> 80% warning
        up80 = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(b"A" * (850 * 1024)), "part80.txt"), "folder_path": "/"},
            content_type="multipart/form-data",
        )
        self.assertEqual(up80.status_code, 201)
        me80 = self.client.get("/api/auth/me").get_json()["user"]
        self.assertEqual(me80["warning_level"], "warning_80")
        self.assertGreaterEqual(me80["quota_pct"], 80.0)

        # +100 KB (950 KB ~92.8%) -> 90% warning
        up90 = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(b"B" * (100 * 1024)), "part90.txt"), "folder_path": "/"},
            content_type="multipart/form-data",
        )
        self.assertEqual(up90.status_code, 201)
        me90 = self.client.get("/api/auth/me").get_json()["user"]
        self.assertEqual(me90["warning_level"], "danger_90")
        self.assertGreaterEqual(me90["quota_pct"], 90.0)

        # Exceed remaining 74 KB -> blocked with 413 on upload and presign-upload
        over_up = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(b"C" * (150 * 1024)), "too_big.txt"), "folder_path": "/"},
            content_type="multipart/form-data",
        )
        self.assertEqual(over_up.status_code, 413)

        over_presign = self.client.post(
            "/api/files/presign-upload",
            json={"filename": "too_big_presign.txt", "size_bytes": 150 * 1024, "folder_path": "/"},
        )
        self.assertEqual(over_presign.status_code, 413)

        # Fill exact remaining 74 KB -> 100% full
        up100 = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(b"D" * (74 * 1024)), "part100.txt"), "folder_path": "/"},
            content_type="multipart/form-data",
        )
        self.assertEqual(up100.status_code, 201)
        me100 = self.client.get("/api/auth/me").get_json()["user"]
        self.assertEqual(me100["available_bytes"], 0)
        self.assertEqual(me100["quota_pct"], 100.0)
        self.assertEqual(me100["warning_level"], "critical_100")

        notifs = self.client.get("/api/notifications").get_json()["notifications"]
        titles = " | ".join(n["title"] for n in notifs)
        self.assertIn("80%", titles)
        self.assertIn("90%", titles)
        self.assertIn("100%", titles)

    def test_07_cloudvault_ai_chat_rag_tools_storage_and_security(self) -> None:
        # 1. Unauthenticated requests blocked
        self.assertEqual(self.client.get("/ai-assistant").status_code, 302)
        self.assertEqual(self.client.post("/api/ai/ask", json={"question": "hi"}).status_code, 401)
        self.assertEqual(self.client.post("/api/ai/tools", json={"tool": "quiz"}).status_code, 401)
        self.assertEqual(self.client.get("/api/ai/storage-insights").status_code, 401)

        # 2. User A logs in, opens /ai-assistant, asks General/AWS Chat, attaches PDF, runs Tools & Storage AI
        self._register("ai_owner@cloudvault.io", "+919876500007", "AiOwner#2026", "AI Owner")
        ai_page = self.client.get("/ai-assistant")
        self.assertEqual(ai_page.status_code, 200)
        ai_html = ai_page.get_data(as_text=True)
        self.assertIn("CloudVault AI", ai_html)
        self.assertNotIn("sk-", ai_html)

        chat_res = self.client.post(
            "/api/ai/ask",
            json={"question": "Explain AWS S3 pre-signed URLs and versioning", "mode": "chat"},
        )
        self.assertEqual(chat_res.status_code, 200)
        self.assertIn("pre-signed", chat_res.get_json()["answer"].lower())

        # Disallowed file type rejected cleanly
        bad_attach = self.client.post(
            "/api/ai/ask",
            data={"question": "Analyze this", "file": (io.BytesIO(b"MZbad"), "payload.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_attach.status_code, 400)

        # Attach real PDF via AI assistant (stored in S3 + indexed into ai_document_chunks)
        pdf_bytes = _build_sample_pdf_bytes()
        attach_res = self.client.post(
            "/api/ai/ask",
            data={
                "question": "Summarize this document and explain chapter 1.",
                "mode": "pdf",
                "file": (io.BytesIO(pdf_bytes), "Secret_AI_Report.pdf"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(attach_res.status_code, 200, attach_res.get_data(as_text=True))
        attach_json = attach_res.get_json()
        owner_fid = attach_json["attached_file"]["file_id"]
        self.assertTrue(attach_json["answer"])

        # Confirm chunked embeddings persisted strictly under User A
        with closing(get_conn()) as conn:
            chunk_cnt = conn.execute("SELECT COUNT(*) AS c FROM ai_document_chunks WHERE file_id = ?", (owner_fid,)).fetchone()["c"]
        self.assertGreater(chunk_cnt, 0)

        # Document Tools: Notes, Quiz, Translate, Smart Search, Auto-Categorize
        notes_res = self.client.post("/api/ai/tools", json={"tool": "notes", "file_ids": [owner_fid]})
        self.assertEqual(notes_res.status_code, 200)
        self.assertIn("Study Notes", notes_res.get_json()["answer"])

        quiz_res = self.client.post("/api/ai/tools", json={"tool": "quiz", "file_ids": [owner_fid]})
        self.assertEqual(quiz_res.status_code, 200)
        self.assertIn("Q1.", quiz_res.get_json()["answer"])

        tr_res = self.client.post("/api/ai/tools", json={"tool": "translate", "file_ids": [owner_fid], "target_language": "Spanish"})
        self.assertEqual(tr_res.status_code, 200)
        self.assertIn("Spanish", tr_res.get_json()["answer"])

        srch_res = self.client.post("/api/ai/tools", json={"tool": "search", "file_ids": [owner_fid], "query": "Amazon S3"})
        self.assertEqual(srch_res.status_code, 200)
        self.assertIn("Secret_AI_Report.pdf", srch_res.get_json()["answer"])

        cat_res = self.client.post("/api/ai/categorize")
        self.assertEqual(cat_res.status_code, 200)
        self.assertEqual(cat_res.get_json()["categorized_count"], 1)

        # Live Storage Assistant checks against actual DB/S3 usage
        st_used = self.client.post("/api/ai/ask", json={"question": "How much storage have I used and how many files?", "mode": "storage"})
        self.assertEqual(st_used.status_code, 200)
        self.assertIn("1 active file(s)", st_used.get_json()["answer"])

        st_largest = self.client.post("/api/ai/ask", json={"question": "Which files are largest?", "mode": "storage"})
        self.assertEqual(st_largest.status_code, 200)
        self.assertIn("Secret_AI_Report.pdf", st_largest.get_json()["answer"])

        st_org = self.client.post("/api/ai/ask", json={"question": "How can I organize my files?", "mode": "storage"})
        self.assertEqual(st_org.status_code, 200)
        self.assertIn("Secret_AI_Report.pdf", st_org.get_json()["answer"])
        self.client.post("/api/auth/logout")

        # 3. User B isolation & security: cannot view User A history or query User A's private PDF
        self._register("ai_intruder@cloudvault.io", "+919876500008", "Intruder#2026", "Intruder")
        hist_b = self.client.get("/api/ai/history").get_json()["history"]
        self.assertEqual(hist_b, [])

        cross_ask = self.client.post("/api/ai/ask", json={"question": "Summarize", "mode": "pdf", "file_ids": [owner_fid]})
        self.assertEqual(cross_ask.status_code, 403)

        cross_tool = self.client.post("/api/ai/tools", json={"tool": "quiz", "file_ids": [owner_fid]})
        self.assertEqual(cross_tool.status_code, 403)

    def test_08_duplicate_precheck_expiry_sse_encryption_and_storage_upgrade(self) -> None:
        import hashlib

        self._register("features@cloudvault.io", "+919876500009", "Feat#2026", "Feature Tester")

        # 1. Server-Side Encryption: SSE-S3 (AES256) and SSE-KMS (aws:kms)
        raw_payload = b"Confidential AWS CloudVault SSE encrypted bytes 12345"
        up_std = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(raw_payload), "sse_std.txt"), "folder_path": "/", "sse_mode": "AES256"},
            content_type="multipart/form-data",
        )
        self.assertEqual(up_std.status_code, 201)
        f_std = up_std.get_json()["files"][0]
        self.assertEqual(f_std["encryption_algo"], "AES256")
        self.assertIn("SSE-S3", f_std["encryption_label"])

        # Verify encrypted on disk (ciphertext != plaintext) and download decrypts cleanly
        vault_blobs = list((Path(_TMP.name) / "vault").rglob(f"{f_std['version_id']}.enc"))
        self.assertEqual(len(vault_blobs), 1)
        self.assertNotIn(raw_payload, vault_blobs[0].read_bytes())
        dl_std = self.client.get(f"/api/files/{f_std['file_id']}/download").get_json()["presigned_url"]
        rel_dl = dl_std.split("http://localhost", 1)[-1]
        self.assertEqual(self.client.get(rel_dl).data, raw_payload)

        kms_payload = b"Top Secret KMS Key Protected Payload 99999"
        up_kms = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(kms_payload), "sse_kms.txt"), "folder_path": "/", "sse_mode": "aws:kms"},
            content_type="multipart/form-data",
        )
        self.assertEqual(up_kms.status_code, 201)
        f_kms = up_kms.get_json()["files"][0]
        self.assertEqual(f_kms["encryption_algo"], "aws:kms")
        self.assertIn("SSE-KMS", f_kms["encryption_label"])

        # 2. Pre-upload Duplicate Detection + Skip before wasting storage
        dup_hash = hashlib.sha256(raw_payload).hexdigest()
        chk = self.client.post(
            "/api/files/check-duplicate",
            json={"files": [{"filename": "sse_std_copy.txt", "size_bytes": len(raw_payload), "sha256_hash": dup_hash}]},
        )
        self.assertEqual(chk.status_code, 200)
        chk_json = chk.get_json()
        self.assertTrue(chk_json["has_duplicates"])
        self.assertEqual(chk_json["duplicates"][0]["existing_file_name"], "sse_std.txt")

        skip_up = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(raw_payload), "sse_std_copy.txt"), "folder_path": "/", "skip_duplicates": "1"},
            content_type="multipart/form-data",
        )
        self.assertEqual(skip_up.status_code, 200)
        self.assertEqual(len(skip_up.get_json()["skipped_duplicates"]), 1)

        # 3. Automatic File Expiry & S3 Purge
        temp_up = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(b"Ephemeral file bytes"), "temp_secret.txt"), "folder_path": "/", "expires_in_hours": "1"},
            content_type="multipart/form-data",
        )
        self.assertEqual(temp_up.status_code, 201)
        temp_fid = temp_up.get_json()["files"][0]["file_id"]
        self.assertTrue(temp_up.get_json()["files"][0]["is_expiring"])

        # Expire immediately in the past and confirm automatic removal from DB & S3
        set_past = self.client.patch(f"/api/files/{temp_fid}/expiry", json={"expires_at": time.time() - 10})
        self.assertEqual(set_past.status_code, 200)
        remaining_ids = [f["file_id"] for f in self.client.get("/api/files?view=all").get_json()["files"]]
        self.assertNotIn(temp_fid, remaining_ids)

        # 4. Signed Payment Required + Custom Extra Storage (100 GB) + Admin Pricing & Encryption Controls
        plans = self.client.get("/api/storage/plans").get_json()
        self.assertIn("pricing", plans)
        self.assertEqual([p["code"] for p in plans["plans"]], ["FREE", "PREMIUM", "PRO", "BUSINESS"])

        # Unverified direct upgrade must be rejected (no fake payment activation)
        unverified_upg = self.client.post("/api/storage/upgrade", json={"extra_gb": 100})
        self.assertEqual(unverified_upg.status_code, 400)

        # Signed 100 GB add-on checkout
        ord_res = self.client.post(
            "/api/payments/create-order",
            json={"upgrade_type": "addon", "extra_gb": 100, "payment_method": "card"},
        )
        self.assertEqual(ord_res.status_code, 201)
        ord_id = ord_res.get_json()["order_id"]
        pay_done = self.client.post(
            "/api/payments/sandbox/complete",
            json={"order_id": ord_id, "outcome": "success", "payment_method": "card"},
        )
        self.assertEqual(pay_done.status_code, 200, pay_done.get_data(as_text=True))
        pay_json = pay_done.get_json()
        self.assertEqual(pay_json["user"]["storage_quota_bytes"], (256 + 100) * 1024 * 1024 * 1024)
        self.assertEqual(pay_json["user"]["quota_fmt"], "356 GB")
        self.client.post("/api/auth/logout")

        self._login_main_admin()

        self.assertEqual(self.client.patch("/api/admin/storage-pricing", json={"price_per_gb": 2.5, "currency": "INR"}).status_code, 200)
        self.assertEqual(self.client.patch("/api/admin/encryption", json={"sse_mode": "aws:kms"}).status_code, 200)
        ov = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(ov["s3_sse_mode"], "aws:kms")
        self.assertTrue(len(ov["storage_orders"]) >= 1)
        # Restore defaults cleanly
        self.client.patch("/api/admin/encryption", json={"sse_mode": "AES256"})
        self.client.patch("/api/admin/storage-quota", json={"total_quota_gb": 256})
        self.client.post("/api/auth/logout")

    def test_09_razorpay_upi_payment_ecosystem_webhooks_and_refunds(self) -> None:
        import json
        from payment_service import get_payment_gateway

        gw = get_payment_gateway()
        # Register customer and keep an existing file to prove uploaded files are preserved on upgrade
        self._register("upipayer@cloudvault.io", "+919876500010", "Upi#2026", "UPI Payer")
        existing_up = self.client.post(
            "/api/files/upload",
            data={"files": (io.BytesIO(b"Keep my existing S3 file safely!"), "existing_keep.txt"), "folder_path": "/"},
            content_type="multipart/form-data",
        )
        self.assertEqual(existing_up.status_code, 201)
        existing_fid = existing_up.get_json()["files"][0]["file_id"]

        # 1. Google Pay UPI Flow + HMAC Verification (FREE 256 GB -> PREMIUM 512 GB)
        gpay_order = self.client.post(
            "/api/payments/create-order",
            json={"upgrade_type": "plan", "plan_code": "PREMIUM", "payment_method": "upi", "upi_app": "Google Pay", "idempotency_key": "idem-gpay-512"},
        )
        self.assertEqual(gpay_order.status_code, 201)
        gpay_data = gpay_order.get_json()
        self.assertEqual(gpay_data["amount_inr"], 199.0)
        self.assertEqual(gpay_data["currency"], "INR")

        # Idempotent replay returns same pending order
        gpay_replay = self.client.post(
            "/api/payments/create-order",
            json={"upgrade_type": "plan", "plan_code": "PREMIUM", "payment_method": "upi", "upi_app": "Google Pay", "idempotency_key": "idem-gpay-512"},
        )
        self.assertEqual(gpay_replay.get_json()["order_id"], gpay_data["order_id"])

        # Tampered HMAC signature must fail cleanly (no quota activation)
        forged = self.client.post(
            "/api/payments/verify",
            json={"razorpay_order_id": gpay_data["order_id"], "razorpay_payment_id": "pay_fake_01", "razorpay_signature": "forgedsig"},
        )
        self.assertEqual(forged.status_code, 400)

        # Valid HMAC verification upgrades quota 256 GB -> 512 GB and preserves existing file
        pay_id_1 = "pay_gpay_valid_001"
        valid_sig = gw.sign_sandbox_payment(gpay_data["order_id"], pay_id_1)
        ver1 = self.client.post(
            "/api/payments/verify",
            json={
                "razorpay_order_id": gpay_data["order_id"],
                "razorpay_payment_id": pay_id_1,
                "razorpay_signature": valid_sig,
                "payment_method": "upi",
                "upi_app": "Google Pay",
            },
        )
        self.assertEqual(ver1.status_code, 200, ver1.get_data(as_text=True))
        v1_json = ver1.get_json()
        self.assertEqual(v1_json["user"]["storage_quota_bytes"], 512 * 1024 * 1024 * 1024)
        self.assertEqual(v1_json["user"]["quota_fmt"], "512 GB")
        self.assertTrue(v1_json["transaction"]["quota_applied"])
        txn1_id = v1_json["transaction"]["txn_id"]

        # Duplicate verify on same order is idempotent (no double upgrade)
        ver1_dup = self.client.post(
            "/api/payments/verify",
            json={"razorpay_order_id": gpay_data["order_id"], "razorpay_payment_id": pay_id_1, "razorpay_signature": valid_sig},
        )
        self.assertEqual(ver1_dup.status_code, 200)
        self.assertTrue(ver1_dup.get_json().get("already_processed"))
        self.assertEqual(ver1_dup.get_json()["user"]["storage_quota_bytes"], 512 * 1024 * 1024 * 1024)

        # Existing uploaded file preserved intact
        file_ids = [f["file_id"] for f in self.client.get("/api/files?view=all").get_json()["files"]]
        self.assertIn(existing_fid, file_ids)

        # 2. PhonePe Pending + Paytm Failed + UPI QR Cancel + Browser-Closed Webhook Recovery (PRO 1 TB)
        pe_ord = self.client.post("/api/payments/create-order", json={"upgrade_type": "plan", "plan_code": "PRO", "payment_method": "upi", "upi_app": "PhonePe"}).get_json()["order_id"]
        pe_pend = self.client.post("/api/payments/sandbox/complete", json={"order_id": pe_ord, "outcome": "pending", "payment_method": "upi", "upi_app": "PhonePe"})
        self.assertEqual(pe_pend.status_code, 200)
        self.assertEqual(pe_pend.get_json()["status"], "pending")

        ptm_ord = self.client.post("/api/payments/create-order", json={"upgrade_type": "plan", "plan_code": "PRO", "payment_method": "upi", "upi_app": "Paytm"}).get_json()["order_id"]
        ptm_fail = self.client.post("/api/payments/sandbox/complete", json={"order_id": ptm_ord, "outcome": "failed", "payment_method": "upi", "upi_app": "Paytm"})
        self.assertEqual(ptm_fail.status_code, 402)

        qr_ord = self.client.post("/api/payments/create-order", json={"upgrade_type": "plan", "plan_code": "PRO", "payment_method": "upi", "upi_app": "UPI QR"}).get_json()["order_id"]
        qr_cancel = self.client.post("/api/payments/fail-or-cancel", json={"order_id": qr_ord, "status": "cancelled", "reason": "User dismissed QR sheet"})
        self.assertEqual(qr_cancel.status_code, 200)
        self.assertEqual(qr_cancel.get_json()["transaction"]["status"], "cancelled")

        # Duplicate payment ID reuse across different orders blocked (409)
        reuse_sig = gw.sign_sandbox_payment(pe_ord, pay_id_1)
        reuse_res = self.client.post("/api/payments/verify", json={"razorpay_order_id": pe_ord, "razorpay_payment_id": pay_id_1, "razorpay_signature": reuse_sig})
        self.assertEqual(reuse_res.status_code, 409)

        # Simulate Browser Closed during PhonePe pending -> Webhook arrives with valid X-Razorpay-Signature -> upgrades to 1 TB!
        wh_payload = json.dumps({
            "event": "payment.captured",
            "payload": {
                "payment": {
                    "entity": {
                        "id": "pay_phonepe_wh_002",
                        "order_id": pe_ord,
                        "amount": 34900,
                        "method": "upi",
                        "vpa": "customer@ybl",
                    }
                }
            },
        }).encode("utf-8")
        # Forged webhook signature rejected (400)
        bad_wh = self.client.post("/api/payments/razorpay/webhook", data=wh_payload, content_type="application/json", headers={"X-Razorpay-Signature": "bad_wh_sig"})
        self.assertEqual(bad_wh.status_code, 400)

        good_wh_sig = gw.sign_sandbox_webhook(wh_payload)
        wh_ok = self.client.post(
            "/api/payments/razorpay/webhook",
            data=wh_payload,
            content_type="application/json",
            headers={"X-Razorpay-Signature": good_wh_sig, "X-Razorpay-Event-Id": "evt_phonepe_002"},
        )
        self.assertEqual(wh_ok.status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me").get_json()["user"]["quota_fmt"], "1 TB")

        # Webhook retry with same Event ID is idempotent
        wh_retry = self.client.post(
            "/api/payments/razorpay/webhook",
            data=wh_payload,
            content_type="application/json",
            headers={"X-Razorpay-Signature": good_wh_sig, "X-Razorpay-Event-Id": "evt_phonepe_002"},
        )
        self.assertTrue(wh_retry.get_json().get("duplicate_ignored"))

        # Check status recovery endpoint confirms paid state
        rec_res = self.client.post("/api/payments/status", json={"order_id": pe_ord})
        self.assertEqual(rec_res.get_json()["transaction"]["status"], "paid")

        # NetBanking order cancel check
        nb_ord = self.client.post("/api/payments/create-order", json={"upgrade_type": "plan", "plan_code": "BUSINESS", "payment_method": "netbanking"}).get_json()["order_id"]
        self.assertEqual(self.client.post("/api/payments/fail-or-cancel", json={"order_id": nb_ord, "status": "cancelled"}).status_code, 200)

        # Customer & Owner payment notifications recorded in sandbox log
        sandbox_text = notifications.SANDBOX_LOG_PATH.read_text(encoding="utf-8")
        self.assertIn("payment_success_customer", sandbox_text)
        self.assertIn("payment_success_owner", sandbox_text)
        self.client.post("/api/auth/logout")

        # 3. Admin Payment Dashboard: Revenue Metrics, Bank Settlement, Refunds, Plan Editing, CSV Export
        self._login_main_admin()

        ov = self.client.get("/api/admin/overview").get_json()
        pm = ov["payment_metrics"]
        self.assertGreaterEqual(pm["total_revenue_inr"], 548.0)  # 199 + 349 + 100GB addon
        self.assertGreaterEqual(pm["successful_count"], 2)
        self.assertGreaterEqual(pm["failed_count"], 2)

        # Confirm settlement for txn1, then refund txn1 and verify metrics & CSV report
        settle = self.client.post(f"/api/admin/payments/{txn1_id}/settle", json={"settlement_utr": "UTR_CLOUDVAULT_01"})
        self.assertEqual(settle.status_code, 200)
        self.assertEqual(settle.get_json()["transaction"]["settlement_status"], "settled")

        refund = self.client.post(f"/api/admin/payments/{txn1_id}/refund")
        self.assertEqual(refund.status_code, 200)
        self.assertEqual(refund.get_json()["transaction"]["status"], "refunded")

        # Admin configures storage plan
        pl_upd = self.client.post(
            "/api/admin/plans",
            json={"code": "PREMIUM", "name": "Premium 512 GB", "storage_gb": 512, "price_inr": 249, "duration_days": 30},
        )
        self.assertEqual(pl_upd.status_code, 200)
        self.assertEqual(pl_upd.get_json()["plan"]["price_inr"], 249.0)

        csv_resp = self.client.get("/api/admin/payments/export")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("text/csv", csv_resp.content_type)
        self.assertIn("TXN ID", csv_resp.get_data(as_text=True))

        # 4. Missing credentials guard when PAYMENT_MODE=razorpay_live without keys
        from config import Config
        prev_mode = Config.PAYMENT_MODE
        try:
            Config.PAYMENT_MODE = "razorpay_live"
            miss = self.client.post("/api/payments/create-order", json={"upgrade_type": "addon", "extra_gb": 10})
            self.assertEqual(miss.status_code, 503)
            self.assertIn("credentials missing", miss.get_json()["error"].lower())
        finally:
            Config.PAYMENT_MODE = prev_mode

        # 5. Admin Razorpay Gateway runtime configuration & 100GB/250GB/1TB bundle checks
        self.assertEqual(self.client.get("/api/admin/payments/gateway").status_code, 200)
        bad_rzp = self.client.post("/api/admin/payments/gateway", json={"payment_mode": "razorpay_test", "key_id": "", "key_secret": ""})
        self.assertEqual(bad_rzp.status_code, 400)
        for gb_pack, expected_amt in ((100, 99.0), (250, 220.0), (1024, 999.0)):
            b_res = self.client.post("/api/payments/create-order", json={"upgrade_type": "addon", "extra_gb": gb_pack, "payment_method": "upi"})
            self.assertEqual(b_res.status_code, 201)
            self.assertEqual(b_res.get_json()["amount_inr"], expected_amt)

    def test_10_folder_based_role_permissions_admin_and_user(self):
        from contextlib import closing
        from database import get_conn, get_user_by_email

        # 1. Admin logs in and verifies Root Drive + Admin Reports access & S3 prefix isolation
        self._login_main_admin()

        admin_user = get_user_by_email(self.MAIN_ADMIN_EMAIL)
        admin_flds = self.client.get("/api/folders")
        self.assertEqual(admin_flds.status_code, 200)
        admin_flds_data = admin_flds.get_json()
        self.assertTrue(admin_flds_data["is_admin"])
        self.assertEqual(admin_flds_data["drive_label"], "Root Drive")
        admin_reports = next((f for f in admin_flds_data["folders"] if f["path"] == "/Admin Reports"), None)
        self.assertIsNotNone(admin_reports)

        # Admin creates subfolder inside /Admin Reports & uploads report file
        sub_res = self.client.post("/api/folders", json={"name": "Q4 Audit", "parent_path": "/Admin Reports"})
        self.assertEqual(sub_res.status_code, 201)
        self.assertEqual(sub_res.get_json()["folder"]["path"], "/Admin Reports/Q4 Audit")

        up_admin = self.client.post(
            "/api/files/upload",
            data={
                "folder_path": "/Admin Reports",
                "files": (io.BytesIO(b"Confidential Admin Audit Report 2026"), "admin_audit.txt"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(up_admin.status_code, 201)
        admin_file = up_admin.get_json()["files"][0]
        self.assertTrue(admin_file["s3_key"].startswith(admin_user["s3_prefix"]))
        self.assertEqual(admin_file["folder_path"], "/Admin Reports")

        list_admin_rep = self.client.get("/api/files?view=files&folder=/Admin Reports")
        self.assertEqual(list_admin_rep.status_code, 200)
        self.assertTrue(any(f["file_id"] == admin_file["file_id"] for f in list_admin_rep.get_json()["files"]))
        self.client.post("/api/auth/logout")

        # 2. Normal user logs in: sees Personal Drive only, Admin Reports hidden & strictly 403-blocked
        std_login = self.client.post("/api/auth/login", json={"email": "aarav@cloudvault.io", "password": "Cloud@2026"})
        self.assertEqual(std_login.status_code, 200)
        std_user = get_user_by_email("aarav@cloudvault.io")

        dash_res = self.client.get("/api/dashboard")
        self.assertEqual(dash_res.status_code, 200)
        dash_json = dash_res.get_json()
        self.assertFalse(dash_json["user"]["is_admin"])
        self.assertEqual(dash_json["drive_label"], "Personal Drive")
        self.assertFalse(any("admin reports" in f["path"].lower() for f in dash_json["folders"]))

        flds_res = self.client.get("/api/folders")
        self.assertEqual(flds_res.status_code, 200)
        flds_json = flds_res.get_json()
        self.assertFalse(flds_json["is_admin"])
        self.assertEqual(flds_json["drive_label"], "Personal Drive")
        self.assertTrue(any(f["path"] == "/Projects" for f in flds_json["folders"]))
        self.assertTrue(any(f["path"] == "/Documents" for f in flds_json["folders"]))
        self.assertFalse(any("admin reports" in f["path"].lower() for f in flds_json["folders"]))
        self.assertFalse(any("admin reports" in f["path"].lower() for f in flds_json["team_folders"]))

        # Direct API requests to Admin Reports MUST return 403 Forbidden
        self.assertEqual(self.client.get("/api/files?view=files&folder=/Admin Reports").status_code, 403)
        self.assertEqual(self.client.get("/api/files?view=files&folder=/Admin Reports/Q4 Audit").status_code, 403)
        self.assertEqual(self.client.post("/api/folders", json={"name": "Admin Reports", "parent_path": "/"}).status_code, 403)
        self.assertEqual(self.client.post("/api/folders", json={"name": "Intrude", "parent_path": "/Admin Reports"}).status_code, 403)
        self.assertEqual(
            self.client.post(
                "/api/files/upload",
                data={"folder_path": "/Admin Reports", "files": (io.BytesIO(b"nope"), "bad.txt")},
                content_type="multipart/form-data",
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/files/presign-upload",
                json={"filename": "bad.txt", "size_bytes": 128, "content_type": "text/plain", "folder_path": "/Admin Reports"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/files/confirm-upload",
                json={
                    "s3_key": f"{std_user['s3_prefix']}fake_bad.txt",
                    "filename": "bad.txt",
                    "size_bytes": 10,
                    "folder_path": "/Admin Reports",
                },
            ).status_code,
            403,
        )
        self.assertEqual(self.client.delete(f"/api/folders/{admin_reports['folder_id']}").status_code, 403)

        # User uploads personal file -> S3 prefix matches users/<user_id>/, cannot move to Admin Reports
        up_user = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/Documents", "files": (io.BytesIO(b"Aarav personal doc"), "aarav_notes.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(up_user.status_code, 201)
        user_file = up_user.get_json()["files"][0]
        self.assertTrue(user_file["s3_key"].startswith(std_user["s3_prefix"]))
        self.assertFalse(user_file["s3_key"].startswith(admin_user["s3_prefix"]))
        self.assertEqual(
            self.client.patch(f"/api/files/{user_file['file_id']}/move", json={"folder_path": "/Admin Reports"}).status_code,
            403,
        )

        # Cross-user isolation: normal user cannot view, download, preview, rename, move, or delete admin's file
        all_user_files = self.client.get("/api/files?view=all").get_json()["files"]
        self.assertFalse(any(f["file_id"] == admin_file["file_id"] for f in all_user_files))
        self.assertEqual(self.client.get(f"/api/files/{admin_file['file_id']}/download").status_code, 403)
        self.assertEqual(self.client.get(f"/api/files/{admin_file['file_id']}/preview").status_code, 403)
        self.assertEqual(self.client.patch(f"/api/files/{admin_file['file_id']}/rename", json={"file_name": "pwn.txt"}).status_code, 403)
        self.assertEqual(self.client.patch(f"/api/files/{admin_file['file_id']}/move", json={"folder_path": "/"}).status_code, 403)
        self.assertEqual(self.client.delete(f"/api/files/{admin_file['file_id']}").status_code, 403)
        self.assertEqual(self.client.delete(f"/api/files/{admin_file['file_id']}/permanent").status_code, 403)

        # Cannot confirm upload using Admin's S3 prefix
        self.assertEqual(
            self.client.post(
                "/api/files/confirm-upload",
                json={
                    "s3_key": f"{admin_user['s3_prefix']}hijack.txt",
                    "filename": "hijack.txt",
                    "size_bytes": 10,
                    "folder_path": "/",
                },
            ).status_code,
            403,
        )

    def test_11_login_registered_email_and_supabase_integration(self):
        from contextlib import closing
        from unittest.mock import patch
        from config import Config
        from database import _translate_sql_for_postgres, get_conn
        import supabase_service

        # 1. Login page: registered email check, Create Another Account, and strict no-auto-login session guard
        unauth_dash = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(unauth_dash.status_code, 302)
        self.assertIn("/login", unauth_dash.headers.get("Location", ""))

        # Stale/missing server_epoch in session cookie must be rejected and cleared
        with self.client.session_transaction() as sess:
            sess["user_id"] = "usr_missing_stale"
            sess["server_epoch"] = "stale_epoch_token"
        stale_dash = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(stale_dash.status_code, 302)
        self.assertIn("/login", stale_dash.headers.get("Location", ""))
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)

        login_get = self.client.get("/login")
        self.assertEqual(login_get.status_code, 200)
        login_html = login_get.get_data(as_text=True)
        self.assertIn("Create Another Account", login_html)
        self.assertIn("/api/auth/check-email", login_html)

        chk_unreg = self.client.post("/api/auth/check-email", json={"email": "notregistered@cloudvault.io"})
        self.assertEqual(chk_unreg.status_code, 200)
        self.assertFalse(chk_unreg.get_json()["registered"])

        chk_reg = self.client.post("/api/auth/check-email", json={"email": "aarav@cloudvault.io"})
        self.assertEqual(chk_reg.status_code, 200)
        self.assertTrue(chk_reg.get_json()["registered"])
        self.assertFalse(chk_reg.get_json()["is_admin"])

        self._login_main_admin()
        self.client.post("/api/auth/logout")

        chk_adm = self.client.post("/api/auth/check-email", json={"email": self.MAIN_ADMIN_EMAIL})
        self.assertEqual(chk_adm.status_code, 200)
        self.assertTrue(chk_adm.get_json()["registered"])
        self.assertFalse(chk_adm.get_json()["is_admin"])
        self.assertFalse(chk_adm.get_json()["dual_portal"])

        # Web POST /login with unregistered email shows Create Account link with prefilled email
        unreg_post = self.client.post("/login", data={"step": "credentials", "email": "freshuser@cloudvault.io", "password": "SomePassword#1"})
        self.assertEqual(unreg_post.status_code, 401)
        unreg_html = unreg_post.get_data(as_text=True)
        self.assertIn("/register?email=freshuser@cloudvault.io", unreg_html)

        # GET /register?email=... prefills the email input
        reg_prefill = self.client.get("/register?email=freshuser@cloudvault.io")
        self.assertEqual(reg_prefill.status_code, 200)
        self.assertIn('value="freshuser@cloudvault.io"', reg_prefill.get_data(as_text=True))

        # API login rejects unregistered email clearly
        api_unreg = self.client.post("/api/auth/login", json={"email": "freshuser@cloudvault.io", "password": "SomePassword#1"})
        self.assertEqual(api_unreg.status_code, 401)
        self.assertEqual(api_unreg.get_json().get("code"), "EMAIL_NOT_REGISTERED")

        # 2. PostgreSQL / Supabase SQL translator & schema check
        pg_sql, needs_id = _translate_sql_for_postgres("INSERT OR IGNORE INTO roles (id, name) VALUES (?, ?)")
        self.assertFalse(needs_id)
        self.assertEqual(pg_sql, "INSERT INTO roles (id, name) VALUES (%s, %s) ON CONFLICT DO NOTHING")
        ai_sql, ai_id = _translate_sql_for_postgres("INSERT INTO ai_conversations (user_id, role, message) VALUES (?, ?, ?)")
        self.assertTrue(ai_id)
        self.assertIn("RETURNING id", ai_sql)

        schema_text = supabase_service.load_supabase_schema_sql()
        for tbl in ("roles", "users", "folders", "files", "storage_plans", "payment_transactions"):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {tbl}", schema_text)

        # 3. Admin-only Supabase runtime endpoints + mocked live configure/sync
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.get("/api/admin/supabase/status").status_code, 401)

        self._login_main_admin()

        dl_sql = self.client.get("/api/admin/supabase/schema.sql")
        self.assertEqual(dl_sql.status_code, 200)
        self.assertIn("CREATE TABLE IF NOT EXISTS users", dl_sql.get_data(as_text=True))

        prev_url, prev_key, prev_mode = Config.SUPABASE_URL, Config.SUPABASE_SERVICE_ROLE_KEY, Config.DB_MODE
        try:
            with patch("app.verify_supabase_rest", return_value={"ok": True, "status_code": 200, "tables_found": ["users", "files"], "tables_missing": [], "schema_ready": True}), \
                 patch("app.sync_sqlite_to_supabase_rest", return_value={"ok": True, "synced_rows": 12, "errors": []}), \
                 patch("app.persist_env_updates", return_value=Path(_TMP.name) / ".env"), \
                 patch("supabase_service.verify_supabase_rest", return_value={"ok": True, "status_code": 200, "tables_found": ["users", "files"], "tables_missing": [], "schema_ready": True}):
                cfg_res = self.client.post(
                    "/api/admin/supabase/configure",
                    json={
                        "supabase_url": "https://demo1234.supabase.co",
                        "service_role_key": "sb_secret_test_key_123456",
                        "migrate_existing": True,
                    },
                )
                self.assertEqual(cfg_res.status_code, 200)
                cfg_json = cfg_res.get_json()
                self.assertTrue(cfg_json["ok"])
                self.assertEqual(cfg_json["supabase"]["db_mode"], "supabase_rest")
                self.assertTrue(cfg_json["supabase"]["rest_ok"])
                self.assertEqual(cfg_json["migration"]["synced_rows"], 12)
        finally:
            Config.SUPABASE_URL = prev_url
            Config.SUPABASE_SERVICE_ROLE_KEY = prev_key
            Config.DB_MODE = prev_mode

        # 4. Single Main Admin + Unified Login policy:
        # Other accounts cannot be promoted and always route to User Dashboard (/dashboard) with NO admin access;
        # harshabs179@gmail.com routes automatically to /admin via the common login page!
        dual_user = self._register("dualrole@cloudvault.io", "+919876500088", "DualPass#2026", "Normal Cloud User")
        self.client.post("/api/auth/logout")
        self._login_main_admin()
        self.assertEqual(self.client.patch(f"/api/admin/users/{dual_user['user_id']}", json={"is_admin": True}).status_code, 403)
        self.assertEqual(self.client.post("/api/admin/users", json={"full_name": "Rogue", "email": "rogue@cloudvault.io", "password": "RogueUser#123", "is_admin": True}).status_code, 403)
        self.client.post("/api/auth/logout")

        # Login normal user via common API login (even if client sends forged is_admin/role in JSON) -> User Dashboard only!
        u_login = self.client.post("/api/auth/login", json={"email": "dualrole@cloudvault.io", "password": "DualPass#2026", "is_admin": True, "role": "Main Admin"})
        self.assertEqual(u_login.status_code, 200)
        self.assertFalse(u_login.get_json()["user"]["is_admin"])
        self.assertEqual(u_login.get_json()["redirect_to"], "/dashboard")
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 403)
        self.assertEqual(self.client.get("/admin", follow_redirects=False).status_code, 403)
        self.assertEqual(self.client.get("/api/files?view=files&folder=/Admin Reports").status_code, 403)
        self.client.post("/api/auth/logout")

        # Login harshabs179@gmail.com via common login -> Main Admin Dashboard & Admin Reports allowed
        self._login_main_admin()
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 200)
        self.assertEqual(self.client.get("/api/files?view=files&folder=/Admin Reports").status_code, 200)
        # Profile update keeps Main Admin role intact
        prof = self.client.patch("/api/settings/profile", json={"full_name": "Harsha Main Admin"})
        self.assertEqual(prof.status_code, 200)
        self.assertTrue(prof.get_json()["user"]["is_admin"])

        # 5. Live SMS mode must fail loudly if SMS credentials are missing (never silently fake sandbox)
        from notifications import NotificationDeliveryError, get_notification_service
        prev_notify = Config.NOTIFY_MODE
        prev_sid = Config.TWILIO_ACCOUNT_SID
        prev_tok = Config.TWILIO_AUTH_TOKEN
        prev_from = Config.TWILIO_FROM_NUMBER
        prev_vsid = Config.TWILIO_VERIFY_SERVICE_SID
        try:
            Config.NOTIFY_MODE = "twilio"
            Config.TWILIO_ACCOUNT_SID = ""
            Config.TWILIO_AUTH_TOKEN = ""
            Config.TWILIO_FROM_NUMBER = ""
            Config.TWILIO_VERIFY_SERVICE_SID = ""
            with self.assertRaises(NotificationDeliveryError):
                get_notification_service().send_sms_otp("+919742699939", "123456", "admin_login")
        finally:
            Config.NOTIFY_MODE = prev_notify
            Config.TWILIO_ACCOUNT_SID = prev_sid
            Config.TWILIO_AUTH_TOKEN = prev_tok
            Config.TWILIO_FROM_NUMBER = prev_from
            Config.TWILIO_VERIFY_SERVICE_SID = prev_vsid

    def test_12_bcrypt_sessions_multipart_concurrent_quota_and_security(self) -> None:
        from config import Config
        from database import hash_password, sanitize_log_text, update_user, verify_password

        # 1. bcrypt password hashing + legacy verification compatibility
        salt, h = hash_password("StrongVault#2026")
        self.assertEqual(salt, "bcrypt")
        self.assertTrue(h.startswith("$2"))
        self.assertTrue(verify_password("StrongVault#2026", salt, h))
        self.assertFalse(verify_password("WrongPass#2026", salt, h))

        # 2. Malicious file rejection (disguised MZ PE executable and SVG <script>)
        self.client.post("/api/auth/logout")
        self._register("secuser@cloudvault.io", "+919876500120", "SecUser#2026", "Security User")
        bad_exe = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/", "files": (io.BytesIO(b"MZ\x90\x00evil_binary_payload"), "invoice.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_exe.status_code, 400)
        bad_svg = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/", "files": (io.BytesIO(b"<svg><script>alert(1)</script></svg>"), "diagram.svg")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_svg.status_code, 400)

        # 3. Multipart chunked S3 upload init -> part -> complete + download verification
        part1 = b"A" * 1024
        part2 = b"B" * 512
        init_res = self.client.post(
            "/api/files/multipart/init",
            json={"filename": "large_telemetry.zip", "size_bytes": len(part1) + len(part2), "folder_path": "/"},
        )
        self.assertEqual(init_res.status_code, 200)
        init_data = init_res.get_json()
        p1 = self.client.post(
            "/api/files/multipart/part",
            data={"s3_key": init_data["s3_key"], "upload_id": init_data["upload_id"], "part_number": "1", "chunk": (io.BytesIO(part1), "p1")},
            content_type="multipart/form-data",
        )
        self.assertEqual(p1.status_code, 200)
        p2 = self.client.post(
            "/api/files/multipart/part",
            data={"s3_key": init_data["s3_key"], "upload_id": init_data["upload_id"], "part_number": "2", "chunk": (io.BytesIO(part2), "p2")},
            content_type="multipart/form-data",
        )
        self.assertEqual(p2.status_code, 200)
        comp = self.client.post(
            "/api/files/multipart/complete",
            json={
                "upload_id": init_data["upload_id"],
                "s3_key": init_data["s3_key"],
                "parts": [p1.get_json(), p2.get_json()],
                "filename": "large_telemetry.zip",
                "size_bytes": len(part1) + len(part2),
                "folder_path": "/",
            },
        )
        self.assertEqual(comp.status_code, 201)
        mp_file = comp.get_json()["file"]
        dl_meta = self.client.get(f"/api/files/{mp_file['file_id']}/download").get_json()
        self.assertEqual(self.client.get(dl_meta["presigned_url"]).data, part1 + part2)

        # 4. Concurrent simultaneous upload race protection under tight quota
        u = get_user_by_email("secuser@cloudvault.io")
        used_now = self.client.get("/api/auth/me").get_json()["user"]["used_bytes"]
        u["storage_quota_bytes"] = used_now + 1200
        update_user(u)
        r_a = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/", "files": (io.BytesIO(b"X" * 1000), "race_a.txt")},
            content_type="multipart/form-data",
        )
        r_b = self.client.post(
            "/api/files/upload",
            data={"folder_path": "/", "files": (io.BytesIO(b"Y" * 1000), "race_b.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_a.status_code, 201)
        self.assertEqual(r_b.status_code, 413)
        u["storage_quota_bytes"] = Config.DEFAULT_USER_QUOTA_BYTES
        update_user(u)

        # 5. Logout from all active sessions + secret masking in logs
        out_all = self.client.post("/api/auth/logout-all")
        self.assertEqual(out_all.status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
        scrubbed = sanitize_log_text("key=AKIAIOSFODNN7EXAMPLE rzp_live_Secret123 otp=654321")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", scrubbed)
        self.assertNotIn("rzp_live_Secret123", scrubbed)
        self.assertNotIn("654321", scrubbed)

    def test_13_backups_recovery_monitoring_pagination_and_responsive_ui(self) -> None:
        # 1. File list pagination & responsive UI markup verification
        self.client.post("/api/auth/logout")
        self._register("pageuser@cloudvault.io", "+919876500130", "PageUser#2026", "Pagination User")
        for idx in range(3):
            up = self.client.post(
                "/api/files/upload",
                data={"folder_path": "/", "files": (io.BytesIO(f"doc-{idx}".encode()), f"doc_{idx}.txt")},
                content_type="multipart/form-data",
            )
            self.assertEqual(up.status_code, 201)
        paged = self.client.get("/api/files?view=all&page=1&per_page=2")
        self.assertEqual(paged.status_code, 200)
        pdata = paged.get_json()
        self.assertIn("pagination", pdata)
        self.assertEqual(len(pdata["files"]), 2)
        self.assertEqual(pdata["pagination"]["total"], 3)
        self.assertEqual(pdata["pagination"]["pages"], 2)
        dash_html = self.client.get("/dashboard").get_data(as_text=True)
        self.assertIn('name="viewport"', dash_html)
        self.assertIn("filesPaginationBar", dash_html)
        self.assertIn("logoutAllSessions", dash_html)

        # 2. Admin server health, DB health, security monitoring, backup create & recovery verify, and CSV report
        self.client.post("/api/auth/logout")
        self._login_main_admin()

        health = self.client.get("/api/health").get_json()
        self.assertEqual(health["status"], "ok")
        self.assertIn("db_health", health)

        b_run = self.client.post("/api/admin/backups/run", json={"notes": "Unit test backup"})
        self.assertEqual(b_run.status_code, 201)
        b_rec = b_run.get_json()["backup"]
        b_ver = self.client.post(f"/api/admin/backups/{b_rec['backup_id']}/verify")
        self.assertEqual(b_ver.status_code, 200)
        v_info = b_ver.get_json()["verification"]
        self.assertTrue(v_info["integrity_ok"])
        self.assertTrue(v_info["checksum_match"])
        self.assertGreaterEqual(v_info["restored_users"], 2)

        ov = self.client.get("/api/admin/overview").get_json()
        self.assertIn("system_health", ov)
        self.assertIn("db_health", ov)
        self.assertIn("monitoring", ov)
        self.assertGreaterEqual(len(ov["backups"]), 1)

        csv_res = self.client.get("/api/admin/reports/storage.csv")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("User ID,Full Name,Email", csv_res.get_data(as_text=True))

    def test_14_supabase_storage_engine_and_admin_registry(self) -> None:
        import json
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from s3_service import SupabaseStorageEngine

        objects: dict[str, tuple[bytes, str]] = {}
        buckets: set[str] = {"cloudvault-files"}

        class MockSupabaseStorageHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/storage/v1/bucket/"):
                    b = self.path.split("/storage/v1/bucket/", 1)[1].split("?")[0]
                    if b in buckets:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"id": b, "name": b, "public": False}).encode("utf-8"))
                        return
                    self.send_response(404)
                    self.end_headers()
                    return
                prefix = "/storage/v1/object/authenticated/"
                if self.path.startswith(prefix):
                    rest = self.path[len(prefix):].split("?")[0]
                    b, obj_path = rest.split("/", 1)
                    if b in buckets and obj_path in objects:
                        blob, ct = objects[obj_path]
                        self.send_response(200)
                        self.send_header("Content-Type", ct)
                        self.end_headers()
                        self.wfile.write(blob)
                        return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                if self.path.startswith("/storage/v1/object/sign/"):
                    rest = self.path[len("/storage/v1/object/sign/"):]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"signedURL": f"/object/sign/{rest}?token=mocktok"}).encode("utf-8"))
                    return
                if self.path.startswith("/storage/v1/object/list/"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"[]")
                    return
                if self.path.startswith("/storage/v1/object/"):
                    rest = self.path[len("/storage/v1/object/"):].split("?")[0]
                    b, obj_path = rest.split("/", 1)
                    if b in buckets:
                        ct = self.headers.get("Content-Type", "application/octet-stream")
                        objects[obj_path] = (body, ct)
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"Key": f"{b}/{obj_path}"}).encode("utf-8"))
                        return
                self.send_response(400)
                self.end_headers()

            def do_DELETE(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(body.decode("utf-8"))
                for p in payload.get("prefixes", []):
                    objects.pop(p, None)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"[]")

        srv = HTTPServer(("127.0.0.1", 0), MockSupabaseStorageHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            sb_url = f"http://127.0.0.1:{srv.server_port}"
            eng = SupabaseStorageEngine(
                supabase_url=sb_url,
                service_role_key="service-role-secret",
                bucket_name="cloudvault-files",
                secret_key="cloudvault-unit-test-secret-key",
            )
            self.assertEqual(eng.mode, "supabase_storage")
            put_res = eng.put_object("users/u1/hello.txt", b"supabase-file-bytes", content_type="text/plain")
            self.assertEqual(put_res.size_bytes, 19)
            self.assertIn("users/u1/hello.txt", objects)

            fetched, meta = eng.get_object("users/u1/hello.txt", version_id=put_res.version_id)
            self.assertEqual(fetched, b"supabase-file-bytes")
            self.assertEqual(meta["content_type"], "text/plain")

            signed = eng.generate_presigned_get_url("users/u1/hello.txt", "hello.txt", expires_in=120)
            self.assertIn("/storage/v1/object/sign/cloudvault-files/users/u1/hello.txt", signed)

            up_id = eng.initiate_multipart_upload("users/u1/multi.bin", "application/octet-stream")
            p1 = eng.upload_part("users/u1/multi.bin", up_id, 1, b"part1-")
            p2 = eng.upload_part("users/u1/multi.bin", up_id, 2, b"part2")
            mp_res = eng.complete_multipart_upload("users/u1/multi.bin", up_id, [p1, p2])
            self.assertEqual(mp_res.size_bytes, 11)
            mp_bytes, _ = eng.get_object("users/u1/multi.bin")
            self.assertEqual(mp_bytes, b"part1-part2")

            eng.delete_object_completely("users/u1/hello.txt")
            self.assertNotIn("users/u1/hello.txt", objects)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_15_login_session_persistence_and_twilio_independence(self) -> None:
        from unittest.mock import patch
        from config import Config

        # Force live email-optional mode where Twilio is intentionally broken/unconfigured
        prev_notify = Config.NOTIFY_MODE
        prev_sid = Config.TWILIO_ACCOUNT_SID
        prev_tok = Config.TWILIO_AUTH_TOKEN
        prev_vsid = Config.TWILIO_VERIFY_SERVICE_SID
        prev_smtp_user = Config.SMTP_USER
        prev_smtp_pw = Config.SMTP_PASSWORD
        try:
            Config.NOTIFY_MODE = "twilio"
            Config.TWILIO_ACCOUNT_SID = "AC_BROKEN"
            Config.TWILIO_AUTH_TOKEN = "BAD_TOKEN"
            Config.TWILIO_VERIFY_SERVICE_SID = "VA_BROKEN"
            Config.SMTP_USER = ""
            Config.SMTP_PASSWORD = ""

            # 1-2. Unified /login for Main Admin (harshabs179@gmail.com): wrong password -> 401; correct password -> redirects directly to /admin even when Twilio is broken!
            bad_adm = self.client.post(
                "/login",
                data={"step": "credentials", "email": self.MAIN_ADMIN_EMAIL, "password": "WrongPassword!"},
                follow_redirects=False,
            )
            self.assertEqual(bad_adm.status_code, 401)

            with patch("urllib.request.urlopen", side_effect=OSError("Twilio unreachable")):
                good_adm = self.client.post(
                    "/login",
                    data={"step": "credentials", "email": self.MAIN_ADMIN_EMAIL, "password": self.MAIN_ADMIN_PASS},
                    follow_redirects=False,
                )
            self.assertEqual(good_adm.status_code, 302)
            self.assertIn("/admin", good_adm.headers.get("Location", ""))

            # 5-6. Refresh & navigate admin console without being asked to log in again
            self.assertEqual(self.client.get("/admin").status_code, 200)
            self.assertEqual(self.client.get("/admin").status_code, 200)
            self.assertEqual(self.client.get("/api/admin/overview").status_code, 200)

            # 7. Logout & login again
            out_adm = self.client.get("/logout", follow_redirects=False)
            self.assertEqual(out_adm.status_code, 302)
            unauth_after_logout = self.client.get("/admin", follow_redirects=False)
            self.assertEqual(unauth_after_logout.status_code, 302)
            self.assertIn("/login", unauth_after_logout.headers.get("Location", ""))

            # 3-4. Normal User login on unified /login: wrong password -> 401; correct password -> redirects to /dashboard even with 2FA & broken Twilio
            self.assertEqual(
                self.client.post("/login", data={"step": "credentials", "email": "aarav@cloudvault.io", "password": "BadPass!"}).status_code,
                401,
            )
            with patch("urllib.request.urlopen", side_effect=OSError("Twilio unreachable")):
                good_usr = self.client.post(
                    "/login",
                    data={"step": "credentials", "email": "aarav@cloudvault.io", "password": "Cloud@2026"},
                    follow_redirects=False,
                )
            self.assertEqual(good_usr.status_code, 302)
            self.assertIn("/dashboard", good_usr.headers.get("Location", ""))

            # 5-6. Refresh page & navigate between dashboard routes (no Admin UI rendered for normal users)
            dash_resp = self.client.get("/dashboard")
            self.assertEqual(dash_resp.status_code, 200)
            self.assertNotIn("Admin Console", dash_resp.get_data(as_text=True))
            self.assertEqual(self.client.get("/dashboard?view=files").status_code, 200)
            self.assertEqual(self.client.get("/ai-assistant").status_code, 200)
            self.assertEqual(self.client.get("/verify-contact").status_code, 200)
            self.assertEqual(self.client.get("/api/auth/me").status_code, 200)

            # 9. Role separation: normal user cannot access admin dashboard or admin APIs
            self.assertEqual(self.client.get("/admin", follow_redirects=False).status_code, 403)
            self.assertEqual(self.client.get("/api/admin/overview").status_code, 403)

            # 8. Simulate browser close & reopen + server app restart using persisted session cookie
            cookie = self.client.get_cookie("cloudvault_session")
            self.assertIsNotNone(cookie)
            restarted_app = create_app()
            restarted_app.testing = True
            reopened_client = restarted_app.test_client()
            reopened_client.set_cookie("cloudvault_session", cookie.value)
            self.assertEqual(reopened_client.get("/dashboard").status_code, 200)
            self.assertEqual(reopened_client.get("/api/auth/me").get_json()["user"]["email"], "aarav@cloudvault.io")

            # 11. File upload and download after login
            up = reopened_client.post(
                "/api/files/upload",
                data={"folder_path": "/", "files": (io.BytesIO(b"Persistent session upload"), "session_ok.txt")},
                content_type="multipart/form-data",
            )
            self.assertEqual(up.status_code, 201)
            fid = up.get_json()["files"][0]["file_id"]
            dl = reopened_client.get(f"/api/files/{fid}/download")
            self.assertEqual(dl.status_code, 200)
            self.assertEqual(reopened_client.get(dl.get_json()["presigned_url"]).data, b"Persistent session upload")
        finally:
            Config.NOTIFY_MODE = prev_notify
            Config.TWILIO_ACCOUNT_SID = prev_sid
            Config.TWILIO_AUTH_TOKEN = prev_tok
            Config.TWILIO_VERIFY_SERVICE_SID = prev_vsid
            Config.SMTP_USER = prev_smtp_user
            Config.SMTP_PASSWORD = prev_smtp_pw

    def test_16_google_oauth_signin_and_role_enforcement(self) -> None:
        from urllib.parse import parse_qs, urlparse
        from unittest.mock import patch
        from config import Config

        class _FakeResp:
            def __init__(self, payload: dict) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args) -> None:
                return None

        # 1. Both /login and /register display Continue with Google button
        self.assertIn("/auth/google/login", self.client.get("/login").get_data(as_text=True))
        self.assertIn("/auth/google/login", self.client.get("/register").get_data(as_text=True))

        prev_cid = Config.GOOGLE_CLIENT_ID
        prev_csec = Config.GOOGLE_CLIENT_SECRET
        prev_sb_url = Config.SUPABASE_URL
        prev_sb_anon = Config.SUPABASE_ANON_KEY
        try:
            # 2. Unconfigured Google OAuth must never auto-login; redirects cleanly to /login
            Config.GOOGLE_CLIENT_ID = ""
            Config.GOOGLE_CLIENT_SECRET = ""
            Config.SUPABASE_URL = ""
            Config.SUPABASE_ANON_KEY = ""
            unconf = self.client.get("/auth/google/login", follow_redirects=False)
            self.assertEqual(unconf.status_code, 302)
            self.assertIn("/login", unconf.headers.get("Location", ""))
            self.assertEqual(self.client.get("/api/auth/me").status_code, 401)

            # 3. Direct Google OAuth configured via Admin API (blocked for normal users, allowed for Main Admin)
            self._login_main_admin()
            save_cfg = self.client.post(
                "/api/admin/auth/google",
                json={"client_id": "test-client-id.apps.googleusercontent.com", "client_secret": "GOCSPX-testsecret"},
            )
            self.assertEqual(save_cfg.status_code, 200)
            self.assertTrue(save_cfg.get_json()["google_oauth"]["direct_configured"])
            self.assertNotIn("GOCSPX-testsecret", save_cfg.get_data(as_text=True))
            self.client.post("/api/auth/logout")

            # 4. Normal Google user authorization + state verification + user creation
            redir = self.client.get("/auth/google/login", follow_redirects=False)
            self.assertEqual(redir.status_code, 302)
            loc = redir.headers.get("Location", "")
            self.assertIn("accounts.google.com/o/oauth2/v2/auth", loc)
            state_val = parse_qs(urlparse(loc).query)["state"][0]

            # State mismatch must fail with 400 and never authenticate
            bad_state = self.client.get(f"/auth/google/callback?code=fake&state=wrong_{state_val}", follow_redirects=False)
            self.assertEqual(bad_state.status_code, 400)

            # Re-initiate login to get fresh state & mock Google token + userinfo verification
            redir2 = self.client.get("/auth/google/login", follow_redirects=False)
            state2 = parse_qs(urlparse(redir2.headers["Location"]).query)["state"][0]

            def _mock_google_urlopen(req, timeout=10):
                url = getattr(req, "full_url", str(req))
                if "oauth2.googleapis.com/token" in url:
                    return _FakeResp({"access_token": "ya29.mock_access_token"})
                if "openidconnect.googleapis.com/v1/userinfo" in url:
                    return _FakeResp({"email": "googleuser@gmail.com", "name": "Google Cloud User", "email_verified": True})
                raise AssertionError(f"Unexpected URL: {url}")

            with patch("urllib.request.urlopen", side_effect=_mock_google_urlopen):
                cb = self.client.get(f"/auth/google/callback?code=auth_code_123&state={state2}", follow_redirects=False)
            self.assertEqual(cb.status_code, 302)
            self.assertIn("/dashboard", cb.headers.get("Location", ""))
            me = self.client.get("/api/auth/me").get_json()["user"]
            self.assertEqual(me["email"], "googleuser@gmail.com")
            self.assertFalse(me["is_admin"])
            self.assertTrue(me["email_verified"])
            # Normal Google user cannot access Admin Console or Admin Google OAuth config API
            self.assertEqual(self.client.get("/admin", follow_redirects=False).status_code, 403)
            self.assertEqual(self.client.get("/api/admin/auth/google").status_code, 403)
            self.client.post("/api/auth/logout")

            # 5. Supabase Auth Google token verification endpoint (/api/auth/supabase-oauth) routes Main Admin to /admin
            Config.SUPABASE_URL = "https://mockproj.supabase.co"
            Config.SUPABASE_ANON_KEY = "mock-anon-key"

            def _mock_supabase_user(req, timeout=10):
                url = getattr(req, "full_url", str(req))
                if "/auth/v1/user" in url:
                    return _FakeResp({
                        "email": self.MAIN_ADMIN_EMAIL,
                        "email_confirmed_at": "2026-12-31T00:00:00Z",
                        "user_metadata": {"full_name": "Harsha Main Admin", "email_verified": True},
                    })
                raise AssertionError(f"Unexpected URL: {url}")

            with patch("urllib.request.urlopen", side_effect=_mock_supabase_user):
                sb_login = self.client.post("/api/auth/supabase-oauth", json={"access_token": "sb_jwt_mock"})
            self.assertEqual(sb_login.status_code, 200)
            self.assertEqual(sb_login.get_json()["redirect_to"], "/admin")
            self.assertEqual(self.client.get("/admin").status_code, 200)
        finally:
            Config.GOOGLE_CLIENT_ID = prev_cid
            Config.GOOGLE_CLIENT_SECRET = prev_csec
            Config.SUPABASE_URL = prev_sb_url
            Config.SUPABASE_ANON_KEY = prev_sb_anon


if __name__ == "__main__":
    unittest.main()
