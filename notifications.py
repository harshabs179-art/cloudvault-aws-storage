"""Amazon SES (Email) and Amazon SNS (SMS) OTP Delivery Service with Local Sandbox Fallback."""

from __future__ import annotations

import base64
import json
import smtplib
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from typing import Dict, Tuple

from config import Config, INSTANCE_DIR

try:
    import boto3  # type: ignore
    from botocore.exceptions import ClientError  # type: ignore

    BOTO3_AVAILABLE = True
except ImportError:
    boto3 = None
    ClientError = Exception
    BOTO3_AVAILABLE = False

SANDBOX_LOG_PATH = INSTANCE_DIR / "otp_sandbox.log"


class NotificationDeliveryError(RuntimeError):
    """Raised when live OTP delivery fails or lacks required gateway credentials."""


def mask_contact(target: str) -> str:
    """Mask an email or phone number for safe UI display."""
    t = target.strip()
    if "@" in t:
        local, domain = t.split("@", 1)
        vis = local[:2] if len(local) > 2 else local[:1]
        return f"{vis}***@{domain}"
    if len(t) >= 4:
        return f"{'*' * max(2, len(t) - 4)}{t[-4:]}"
    return "****"


class NotificationService:
    """Sends 6-digit verification & authentication OTPs via Amazon SES and Amazon SNS."""

    def __init__(self) -> None:
        self.use_aws = (
            Config.NOTIFY_MODE == "aws"
            and BOTO3_AVAILABLE
            and bool(Config.AWS_ACCESS_KEY_ID)
            and bool(Config.AWS_SECRET_ACCESS_KEY)
        )
        if self.use_aws:
            self.ses = boto3.client(
                "ses",
                region_name=Config.AWS_REGION,
                aws_access_key_id=Config.AWS_ACCESS_KEY_ID,
                aws_secret_access_key=Config.AWS_SECRET_ACCESS_KEY,
            )
            self.sns = boto3.client(
                "sns",
                region_name=Config.AWS_REGION,
                aws_access_key_id=Config.AWS_ACCESS_KEY_ID,
                aws_secret_access_key=Config.AWS_SECRET_ACCESS_KEY,
            )
        else:
            self.ses = None
            self.sns = None

        self.use_twilio_verify = bool(
            Config.TWILIO_ACCOUNT_SID and Config.TWILIO_AUTH_TOKEN and Config.TWILIO_VERIFY_SERVICE_SID
        )
        self.use_twilio = bool(
            Config.TWILIO_ACCOUNT_SID
            and Config.TWILIO_AUTH_TOKEN
            and (Config.TWILIO_VERIFY_SERVICE_SID or Config.TWILIO_FROM_NUMBER)
        )
        self.use_fast2sms = bool(Config.FAST2SMS_API_KEY)
        self.use_smtp = bool(Config.SMTP_HOST and Config.SMTP_USER and Config.SMTP_PASSWORD)

    @property
    def has_email_provider(self) -> bool:
        mode = (Config.NOTIFY_MODE or "local_sandbox").strip().lower()
        if mode == "local_sandbox":
            return True
        if mode == "aws":
            return bool(self.use_aws and self.ses and Config.SES_SENDER_EMAIL and Config.SES_SENDER_EMAIL != "noreply@yourdomain.com")
        return bool(
            self.use_smtp
            or (self.use_aws and self.ses and Config.SES_SENDER_EMAIL and Config.SES_SENDER_EMAIL != "noreply@yourdomain.com")
        )

    @property
    def mode(self) -> str:
        mode = (Config.NOTIFY_MODE or "local_sandbox").strip().lower()
        if mode == "aws" and self.use_aws:
            return "aws_ses_sns"
        if mode in {"email", "smtp"}:
            return "email_ready" if self.has_email_provider else "email_optional"
        if mode in {"aws", "live", "twilio", "fast2sms", "smtp"}:
            if self.use_aws or self.use_twilio or self.use_fast2sms or self.use_smtp:
                return "live_gateway"
            return f"{mode}_unconfigured"
        if mode != "local_sandbox":
            return f"{mode}_unconfigured"
        return "local_sandbox"

    def _record_sandbox(self, channel: str, target: str, purpose: str, otp_code: str) -> None:
        SANDBOX_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [{channel}] purpose={purpose} target={target} otp={otp_code}\n"
        with SANDBOX_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line)

    def send_email_otp(self, email: str, otp_code: str, purpose: str) -> Dict[str, str]:
        """Deliver a 6-digit OTP email using Amazon SES, SMTP, or local sandbox logger."""
        subject = f"CloudVault Security Code ({purpose.replace('_', ' ').title()})"
        body_text = (
            f"Your CloudVault 6-digit verification code is: {otp_code}\n\n"
            f"This code expires in 5 minutes. Never share this code with anyone."
        )
        mode = (Config.NOTIFY_MODE or "local_sandbox").strip().lower()

        if mode == "aws":
            if not (self.use_aws and self.ses and Config.SES_SENDER_EMAIL):
                raise NotificationDeliveryError(
                    "Amazon SES credentials or SES_SENDER_EMAIL missing for live email OTP delivery."
                )
            try:
                self.ses.send_email(
                    Source=Config.SES_SENDER_EMAIL,
                    Destination={"ToAddresses": [email]},
                    Message={
                        "Subject": {"Data": subject, "Charset": "UTF-8"},
                        "Body": {"Text": {"Data": body_text, "Charset": "UTF-8"}},
                    },
                )
                return {"channel": "SES", "status": "sent", "masked_target": mask_contact(email)}
            except Exception as exc:
                raise NotificationDeliveryError(f"Amazon SES email delivery failed: {exc}") from exc

        if mode in {"live", "email", "smtp", "twilio", "fast2sms"}:
            if self.use_smtp:
                try:
                    msg = EmailMessage()
                    msg["Subject"] = subject
                    msg["From"] = Config.SMTP_USER
                    msg["To"] = email
                    msg.set_content(body_text)
                    with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=10) as srv:
                        srv.starttls()
                        srv.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                        srv.send_message(msg)
                    return {"channel": "SMTP Email", "status": "sent", "masked_target": mask_contact(email)}
                except Exception as exc:
                    raise NotificationDeliveryError(f"SMTP email delivery failed: {exc}") from exc
            if mode == "smtp":
                raise NotificationDeliveryError(
                    "SMTP credentials (SMTP_HOST, SMTP_USER, SMTP_PASSWORD) missing for live email OTP delivery."
                )
            if self.use_aws and self.ses and Config.SES_SENDER_EMAIL and Config.SES_SENDER_EMAIL != "noreply@yourdomain.com":
                try:
                    self.ses.send_email(
                        Source=Config.SES_SENDER_EMAIL,
                        Destination={"ToAddresses": [email]},
                        Message={
                            "Subject": {"Data": subject, "Charset": "UTF-8"},
                            "Body": {"Text": {"Data": body_text, "Charset": "UTF-8"}},
                        },
                    )
                    return {"channel": "SES", "status": "sent", "masked_target": mask_contact(email)}
                except Exception as exc:
                    raise NotificationDeliveryError(f"Amazon SES email delivery failed: {exc}") from exc
            if mode in {"live", "email"}:
                raise NotificationDeliveryError(
                    "Email OTP provider (SMTP or Amazon SES) is not configured yet."
                )
            if purpose in {"verify_email", "forgot_password"}:
                raise NotificationDeliveryError(
                    "Email OTP gateway (SMTP or Amazon SES) is not configured yet."
                )
            return {"channel": "Email skipped", "status": "skipped", "masked_target": mask_contact(email)}

        if mode != "local_sandbox":
            raise NotificationDeliveryError(f"Unsupported NOTIFY_MODE '{mode}' for email OTP delivery.")

        self._record_sandbox("AMAZON_SES", email, purpose, otp_code)
        return {"channel": "SES (Sandbox)", "status": "sent", "masked_target": mask_contact(email)}

    def send_sms_otp(self, phone_number: str, otp_code: str, purpose: str) -> Dict[str, str]:
        """Deliver a 6-digit SMS OTP via Amazon SNS, Twilio, Fast2SMS, or local sandbox logger."""
        msg = f"CloudVault OTP ({purpose.replace('_', ' ')}): {otp_code}. Expires in 5 mins."
        mode = (Config.NOTIFY_MODE or "local_sandbox").strip().lower()

        def _send_aws_sns() -> Dict[str, str]:
            if not (self.use_aws and self.sns):
                raise NotificationDeliveryError("AWS SNS credentials missing for live SMS OTP delivery.")
            try:
                self.sns.publish(
                    PhoneNumber=phone_number,
                    Message=msg,
                    MessageAttributes={
                        "AWS.SNS.SMS.SenderID": {"DataType": "String", "StringValue": Config.SNS_SENDER_ID},
                        "AWS.SNS.SMS.SMSType": {"DataType": "String", "StringValue": "Transactional"},
                    },
                )
                return {"channel": "SNS", "status": "sent", "masked_target": mask_contact(phone_number)}
            except Exception as exc:
                raise NotificationDeliveryError(f"Amazon SNS SMS delivery failed: {exc}") from exc

        def _parse_http_error(exc: Exception) -> str:
            if isinstance(exc, urllib.error.HTTPError):
                try:
                    raw_err = exc.read().decode("utf-8", errors="replace")
                    parsed = json.loads(raw_err)
                    msg_txt = parsed.get("message") or raw_err
                    code_txt = parsed.get("code")
                    return f"HTTP {exc.code} (code {code_txt}): {msg_txt}" if code_txt else f"HTTP {exc.code}: {msg_txt}"
                except Exception:
                    return f"HTTP {exc.code}: {exc.reason}"
            return str(exc)

        def _send_twilio_verify() -> Dict[str, str]:
            auth_b64 = base64.b64encode(
                f"{Config.TWILIO_ACCOUNT_SID}:{Config.TWILIO_AUTH_TOKEN}".encode("utf-8")
            ).decode("ascii")
            body = urllib.parse.urlencode({"To": phone_number, "Channel": "sms"}).encode("utf-8")
            req = urllib.request.Request(
                f"https://verify.twilio.com/v2/Services/{Config.TWILIO_VERIFY_SERVICE_SID}/Verifications",
                data=body,
                method="POST",
                headers={"Authorization": f"Basic {auth_b64}", "Content-Type": "application/x-www-form-urlencoded"},
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as _:
                    return {
                        "channel": "Twilio Verify SMS",
                        "status": "sent",
                        "masked_target": mask_contact(phone_number),
                        "external_verify": "twilio_verify",
                    }
            except Exception as exc:
                err_txt = _parse_http_error(exc)
                if "21608" in err_txt:
                    raise NotificationDeliveryError(
                        f"Twilio Trial cannot send SMS to unverified number {mask_contact(phone_number)}. "
                        f"Add {phone_number} in Twilio Console -> Verify -> Try out Verify (To recipient) / Verified Caller IDs, or upgrade your Twilio account."
                    ) from exc
                raise NotificationDeliveryError(f"Twilio Verify SMS failed: {err_txt}") from exc

        def _send_twilio() -> Dict[str, str]:
            if not self.use_twilio:
                raise NotificationDeliveryError(
                    "Twilio SMS credentials (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_VERIFY_SERVICE_SID or TWILIO_FROM_NUMBER) missing."
                )
            from_num = (Config.TWILIO_FROM_NUMBER or "").strip()
            valid_from = from_num.startswith("+") and len("".join(ch for ch in from_num if ch.isdigit())) >= 10
            if self.use_twilio_verify and not valid_from:
                return _send_twilio_verify()
            try:
                auth_b64 = base64.b64encode(
                    f"{Config.TWILIO_ACCOUNT_SID}:{Config.TWILIO_AUTH_TOKEN}".encode("utf-8")
                ).decode("ascii")
                body = urllib.parse.urlencode(
                    {"To": phone_number, "From": from_num, "Body": msg}
                ).encode("utf-8")
                req = urllib.request.Request(
                    f"https://api.twilio.com/2010-04-01/Accounts/{Config.TWILIO_ACCOUNT_SID}/Messages.json",
                    data=body,
                    method="POST",
                    headers={"Authorization": f"Basic {auth_b64}", "Content-Type": "application/x-www-form-urlencoded"},
                )
                with urllib.request.urlopen(req, timeout=10) as _:
                    return {"channel": "Twilio SMS", "status": "sent", "masked_target": mask_contact(phone_number)}
            except Exception as exc:
                err_txt = _parse_http_error(exc)
                if self.use_twilio_verify and ("572006" in err_txt or "not a valid phone number" in err_txt.lower()):
                    return _send_twilio_verify()
                raise NotificationDeliveryError(f"Twilio SMS delivery failed: {err_txt}") from exc

        def _send_fast2sms() -> Dict[str, str]:
            if not self.use_fast2sms:
                raise NotificationDeliveryError("Fast2SMS API key (FAST2SMS_API_KEY) missing.")
            try:
                digits = "".join(ch for ch in phone_number if ch.isdigit())
                local_10 = digits[-10:] if len(digits) >= 10 else digits
                payload = json.dumps({"route": "otp", "variables_values": otp_code, "numbers": local_10}).encode("utf-8")
                req = urllib.request.Request(
                    "https://www.fast2sms.com/dev/bulkV2",
                    data=payload,
                    method="POST",
                    headers={"authorization": Config.FAST2SMS_API_KEY, "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw = resp.read().decode("utf-8", errors="ignore")
                    if raw:
                        parsed = json.loads(raw)
                        if parsed.get("return") is False:
                            raise NotificationDeliveryError(
                                parsed.get("message") or "Fast2SMS rejected the SMS OTP request."
                            )
                return {"channel": "Fast2SMS", "status": "sent", "masked_target": mask_contact(phone_number)}
            except NotificationDeliveryError:
                raise
            except Exception as exc:
                raise NotificationDeliveryError(f"Fast2SMS SMS delivery failed: {exc}") from exc

        if mode == "aws":
            return _send_aws_sns()
        if mode == "twilio":
            return _send_twilio()
        if mode == "fast2sms":
            return _send_fast2sms()
        if mode == "live":
            if self.use_fast2sms:
                return _send_fast2sms()
            if self.use_twilio:
                return _send_twilio()
            if self.use_aws and self.sns:
                return _send_aws_sns()
            raise NotificationDeliveryError(
                "Live SMS mode enabled, but no SMS gateway (Fast2SMS, Twilio, or Amazon SNS) is configured."
            )
        if mode != "local_sandbox":
            raise NotificationDeliveryError(f"Unsupported NOTIFY_MODE '{mode}' for SMS OTP delivery.")

        self._record_sandbox("AMAZON_SNS", phone_number, purpose, otp_code)
        return {"channel": "SNS (Sandbox)", "status": "sent", "masked_target": mask_contact(phone_number)}

    def verify_twilio_otp(self, phone_number: str, code: str) -> Tuple[bool, str]:
        """Verify a 6-digit OTP code sent via Twilio Verify API."""
        clean_code = (code or "").strip()
        if not clean_code.isdigit() or len(clean_code) != 6:
            return False, "Please enter a valid 6-digit numeric OTP."
        if not self.use_twilio_verify:
            return False, "Twilio Verify service is not configured."
        auth_b64 = base64.b64encode(
            f"{Config.TWILIO_ACCOUNT_SID}:{Config.TWILIO_AUTH_TOKEN}".encode("utf-8")
        ).decode("ascii")
        body = urllib.parse.urlencode({"To": phone_number, "Code": clean_code}).encode("utf-8")
        req = urllib.request.Request(
            f"https://verify.twilio.com/v2/Services/{Config.TWILIO_VERIFY_SERVICE_SID}/VerificationCheck",
            data=body,
            method="POST",
            headers={"Authorization": f"Basic {auth_b64}", "Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if data.get("status") == "approved" or data.get("valid") is True:
                    return True, "OTP verified successfully via Twilio SMS."
                return False, "Invalid or expired OTP code. Please try again."
        except urllib.error.HTTPError as exc:
            try:
                err_data = json.loads(exc.read().decode("utf-8", errors="replace"))
                return False, err_data.get("message") or f"Twilio verification failed (HTTP {exc.code})."
            except Exception:
                return False, f"Twilio verification failed (HTTP {exc.code})."
        except Exception as exc:
            return False, f"Twilio verification error: {exc}"

    def send_transactional_alert(self, email: str, phone_number: str, subject: str, body_text: str, purpose: str = "payment_alert") -> Dict[str, str]:
        """Deliver transactional email (Amazon SES) and SMS (Amazon SNS) or sandbox audit log."""
        if email:
            if self.use_aws and self.ses and Config.SES_SENDER_EMAIL:
                try:
                    self.ses.send_email(
                        Source=Config.SES_SENDER_EMAIL,
                        Destination={"ToAddresses": [email]},
                        Message={
                            "Subject": {"Data": subject, "Charset": "UTF-8"},
                            "Body": {"Text": {"Data": body_text, "Charset": "UTF-8"}},
                        },
                    )
                except ClientError:
                    pass
            else:
                self._record_sandbox("AMAZON_SES_ALERT", email, purpose, f"{subject} | {body_text[:120]}")

        if phone_number:
            if self.use_aws and self.sns:
                try:
                    self.sns.publish(
                        PhoneNumber=phone_number,
                        Message=body_text[:155],
                        MessageAttributes={
                            "AWS.SNS.SMS.SenderID": {"DataType": "String", "StringValue": Config.SNS_SENDER_ID},
                            "AWS.SNS.SMS.SMSType": {"DataType": "String", "StringValue": "Transactional"},
                        },
                    )
                except ClientError:
                    pass
            else:
                self._record_sandbox("AMAZON_SNS_ALERT", phone_number, purpose, f"{subject} | {body_text[:120]}")
        return {"mode": self.mode, "status": "dispatched"}


def get_notification_service() -> NotificationService:
    return NotificationService()
