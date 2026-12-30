"""Razorpay + Smart UPI Payment Gateway Integration, HMAC Verification & Sandbox Engine."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

from config import Config


class PaymentGatewayError(RuntimeError):
    """Raised when the payment gateway API rejects a request or is unreachable."""


class RazorpayGatewayService:
    """Official Razorpay REST API integration with cryptographic HMAC-SHA256 verification and Sandbox mode."""

    API_BASE = "https://api.razorpay.com/v1"

    def __init__(self) -> None:
        self.key_id = Config.RAZORPAY_KEY_ID
        self.key_secret = Config.RAZORPAY_KEY_SECRET
        self.webhook_secret = Config.RAZORPAY_WEBHOOK_SECRET or Config.RAZORPAY_KEY_SECRET or Config.SECRET_KEY
        self.requested_mode = Config.PAYMENT_MODE
        self.is_live_api = bool(self.key_id and self.key_secret)
        self.config_error: Optional[str] = None
        if self.requested_mode in {"razorpay_live", "razorpay_test"} and not self.is_live_api:
            self.config_error = (
                f"Payment gateway credentials missing for PAYMENT_MODE={self.requested_mode}. "
                "Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET in .env or switch PAYMENT_MODE=razorpay_sandbox."
            )
        self._hmac_secret = self.key_secret or Config.SECRET_KEY

    @property
    def is_configured(self) -> bool:
        return self.config_error is None

    @property
    def mode(self) -> str:
        if self.config_error:
            return f"{self.requested_mode}_unconfigured"
        if self.is_live_api:
            return "razorpay_live" if self.key_id.startswith("rzp_live_") else "razorpay_test"
        return "razorpay_sandbox"

    @property
    def public_key_id(self) -> str:
        return self.key_id or ("rzp_sandbox_cloudvault" if not self.config_error else "")

    def ensure_configured(self) -> None:
        if self.config_error:
            raise PaymentGatewayError(self.config_error)

    def _auth_header(self) -> str:
        token = base64.b64encode(f"{self.key_id}:{self.key_secret}".encode("utf-8")).decode("ascii")
        return f"Basic {token}"

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.API_BASE}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": self._auth_header(),
                "Content-Type": "application/json",
            },
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise PaymentGatewayError(f"Razorpay API HTTP {exc.code}: {err_body}") from exc
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            raise PaymentGatewayError(f"Payment gateway network error: {exc}") from exc

    def create_order(self, amount_inr: float, receipt_id: str, notes: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """Create a real Razorpay order (in paise) or a cryptographically signed sandbox order."""
        self.ensure_configured()
        amount_paise = int(round(float(amount_inr) * 100))
        if amount_paise < 100:
            raise PaymentGatewayError("Minimum payable amount is INR 1.00 (100 paise)")

        if self.is_live_api:
            return self._request(
                "POST",
                "/orders",
                {
                    "amount": amount_paise,
                    "currency": "INR",
                    "receipt": receipt_id[:40],
                    "payment_capture": 1,
                    "notes": notes or {},
                },
            )

        order_id = f"order_{secrets.token_hex(7).upper()}"
        return {
            "id": order_id,
            "entity": "order",
            "amount": amount_paise,
            "amount_paid": 0,
            "amount_due": amount_paise,
            "currency": "INR",
            "receipt": receipt_id[:40],
            "status": "created",
            "notes": notes or {},
        }

    def verify_payment_signature(self, gateway_order_id: str, gateway_payment_id: str, signature: str) -> bool:
        """Verify Razorpay Checkout HMAC-SHA256 signature (`order_id|payment_id`)."""
        if not gateway_order_id or not gateway_payment_id or not signature:
            return False
        payload = f"{gateway_order_id}|{gateway_payment_id}".encode("utf-8")
        expected = hmac.new(self._hmac_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature.strip())

    def verify_webhook_signature(self, raw_body: bytes, signature_header: str) -> bool:
        """Verify `X-Razorpay-Signature` HMAC-SHA256 over the raw webhook request bytes."""
        if not raw_body or not signature_header:
            return False
        expected = hmac.new(self.webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_header.strip())

    def sign_sandbox_payment(self, gateway_order_id: str, gateway_payment_id: str) -> str:
        """Generate a valid Razorpay-format HMAC-SHA256 signature when operating strictly in Sandbox mode."""
        if self.is_live_api:
            raise PaymentGatewayError("Sandbox signing is disabled when live/test Razorpay API keys are configured")
        payload = f"{gateway_order_id}|{gateway_payment_id}".encode("utf-8")
        return hmac.new(self._hmac_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    def sign_sandbox_webhook(self, raw_body: bytes) -> str:
        """Sign a sandbox webhook test payload (disabled in live mode)."""
        if self.is_live_api:
            raise PaymentGatewayError("Sandbox webhook signing is disabled in live mode")
        return hmac.new(self.webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()

    def fetch_payment(self, gateway_payment_id: str) -> Dict[str, Any]:
        """Retrieve authoritative payment status, amount, method, and gateway fee from Razorpay."""
        if self.is_live_api:
            return self._request("GET", f"/payments/{urllib.parse.quote(gateway_payment_id)}")
        return {"id": gateway_payment_id, "entity": "payment", "status": "captured", "sandbox": True}

    def fetch_order_payments(self, gateway_order_id: str) -> Dict[str, Any]:
        """Recover payment status for an order (e.g., if user's browser closed during UPI checkout)."""
        if self.is_live_api:
            return self._request("GET", f"/orders/{urllib.parse.quote(gateway_order_id)}/payments")
        return {"entity": "collection", "count": 0, "items": [], "sandbox": True}

    def create_refund(self, gateway_payment_id: str, amount_inr: Optional[float] = None, notes: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """Issue a refund through Razorpay API (or sandbox refund ledger)."""
        if self.is_live_api:
            body: Dict[str, Any] = {"notes": notes or {}}
            if amount_inr is not None:
                body["amount"] = int(round(float(amount_inr) * 100))
            return self._request("POST", f"/payments/{urllib.parse.quote(gateway_payment_id)}/refund", body)
        return {
            "id": f"rfnd_{secrets.token_hex(6).upper()}",
            "entity": "refund",
            "payment_id": gateway_payment_id,
            "status": "processed",
            "sandbox": True,
        }

    @staticmethod
    def compute_gateway_fees(amount_inr: float, payment_method: str = "upi", live_fee_paise: Optional[int] = None, live_tax_paise: Optional[int] = None) -> Tuple[float, float, float]:
        """Calculate gateway fee, 18% GST on fee, and net merchant bank settlement amount in INR."""
        amt = round(max(0.0, float(amount_inr)), 2)
        if live_fee_paise is not None:
            total_fee = round(live_fee_paise / 100.0, 2)
            gst = round((live_tax_paise or 0) / 100.0, 2)
            base_fee = round(max(0.0, total_fee - gst), 2)
            return base_fee, gst, round(max(0.0, amt - total_fee), 2)

        # Standard Indian gateway schedule: UPI ~0.00-2.00% sandbox fee model (2.0% standard rate for transparent accounting)
        rate = 0.02 if (payment_method or "").lower() in {"card", "netbanking"} else 0.015
        base_fee = round(amt * rate, 2)
        gst = round(base_fee * 0.18, 2)
        net = round(max(0.0, amt - base_fee - gst), 2)
        return base_fee, gst, net

    @staticmethod
    def build_upi_intent_uri(amount_inr: float, order_ref: str, note: str) -> str:
        """Build a standard NPCI UPI Intent URI when merchant VPA is configured privately in .env."""
        vpa = Config.RAZORPAY_MERCHANT_UPI_VPA
        if not vpa:
            return ""
        params = urllib.parse.urlencode({
            "pa": vpa,
            "pn": Config.RAZORPAY_MERCHANT_NAME,
            "tr": order_ref,
            "tn": note[:45],
            "am": f"{float(amount_inr):.2f}",
            "cu": "INR",
        })
        return f"upi://pay?{params}"


def get_payment_gateway() -> RazorpayGatewayService:
    return RazorpayGatewayService()
