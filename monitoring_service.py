"""Server Health, Database Health, Security Anomaly Detection & AWS CloudWatch / CloudTrail Monitoring."""

from __future__ import annotations

import os
import platform
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List

from config import BASE_DIR, Config

try:
    import boto3  # type: ignore

    BOTO3_AVAILABLE = True
except ImportError:
    boto3 = None
    BOTO3_AVAILABLE = False

try:
    import psutil  # type: ignore

    PSUTIL_AVAILABLE = True
except ImportError:
    psutil = None
    PSUTIL_AVAILABLE = False

_SERVER_BOOT_TIME = time.time()


def get_system_health() -> Dict[str, Any]:
    """Return real process CPU, memory, disk, network I/O, and runtime WSGI telemetry."""
    uptime_sec = max(0, int(time.time() - _SERVER_BOOT_TIME))
    info: Dict[str, Any] = {
        "status": "Healthy",
        "uptime_seconds": uptime_sec,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "pid": os.getpid(),
        "psutil_available": PSUTIL_AVAILABLE,
        "cpu_percent": 0.0,
        "memory_used_mb": 0.0,
        "memory_total_gb": 0.0,
        "memory_percent": 0.0,
        "process_rss_mb": 0.0,
        "disk_free_gb": 0.0,
        "disk_total_gb": 0.0,
        "disk_percent": 0.0,
        "net_sent_mb": 0.0,
        "net_recv_mb": 0.0,
        "threads": 0,
    }
    if PSUTIL_AVAILABLE and psutil is not None:
        try:
            vm = psutil.virtual_memory()
            du = psutil.disk_usage(str(BASE_DIR))
            proc = psutil.Process(os.getpid())
            net = psutil.net_io_counters()
            info.update(
                {
                    "cpu_percent": round(float(psutil.cpu_percent(interval=None)), 1),
                    "memory_used_mb": round(vm.used / (1024 * 1024), 1),
                    "memory_total_gb": round(vm.total / (1024 ** 3), 2),
                    "memory_percent": round(float(vm.percent), 1),
                    "process_rss_mb": round(proc.memory_info().rss / (1024 * 1024), 1),
                    "threads": int(proc.num_threads()),
                    "disk_free_gb": round(du.free / (1024 ** 3), 2),
                    "disk_total_gb": round(du.total / (1024 ** 3), 2),
                    "disk_percent": round(float(du.percent), 1),
                    "net_sent_mb": round(net.bytes_sent / (1024 * 1024), 2) if net else 0.0,
                    "net_recv_mb": round(net.bytes_recv / (1024 * 1024), 2) if net else 0.0,
                }
            )
        except Exception:
            pass
    return info


def get_database_health() -> Dict[str, Any]:
    """Measure live query latency, journal mode, and table counts for DB monitoring."""
    from database import get_conn, is_postgres_mode

    t0 = time.perf_counter()
    journal_mode = "postgresql" if is_postgres_mode() else "unknown"
    integrity = "OK"
    table_counts: Dict[str, int] = {}
    db_size_kb = 0.0
    try:
        with closing(get_conn()) as conn:
            conn.execute("SELECT 1").fetchone()
            if not is_postgres_mode():
                jm = conn.execute("PRAGMA journal_mode;").fetchone()
                if jm:
                    journal_mode = str(jm[0]).upper()
            for tbl in ("users", "files", "folders", "audit_logs", "login_history", "backup_records"):
                try:
                    row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()
                    table_counts[tbl] = int(row["cnt"] if isinstance(row, dict) or hasattr(row, "keys") else row[0])
                except Exception:
                    table_counts[tbl] = 0
        if not is_postgres_mode():
            p = Path(Config.LOCAL_DB_PATH)
            if p.is_file():
                db_size_kb = round(p.stat().st_size / 1024.0, 1)
    except Exception as exc:
        integrity = f"Error: {exc}"
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "status": "Healthy" if integrity == "OK" else "Degraded",
        "db_mode": Config.get_db_mode(),
        "journal_mode": journal_mode,
        "latency_ms": latency_ms,
        "db_size_kb": db_size_kb,
        "table_counts": table_counts,
        "integrity": integrity,
    }


def estimate_aws_costs(total_used_bytes: int, total_files: int, monthly_downloads: int) -> Dict[str, Any]:
    """Estimate monthly AWS S3, KMS, CloudWatch & data transfer charges using standard ap-south-1 rates."""
    used_gb = total_used_bytes / (1024 ** 3)
    storage_usd = round(used_gb * 0.025, 4)  # S3 Standard ~$0.025/GB in ap-south-1
    requests_usd = round(((total_files * 0.005) + (monthly_downloads * 0.0004)) / 1000.0, 4)
    kms_usd = round((total_files * 0.03) / 10000.0, 4) if Config.S3_SSE_MODE == "aws:kms" else 0.0
    total_usd = round(storage_usd + requests_usd + kms_usd, 4)
    alert_threshold = float(Config.MONTHLY_COST_ALERT_USD)
    return {
        "region": Config.AWS_REGION,
        "storage_gb": round(used_gb, 4),
        "estimated_storage_usd": storage_usd,
        "estimated_requests_usd": requests_usd,
        "estimated_kms_usd": kms_usd,
        "estimated_monthly_usd": total_usd,
        "cost_alert_threshold_usd": alert_threshold,
        "spending_alert_triggered": total_usd >= alert_threshold,
    }


class MonitoringService:
    """Publishes metrics to AWS CloudWatch, inspects AWS CloudTrail, and computes live security alerts."""

    def __init__(self) -> None:
        self.aws_enabled = bool(BOTO3_AVAILABLE and Config.AWS_ACCESS_KEY_ID and Config.AWS_SECRET_ACCESS_KEY)
        self.cloudwatch = None
        self.cloudtrail = None
        if self.aws_enabled:
            try:
                self.cloudwatch = boto3.client(
                    "cloudwatch",
                    region_name=Config.AWS_REGION,
                    aws_access_key_id=Config.AWS_ACCESS_KEY_ID,
                    aws_secret_access_key=Config.AWS_SECRET_ACCESS_KEY,
                )
                self.cloudtrail = boto3.client(
                    "cloudtrail",
                    region_name=Config.AWS_REGION,
                    aws_access_key_id=Config.AWS_ACCESS_KEY_ID,
                    aws_secret_access_key=Config.AWS_SECRET_ACCESS_KEY,
                )
            except Exception:
                self.aws_enabled = False

    def publish_metric(self, metric_name: str, value: float, unit: str = "Count") -> bool:
        """Emit a CloudWatch custom metric when AWS credentials are active."""
        if not (self.aws_enabled and self.cloudwatch):
            return False
        try:
            self.cloudwatch.put_metric_data(
                Namespace="CloudVault/SecurityAndStorage",
                MetricData=[
                    {
                        "MetricName": metric_name,
                        "Value": float(value),
                        "Unit": unit,
                    }
                ],
            )
            return True
        except Exception:
            return False

    def lookup_cloudtrail_events(self, max_results: int = 15) -> List[Dict[str, Any]]:
        """Retrieve recent AWS CloudTrail management/S3 API events when configured."""
        if not (self.aws_enabled and self.cloudtrail):
            return []
        try:
            resp = self.cloudtrail.lookup_events(MaxResults=min(50, max_results))
            events = []
            for ev in resp.get("Events", []):
                events.append(
                    {
                        "event_id": ev.get("EventId", ""),
                        "event_name": ev.get("EventName", ""),
                        "event_source": ev.get("EventSource", ""),
                        "username": ev.get("Username", "IAM"),
                        "event_time": ev.get("EventTime").isoformat() if ev.get("EventTime") else "",
                    }
                )
            return events
        except Exception:
            return []

    def analyze_security_posture(
        self,
        all_logs: List[Dict[str, Any]],
        login_history: List[Dict[str, Any]],
        total_used_bytes: int,
        total_files: int,
        total_downloads: int,
    ) -> Dict[str, Any]:
        """Detect failed login bursts, unauthorized access attempts, unusual upload/download volume & cost alerts."""
        now = time.time()
        window_15m = now - 900
        window_1h = now - 3600

        failed_logins_15m = sum(
            1 for lh in login_history if lh.get("status") == "FAILED" and float(lh.get("created_at", 0)) >= window_15m
        )
        suspicious_logins = sum(1 for lh in login_history if lh.get("is_suspicious"))
        blocked_events_1h = sum(
            1 for l in all_logs if l.get("status") == "BLOCKED" and float(l.get("created_at", 0)) >= window_1h
        )
        uploads_1h = sum(
            1
            for l in all_logs
            if str(l.get("action", "")).startswith("UPLOAD") and float(l.get("created_at", 0)) >= window_1h
        )
        downloads_1h = sum(
            1
            for l in all_logs
            if "DOWNLOAD" in str(l.get("action", "")) and float(l.get("created_at", 0)) >= window_1h
        )
        api_errors_1h = sum(
            1
            for l in all_logs
            if l.get("status") in {"ERROR", "FAILED", "DENIED"} and float(l.get("created_at", 0)) >= window_1h
        )

        alerts: List[Dict[str, str]] = []
        if failed_logins_15m >= 3:
            alerts.append(
                {
                    "severity": "high",
                    "category": "Brute-Force / Login Anomaly",
                    "message": f"{failed_logins_15m} failed login attempt(s) detected in the last 15 minutes.",
                }
            )
        if blocked_events_1h >= 1:
            alerts.append(
                {
                    "severity": "high",
                    "category": "Unauthorized Access Blocked",
                    "message": f"{blocked_events_1h} unauthorized admin/file access attempt(s) blocked in the last hour.",
                }
            )
        if suspicious_logins >= 1:
            alerts.append(
                {
                    "severity": "medium",
                    "category": "New Device Sign-In",
                    "message": f"{suspicious_logins} sign-in(s) recorded from new device/IP fingerprints.",
                }
            )
        if uploads_1h >= 25 or downloads_1h >= 40:
            alerts.append(
                {
                    "severity": "medium",
                    "category": "Unusual Transfer Burst",
                    "message": f"High activity rate: {uploads_1h} uploads and {downloads_1h} downloads in the last hour.",
                }
            )

        cost_info = estimate_aws_costs(total_used_bytes, total_files, total_downloads)
        if cost_info["spending_alert_triggered"]:
            alerts.append(
                {
                    "severity": "high",
                    "category": "AWS Spending Alert",
                    "message": (
                        f"Estimated AWS monthly spend (${cost_info['estimated_monthly_usd']}) reached "
                        f"threshold (${cost_info['cost_alert_threshold_usd']})."
                    ),
                }
            )

        cloudtrail_events = self.lookup_cloudtrail_events(max_results=10)
        return {
            "telemetry_mode": "aws_live" if self.aws_enabled else "local_telemetry",
            "cloudwatch_configured": self.aws_enabled,
            "cloudtrail_configured": self.aws_enabled,
            "cloudtrail_events": cloudtrail_events,
            "failed_logins_15m": failed_logins_15m,
            "blocked_events_1h": blocked_events_1h,
            "uploads_1h": uploads_1h,
            "downloads_1h": downloads_1h,
            "api_errors_1h": api_errors_1h,
            "alerts": alerts,
            "cost_estimate": cost_info,
        }


def get_monitoring_service() -> MonitoringService:
    return MonitoringService()
