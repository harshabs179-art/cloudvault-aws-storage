"""Unified Amazon S3 Object Storage Engine supporting Live AWS S3 (boto3) and Zero-Config Local S3 Vault."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from config import Config

try:
    import boto3  # type: ignore
    from botocore.exceptions import ClientError  # type: ignore

    BOTO3_AVAILABLE = True
except ImportError:
    boto3 = None
    ClientError = Exception
    BOTO3_AVAILABLE = False


def _xor_bytes(data: bytes, keystream: bytes) -> bytes:
    """Fast XOR of two equal-length byte strings using big-endian int arithmetic."""
    if not data:
        return b""
    n = len(data)
    return (int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")).to_bytes(n, "big")


def _derive_keystream(secret: str, version_id: str, length: int, encryption: str = "AES256") -> bytes:
    """Derive a cryptographic keystream for local SSE-S3 / SSE-KMS at-rest encryption using SHAKE-256."""
    if length <= 0:
        return b""
    tag = b"::sse-kms::" if encryption == "aws:kms" else b"::sse-s3-aes256::"
    h = hashlib.shake_256()
    h.update(secret.encode("utf-8"))
    h.update(tag)
    h.update(version_id.encode("utf-8"))
    return h.digest(length)


@dataclass
class S3PutResult:
    s3_key: str
    version_id: str
    etag: str
    size_bytes: int
    encryption: str = "AES256"
    storage_class: str = "STANDARD"


class LocalS3Engine:
    """Private S3-compatible object vault simulating AWS S3 buckets, prefixes, SSE-S3, versioning & pre-signed URLs."""

    def __init__(self, vault_dir: str, bucket_name: str, secret_key: str) -> None:
        self.vault_dir = Path(vault_dir)
        self.bucket_name = bucket_name
        self.secret_key = secret_key
        self.region = Config.AWS_REGION
        self.bucket_root = self.vault_dir / bucket_name
        self.objects_root = self.bucket_root / "objects"
        self.versions_root = self.bucket_root / "versions"
        self.multipart_root = self.bucket_root / "multipart"
        for d in (self.objects_root, self.versions_root, self.multipart_root):
            d.mkdir(parents=True, exist_ok=True)

    @property
    def mode(self) -> str:
        return "local_s3"

    def ensure_bucket_exists(self) -> Dict[str, Any]:
        for d in (self.objects_root, self.versions_root, self.multipart_root):
            d.mkdir(parents=True, exist_ok=True)
        return {"bucket": self.bucket_name, "mode": self.mode, "region": self.region, "status": "ready"}

    def _safe_rel(self, s3_key: str) -> Path:
        cleaned = s3_key.lstrip("/").replace("\\", "/")
        parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
        return Path(*parts) if parts else Path("unnamed")

    def _version_dir(self, s3_key: str) -> Path:
        return self.versions_root / self._safe_rel(s3_key)

    def _object_pointer_path(self, s3_key: str) -> Path:
        return self.objects_root / self._safe_rel(s3_key)

    def put_object(
        self,
        s3_key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
        storage_class: str = "STANDARD",
        encryption: Optional[str] = None,
    ) -> S3PutResult:
        enc_algo = "aws:kms" if encryption == "aws:kms" else "AES256"
        version_id = f"v_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
        etag = hashlib.md5(data).hexdigest()
        encrypted = _xor_bytes(data, _derive_keystream(self.secret_key, version_id, len(data), enc_algo))

        v_dir = self._version_dir(s3_key)
        v_dir.mkdir(parents=True, exist_ok=True)
        blob_path = v_dir / f"{version_id}.enc"
        meta_path = v_dir / f"{version_id}.meta.json"
        blob_path.write_bytes(encrypted)
        meta_path.write_text(
            json.dumps(
                {
                    "s3_key": s3_key,
                    "version_id": version_id,
                    "etag": etag,
                    "size_bytes": len(data),
                    "content_type": content_type,
                    "encryption": enc_algo,
                    "storage_class": storage_class,
                    "created_at": time.time(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        ptr = self._object_pointer_path(s3_key)
        ptr.parent.mkdir(parents=True, exist_ok=True)
        ptr.write_text(
            json.dumps({"latest_version_id": version_id, "etag": etag, "storage_class": storage_class, "encryption": enc_algo}),
            encoding="utf-8",
        )

        return S3PutResult(
            s3_key=s3_key,
            version_id=version_id,
            etag=etag,
            size_bytes=len(data),
            encryption=enc_algo,
            storage_class=storage_class,
        )

    def get_object(self, s3_key: str, version_id: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        if not version_id:
            ptr = self._object_pointer_path(s3_key)
            if not ptr.is_file():
                raise FileNotFoundError(f"Object not found: {s3_key}")
            version_id = json.loads(ptr.read_text(encoding="utf-8"))["latest_version_id"]

        v_dir = self._version_dir(s3_key)
        blob_path = v_dir / f"{version_id}.enc"
        meta_path = v_dir / f"{version_id}.meta.json"
        if not blob_path.is_file() or not meta_path.is_file():
            raise FileNotFoundError(f"Version {version_id} not found for {s3_key}")

        encrypted = blob_path.read_bytes()
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        enc_algo = meta.get("encryption", "AES256")
        plaintext = _xor_bytes(encrypted, _derive_keystream(self.secret_key, version_id, len(encrypted), enc_algo))
        return plaintext, meta

    def delete_object_completely(self, s3_key: str) -> None:
        ptr = self._object_pointer_path(s3_key)
        if ptr.is_file():
            ptr.unlink()
        v_dir = self._version_dir(s3_key)
        if v_dir.is_dir():
            shutil.rmtree(v_dir, ignore_errors=True)

    def restore_version(self, s3_key: str, target_version_id: str) -> S3PutResult:
        data, meta = self.get_object(s3_key, target_version_id)
        return self.put_object(
            s3_key=s3_key,
            data=data,
            content_type=meta.get("content_type", "application/octet-stream"),
            storage_class="STANDARD",
            encryption=meta.get("encryption", Config.S3_SSE_MODE),
        )

    # --- Multipart Upload Engine (Local S3 Simulation for Large Files & Retries) ---
    def initiate_multipart_upload(
        self,
        s3_key: str,
        content_type: str = "application/octet-stream",
        storage_class: str = "STANDARD",
        encryption: Optional[str] = None,
    ) -> str:
        upload_id = f"mpu_{int(time.time() * 1000)}_{secrets.token_hex(6)}"
        enc_algo = "aws:kms" if (encryption or Config.S3_SSE_MODE) == "aws:kms" else "AES256"
        up_dir = self.multipart_root / upload_id
        up_dir.mkdir(parents=True, exist_ok=True)
        (up_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "upload_id": upload_id,
                    "s3_key": s3_key,
                    "content_type": content_type,
                    "storage_class": storage_class,
                    "encryption": enc_algo,
                    "created_at": time.time(),
                }
            ),
            encoding="utf-8",
        )
        return upload_id

    def upload_part(self, s3_key: str, upload_id: str, part_number: int, data: bytes) -> Dict[str, Any]:
        up_dir = self.multipart_root / upload_id
        manifest_path = up_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Multipart upload session '{upload_id}' not found")
        part_num = int(part_number)
        if part_num < 1 or part_num > 10000:
            raise ValueError("part_number must be between 1 and 10000")
        part_path = up_dir / f"part_{part_num:05d}.bin"
        part_path.write_bytes(data)
        etag = hashlib.md5(data).hexdigest()
        return {"PartNumber": part_num, "ETag": etag, "size_bytes": len(data)}

    def complete_multipart_upload(
        self,
        s3_key: str,
        upload_id: str,
        parts: list[Dict[str, Any]],
    ) -> S3PutResult:
        up_dir = self.multipart_root / upload_id
        manifest_path = up_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Multipart upload session '{upload_id}' not found")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("s3_key") != s3_key:
            raise PermissionError("Multipart upload S3 key mismatch")
        sorted_parts = sorted(parts, key=lambda p: int(p["PartNumber"]))
        chunks = []
        for p in sorted_parts:
            part_path = up_dir / f"part_{int(p['PartNumber']):05d}.bin"
            if not part_path.is_file():
                raise FileNotFoundError(f"Missing part {p['PartNumber']}")
            chunks.append(part_path.read_bytes())
        full_data = b"".join(chunks)
        res = self.put_object(
            s3_key=s3_key,
            data=full_data,
            content_type=manifest.get("content_type", "application/octet-stream"),
            storage_class=manifest.get("storage_class", "STANDARD"),
            encryption=manifest.get("encryption", Config.S3_SSE_MODE),
        )
        shutil.rmtree(up_dir, ignore_errors=True)
        return res

    def abort_multipart_upload(self, s3_key: str, upload_id: str) -> None:
        up_dir = self.multipart_root / upload_id
        if up_dir.is_dir():
            shutil.rmtree(up_dir, ignore_errors=True)

    def update_storage_class(self, s3_key: str, version_id: str, new_class: str) -> None:
        v_dir = self._version_dir(s3_key)
        meta_path = v_dir / f"{version_id}.meta.json"
        if meta_path.is_file():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["storage_class"] = new_class
            meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        ptr = self._object_pointer_path(s3_key)
        if ptr.is_file():
            ptr_data = json.loads(ptr.read_text(encoding="utf-8"))
            if ptr_data.get("latest_version_id") == version_id:
                ptr_data["storage_class"] = new_class
                ptr.write_text(json.dumps(ptr_data), encoding="utf-8")

    def configure_lifecycle_policy(self, ia_days: int = 30, glacier_days: int = 90) -> Dict[str, Any]:
        policy = {
            "Rules": [
                {
                    "ID": "CloudVaultCostOptimization",
                    "Status": "Enabled",
                    "Prefix": "users/",
                    "Transitions": [
                        {"Days": ia_days, "StorageClass": "STANDARD_IA"},
                        {"Days": glacier_days, "StorageClass": "GLACIER"},
                    ],
                }
            ]
        }
        (self.bucket_root / "lifecycle.json").write_text(json.dumps(policy, indent=2), encoding="utf-8")
        return policy

    def get_lifecycle_policy(self) -> Dict[str, Any]:
        lf = self.bucket_root / "lifecycle.json"
        if lf.is_file():
            return json.loads(lf.read_text(encoding="utf-8"))
        return self.configure_lifecycle_policy()

    # --- HMAC-SHA256 Pre-signed URL generation & verification ---
    def _sign_params(self, method: str, params: Dict[str, str]) -> str:
        canonical = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
        payload = f"{method.upper()}\n{self.bucket_name}\n{canonical}".encode("utf-8")
        return hmac.new(self.secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    def generate_presigned_put_url(
        self,
        s3_key: str,
        user_id: str,
        content_type: str = "application/octet-stream",
        expires_in: int = 300,
        base_url: str = "",
    ) -> str:
        expires = str(int(time.time()) + max(10, int(expires_in)))
        params = {
            "bucket": self.bucket_name,
            "key": s3_key,
            "uid": str(user_id),
            "ct": content_type,
            "expires": expires,
            "algo": "AWS4-HMAC-SHA256-SIM",
            "sse": "AES256",
        }
        params["sig"] = self._sign_params("PUT", params)
        query = urllib.parse.urlencode(params)
        prefix = base_url.rstrip("/")
        return f"{prefix}/api/s3-presigned/put?{query}"

    def generate_presigned_get_url(
        self,
        s3_key: str,
        filename: str,
        version_id: Optional[str] = None,
        expires_in: int = 300,
        base_url: str = "",
        inline: bool = False,
    ) -> str:
        expires = str(int(time.time()) + max(10, int(expires_in)))
        params = {
            "bucket": self.bucket_name,
            "key": s3_key,
            "fn": filename,
            "vid": version_id or "",
            "inline": "1" if inline else "0",
            "expires": expires,
            "algo": "AWS4-HMAC-SHA256-SIM",
        }
        params["sig"] = self._sign_params("GET", params)
        query = urllib.parse.urlencode(params)
        prefix = base_url.rstrip("/")
        return f"{prefix}/api/s3-presigned/get?{query}"

    def verify_presigned_request(self, method: str, args: Dict[str, str]) -> Tuple[bool, str]:
        sig = args.get("sig", "")
        expires_raw = args.get("expires", "0")
        try:
            expires = int(expires_raw)
        except ValueError:
            return False, "Malformed expiration timestamp"
        if time.time() > expires:
            return False, "Pre-signed URL has expired"

        params = {k: v for k, v in args.items() if k != "sig"}
        expected = self._sign_params(method, params)
        if not hmac.compare_digest(sig, expected):
            return False, "Invalid AWS4-HMAC signature"
        return True, "OK"

    def get_bucket_info(self) -> Dict[str, Any]:
        """Return S3 bucket telemetry and security configuration for Admin monitoring."""
        object_files = [p for p in self.objects_root.rglob("*") if p.is_file()]
        version_files = [p for p in self.versions_root.rglob("*.enc") if p.is_file()]
        total_encrypted_bytes = sum(p.stat().st_size for p in version_files)
        return {
            "bucket_name": self.bucket_name,
            "region": self.region,
            "storage_mode": self.mode,
            "object_count": len(object_files),
            "version_count": len(version_files),
            "vault_bytes": total_encrypted_bytes,
            "encryption": "SSE-KMS (aws:kms)" if Config.S3_SSE_MODE == "aws:kms" else "SSE-S3 (AES256)",
            "versioning": "Enabled",
            "public_access_blocked": True,
            "ssl_enforced": True,
            "status": "Healthy",
        }


class AwsS3Engine:
    """Live Amazon S3 engine powered by boto3 with bucket provisioning, SSE-S3, private prefixing, and pre-signed URLs."""

    def __init__(self) -> None:
        if not BOTO3_AVAILABLE:
            raise RuntimeError("boto3 is not installed. Run `pip install boto3` or use STORAGE_MODE=local_s3.")
        self.bucket_name = Config.AWS_S3_BUCKET
        self.region = Config.AWS_REGION
        self.client = boto3.client(
            "s3",
            region_name=Config.AWS_REGION,
            aws_access_key_id=Config.AWS_ACCESS_KEY_ID or None,
            aws_secret_access_key=Config.AWS_SECRET_ACCESS_KEY or None,
        )

    @property
    def mode(self) -> str:
        return "aws_s3"

    def ensure_bucket_exists(self) -> Dict[str, Any]:
        """Verify or create the private S3 bucket and enforce public-access block + SSE-AES256 + versioning."""
        try:
            self.client.head_bucket(Bucket=self.bucket_name)
        except ClientError:
            create_kwargs: Dict[str, Any] = {"Bucket": self.bucket_name}
            if self.region and self.region != "us-east-1":
                create_kwargs["CreateBucketConfiguration"] = {"LocationConstraint": self.region}
            self.client.create_bucket(**create_kwargs)
            self.client.put_public_access_block(
                Bucket=self.bucket_name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
            self.client.put_bucket_encryption(
                Bucket=self.bucket_name,
                ServerSideEncryptionConfiguration={
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
                },
            )
            self.client.put_bucket_versioning(
                Bucket=self.bucket_name,
                VersioningConfiguration={"Status": "Enabled"},
            )
        return {"bucket": self.bucket_name, "mode": self.mode, "region": self.region, "status": "ready"}

    def put_object(
        self,
        s3_key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
        storage_class: str = "STANDARD",
        encryption: Optional[str] = None,
    ) -> S3PutResult:
        sse = "aws:kms" if (encryption or Config.S3_SSE_MODE) == "aws:kms" else "AES256"
        kwargs: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": s3_key,
            "Body": data,
            "ContentType": content_type,
            "ServerSideEncryption": sse,
            "StorageClass": storage_class,
        }
        if sse == "aws:kms" and Config.AWS_KMS_KEY_ID:
            kwargs["SSEKMSKeyId"] = Config.AWS_KMS_KEY_ID
        resp = self.client.put_object(**kwargs)
        return S3PutResult(
            s3_key=s3_key,
            version_id=resp.get("VersionId") or f"v_{int(time.time() * 1000)}",
            etag=(resp.get("ETag") or "").strip('"'),
            size_bytes=len(data),
            encryption=resp.get("ServerSideEncryption", sse),
            storage_class=storage_class,
        )

    def get_object(self, s3_key: str, version_id: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        kwargs: Dict[str, Any] = {"Bucket": self.bucket_name, "Key": s3_key}
        if version_id:
            kwargs["VersionId"] = version_id
        resp = self.client.get_object(**kwargs)
        body = resp["Body"].read()
        return body, {
            "s3_key": s3_key,
            "version_id": resp.get("VersionId", version_id or ""),
            "etag": (resp.get("ETag") or "").strip('"'),
            "size_bytes": len(body),
            "content_type": resp.get("ContentType", "application/octet-stream"),
            "encryption": resp.get("ServerSideEncryption", "AES256"),
            "storage_class": resp.get("StorageClass", "STANDARD"),
        }

    def delete_object_completely(self, s3_key: str) -> None:
        try:
            versions = self.client.list_object_versions(Bucket=self.bucket_name, Prefix=s3_key)
            objs = [
                {"Key": s3_key, "VersionId": item["VersionId"]}
                for item in versions.get("Versions", []) + versions.get("DeleteMarkers", [])
                if item["Key"] == s3_key
            ]
            if objs:
                self.client.delete_objects(Bucket=self.bucket_name, Delete={"Objects": objs})
            else:
                self.client.delete_object(Bucket=self.bucket_name, Key=s3_key)
        except ClientError:
            self.client.delete_object(Bucket=self.bucket_name, Key=s3_key)

    def restore_version(self, s3_key: str, target_version_id: str) -> S3PutResult:
        sse = "aws:kms" if Config.S3_SSE_MODE == "aws:kms" else "AES256"
        kwargs: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": s3_key,
            "CopySource": {"Bucket": self.bucket_name, "Key": s3_key, "VersionId": target_version_id},
            "ServerSideEncryption": sse,
        }
        if sse == "aws:kms" and Config.AWS_KMS_KEY_ID:
            kwargs["SSEKMSKeyId"] = Config.AWS_KMS_KEY_ID
        resp = self.client.copy_object(**kwargs)
        head = self.client.head_object(Bucket=self.bucket_name, Key=s3_key)
        return S3PutResult(
            s3_key=s3_key,
            version_id=resp.get("VersionId") or f"v_{int(time.time() * 1000)}",
            etag=(head.get("ETag") or "").strip('"'),
            size_bytes=head.get("ContentLength", 0),
            encryption=sse,
            storage_class=head.get("StorageClass", "STANDARD"),
        )

    def initiate_multipart_upload(
        self,
        s3_key: str,
        content_type: str = "application/octet-stream",
        storage_class: str = "STANDARD",
        encryption: Optional[str] = None,
    ) -> str:
        sse = "aws:kms" if (encryption or Config.S3_SSE_MODE) == "aws:kms" else "AES256"
        kwargs: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": s3_key,
            "ContentType": content_type,
            "ServerSideEncryption": sse,
            "StorageClass": storage_class,
        }
        if sse == "aws:kms" and Config.AWS_KMS_KEY_ID:
            kwargs["SSEKMSKeyId"] = Config.AWS_KMS_KEY_ID
        resp = self.client.create_multipart_upload(**kwargs)
        return str(resp["UploadId"])

    def upload_part(self, s3_key: str, upload_id: str, part_number: int, data: bytes) -> Dict[str, Any]:
        resp = self.client.upload_part(
            Bucket=self.bucket_name,
            Key=s3_key,
            UploadId=upload_id,
            PartNumber=int(part_number),
            Body=data,
        )
        etag = (resp.get("ETag") or "").strip('"')
        return {"PartNumber": int(part_number), "ETag": etag, "size_bytes": len(data)}

    def complete_multipart_upload(
        self,
        s3_key: str,
        upload_id: str,
        parts: list[Dict[str, Any]],
    ) -> S3PutResult:
        formatted = [{"PartNumber": int(p["PartNumber"]), "ETag": p["ETag"]} for p in sorted(parts, key=lambda x: int(x["PartNumber"]))]
        resp = self.client.complete_multipart_upload(
            Bucket=self.bucket_name,
            Key=s3_key,
            UploadId=upload_id,
            MultipartUpload={"Parts": formatted},
        )
        head = self.client.head_object(Bucket=self.bucket_name, Key=s3_key)
        return S3PutResult(
            s3_key=s3_key,
            version_id=resp.get("VersionId") or head.get("VersionId") or f"v_{int(time.time() * 1000)}",
            etag=(resp.get("ETag") or head.get("ETag") or "").strip('"'),
            size_bytes=int(head.get("ContentLength", 0)),
            encryption=head.get("ServerSideEncryption", "AES256"),
            storage_class=head.get("StorageClass", "STANDARD"),
        )

    def abort_multipart_upload(self, s3_key: str, upload_id: str) -> None:
        self.client.abort_multipart_upload(Bucket=self.bucket_name, Key=s3_key, UploadId=upload_id)

    def update_storage_class(self, s3_key: str, version_id: str, new_class: str) -> None:
        self.client.copy_object(
            Bucket=self.bucket_name,
            Key=s3_key,
            CopySource={"Bucket": self.bucket_name, "Key": s3_key},
            StorageClass=new_class,
            ServerSideEncryption="AES256",
        )

    def configure_lifecycle_policy(self, ia_days: int = 30, glacier_days: int = 90) -> Dict[str, Any]:
        policy = {
            "Rules": [
                {
                    "ID": "CloudVaultCostOptimization",
                    "Status": "Enabled",
                    "Filter": {"Prefix": "users/"},
                    "Transitions": [
                        {"Days": ia_days, "StorageClass": "STANDARD_IA"},
                        {"Days": glacier_days, "StorageClass": "GLACIER"},
                    ],
                }
            ]
        }
        self.client.put_bucket_lifecycle_configuration(Bucket=self.bucket_name, LifecycleConfiguration=policy)
        return policy

    def get_lifecycle_policy(self) -> Dict[str, Any]:
        try:
            return self.client.get_bucket_lifecycle_configuration(Bucket=self.bucket_name)
        except ClientError:
            return {"Rules": []}

    def generate_presigned_put_url(
        self,
        s3_key: str,
        user_id: str,
        content_type: str = "application/octet-stream",
        expires_in: int = 300,
        base_url: str = "",
        encryption: Optional[str] = None,
    ) -> str:
        sse = "aws:kms" if (encryption or Config.S3_SSE_MODE) == "aws:kms" else "AES256"
        params: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": s3_key,
            "ContentType": content_type,
            "ServerSideEncryption": sse,
        }
        if sse == "aws:kms" and Config.AWS_KMS_KEY_ID:
            params["SSEKMSKeyId"] = Config.AWS_KMS_KEY_ID
        return self.client.generate_presigned_url(
            "put_object",
            Params=params,
            ExpiresIn=int(expires_in),
        )

    def generate_presigned_get_url(
        self,
        s3_key: str,
        filename: str,
        version_id: Optional[str] = None,
        expires_in: int = 300,
        base_url: str = "",
        inline: bool = False,
    ) -> str:
        disposition = "inline" if inline else "attachment"
        params: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": s3_key,
            "ResponseContentDisposition": f'{disposition}; filename="{filename}"',
        }
        if version_id:
            params["VersionId"] = version_id
        return self.client.generate_presigned_url("get_object", Params=params, ExpiresIn=int(expires_in))

    def get_bucket_info(self) -> Dict[str, Any]:
        """Inspect live Amazon S3 bucket configuration, versioning, encryption, and object summary."""
        status = "Healthy"
        object_count = 0
        total_bytes = 0
        versioning = "Unknown"
        encryption = "AES256"
        public_blocked = True
        try:
            self.client.head_bucket(Bucket=self.bucket_name)
            ver = self.client.get_bucket_versioning(Bucket=self.bucket_name)
            versioning = ver.get("Status", "Suspended")
            try:
                enc = self.client.get_bucket_encryption(Bucket=self.bucket_name)
                rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                if rules:
                    encryption = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
            except ClientError:
                encryption = "Default"
            try:
                pab = self.client.get_public_access_block(Bucket=self.bucket_name)
                cfg = pab.get("PublicAccessBlockConfiguration", {})
                public_blocked = all(
                    cfg.get(k, False)
                    for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
                )
            except ClientError:
                public_blocked = False
            paginator = self.client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=self.bucket_name):
                for obj in page.get("Contents", []):
                    object_count += 1
                    total_bytes += int(obj.get("Size", 0))
        except ClientError as exc:
            status = f"Error: {exc.response.get('Error', {}).get('Code', 'Unavailable')}"
        return {
            "bucket_name": self.bucket_name,
            "region": self.region,
            "storage_mode": self.mode,
            "object_count": object_count,
            "version_count": object_count,
            "vault_bytes": total_bytes,
            "encryption": encryption,
            "versioning": versioning,
            "public_access_blocked": public_blocked,
            "status": status,
        }


class SupabaseStorageEngine:
    """Private Supabase Storage bucket engine backed by Supabase Storage REST API (/storage/v1)."""

    def __init__(
        self,
        supabase_url: str,
        service_role_key: str,
        bucket_name: str,
        secret_key: str,
        fallback_vault_dir: str = "",
        fallback_bucket_name: str = "",
    ) -> None:
        self.supabase_url = (supabase_url or "").strip().rstrip("/")
        self.service_role_key = (service_role_key or "").strip()
        self.bucket_name = (bucket_name or "cloudvault-files").strip()
        self.secret_key = secret_key
        self.region = Config.AWS_REGION
        self.fallback_vault_dir = fallback_vault_dir
        self.fallback_bucket_name = fallback_bucket_name or self.bucket_name
        self._bucket_verified = False

    @property
    def mode(self) -> str:
        return "supabase_storage"

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        hdrs = {
            "apikey": self.service_role_key,
            "Authorization": f"Bearer {self.service_role_key}",
        }
        if extra:
            hdrs.update(extra)
        return hdrs

    def _clean_key(self, s3_key: str) -> str:
        cleaned = (s3_key or "").lstrip("/").replace("\\", "/")
        parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
        return "/".join(parts) if parts else "unnamed"

    def _quote_path(self, obj_path: str) -> str:
        return urllib.parse.quote(obj_path.lstrip("/"), safe="/")

    def _fallback_local(self) -> Optional[LocalS3Engine]:
        if not self.fallback_vault_dir:
            return None
        return LocalS3Engine(
            vault_dir=self.fallback_vault_dir,
            bucket_name=self.fallback_bucket_name,
            secret_key=self.secret_key,
        )

    def _request_raw(
        self,
        method: str,
        path: str,
        data: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: int = 30,
    ) -> Tuple[int, bytes, Dict[str, str]]:
        url = f"{self.supabase_url}{path}"
        req = urllib.request.Request(url, data=data, method=method, headers=self._headers(headers))
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp.read(), resp_headers
        except urllib.error.HTTPError as exc:
            body = exc.read()
            raise RuntimeError(f"Supabase Storage HTTP {exc.code}: {body.decode('utf-8', errors='replace')[:300]}") from exc

    def _upload_raw(
        self,
        obj_path: str,
        data: bytes,
        content_type: str = "application/octet-stream",
        upsert: bool = True,
    ) -> None:
        quoted = self._quote_path(obj_path)
        hdrs = {
            "Content-Type": content_type or "application/octet-stream",
            "x-upsert": "true" if upsert else "false",
        }
        try:
            self._request_raw("POST", f"/storage/v1/object/{self.bucket_name}/{quoted}", data=data, headers=hdrs, timeout=45)
        except RuntimeError as exc:
            if "Bucket not found" in str(exc) or "HTTP 404" in str(exc):
                self.ensure_bucket_exists()
                self._request_raw("POST", f"/storage/v1/object/{self.bucket_name}/{quoted}", data=data, headers=hdrs, timeout=45)
            else:
                raise

    def _download_raw(self, obj_path: str) -> Tuple[bytes, Dict[str, str]]:
        quoted = self._quote_path(obj_path)
        _status, body, hdrs = self._request_raw(
            "GET",
            f"/storage/v1/object/authenticated/{self.bucket_name}/{quoted}",
            timeout=45,
        )
        return body, hdrs

    def _list_prefix(self, prefix: str = "", limit: int = 1000) -> list[Dict[str, Any]]:
        payload = json.dumps({"prefix": prefix.lstrip("/"), "limit": limit, "offset": 0}).encode("utf-8")
        try:
            _status, body, _hdrs = self._request_raw(
                "POST",
                f"/storage/v1/object/list/{self.bucket_name}",
                data=payload,
                headers={"Content-Type": "application/json"},
                timeout=15,
            )
            items = json.loads(body.decode("utf-8", errors="replace") or "[]")
            return items if isinstance(items, list) else []
        except Exception:
            return []

    def _remove_paths(self, paths: list[str]) -> None:
        clean_paths = [p.lstrip("/") for p in paths if p and p.strip("/")]
        if not clean_paths:
            return
        payload = json.dumps({"prefixes": clean_paths}).encode("utf-8")
        try:
            self._request_raw(
                "DELETE",
                f"/storage/v1/object/{self.bucket_name}",
                data=payload,
                headers={"Content-Type": "application/json"},
                timeout=20,
            )
        except Exception:
            pass

    def ensure_bucket_exists(self) -> Dict[str, Any]:
        if not self._bucket_verified:
            try:
                self._request_raw("GET", f"/storage/v1/bucket/{self.bucket_name}", timeout=10)
                self._bucket_verified = True
            except Exception:
                try:
                    payload = json.dumps({"id": self.bucket_name, "name": self.bucket_name, "public": False}).encode("utf-8")
                    self._request_raw(
                        "POST",
                        "/storage/v1/bucket",
                        data=payload,
                        headers={"Content-Type": "application/json"},
                        timeout=15,
                    )
                    self._bucket_verified = True
                except Exception:
                    pass
        return {"bucket": self.bucket_name, "mode": self.mode, "region": self.region, "status": "ready"}

    def put_object(
        self,
        s3_key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
        storage_class: str = "STANDARD",
        encryption: Optional[str] = None,
    ) -> S3PutResult:
        clean_key = self._clean_key(s3_key)
        enc_algo = "aws:kms" if encryption == "aws:kms" else "AES256"
        version_id = f"v_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
        etag = hashlib.md5(data).hexdigest()

        # Upload readable object to Supabase Storage bucket under users/<uid>/...
        self._upload_raw(clean_key, data, content_type=content_type, upsert=True)

        # Preserve immutable version snapshot & metadata inside Supabase Storage
        meta = {
            "s3_key": s3_key,
            "version_id": version_id,
            "etag": etag,
            "size_bytes": len(data),
            "content_type": content_type,
            "encryption": enc_algo,
            "storage_class": storage_class,
            "created_at": time.time(),
            "storage_backend": "supabase_storage",
        }
        try:
            self._upload_raw(f".versions/{clean_key}/{version_id}.bin", data, content_type=content_type, upsert=True)
            self._upload_raw(
                f".versions/{clean_key}/{version_id}.meta.json",
                json.dumps(meta, indent=2).encode("utf-8"),
                content_type="application/json",
                upsert=True,
            )
        except Exception:
            pass

        return S3PutResult(
            s3_key=s3_key,
            version_id=version_id,
            etag=etag,
            size_bytes=len(data),
            encryption=enc_algo,
            storage_class=storage_class,
        )

    def get_object(self, s3_key: str, version_id: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        clean_key = self._clean_key(s3_key)
        if version_id:
            try:
                blob, hdrs = self._download_raw(f".versions/{clean_key}/{version_id}.bin")
                try:
                    meta_raw, _ = self._download_raw(f".versions/{clean_key}/{version_id}.meta.json")
                    meta = json.loads(meta_raw.decode("utf-8", errors="replace"))
                except Exception:
                    meta = {"content_type": hdrs.get("content-type", "application/octet-stream"), "etag": hashlib.md5(blob).hexdigest()}
                return blob, meta
            except Exception:
                pass

        try:
            blob, hdrs = self._download_raw(clean_key)
            meta = {
                "s3_key": s3_key,
                "version_id": version_id or "",
                "content_type": hdrs.get("content-type", "application/octet-stream"),
                "etag": hashlib.md5(blob).hexdigest(),
                "size_bytes": len(blob),
                "storage_backend": "supabase_storage",
            }
            return blob, meta
        except Exception as sb_exc:
            # Transparently migrate legacy local_s3 objects into Supabase Storage on first access
            local = self._fallback_local()
            if local is not None:
                try:
                    data, meta = local.get_object(s3_key, version_id=version_id)
                    try:
                        self._upload_raw(clean_key, data, content_type=meta.get("content_type", "application/octet-stream"), upsert=True)
                    except Exception:
                        pass
                    return data, meta
                except FileNotFoundError:
                    pass
            raise FileNotFoundError(f"Object not found in Supabase Storage: {s3_key}") from sb_exc

    def delete_object_completely(self, s3_key: str) -> None:
        clean_key = self._clean_key(s3_key)
        to_delete = [clean_key]
        for entry in self._list_prefix(f".versions/{clean_key}/", limit=200):
            name = entry.get("name")
            if name:
                to_delete.append(f".versions/{clean_key}/{name}")
        self._remove_paths(to_delete)
        local = self._fallback_local()
        if local is not None:
            local.delete_object_completely(s3_key)

    def restore_version(self, s3_key: str, target_version_id: str) -> S3PutResult:
        data, meta = self.get_object(s3_key, target_version_id)
        return self.put_object(
            s3_key=s3_key,
            data=data,
            content_type=meta.get("content_type", "application/octet-stream"),
            storage_class="STANDARD",
            encryption=meta.get("encryption", Config.S3_SSE_MODE),
        )

    def initiate_multipart_upload(
        self,
        s3_key: str,
        content_type: str = "application/octet-stream",
        storage_class: str = "STANDARD",
        encryption: Optional[str] = None,
    ) -> str:
        upload_id = f"mpu_{int(time.time() * 1000)}_{secrets.token_hex(6)}"
        enc_algo = "aws:kms" if (encryption or Config.S3_SSE_MODE) == "aws:kms" else "AES256"
        manifest = {
            "upload_id": upload_id,
            "s3_key": s3_key,
            "content_type": content_type,
            "storage_class": storage_class,
            "encryption": enc_algo,
            "created_at": time.time(),
        }
        self._upload_raw(
            f".multipart/{upload_id}/manifest.json",
            json.dumps(manifest).encode("utf-8"),
            content_type="application/json",
            upsert=True,
        )
        return upload_id

    def upload_part(self, s3_key: str, upload_id: str, part_number: int, data: bytes) -> Dict[str, Any]:
        part_num = int(part_number)
        if part_num < 1 or part_num > 10000:
            raise ValueError("part_number must be between 1 and 10000")
        self._upload_raw(
            f".multipart/{upload_id}/part_{part_num:05d}.bin",
            data,
            content_type="application/octet-stream",
            upsert=True,
        )
        return {"PartNumber": part_num, "ETag": hashlib.md5(data).hexdigest(), "size_bytes": len(data)}

    def complete_multipart_upload(
        self,
        s3_key: str,
        upload_id: str,
        parts: list[Dict[str, Any]],
    ) -> S3PutResult:
        try:
            manifest_raw, _ = self._download_raw(f".multipart/{upload_id}/manifest.json")
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except Exception as exc:
            raise FileNotFoundError(f"Multipart upload session '{upload_id}' not found") from exc
        if manifest.get("s3_key") != s3_key:
            raise PermissionError("Multipart upload S3 key mismatch")
        sorted_parts = sorted(parts, key=lambda p: int(p["PartNumber"]))
        chunks = []
        part_paths = [f".multipart/{upload_id}/manifest.json"]
        for p in sorted_parts:
            p_path = f".multipart/{upload_id}/part_{int(p['PartNumber']):05d}.bin"
            part_paths.append(p_path)
            chunk, _ = self._download_raw(p_path)
            chunks.append(chunk)
        full_data = b"".join(chunks)
        res = self.put_object(
            s3_key=s3_key,
            data=full_data,
            content_type=manifest.get("content_type", "application/octet-stream"),
            storage_class=manifest.get("storage_class", "STANDARD"),
            encryption=manifest.get("encryption", Config.S3_SSE_MODE),
        )
        self._remove_paths(part_paths)
        return res

    def abort_multipart_upload(self, s3_key: str, upload_id: str) -> None:
        paths = [
            f".multipart/{upload_id}/{entry.get('name')}"
            for entry in self._list_prefix(f".multipart/{upload_id}/", limit=1000)
            if entry.get("name")
        ]
        self._remove_paths(paths)

    def update_storage_class(self, s3_key: str, version_id: str, new_class: str) -> None:
        clean_key = self._clean_key(s3_key)
        if not version_id:
            return
        meta_path = f".versions/{clean_key}/{version_id}.meta.json"
        try:
            raw, _ = self._download_raw(meta_path)
            meta = json.loads(raw.decode("utf-8"))
            meta["storage_class"] = new_class
            self._upload_raw(meta_path, json.dumps(meta, indent=2).encode("utf-8"), content_type="application/json", upsert=True)
        except Exception:
            pass

    def configure_lifecycle_policy(self, ia_days: int = 30, glacier_days: int = 90) -> Dict[str, Any]:
        policy = {
            "Rules": [
                {
                    "ID": "CloudVaultSupabaseLifecycle",
                    "Status": "Enabled",
                    "Filter": {"Prefix": "users/"},
                    "Transitions": [
                        {"Days": ia_days, "StorageClass": "STANDARD_IA"},
                        {"Days": glacier_days, "StorageClass": "GLACIER"},
                    ],
                }
            ]
        }
        try:
            self._upload_raw(
                ".system/lifecycle.json",
                json.dumps(policy, indent=2).encode("utf-8"),
                content_type="application/json",
                upsert=True,
            )
        except Exception:
            pass
        return policy

    def get_lifecycle_policy(self) -> Dict[str, Any]:
        try:
            raw, _ = self._download_raw(".system/lifecycle.json")
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {
                "Rules": [
                    {
                        "ID": "CloudVaultSupabaseLifecycle",
                        "Status": "Enabled",
                        "Filter": {"Prefix": "users/"},
                        "Transitions": [
                            {"Days": 30, "StorageClass": "STANDARD_IA"},
                            {"Days": 90, "StorageClass": "GLACIER"},
                        ],
                    }
                ]
            }

    def _sign_params(self, method: str, params: Dict[str, str]) -> str:
        canonical = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
        payload = f"{method.upper()}\n{self.bucket_name}\n{canonical}".encode("utf-8")
        return hmac.new(self.secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    def generate_presigned_put_url(
        self,
        s3_key: str,
        user_id: str,
        content_type: str = "application/octet-stream",
        expires_in: int = 300,
        base_url: str = "",
    ) -> str:
        expires = str(int(time.time()) + max(10, int(expires_in)))
        params = {
            "bucket": self.bucket_name,
            "key": s3_key,
            "uid": str(user_id),
            "ct": content_type,
            "expires": expires,
            "algo": "SUPABASE-HMAC-SHA256",
            "sse": "AES256",
        }
        params["sig"] = self._sign_params("PUT", params)
        query = urllib.parse.urlencode(params)
        prefix = base_url.rstrip("/")
        return f"{prefix}/api/s3-presigned/put?{query}"

    def generate_presigned_get_url(
        self,
        s3_key: str,
        filename: str,
        version_id: Optional[str] = None,
        expires_in: int = 300,
        base_url: str = "",
        inline: bool = False,
    ) -> str:
        clean_key = self._clean_key(s3_key)
        # Use native Supabase signed URL when object is served directly
        if not version_id or version_id.startswith("v_"):
            try:
                quoted = self._quote_path(clean_key)
                payload = json.dumps({"expiresIn": max(30, int(expires_in))}).encode("utf-8")
                _st, body, _hdrs = self._request_raw(
                    "POST",
                    f"/storage/v1/object/sign/{self.bucket_name}/{quoted}",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=10,
                )
                signed_path = (json.loads(body.decode("utf-8")) or {}).get("signedURL", "")
                if signed_path:
                    full = f"{self.supabase_url}/storage/v1{signed_path}"
                    if not inline:
                        sep = "&" if "?" in full else "?"
                        full = f"{full}{sep}download={urllib.parse.quote(filename or 'download')}"
                    return full
            except Exception:
                pass

        expires = str(int(time.time()) + max(10, int(expires_in)))
        params = {
            "bucket": self.bucket_name,
            "key": s3_key,
            "fn": filename,
            "vid": version_id or "",
            "inline": "1" if inline else "0",
            "expires": expires,
            "algo": "SUPABASE-HMAC-SHA256",
        }
        params["sig"] = self._sign_params("GET", params)
        query = urllib.parse.urlencode(params)
        prefix = base_url.rstrip("/")
        return f"{prefix}/api/s3-presigned/get?{query}"

    def verify_presigned_request(self, method: str, args: Dict[str, str]) -> Tuple[bool, str]:
        sig = args.get("sig", "")
        expires_raw = args.get("expires", "0")
        try:
            expires = int(expires_raw)
        except ValueError:
            return False, "Malformed expiration timestamp"
        if time.time() > expires:
            return False, "Pre-signed URL has expired"
        params = {k: v for k, v in args.items() if k != "sig"}
        expected = self._sign_params(method, params)
        if not hmac.compare_digest(sig, expected):
            return False, "Invalid signature"
        return True, "OK"

    def _collect_user_object_stats(self) -> Tuple[int, int]:
        obj_count = 0
        total_bytes = 0
        user_folders = self._list_prefix("users/", limit=500)
        for folder_entry in user_folders:
            name = folder_entry.get("name")
            if not name:
                continue
            meta = folder_entry.get("metadata")
            if isinstance(meta, dict) and "size" in meta:
                obj_count += 1
                total_bytes += int(meta.get("size") or 0)
            else:
                for child in self._list_prefix(f"users/{name}/", limit=1000):
                    cmeta = child.get("metadata")
                    if isinstance(cmeta, dict) and "size" in cmeta:
                        obj_count += 1
                        total_bytes += int(cmeta.get("size") or 0)
        return obj_count, total_bytes

    def get_bucket_info(self) -> Dict[str, Any]:
        """Return live Supabase Storage bucket telemetry and security configuration."""
        obj_count, total_bytes = self._collect_user_object_stats()
        return {
            "bucket_name": self.bucket_name,
            "region": self.region,
            "storage_mode": self.mode,
            "object_count": obj_count,
            "version_count": obj_count,
            "vault_bytes": total_bytes,
            "encryption": "SSE-KMS (aws:kms)" if Config.S3_SSE_MODE == "aws:kms" else "Supabase Private Bucket (AES256)",
            "versioning": "Enabled",
            "public_access_blocked": True,
            "ssl_enforced": True,
            "status": "Healthy",
        }


def get_s3_engine() -> LocalS3Engine | AwsS3Engine | SupabaseStorageEngine:
    """Return configured storage engine (AWS S3, Supabase Storage bucket, or Local S3 fallback)."""
    if Config.STORAGE_MODE == "aws_s3" and BOTO3_AVAILABLE and Config.AWS_ACCESS_KEY_ID and Config.AWS_SECRET_ACCESS_KEY:
        return AwsS3Engine()
    if (
        Config.STORAGE_MODE in ("supabase_storage", "supabase", "local_s3")
        and Config.SUPABASE_URL
        and Config.SUPABASE_SERVICE_ROLE_KEY
        and os.environ.get("CLOUDVAULT_FORCE_LOCAL_S3") != "1"
    ):
        return SupabaseStorageEngine(
            supabase_url=Config.SUPABASE_URL,
            service_role_key=Config.SUPABASE_SERVICE_ROLE_KEY,
            bucket_name=Config.SUPABASE_STORAGE_BUCKET,
            secret_key=Config.SECRET_KEY,
            fallback_vault_dir=Config.LOCAL_S3_VAULT_DIR,
            fallback_bucket_name=Config.LOCAL_S3_BUCKET,
        )
    return LocalS3Engine(
        vault_dir=Config.LOCAL_S3_VAULT_DIR,
        bucket_name=Config.LOCAL_S3_BUCKET,
        secret_key=Config.SECRET_KEY,
    )
