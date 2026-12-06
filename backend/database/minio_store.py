"""
backend/database/minio_store.py

S3-compatible MinIO object storage manager for NetrIQ forensic evidence:
- Stores PCAP binaries and forensic artifacts outside PostgreSQL/ClickHouse.
- Runs blocking boto3 calls off FastAPI's event loop via asyncio.to_thread().
- Fails loudly on missing/unreachable storage when MINIO_ENABLED=true so evidence
  preservation is never silently faked.
"""

import asyncio
import os
from typing import Any, Optional

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError

from backend.config.database import get_database_settings
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class EvidenceStorageError(RuntimeError):
    """Raised when MinIO/S3 evidence storage fails an upload, download, or bucket check."""


class MinioManager:
    """Async wrapper around boto3 S3 API for MinIO evidence storage."""

    client: Optional[Any] = None
    bucket: str = "netriq-evidence"
    _enabled: bool = False

    @classmethod
    async def connect(cls, client_override: Optional[Any] = None, bucket_override: Optional[str] = None) -> bool:
        settings = get_database_settings()
        if client_override is not None:
            cls.client = client_override
            cls.bucket = bucket_override or os.getenv("MINIO_BUCKET", settings.minio_bucket)
            cls._enabled = True
            return True

        enabled = os.getenv("MINIO_ENABLED", str(settings.minio_enabled)).lower() in ("true", "1", "yes")
        cls._enabled = enabled
        cls.bucket = bucket_override or os.getenv("MINIO_BUCKET", settings.minio_bucket)
        if not enabled:
            logger.info("[MinioManager] MINIO_ENABLED=false; MinIO evidence backend inactive.")
            return False

        endpoint = os.getenv("MINIO_ENDPOINT", settings.minio_endpoint)
        access_key = os.getenv("MINIO_ACCESS_KEY", settings.minio_access_key)
        secret_key = os.getenv("MINIO_SECRET_KEY", settings.minio_secret_key)
        region = os.getenv("MINIO_REGION", settings.minio_region)
        use_ssl = os.getenv("MINIO_SECURE", str(settings.minio_secure)).lower() in ("true", "1", "yes") or endpoint.startswith("https://")

        try:
            def _open():
                c = boto3.client(
                    "s3",
                    endpoint_url=endpoint,
                    aws_access_key_id=access_key,
                    aws_secret_access_key=secret_key,
                    region_name=region,
                    use_ssl=use_ssl,
                    config=Config(signature_version="s3v4", connect_timeout=5, read_timeout=15),
                )
                try:
                    c.head_bucket(Bucket=cls.bucket)
                except ClientError as ce:
                    code = str(ce.response.get("Error", {}).get("Code", ""))
                    status_code = ce.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                    if code in ("404", "NoSuchBucket", "NotFound") or status_code == 404:
                        c.create_bucket(Bucket=cls.bucket)
                    else:
                        raise
                return c

            cls.client = await asyncio.to_thread(_open)
            logger.info(f"[MinioManager] Connected to MinIO/S3 bucket '{cls.bucket}' ({endpoint}).")
            return True
        except Exception as exc:
            cls.client = None
            logger.warning(f"[MinioManager] MinIO unavailable ({exc}); evidence uploads will fail safely.")
            return False

    @classmethod
    async def close(cls) -> None:
        cls.client = None
        cls._enabled = False

    @classmethod
    def is_enabled(cls) -> bool:
        return cls._enabled

    @classmethod
    def is_connected(cls) -> bool:
        return cls.client is not None

    @classmethod
    async def health_check(cls) -> bool:
        if cls.client is None:
            return False
        try:
            await asyncio.to_thread(cls.client.head_bucket, Bucket=cls.bucket)
            return True
        except Exception as exc:
            logger.warning(f"[MinioManager] Health check failed: {exc}")
            return False

    @classmethod
    async def put_object(
        cls,
        object_key: str,
        data: bytes,
        content_type: str = "application/vnd.tcpdump.pcap",
        metadata: Optional[dict] = None,
    ) -> str:
        if cls.client is None:
            raise EvidenceStorageError("MinIO client is not connected; cannot store evidence object.")
        try:
            await asyncio.to_thread(
                cls.client.put_object,
                Bucket=cls.bucket,
                Key=object_key,
                Body=data,
                ContentType=content_type,
                Metadata={str(k): str(v) for k, v in (metadata or {}).items()},
            )
            return object_key
        except Exception as exc:
            raise EvidenceStorageError(f"Failed to upload evidence '{object_key}' to MinIO: {exc}") from exc

    @classmethod
    async def get_object(cls, object_key: str) -> bytes:
        if cls.client is None:
            raise EvidenceStorageError("MinIO client is not connected; cannot retrieve evidence object.")
        try:
            def _fetch() -> bytes:
                resp = cls.client.get_object(Bucket=cls.bucket, Key=object_key)
                body = resp["Body"]
                try:
                    return body.read()
                finally:
                    if hasattr(body, "close"):
                        body.close()

            return await asyncio.to_thread(_fetch)
        except Exception as exc:
            raise EvidenceStorageError(f"Failed to read evidence '{object_key}' from MinIO: {exc}") from exc
