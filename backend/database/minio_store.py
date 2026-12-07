"""
backend/database/minio_store.py

S3-compatible MinIO object storage manager for NetrIQ forensic evidence:
- Stores PCAP binaries and forensic artifacts outside PostgreSQL/ClickHouse.
- Runs blocking boto3 calls off FastAPI's event loop via asyncio.to_thread().
- Fails loudly on missing/unreachable storage when MINIO_ENABLED=true so evidence
  preservation is never silently faked.
"""

import asyncio
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError

from backend.config.database import get_database_settings
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class EvidenceStorageError(RuntimeError):
    """Raised when MinIO/S3 evidence storage fails an upload, download, or bucket check."""


class _LocalS3Body:
    def __init__(self, data: bytes):
        self._data = data

    def read(self) -> bytes:
        return self._data

    def close(self) -> None:
        return None


class LocalDiskS3Client:
    """
    Free, persistent local S3-compatible disk object store for Windows/dev.
    Implements head_bucket, create_bucket, put_object, and get_object so
    MinioManager and EvidenceService persist PCAPs & forensic artifacts on disk
    without requiring Docker or paid MinIO licenses.
    """

    def __init__(self, base_dir: str):
        self._root = Path(base_dir).resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _bucket_dir(self, bucket: str) -> Path:
        safe_bucket = bucket.strip().replace("\\", "/")
        if not safe_bucket or "/" in safe_bucket or ".." in safe_bucket:
            raise ValueError(f"Invalid bucket name: {bucket}")
        return (self._root / safe_bucket).resolve()

    def _object_path(self, bucket: str, key: str) -> Path:
        bucket_dir = self._bucket_dir(bucket)
        rel = key.lstrip("/\\").replace("\\", "/")
        target = (bucket_dir / rel).resolve()
        if not target.is_relative_to(bucket_dir):
            raise EvidenceStorageError(f"Unsafe object key traversal rejected: {key}")
        return target

    def head_bucket(self, Bucket: str) -> Dict[str, Any]:
        bdir = self._bucket_dir(Bucket)
        if not bdir.is_dir():
            raise ClientError({"Error": {"Code": "404", "Message": "NoSuchBucket"}}, "HeadBucket")
        return {}

    def create_bucket(self, Bucket: str) -> Dict[str, Any]:
        bdir = self._bucket_dir(Bucket)
        bdir.mkdir(parents=True, exist_ok=True)
        return {}

    def put_object(
        self,
        Bucket: str,
        Key: str,
        Body: bytes,
        ContentType: str = "application/octet-stream",
        Metadata: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        self.create_bucket(Bucket)
        obj_path = self._object_path(Bucket, Key)
        obj_path.parent.mkdir(parents=True, exist_ok=True)
        payload = bytes(Body)
        obj_path.write_bytes(payload)

        meta_path = (self._bucket_dir(Bucket) / ".meta" / (Key.lstrip("/\\").replace("\\", "/") + ".json")).resolve()
        if meta_path.is_relative_to(self._bucket_dir(Bucket)):
            meta_path.parent.mkdir(parents=True, exist_ok=True)
            meta_path.write_text(
                json.dumps({"content_type": ContentType, "metadata": Metadata or {}}),
                encoding="utf-8",
            )
        return {"ETag": hashlib.md5(payload).hexdigest()}

    def get_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        obj_path = self._object_path(Bucket, Key)
        if not obj_path.is_file():
            raise ClientError({"Error": {"Code": "NoSuchKey", "Message": f"Missing object {Key}"}}, "GetObject")
        return {"Body": _LocalS3Body(obj_path.read_bytes())}

    def delete_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        obj_path = self._object_path(Bucket, Key)
        if obj_path.is_file():
            obj_path.unlink()
        meta_path = (self._bucket_dir(Bucket) / ".meta" / (Key.lstrip("/\\").replace("\\", "/") + ".json")).resolve()
        if meta_path.is_relative_to(self._bucket_dir(Bucket)) and meta_path.is_file():
            meta_path.unlink()
        return {}

    def list_objects_v2(self, Bucket: str, Prefix: str = "") -> Dict[str, Any]:
        bdir = self._bucket_dir(Bucket)
        if not bdir.is_dir():
            return {"Contents": []}
        contents = []
        clean_prefix = Prefix.lstrip("/\\").replace("\\", "/")
        for p in sorted(bdir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(bdir).as_posix()
            if rel.startswith(".meta/"):
                continue
            if not clean_prefix or rel.startswith(clean_prefix):
                contents.append({"Key": rel, "Size": p.stat().st_size})
        return {"Contents": contents}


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

        engine_mode = os.getenv("MINIO_ENGINE", settings.minio_engine).lower()
        local_dir = os.getenv("MINIO_LOCAL_DIR", settings.minio_local_dir)
        endpoint = os.getenv("MINIO_ENDPOINT", settings.minio_endpoint)

        if engine_mode == "local":
            try:
                def _open_local():
                    c = LocalDiskS3Client(local_dir)
                    c.create_bucket(cls.bucket)
                    return c

                cls.client = await asyncio.to_thread(_open_local)
                logger.info(f"[MinioManager] Connected local persistent evidence store '{cls.bucket}' ({local_dir}).")
                return True
            except Exception as exc:
                cls.client = None
                logger.warning(f"[MinioManager] Local evidence store failed ({exc}); evidence uploads will fail safely.")
                return False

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
            if engine_mode == "auto" and ("localhost" in endpoint or "127.0.0.1" in endpoint):
                try:
                    def _open_local_fallback():
                        c = LocalDiskS3Client(local_dir)
                        c.create_bucket(cls.bucket)
                        return c

                    cls.client = await asyncio.to_thread(_open_local_fallback)
                    logger.info(
                        f"[MinioManager] Local MinIO HTTP endpoint unavailable ({exc}); "
                        f"using persistent local S3 disk store '{cls.bucket}' ({local_dir})."
                    )
                    return True
                except Exception as local_exc:
                    logger.warning(f"[MinioManager] Local disk fallback failed ({local_exc}).")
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

    @classmethod
    async def delete_object(cls, object_key: str) -> bool:
        if cls.client is None:
            raise EvidenceStorageError("MinIO client is not connected; cannot delete evidence object.")
        try:
            if hasattr(cls.client, "delete_object"):
                await asyncio.to_thread(cls.client.delete_object, Bucket=cls.bucket, Key=object_key)
                return True
            return False
        except Exception as exc:
            raise EvidenceStorageError(f"Failed to delete evidence '{object_key}' from MinIO: {exc}") from exc

    @classmethod
    async def list_objects(cls, prefix: str = "") -> list[str]:
        if cls.client is None:
            return []
        try:
            if hasattr(cls.client, "list_objects_v2"):
                resp = await asyncio.to_thread(cls.client.list_objects_v2, Bucket=cls.bucket, Prefix=prefix)
                return [item["Key"] for item in resp.get("Contents", []) if "Key" in item]
            return []
        except Exception as exc:
            logger.warning(f"[MinioManager] list_objects failed: {exc}")
            return []
