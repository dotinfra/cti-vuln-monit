"""Object Storage (Tier C) - Scaleway S3-compatible endpoint (fr-par), lazy boto3."""

from __future__ import annotations

import logging
from pathlib import Path

from ..config import Settings, get_settings

logger = logging.getLogger(__name__)


class ObjectStorage:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self._client = None

    @property
    def client(self):
        if self._client is None:
            import boto3

            self._client = boto3.client(
                "s3",
                endpoint_url=self.settings.s3_endpoint,
                aws_access_key_id=self.settings.s3_access_key,
                aws_secret_access_key=self.settings.s3_secret_key,
                region_name="fr-par",
            )
        return self._client

    def put_bytes(self, key: str, data: bytes) -> str:
        self.client.put_object(Bucket=self.settings.s3_bucket, Key=key, Body=data)
        return key

    def get_bytes(self, key: str) -> bytes:
        return self.client.get_object(Bucket=self.settings.s3_bucket, Key=key)["Body"].read()

    def get_stream(self, key: str):
        """Unread body of an object, for streaming decompression of cold bundles."""
        return self.client.get_object(Bucket=self.settings.s3_bucket, Key=key)["Body"]

    def put_file(self, path: str | Path, key: str) -> str:
        return self.put_bytes(key, Path(path).read_bytes())

    def list_keys(self, prefix: str) -> list[str]:
        paginator = self.client.get_paginator("list_objects_v2")
        keys: list[str] = []
        for page in paginator.paginate(Bucket=self.settings.s3_bucket, Prefix=prefix):
            keys.extend(item["Key"] for item in page.get("Contents", []))
        return keys

    def delete_key(self, key: str) -> None:
        self.client.delete_object(Bucket=self.settings.s3_bucket, Key=key)
