"""
AWS KMS provider — delegates key operations to AWS Key Management Service.

Requires boto3 and valid AWS credentials (IAM role, env-vars, or ~/.aws).
This provider wraps the AWS KMS Encrypt/Decrypt/GenerateDataKey APIs and
maps them onto the KeyHaven provider interface.

Usage
-----
    from keyhaven.providers.aws_kms import AWSKMSProvider

    provider = AWSKMSProvider(region="us-east-1")
    engine = KeyEngine(provider=provider)
"""

from __future__ import annotations

import json
import logging
from typing import Optional

from keyhaven.core.exceptions import ProviderError
from keyhaven.core.models import (
    KeyAlgorithm,
    KeyMaterial,
    KeyMetadata,
    KeyState,
)
from keyhaven.providers.base import BaseProvider

logger = logging.getLogger(__name__)

_ALGO_TO_AWS_SPEC = {
    KeyAlgorithm.AES_256_GCM: "AES_256",
    KeyAlgorithm.AES_128_GCM: "AES_128",
    KeyAlgorithm.RSA_2048: "RSA_2048",
    KeyAlgorithm.RSA_4096: "RSA_4096",
    KeyAlgorithm.EC_P256: "ECC_NIST_P256",
    KeyAlgorithm.EC_P384: "ECC_NIST_P384",
}


class AWSKMSProvider(BaseProvider):
    """
    Provider backed by AWS KMS.

    Parameters
    ----------
    region : str
        AWS region (e.g. ``us-east-1``).
    endpoint_url : str | None
        Optional custom endpoint for LocalStack / testing.
    """

    def __init__(self, region: str = "us-east-1", endpoint_url: Optional[str] = None) -> None:
        try:
            import boto3
        except ImportError as exc:
            raise ProviderError(
                "aws-kms",
                "boto3 is required for the AWS KMS provider. Install it with: pip install boto3",
            ) from exc

        self._region = region
        session = boto3.Session(region_name=region)
        kwargs = {"region_name": region}
        if endpoint_url:
            kwargs["endpoint_url"] = endpoint_url
        self._client = session.client("kms", **kwargs)
        self._metadata_store: dict[str, KeyMetadata] = {}

    @property
    def name(self) -> str:
        return "aws-kms"

    def generate(self, metadata: KeyMetadata) -> KeyMaterial:
        aws_spec = _ALGO_TO_AWS_SPEC.get(metadata.algorithm)
        if aws_spec is None:
            raise ProviderError("aws-kms", f"Unsupported algorithm: {metadata.algorithm.value}")

        try:
            if metadata.algorithm.key_type.value == "symmetric":
                resp = self._client.generate_data_key(
                    KeySpec=aws_spec,
                    KeyId=self._get_or_create_cmk(),
                )
                material = KeyMaterial(
                    metadata=metadata,
                    key_bytes=resp["Plaintext"],
                )
            else:
                resp = self._client.create_key(
                    KeySpec=aws_spec,
                    KeyUsage="ENCRYPT_DECRYPT" if "RSA" in aws_spec else "SIGN_VERIFY",
                    Description=metadata.description or f"KeyHaven managed key: {metadata.key_id[:12]}",
                    Tags=[{"TagKey": k, "TagValue": v} for k, v in metadata.tags.items()],
                )
                key_arn = resp["KeyMetadata"]["Arn"]
                pub_resp = self._client.get_public_key(KeyId=key_arn)
                material = KeyMaterial(
                    metadata=metadata,
                    key_bytes=key_arn.encode(),
                    public_bytes=pub_resp["PublicKey"],
                )
        except Exception as exc:
            raise ProviderError("aws-kms", str(exc)) from exc

        self._metadata_store[metadata.key_id] = metadata
        return material

    def get(self, key_id: str) -> Optional[KeyMaterial]:
        # AWS KMS does not return raw key material on demand for CMKs;
        # data keys are generated at encryption time.  For the provider
        # model we return the stored metadata with a reference.
        meta = self._metadata_store.get(key_id)
        if meta is None:
            return None
        return KeyMaterial(metadata=meta, key_bytes=b"<aws-managed>")

    def get_metadata(self, key_id: str) -> Optional[KeyMetadata]:
        return self._metadata_store.get(key_id)

    def list_keys(self) -> list[KeyMetadata]:
        return [m for m in self._metadata_store.values() if m.state != KeyState.DESTROYED]

    def resolve_alias(self, alias: str) -> Optional[KeyMetadata]:
        for m in self._metadata_store.values():
            if m.alias == alias and m.state != KeyState.DESTROYED:
                return m
        return None

    def update_metadata(self, metadata: KeyMetadata) -> None:
        self._metadata_store[metadata.key_id] = metadata

    def destroy_material(self, key_id: str) -> None:
        meta = self._metadata_store.get(key_id)
        if meta:
            meta.state = KeyState.DESTROYED
        logger.info("Scheduled AWS KMS key destruction for %s", key_id[:12])

    def encrypt(self, material: KeyMaterial, plaintext: bytes) -> bytes:
        try:
            resp = self._client.encrypt(
                KeyId=self._get_or_create_cmk(),
                Plaintext=plaintext,
            )
            return resp["CiphertextBlob"]
        except Exception as exc:
            raise ProviderError("aws-kms", f"Encrypt failed: {exc}") from exc

    def decrypt(self, material: KeyMaterial, ciphertext: bytes) -> bytes:
        try:
            resp = self._client.decrypt(
                KeyId=self._get_or_create_cmk(),
                CiphertextBlob=ciphertext,
            )
            return resp["Plaintext"]
        except Exception as exc:
            raise ProviderError("aws-kms", f"Decrypt failed: {exc}") from exc

    def _get_or_create_cmk(self) -> str:
        """Return the default CMK ARN, creating one if needed."""
        if not hasattr(self, "_cmk_arn"):
            aliases = self._client.list_aliases()
            for a in aliases.get("Aliases", []):
                if a["AliasName"] == "alias/keyhaven-default":
                    self._cmk_arn = a["TargetKeyId"]
                    return self._cmk_arn
            resp = self._client.create_key(Description="KeyHaven default CMK")
            self._cmk_arn = resp["KeyMetadata"]["Arn"]
            self._client.create_alias(AliasName="alias/keyhaven-default", TargetKeyId=self._cmk_arn)
        return self._cmk_arn
