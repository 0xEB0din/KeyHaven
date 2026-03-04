"""
Azure Key Vault provider — delegates key operations to Azure Key Vault.

Requires azure-identity and azure-keyvault-keys packages.
Authenticates via DefaultAzureCredential (managed identity, CLI, env-vars).

Usage
-----
    from keyhaven.providers.azure_keyvault import AzureKeyVaultProvider

    provider = AzureKeyVaultProvider(vault_url="https://my-vault.vault.azure.net")
    engine = KeyEngine(provider=provider)
"""

from __future__ import annotations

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

_ALGO_TO_AZURE = {
    KeyAlgorithm.RSA_2048: ("RSA", 2048),
    KeyAlgorithm.RSA_4096: ("RSA", 4096),
    KeyAlgorithm.EC_P256: ("EC", "P-256"),
    KeyAlgorithm.EC_P384: ("EC", "P-384"),
}


class AzureKeyVaultProvider(BaseProvider):
    """
    Provider backed by Azure Key Vault.

    Parameters
    ----------
    vault_url : str
        Full vault URL, e.g. ``https://my-vault.vault.azure.net``.
    """

    def __init__(self, vault_url: str) -> None:
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.keys import KeyClient
            from azure.keyvault.keys.crypto import CryptographyClient
        except ImportError as exc:
            raise ProviderError(
                "azure-keyvault",
                "azure-identity and azure-keyvault-keys are required. "
                "Install with: pip install azure-identity azure-keyvault-keys",
            ) from exc

        self._vault_url = vault_url
        credential = DefaultAzureCredential()
        self._key_client = KeyClient(vault_url=vault_url, credential=credential)
        self._credential = credential
        self._metadata_store: dict[str, KeyMetadata] = {}
        self._azure_key_map: dict[str, str] = {}  # key_id -> azure key name

    @property
    def name(self) -> str:
        return "azure-keyvault"

    def generate(self, metadata: KeyMetadata) -> KeyMaterial:
        azure_params = _ALGO_TO_AZURE.get(metadata.algorithm)
        if azure_params is None:
            raise ProviderError(
                "azure-keyvault",
                f"Algorithm {metadata.algorithm.value} is not directly supported by Azure Key Vault. "
                "Symmetric keys in Azure require Managed HSM tier.",
            )

        key_type, size_or_curve = azure_params
        key_name = f"kh-{metadata.key_id[:12]}"

        try:
            if key_type == "RSA":
                azure_key = self._key_client.create_rsa_key(key_name, size=size_or_curve)
            else:
                azure_key = self._key_client.create_ec_key(key_name, curve=size_or_curve)
        except Exception as exc:
            raise ProviderError("azure-keyvault", str(exc)) from exc

        self._azure_key_map[metadata.key_id] = key_name
        self._metadata_store[metadata.key_id] = metadata

        return KeyMaterial(
            metadata=metadata,
            key_bytes=azure_key.id.encode(),
            public_bytes=None,
        )

    def get(self, key_id: str) -> Optional[KeyMaterial]:
        meta = self._metadata_store.get(key_id)
        if meta is None:
            return None
        return KeyMaterial(metadata=meta, key_bytes=b"<azure-managed>")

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
        key_name = self._azure_key_map.get(key_id)
        if key_name:
            try:
                poller = self._key_client.begin_delete_key(key_name)
                poller.result()
                self._key_client.purge_deleted_key(key_name)
            except Exception as exc:
                logger.warning("Azure Key Vault deletion for %s: %s", key_id[:12], exc)
        meta = self._metadata_store.get(key_id)
        if meta:
            meta.state = KeyState.DESTROYED

    def encrypt(self, material: KeyMaterial, plaintext: bytes) -> bytes:
        key_name = self._azure_key_map.get(material.metadata.key_id)
        if not key_name:
            raise ProviderError("azure-keyvault", "Key reference not found")

        try:
            from azure.keyvault.keys.crypto import CryptographyClient, EncryptionAlgorithm

            crypto_client = CryptographyClient(
                self._key_client.get_key(key_name),
                credential=self._credential,
            )
            result = crypto_client.encrypt(EncryptionAlgorithm.rsa_oaep_256, plaintext)
            return result.ciphertext
        except Exception as exc:
            raise ProviderError("azure-keyvault", f"Encrypt failed: {exc}") from exc

    def decrypt(self, material: KeyMaterial, ciphertext: bytes) -> bytes:
        key_name = self._azure_key_map.get(material.metadata.key_id)
        if not key_name:
            raise ProviderError("azure-keyvault", "Key reference not found")

        try:
            from azure.keyvault.keys.crypto import CryptographyClient, EncryptionAlgorithm

            crypto_client = CryptographyClient(
                self._key_client.get_key(key_name),
                credential=self._credential,
            )
            result = crypto_client.decrypt(EncryptionAlgorithm.rsa_oaep_256, ciphertext)
            return result.plaintext
        except Exception as exc:
            raise ProviderError("azure-keyvault", f"Decrypt failed: {exc}") from exc
