"""
Abstract base provider — defines the contract every KMS backend must satisfy.

To add a new backend (e.g., HashiCorp Vault, GCP Cloud KMS), subclass
BaseProvider and implement every abstract method.
"""

from __future__ import annotations

import abc
from typing import Optional

from keyhaven.core.models import KeyMaterial, KeyMetadata


class BaseProvider(abc.ABC):
    """Provider interface for pluggable key storage backends."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Short identifier (e.g. 'local', 'aws-kms', 'azure-keyvault')."""
        ...

    # -- key generation / retrieval ------------------------------------

    @abc.abstractmethod
    def generate(self, metadata: KeyMetadata) -> KeyMaterial:
        """Generate and persist key material for the given metadata."""
        ...

    @abc.abstractmethod
    def get(self, key_id: str) -> Optional[KeyMaterial]:
        """Retrieve key material by ID, or None if absent."""
        ...

    @abc.abstractmethod
    def get_metadata(self, key_id: str) -> Optional[KeyMetadata]:
        """Retrieve only metadata (no secret material)."""
        ...

    @abc.abstractmethod
    def list_keys(self) -> list[KeyMetadata]:
        """Return metadata for every key known to this provider."""
        ...

    @abc.abstractmethod
    def resolve_alias(self, alias: str) -> Optional[KeyMetadata]:
        """Look up a key by its human-friendly alias."""
        ...

    # -- persistence ---------------------------------------------------

    @abc.abstractmethod
    def update_metadata(self, metadata: KeyMetadata) -> None:
        """Persist updated metadata fields (state, tags, etc.)."""
        ...

    @abc.abstractmethod
    def destroy_material(self, key_id: str) -> None:
        """Irreversibly destroy the secret material for the given key."""
        ...

    # -- crypto operations (provider-specific) -------------------------

    @abc.abstractmethod
    def encrypt(self, material: KeyMaterial, plaintext: bytes) -> bytes:
        """Encrypt plaintext using the given key material."""
        ...

    @abc.abstractmethod
    def decrypt(self, material: KeyMaterial, ciphertext: bytes) -> bytes:
        """Decrypt ciphertext using the given key material."""
        ...
