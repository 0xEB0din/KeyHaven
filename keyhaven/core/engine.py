"""
KeyEngine — the central orchestrator for all key-management operations.

It delegates cryptographic work to a *provider* (local, AWS, Azure …)
while owning the lifecycle state-machine, audit trail, and rotation logic.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from keyhaven.core.exceptions import (
    KeyExpiredError,
    KeyNotFoundError,
    KeyStateError,
)
from keyhaven.core.models import (
    KeyAlgorithm,
    KeyMaterial,
    KeyMetadata,
    KeyState,
)
from keyhaven.providers.base import BaseProvider
from keyhaven.audit.logger import AuditLogger

logger = logging.getLogger(__name__)


class KeyEngine:
    """
    High-level API surface for KeyHaven.

    Parameters
    ----------
    provider : BaseProvider
        Backend that actually stores / generates key material.
    audit_logger : AuditLogger | None
        Optional structured audit sink (defaults to a no-op logger).
    """

    def __init__(
        self,
        provider: BaseProvider,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self._provider = provider
        self._audit = audit_logger or AuditLogger()

    # -- key generation ------------------------------------------------

    def generate_key(
        self,
        algorithm: KeyAlgorithm = KeyAlgorithm.AES_256_GCM,
        alias: Optional[str] = None,
        owner: str = "system",
        ttl_days: Optional[int] = None,
        tags: Optional[dict[str, str]] = None,
        description: str = "",
        auto_activate: bool = True,
    ) -> KeyMetadata:
        """Create a new cryptographic key and persist it via the provider."""
        expires_at = None
        if ttl_days is not None:
            expires_at = datetime.now(timezone.utc) + timedelta(days=ttl_days)

        metadata = KeyMetadata(
            alias=alias,
            algorithm=algorithm,
            provider=self._provider.name,
            owner=owner,
            expires_at=expires_at,
            tags=tags or {},
            description=description,
        )

        self._provider.generate(metadata)

        if auto_activate:
            metadata.state = KeyState.ACTIVE
            metadata.activated_at = datetime.now(timezone.utc)
            self._provider.update_metadata(metadata)

        self._audit.log(
            action="generate_key",
            key_id=metadata.key_id,
            detail=f"algorithm={algorithm.value} provider={self._provider.name}",
        )
        logger.info("Generated key %s (%s)", metadata.key_id[:12], algorithm.value)
        return metadata

    # -- retrieval -----------------------------------------------------

    def get_key(self, key_id: str) -> KeyMaterial:
        """Retrieve key material by ID.  Raises on expired or destroyed keys."""
        material = self._provider.get(key_id)
        if material is None:
            raise KeyNotFoundError(key_id)
        if material.metadata.state == KeyState.DESTROYED:
            raise KeyNotFoundError(key_id)
        if material.metadata.is_expired:
            raise KeyExpiredError(key_id)

        self._audit.log(action="get_key", key_id=key_id)
        return material

    def get_metadata(self, key_id: str) -> KeyMetadata:
        meta = self._provider.get_metadata(key_id)
        if meta is None:
            raise KeyNotFoundError(key_id)
        return meta

    def list_keys(
        self,
        state: Optional[KeyState] = None,
        algorithm: Optional[KeyAlgorithm] = None,
        owner: Optional[str] = None,
        tag_filter: Optional[dict[str, str]] = None,
    ) -> list[KeyMetadata]:
        """List keys with optional filters."""
        keys = self._provider.list_keys()
        if state is not None:
            keys = [k for k in keys if k.state == state]
        if algorithm is not None:
            keys = [k for k in keys if k.algorithm == algorithm]
        if owner is not None:
            keys = [k for k in keys if k.owner == owner]
        if tag_filter:
            keys = [
                k for k in keys
                if all(k.tags.get(tk) == tv for tk, tv in tag_filter.items())
            ]
        return keys

    def resolve_alias(self, alias: str) -> Optional[KeyMetadata]:
        """Resolve a human-friendly alias to key metadata."""
        return self._provider.resolve_alias(alias)

    # -- lifecycle state transitions -----------------------------------

    def activate(self, key_id: str) -> KeyMetadata:
        return self._transition(key_id, KeyState.ACTIVE)

    def deactivate(self, key_id: str) -> KeyMetadata:
        return self._transition(key_id, KeyState.DEACTIVATED)

    def mark_compromised(self, key_id: str) -> KeyMetadata:
        return self._transition(key_id, KeyState.COMPROMISED)

    def destroy(self, key_id: str) -> KeyMetadata:
        meta = self._transition(key_id, KeyState.DESTROYED)
        self._provider.destroy_material(key_id)
        return meta

    def _transition(self, key_id: str, target: KeyState) -> KeyMetadata:
        meta = self.get_metadata(key_id)
        if not meta.state.can_transition_to(target):
            raise KeyStateError(key_id, meta.state.value, target.value)

        previous = meta.state
        meta.state = target
        if target == KeyState.ACTIVE and meta.activated_at is None:
            meta.activated_at = datetime.now(timezone.utc)
        self._provider.update_metadata(meta)

        self._audit.log(
            action="state_transition",
            key_id=key_id,
            detail=f"{previous.value} -> {target.value}",
        )
        logger.info("Key %s transitioned %s -> %s", key_id[:12], previous.value, target.value)
        return meta

    # -- encryption / decryption (delegated to provider) ---------------

    def encrypt(self, key_id: str, plaintext: bytes) -> bytes:
        """Encrypt plaintext using the referenced key."""
        material = self.get_key(key_id)
        if material.metadata.state != KeyState.ACTIVE:
            raise KeyStateError(key_id, material.metadata.state.value, "encrypt requires ACTIVE")
        ciphertext = self._provider.encrypt(material, plaintext)
        self._audit.log(action="encrypt", key_id=key_id, detail=f"size={len(plaintext)}")
        return ciphertext

    def decrypt(self, key_id: str, ciphertext: bytes) -> bytes:
        """Decrypt ciphertext using the referenced key."""
        material = self.get_key(key_id)
        plaintext = self._provider.decrypt(material, ciphertext)
        self._audit.log(action="decrypt", key_id=key_id, detail=f"size={len(ciphertext)}")
        return plaintext

    # -- rotation ------------------------------------------------------

    def rotate_key(self, key_id: str, ttl_days: Optional[int] = None) -> KeyMetadata:
        """
        Rotate a key: generate a successor, deactivate the old one.

        The new key inherits alias, tags, and owner from the original.
        """
        old_meta = self.get_metadata(key_id)
        new_meta = self.generate_key(
            algorithm=old_meta.algorithm,
            alias=old_meta.alias,
            owner=old_meta.owner,
            ttl_days=ttl_days,
            tags=old_meta.tags,
            description=f"Rotated from {key_id[:12]}",
        )
        new_meta.rotated_from = key_id
        new_meta.rotation_count = old_meta.rotation_count + 1
        self._provider.update_metadata(new_meta)

        # deactivate the predecessor
        self.deactivate(key_id)

        self._audit.log(
            action="rotate_key",
            key_id=new_meta.key_id,
            detail=f"predecessor={key_id[:12]} rotation_count={new_meta.rotation_count}",
        )
        logger.info(
            "Rotated key %s -> %s (count=%d)",
            key_id[:12], new_meta.key_id[:12], new_meta.rotation_count,
        )
        return new_meta

    # -- expiration sweep ----------------------------------------------

    def sweep_expired(self) -> list[KeyMetadata]:
        """Deactivate all keys that have passed their expiry timestamp."""
        expired: list[KeyMetadata] = []
        for meta in self.list_keys(state=KeyState.ACTIVE):
            if meta.is_expired:
                self.deactivate(meta.key_id)
                expired.append(meta)
                self._audit.log(
                    action="auto_deactivate_expired",
                    key_id=meta.key_id,
                )
        if expired:
            logger.info("Deactivated %d expired key(s)", len(expired))
        return expired
