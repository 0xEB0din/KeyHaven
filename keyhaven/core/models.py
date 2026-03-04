"""
Domain models for cryptographic key lifecycle management.

Follows NIST SP 800-57 key state taxonomy:
  Pre-Active -> Active -> Deactivated -> Compromised / Destroyed
"""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


class KeyState(str, enum.Enum):
    """NIST SP 800-57 compliant key states."""

    PRE_ACTIVE = "pre_active"
    ACTIVE = "active"
    DEACTIVATED = "deactivated"
    COMPROMISED = "compromised"
    DESTROYED = "destroyed"

    # valid transitions
    _transitions = None  # populated below

    def can_transition_to(self, target: KeyState) -> bool:
        return target in _VALID_TRANSITIONS.get(self, set())


_VALID_TRANSITIONS: dict[KeyState, set[KeyState]] = {
    KeyState.PRE_ACTIVE: {KeyState.ACTIVE, KeyState.DESTROYED},
    KeyState.ACTIVE: {KeyState.DEACTIVATED, KeyState.COMPROMISED, KeyState.DESTROYED},
    KeyState.DEACTIVATED: {KeyState.COMPROMISED, KeyState.DESTROYED},
    KeyState.COMPROMISED: {KeyState.DESTROYED},
    KeyState.DESTROYED: set(),
}


class KeyType(str, enum.Enum):
    SYMMETRIC = "symmetric"
    ASYMMETRIC = "asymmetric"


class KeyAlgorithm(str, enum.Enum):
    AES_256_GCM = "aes-256-gcm"
    AES_128_GCM = "aes-128-gcm"
    CHACHA20_POLY1305 = "chacha20-poly1305"
    RSA_2048 = "rsa-2048"
    RSA_4096 = "rsa-4096"
    EC_P256 = "ec-p256"
    EC_P384 = "ec-p384"

    @property
    def key_type(self) -> KeyType:
        if self.value.startswith(("aes", "chacha")):
            return KeyType.SYMMETRIC
        return KeyType.ASYMMETRIC

    @property
    def key_size_bits(self) -> int:
        sizes = {
            "aes-256-gcm": 256,
            "aes-128-gcm": 128,
            "chacha20-poly1305": 256,
            "rsa-2048": 2048,
            "rsa-4096": 4096,
            "ec-p256": 256,
            "ec-p384": 384,
        }
        return sizes[self.value]


@dataclass
class KeyMetadata:
    """Immutable descriptor that travels with the key throughout its lifecycle."""

    key_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    alias: Optional[str] = None
    algorithm: KeyAlgorithm = KeyAlgorithm.AES_256_GCM
    state: KeyState = KeyState.PRE_ACTIVE
    provider: str = "local"
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    activated_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    rotated_from: Optional[str] = None
    rotation_count: int = 0
    owner: str = "system"
    tags: dict[str, str] = field(default_factory=dict)
    description: str = ""

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return datetime.now(timezone.utc) >= self.expires_at

    @property
    def key_type(self) -> KeyType:
        return self.algorithm.key_type

    def to_dict(self) -> dict:
        return {
            "key_id": self.key_id,
            "alias": self.alias,
            "algorithm": self.algorithm.value,
            "state": self.state.value,
            "key_type": self.key_type.value,
            "provider": self.provider,
            "created_at": self.created_at.isoformat(),
            "activated_at": self.activated_at.isoformat() if self.activated_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "rotated_from": self.rotated_from,
            "rotation_count": self.rotation_count,
            "owner": self.owner,
            "tags": self.tags,
            "description": self.description,
        }


@dataclass
class KeyMaterial:
    """
    Wraps raw key bytes with metadata.

    The `private_bytes` field is only populated for asymmetric keys.
    Symmetric keys store material in `key_bytes`.
    """

    metadata: KeyMetadata
    key_bytes: bytes
    private_bytes: Optional[bytes] = None  # asymmetric private key (PEM)
    public_bytes: Optional[bytes] = None   # asymmetric public key (PEM)

    def wipe(self) -> None:
        """Best-effort in-memory secret erasure."""
        length = len(self.key_bytes)
        # overwrite then release
        self.key_bytes = b"\x00" * length
        if self.private_bytes:
            self.private_bytes = b"\x00" * len(self.private_bytes)
        self.key_bytes = b""
        self.private_bytes = None
