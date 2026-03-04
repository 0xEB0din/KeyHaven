"""Tests for domain models and key state machine."""

import pytest
from datetime import datetime, timedelta, timezone

from keyhaven.core.models import (
    KeyAlgorithm,
    KeyMaterial,
    KeyMetadata,
    KeyState,
    KeyType,
)


class TestKeyState:
    def test_active_can_deactivate(self):
        assert KeyState.ACTIVE.can_transition_to(KeyState.DEACTIVATED)

    def test_active_can_be_compromised(self):
        assert KeyState.ACTIVE.can_transition_to(KeyState.COMPROMISED)

    def test_active_can_be_destroyed(self):
        assert KeyState.ACTIVE.can_transition_to(KeyState.DESTROYED)

    def test_pre_active_can_activate(self):
        assert KeyState.PRE_ACTIVE.can_transition_to(KeyState.ACTIVE)

    def test_destroyed_is_terminal(self):
        assert not KeyState.DESTROYED.can_transition_to(KeyState.ACTIVE)
        assert not KeyState.DESTROYED.can_transition_to(KeyState.DEACTIVATED)

    def test_deactivated_cannot_reactivate(self):
        assert not KeyState.DEACTIVATED.can_transition_to(KeyState.ACTIVE)

    def test_compromised_can_only_destroy(self):
        assert KeyState.COMPROMISED.can_transition_to(KeyState.DESTROYED)
        assert not KeyState.COMPROMISED.can_transition_to(KeyState.ACTIVE)


class TestKeyAlgorithm:
    def test_symmetric_type(self):
        assert KeyAlgorithm.AES_256_GCM.key_type == KeyType.SYMMETRIC
        assert KeyAlgorithm.AES_128_GCM.key_type == KeyType.SYMMETRIC
        assert KeyAlgorithm.CHACHA20_POLY1305.key_type == KeyType.SYMMETRIC

    def test_asymmetric_type(self):
        assert KeyAlgorithm.RSA_2048.key_type == KeyType.ASYMMETRIC
        assert KeyAlgorithm.RSA_4096.key_type == KeyType.ASYMMETRIC
        assert KeyAlgorithm.EC_P256.key_type == KeyType.ASYMMETRIC

    def test_key_sizes(self):
        assert KeyAlgorithm.AES_256_GCM.key_size_bits == 256
        assert KeyAlgorithm.RSA_4096.key_size_bits == 4096
        assert KeyAlgorithm.EC_P384.key_size_bits == 384


class TestKeyMetadata:
    def test_defaults(self):
        meta = KeyMetadata()
        assert meta.state == KeyState.PRE_ACTIVE
        assert meta.key_id  # uuid should be populated
        assert meta.owner == "system"
        assert meta.rotation_count == 0

    def test_not_expired_when_no_expiry(self):
        meta = KeyMetadata()
        assert not meta.is_expired

    def test_expired_when_past_expiry(self):
        meta = KeyMetadata(expires_at=datetime.now(timezone.utc) - timedelta(hours=1))
        assert meta.is_expired

    def test_not_expired_when_future_expiry(self):
        meta = KeyMetadata(expires_at=datetime.now(timezone.utc) + timedelta(days=30))
        assert not meta.is_expired

    def test_to_dict_roundtrip(self):
        meta = KeyMetadata(alias="test-key", tags={"env": "prod"})
        d = meta.to_dict()
        assert d["alias"] == "test-key"
        assert d["tags"]["env"] == "prod"
        assert d["algorithm"] == "aes-256-gcm"


class TestKeyMaterial:
    def test_wipe_clears_bytes(self):
        material = KeyMaterial(
            metadata=KeyMetadata(),
            key_bytes=b"secret-key-data-here",
            private_bytes=b"private-data",
        )
        material.wipe()
        assert material.key_bytes == b""
        assert material.private_bytes is None
