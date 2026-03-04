"""Tests for KeyEngine — lifecycle, rotation, and encryption."""

import os
import pytest
import tempfile
from datetime import datetime, timedelta, timezone

from keyhaven.core.engine import KeyEngine
from keyhaven.core.exceptions import KeyExpiredError, KeyNotFoundError, KeyStateError
from keyhaven.core.models import KeyAlgorithm, KeyMetadata, KeyState
from keyhaven.audit.logger import AuditLogger
from keyhaven.providers.local import LocalProvider


@pytest.fixture
def tmp_vault(tmp_path):
    vault_db = tmp_path / "test.vault.db"
    audit_db = tmp_path / "test.audit.db"
    return vault_db, audit_db


@pytest.fixture
def engine(tmp_vault):
    vault_db, audit_db = tmp_vault
    provider = LocalProvider(vault_path=vault_db, master_passphrase="test-passphrase-32chars!!")
    audit = AuditLogger(db_path=audit_db)
    return KeyEngine(provider=provider, audit_logger=audit)


class TestKeyGeneration:
    def test_generate_aes256(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.AES_256_GCM)
        assert meta.algorithm == KeyAlgorithm.AES_256_GCM
        assert meta.state == KeyState.ACTIVE
        assert meta.key_id

    def test_generate_with_alias(self, engine):
        meta = engine.generate_key(alias="my-test-key")
        assert meta.alias == "my-test-key"

    def test_generate_with_ttl(self, engine):
        meta = engine.generate_key(ttl_days=30)
        assert meta.expires_at is not None
        assert meta.expires_at > datetime.now(timezone.utc)

    def test_generate_rsa(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.RSA_2048)
        assert meta.algorithm == KeyAlgorithm.RSA_2048

    def test_generate_ec(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.EC_P256)
        assert meta.algorithm == KeyAlgorithm.EC_P256

    def test_generate_chacha20(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.CHACHA20_POLY1305)
        assert meta.algorithm == KeyAlgorithm.CHACHA20_POLY1305


class TestKeyRetrieval:
    def test_get_existing_key(self, engine):
        meta = engine.generate_key()
        material = engine.get_key(meta.key_id)
        assert material.metadata.key_id == meta.key_id

    def test_get_nonexistent_key_raises(self, engine):
        with pytest.raises(KeyNotFoundError):
            engine.get_key("nonexistent-id")

    def test_list_keys(self, engine):
        engine.generate_key(alias="key-1")
        engine.generate_key(alias="key-2")
        keys = engine.list_keys()
        assert len(keys) == 2

    def test_list_keys_with_state_filter(self, engine):
        m1 = engine.generate_key()
        m2 = engine.generate_key()
        engine.deactivate(m1.key_id)
        active = engine.list_keys(state=KeyState.ACTIVE)
        assert len(active) == 1
        assert active[0].key_id == m2.key_id


class TestLifecycle:
    def test_deactivate(self, engine):
        meta = engine.generate_key()
        updated = engine.deactivate(meta.key_id)
        assert updated.state == KeyState.DEACTIVATED

    def test_destroy(self, engine):
        meta = engine.generate_key()
        engine.destroy(meta.key_id)
        with pytest.raises(KeyNotFoundError):
            engine.get_key(meta.key_id)

    def test_mark_compromised(self, engine):
        meta = engine.generate_key()
        updated = engine.mark_compromised(meta.key_id)
        assert updated.state == KeyState.COMPROMISED

    def test_invalid_transition_raises(self, engine):
        meta = engine.generate_key()
        engine.deactivate(meta.key_id)
        with pytest.raises(KeyStateError):
            engine.activate(meta.key_id)  # deactivated -> active is invalid


class TestEncryptDecrypt:
    def test_aes256_roundtrip(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.AES_256_GCM)
        plaintext = b"sensitive data that must be protected"
        ciphertext = engine.encrypt(meta.key_id, plaintext)
        assert ciphertext != plaintext
        recovered = engine.decrypt(meta.key_id, ciphertext)
        assert recovered == plaintext

    def test_aes128_roundtrip(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.AES_128_GCM)
        plaintext = b"hello world"
        ct = engine.encrypt(meta.key_id, plaintext)
        assert engine.decrypt(meta.key_id, ct) == plaintext

    def test_chacha20_roundtrip(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.CHACHA20_POLY1305)
        plaintext = b"chacha20 test data"
        ct = engine.encrypt(meta.key_id, plaintext)
        assert engine.decrypt(meta.key_id, ct) == plaintext

    def test_rsa_roundtrip(self, engine):
        meta = engine.generate_key(algorithm=KeyAlgorithm.RSA_2048)
        plaintext = b"rsa encrypted payload"
        ct = engine.encrypt(meta.key_id, plaintext)
        assert engine.decrypt(meta.key_id, ct) == plaintext


class TestRotation:
    def test_rotate_creates_successor(self, engine):
        original = engine.generate_key(alias="rotating-key", tags={"env": "test"})
        new_meta = engine.rotate_key(original.key_id)
        assert new_meta.key_id != original.key_id
        assert new_meta.rotated_from == original.key_id
        assert new_meta.rotation_count == 1

    def test_rotate_deactivates_predecessor(self, engine):
        original = engine.generate_key()
        engine.rotate_key(original.key_id)
        old_meta = engine.get_metadata(original.key_id)
        assert old_meta.state == KeyState.DEACTIVATED

    def test_rotate_inherits_properties(self, engine):
        original = engine.generate_key(
            alias="inherited",
            owner="test-owner",
            tags={"env": "staging"},
        )
        new_meta = engine.rotate_key(original.key_id)
        assert new_meta.owner == "test-owner"
        assert new_meta.tags["env"] == "staging"


class TestSweep:
    def test_sweep_deactivates_expired(self, engine):
        meta = engine.generate_key(ttl_days=0)
        # force expiry by setting expires_at in the past
        meta.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        engine._provider.update_metadata(meta)
        expired = engine.sweep_expired()
        assert len(expired) == 1
        assert expired[0].key_id == meta.key_id
