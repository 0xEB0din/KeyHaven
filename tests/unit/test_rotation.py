"""Tests for the rotation scheduler and policy evaluation."""

import pytest
from datetime import datetime, timedelta, timezone

from keyhaven.core.engine import KeyEngine
from keyhaven.core.models import KeyAlgorithm, KeyState
from keyhaven.audit.logger import AuditLogger
from keyhaven.providers.local import LocalProvider
from keyhaven.rotation.scheduler import RotationAction, RotationPolicy, RotationScheduler


@pytest.fixture
def engine(tmp_path):
    provider = LocalProvider(
        vault_path=tmp_path / "rot.vault.db",
        master_passphrase="rotation-test-pass!!",
    )
    audit = AuditLogger(db_path=tmp_path / "rot.audit.db")
    return KeyEngine(provider=provider, audit_logger=audit)


class TestRotationPolicy:
    def test_matches_all_when_no_selector(self):
        from keyhaven.core.models import KeyMetadata
        policy = RotationPolicy()
        meta = KeyMetadata(tags={"env": "prod"})
        assert policy.matches(meta)

    def test_matches_with_tag_selector(self):
        from keyhaven.core.models import KeyMetadata
        policy = RotationPolicy(tag_selector={"env": "prod"})
        meta_prod = KeyMetadata(tags={"env": "prod"})
        meta_dev = KeyMetadata(tags={"env": "dev"})
        assert policy.matches(meta_prod)
        assert not policy.matches(meta_dev)


class TestRotationScheduler:
    def test_no_actions_for_fresh_keys(self, engine):
        engine.generate_key()
        scheduler = RotationScheduler(engine, [RotationPolicy(max_age_days=90)])
        actions = scheduler.evaluate()
        assert len(actions) == 0

    def test_flags_old_keys(self, engine):
        meta = engine.generate_key()
        # simulate an old key by backdating created_at
        meta.created_at = datetime.now(timezone.utc) - timedelta(days=100)
        engine._provider.update_metadata(meta)

        scheduler = RotationScheduler(engine, [RotationPolicy(max_age_days=90)])
        actions = scheduler.evaluate()
        assert len(actions) == 1
        assert meta.key_id in actions[0].key_id

    def test_flags_near_expiry(self, engine):
        meta = engine.generate_key(ttl_days=10)
        scheduler = RotationScheduler(
            engine,
            [RotationPolicy(max_age_days=365, rotate_on_expiry_warning_days=14)],
        )
        actions = scheduler.evaluate()
        assert len(actions) == 1

    def test_dry_run_does_not_rotate(self, engine):
        meta = engine.generate_key()
        meta.created_at = datetime.now(timezone.utc) - timedelta(days=100)
        engine._provider.update_metadata(meta)

        scheduler = RotationScheduler(engine, [RotationPolicy(max_age_days=90)])
        actions = scheduler.execute(dry_run=True)
        assert len(actions) == 1
        # original key should still be active
        refreshed = engine.get_metadata(meta.key_id)
        assert refreshed.state == KeyState.ACTIVE

    def test_execute_performs_rotation(self, engine):
        meta = engine.generate_key()
        meta.created_at = datetime.now(timezone.utc) - timedelta(days=100)
        engine._provider.update_metadata(meta)

        scheduler = RotationScheduler(engine, [RotationPolicy(max_age_days=90)])
        scheduler.execute(dry_run=False)
        refreshed = engine.get_metadata(meta.key_id)
        assert refreshed.state == KeyState.DEACTIVATED
