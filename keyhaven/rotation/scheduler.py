"""
Rotation scheduler — evaluates rotation policies and triggers key rotation.

Policies are declarative rules (rotate every N days, rotate on compromise,
rotate when approaching expiry).  The scheduler evaluates them against the
current key inventory and returns a list of recommended actions.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from keyhaven.core.engine import KeyEngine
from keyhaven.core.models import KeyMetadata, KeyState

logger = logging.getLogger(__name__)


@dataclass
class RotationPolicy:
    """
    Declarative rotation rule.

    Parameters
    ----------
    max_age_days : int
        Maximum key age before mandatory rotation.
    max_rotation_count : int
        Hard ceiling on how many times a single key lineage may rotate
        before requiring manual intervention (prevents infinite churn).
    rotate_on_expiry_warning_days : int
        Trigger rotation this many days before the key expires.
    tag_selector : dict[str, str]
        Only apply this policy to keys matching all specified tags.
    """

    max_age_days: int = 90
    max_rotation_count: int = 10
    rotate_on_expiry_warning_days: int = 14
    tag_selector: dict[str, str] = field(default_factory=dict)

    def matches(self, meta: KeyMetadata) -> bool:
        if self.tag_selector:
            return all(meta.tags.get(k) == v for k, v in self.tag_selector.items())
        return True


@dataclass
class RotationAction:
    """A rotation recommendation produced by policy evaluation."""

    key_id: str
    reason: str
    policy: RotationPolicy


class RotationScheduler:
    """
    Evaluates rotation policies against the live key inventory.

    Typical integration: run ``evaluate()`` on a cron schedule and feed
    the resulting actions into ``engine.rotate_key()``.
    """

    def __init__(self, engine: KeyEngine, policies: Optional[list[RotationPolicy]] = None) -> None:
        self._engine = engine
        self._policies = policies or [RotationPolicy()]

    def add_policy(self, policy: RotationPolicy) -> None:
        self._policies.append(policy)

    def evaluate(self) -> list[RotationAction]:
        """
        Scan all active keys and return actions for those violating a policy.
        """
        now = datetime.now(timezone.utc)
        actions: list[RotationAction] = []

        active_keys = self._engine.list_keys(state=KeyState.ACTIVE)
        for meta in active_keys:
            for policy in self._policies:
                if not policy.matches(meta):
                    continue

                age = now - meta.created_at
                if age > timedelta(days=policy.max_age_days):
                    actions.append(RotationAction(
                        key_id=meta.key_id,
                        reason=f"Key age ({age.days}d) exceeds policy max ({policy.max_age_days}d)",
                        policy=policy,
                    ))
                    break

                if (
                    meta.expires_at
                    and (meta.expires_at - now) < timedelta(days=policy.rotate_on_expiry_warning_days)
                    and not meta.is_expired
                ):
                    days_left = (meta.expires_at - now).days
                    actions.append(RotationAction(
                        key_id=meta.key_id,
                        reason=f"Key expires in {days_left}d (policy threshold: {policy.rotate_on_expiry_warning_days}d)",
                        policy=policy,
                    ))
                    break

        return actions

    def execute(self, dry_run: bool = False) -> list[RotationAction]:
        """Evaluate policies and optionally perform the rotations."""
        actions = self.evaluate()
        if dry_run:
            for a in actions:
                logger.info("[DRY RUN] Would rotate %s: %s", a.key_id[:12], a.reason)
            return actions

        for a in actions:
            if a.policy.max_rotation_count > 0:
                meta = self._engine.get_metadata(a.key_id)
                if meta.rotation_count >= a.policy.max_rotation_count:
                    logger.warning(
                        "Skipping rotation for %s: rotation count (%d) hit ceiling (%d)",
                        a.key_id[:12], meta.rotation_count, a.policy.max_rotation_count,
                    )
                    continue
            self._engine.rotate_key(a.key_id)
            logger.info("Rotated %s: %s", a.key_id[:12], a.reason)

        return actions
