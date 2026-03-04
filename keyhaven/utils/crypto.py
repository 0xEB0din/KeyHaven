"""
Low-level cryptographic utilities shared across providers.
"""

from __future__ import annotations

import hashlib
import os
import secrets


def secure_random_bytes(n: int) -> bytes:
    """Generate n cryptographically secure random bytes."""
    return os.urandom(n)


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time comparison to prevent timing side-channels."""
    return secrets.compare_digest(a, b)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def derive_key_id(material: bytes) -> str:
    """Derive a stable key identifier from raw material (never store raw material this way)."""
    return hashlib.sha256(b"keyhaven-id:" + material).hexdigest()[:32]
