"""
Centralised exception hierarchy for KeyHaven.

Every public exception inherits from KeyHavenError so callers can
catch the whole family with a single except clause when needed.
"""


class KeyHavenError(Exception):
    """Base exception for all KeyHaven errors."""


class KeyNotFoundError(KeyHavenError):
    """Raised when a key_id or alias does not resolve to any stored key."""

    def __init__(self, identifier: str) -> None:
        super().__init__(f"Key not found: {identifier}")
        self.identifier = identifier


class KeyExpiredError(KeyHavenError):
    """Raised when an operation targets an expired key."""

    def __init__(self, key_id: str) -> None:
        super().__init__(f"Key has expired: {key_id}")
        self.key_id = key_id


class KeyStateError(KeyHavenError):
    """Raised on an invalid key state transition."""

    def __init__(self, key_id: str, current_state: str, target_state: str) -> None:
        super().__init__(
            f"Invalid state transition for key {key_id}: "
            f"{current_state} -> {target_state}"
        )
        self.key_id = key_id
        self.current_state = current_state
        self.target_state = target_state


class ProviderError(KeyHavenError):
    """Raised when a backend provider operation fails."""

    def __init__(self, provider: str, detail: str) -> None:
        super().__init__(f"[{provider}] {detail}")
        self.provider = provider
        self.detail = detail


class RotationError(KeyHavenError):
    """Raised when key rotation fails."""

    def __init__(self, key_id: str, reason: str) -> None:
        super().__init__(f"Rotation failed for key {key_id}: {reason}")
        self.key_id = key_id
        self.reason = reason


class ConfigurationError(KeyHavenError):
    """Raised on invalid or missing configuration."""
