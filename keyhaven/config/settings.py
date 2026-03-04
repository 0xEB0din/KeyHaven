"""
Configuration management — loads settings from YAML, env-vars, or defaults.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Settings:
    """Top-level configuration for a KeyHaven instance."""

    provider: str = "local"
    vault_path: str = "keyhaven.vault.db"
    audit_db_path: str = "keyhaven.audit.db"

    # AWS
    aws_region: str = "us-east-1"
    aws_endpoint_url: Optional[str] = None

    # Azure
    azure_vault_url: Optional[str] = None

    # Rotation defaults
    default_ttl_days: int = 365
    rotation_max_age_days: int = 90
    rotation_warning_days: int = 14

    # Logging
    log_level: str = "INFO"
    log_format: str = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"


def load_config(config_path: Optional[str | Path] = None) -> Settings:
    """
    Load configuration with the following precedence (highest first):
      1. Environment variables (KEYHAVEN_PROVIDER, KEYHAVEN_VAULT_PATH, …)
      2. YAML config file
      3. Built-in defaults
    """
    settings = Settings()

    # layer 2: YAML
    if config_path:
        path = Path(config_path)
        if path.exists():
            try:
                import yaml

                with path.open() as fh:
                    raw = yaml.safe_load(fh) or {}
                for k, v in raw.items():
                    if hasattr(settings, k):
                        setattr(settings, k, v)
            except ImportError:
                pass  # pyyaml optional

    # layer 1: env-vars override everything
    env_map = {
        "KEYHAVEN_PROVIDER": "provider",
        "KEYHAVEN_VAULT_PATH": "vault_path",
        "KEYHAVEN_AUDIT_DB_PATH": "audit_db_path",
        "KEYHAVEN_AWS_REGION": "aws_region",
        "KEYHAVEN_AWS_ENDPOINT_URL": "aws_endpoint_url",
        "KEYHAVEN_AZURE_VAULT_URL": "azure_vault_url",
        "KEYHAVEN_DEFAULT_TTL_DAYS": "default_ttl_days",
        "KEYHAVEN_LOG_LEVEL": "log_level",
    }
    for env_key, attr in env_map.items():
        val = os.environ.get(env_key)
        if val is not None:
            current = getattr(settings, attr)
            if isinstance(current, int):
                val = int(val)
            setattr(settings, attr, val)

    return settings
