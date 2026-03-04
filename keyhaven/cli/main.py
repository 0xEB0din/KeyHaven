"""
KeyHaven CLI — command-line interface for key management operations.

Usage:
    keyhaven generate --algorithm aes-256-gcm --alias my-key --ttl 365
    keyhaven list --state active
    keyhaven inspect <key-id>
    keyhaven rotate <key-id>
    keyhaven encrypt <key-id> --input plaintext.bin --output encrypted.bin
    keyhaven decrypt <key-id> --input encrypted.bin --output decrypted.bin
    keyhaven audit --key-id <key-id> --last 50
    keyhaven audit verify
    keyhaven policy run --dry-run
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import click

from keyhaven import __version__
from keyhaven.config.settings import Settings, load_config
from keyhaven.core.engine import KeyEngine
from keyhaven.core.models import KeyAlgorithm, KeyState
from keyhaven.audit.logger import AuditLogger
from keyhaven.providers.local import LocalProvider
from keyhaven.rotation.scheduler import RotationPolicy, RotationScheduler


def _build_engine(config: Settings) -> tuple[KeyEngine, AuditLogger]:
    audit = AuditLogger(db_path=config.audit_db_path)

    if config.provider == "local":
        provider = LocalProvider(vault_path=config.vault_path)
    elif config.provider == "aws-kms":
        from keyhaven.providers.aws_kms import AWSKMSProvider
        provider = AWSKMSProvider(region=config.aws_region, endpoint_url=config.aws_endpoint_url)
    elif config.provider == "azure-keyvault":
        from keyhaven.providers.azure_keyvault import AzureKeyVaultProvider
        if not config.azure_vault_url:
            click.echo("Error: KEYHAVEN_AZURE_VAULT_URL is required for azure-keyvault provider", err=True)
            sys.exit(1)
        provider = AzureKeyVaultProvider(vault_url=config.azure_vault_url)
    else:
        click.echo(f"Error: Unknown provider '{config.provider}'", err=True)
        sys.exit(1)

    return KeyEngine(provider=provider, audit_logger=audit), audit


pass_config = click.make_pass_decorator(Settings, ensure=True)


@click.group()
@click.option("--config", "config_path", default=None, help="Path to keyhaven.yaml config file.")
@click.option("--log-level", default=None, help="Override log level (DEBUG, INFO, WARNING, ERROR).")
@click.version_option(__version__, prog_name="keyhaven")
@click.pass_context
def cli(ctx: click.Context, config_path: Optional[str], log_level: Optional[str]) -> None:
    """KeyHaven — Cryptographic Key Management System"""
    config = load_config(config_path)
    if log_level:
        config.log_level = log_level
    logging.basicConfig(level=config.log_level, format=config.log_format)
    ctx.ensure_object(dict)
    ctx.obj["config"] = config


def _get_engine(ctx: click.Context) -> tuple[KeyEngine, AuditLogger]:
    return _build_engine(ctx.obj["config"])


# -- generate ----------------------------------------------------------

@cli.command()
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in KeyAlgorithm]), default="aes-256-gcm")
@click.option("--alias", default=None, help="Human-friendly key alias.")
@click.option("--owner", default="system", help="Key owner identifier.")
@click.option("--ttl", type=int, default=None, help="Time-to-live in days.")
@click.option("--tag", multiple=True, help="Key-value tag (format: key=value).")
@click.option("--description", "-d", default="", help="Key description.")
@click.pass_context
def generate(ctx, algorithm, alias, owner, ttl, tag, description):
    """Generate a new cryptographic key."""
    engine, _ = _get_engine(ctx)
    tags = {}
    for t in tag:
        if "=" in t:
            k, v = t.split("=", 1)
            tags[k.strip()] = v.strip()

    meta = engine.generate_key(
        algorithm=KeyAlgorithm(algorithm),
        alias=alias,
        owner=owner,
        ttl_days=ttl,
        tags=tags,
        description=description,
    )
    click.echo(f"Generated key: {meta.key_id}")
    click.echo(f"  Algorithm:  {meta.algorithm.value}")
    click.echo(f"  State:      {meta.state.value}")
    click.echo(f"  Provider:   {meta.provider}")
    if alias:
        click.echo(f"  Alias:      {alias}")
    if meta.expires_at:
        click.echo(f"  Expires:    {meta.expires_at.isoformat()}")


# -- list --------------------------------------------------------------

@cli.command("list")
@click.option("--state", type=click.Choice([s.value for s in KeyState]), default=None)
@click.option("--algorithm", type=click.Choice([a.value for a in KeyAlgorithm]), default=None)
@click.option("--owner", default=None)
@click.option("--json-output", is_flag=True, help="Output as JSON.")
@click.pass_context
def list_keys(ctx, state, algorithm, owner, json_output):
    """List managed keys with optional filters."""
    engine, _ = _get_engine(ctx)
    keys = engine.list_keys(
        state=KeyState(state) if state else None,
        algorithm=KeyAlgorithm(algorithm) if algorithm else None,
        owner=owner,
    )
    if json_output:
        click.echo(json.dumps([k.to_dict() for k in keys], indent=2))
        return

    if not keys:
        click.echo("No keys found.")
        return

    click.echo(f"{'KEY ID':<34} {'ALGORITHM':<18} {'STATE':<14} {'OWNER':<10} {'ALIAS'}")
    click.echo("-" * 90)
    for k in keys:
        click.echo(f"{k.key_id:<34} {k.algorithm.value:<18} {k.state.value:<14} {k.owner:<10} {k.alias or '-'}")


# -- inspect -----------------------------------------------------------

@cli.command()
@click.argument("key_id")
@click.pass_context
def inspect(ctx, key_id):
    """Show detailed metadata for a specific key."""
    engine, _ = _get_engine(ctx)
    meta = engine.get_metadata(key_id)
    click.echo(json.dumps(meta.to_dict(), indent=2))


# -- rotate ------------------------------------------------------------

@cli.command()
@click.argument("key_id")
@click.option("--ttl", type=int, default=None, help="TTL for the new key (days).")
@click.pass_context
def rotate(ctx, key_id, ttl):
    """Rotate a key — generate successor, deactivate predecessor."""
    engine, _ = _get_engine(ctx)
    new_meta = engine.rotate_key(key_id, ttl_days=ttl)
    click.echo(f"Rotated: {key_id[:12]}… -> {new_meta.key_id}")
    click.echo(f"  Rotation count: {new_meta.rotation_count}")


# -- lifecycle ---------------------------------------------------------

@cli.command()
@click.argument("key_id")
@click.pass_context
def activate(ctx, key_id):
    """Activate a pre-active key."""
    engine, _ = _get_engine(ctx)
    engine.activate(key_id)
    click.echo(f"Key {key_id[:12]}… activated.")


@cli.command()
@click.argument("key_id")
@click.pass_context
def deactivate(ctx, key_id):
    """Deactivate an active key."""
    engine, _ = _get_engine(ctx)
    engine.deactivate(key_id)
    click.echo(f"Key {key_id[:12]}… deactivated.")


@cli.command()
@click.argument("key_id")
@click.confirmation_option(prompt="This will permanently destroy the key material. Continue?")
@click.pass_context
def destroy(ctx, key_id):
    """Permanently destroy key material (irreversible)."""
    engine, _ = _get_engine(ctx)
    engine.destroy(key_id)
    click.echo(f"Key {key_id[:12]}… destroyed.")


# -- encrypt / decrypt -------------------------------------------------

@cli.command()
@click.argument("key_id")
@click.option("--input", "-i", "input_path", required=True, help="Input file path.")
@click.option("--output", "-o", "output_path", required=True, help="Output file path.")
@click.pass_context
def encrypt(ctx, key_id, input_path, output_path):
    """Encrypt a file using a managed key."""
    engine, _ = _get_engine(ctx)
    plaintext = Path(input_path).read_bytes()
    ciphertext = engine.encrypt(key_id, plaintext)
    Path(output_path).write_bytes(ciphertext)
    click.echo(f"Encrypted {len(plaintext)} bytes -> {output_path}")


@cli.command()
@click.argument("key_id")
@click.option("--input", "-i", "input_path", required=True, help="Input file path.")
@click.option("--output", "-o", "output_path", required=True, help="Output file path.")
@click.pass_context
def decrypt(ctx, key_id, input_path, output_path):
    """Decrypt a file using a managed key."""
    engine, _ = _get_engine(ctx)
    ciphertext = Path(input_path).read_bytes()
    plaintext = engine.decrypt(key_id, ciphertext)
    Path(output_path).write_bytes(plaintext)
    click.echo(f"Decrypted {len(ciphertext)} bytes -> {output_path}")


# -- audit -------------------------------------------------------------

@cli.group()
def audit():
    """Query and verify the audit log."""
    pass


@audit.command("log")
@click.option("--key-id", default=None)
@click.option("--action", default=None)
@click.option("--last", type=int, default=25, help="Number of recent records.")
@click.option("--json-output", is_flag=True)
@click.pass_context
def audit_log(ctx, key_id, action, last, json_output):
    """Show recent audit records."""
    _, audit_logger = _get_engine(ctx)
    records = audit_logger.query(key_id=key_id, action=action, limit=last)
    if json_output:
        from dataclasses import asdict
        click.echo(json.dumps([asdict(r) for r in records], indent=2))
        return

    for r in records:
        click.echo(f"[{r.timestamp}] {r.action:<28} key={r.key_id[:12] if r.key_id else '-':<14} {r.detail}")


@audit.command("verify")
@click.pass_context
def audit_verify(ctx):
    """Verify the integrity of the audit chain."""
    _, audit_logger = _get_engine(ctx)
    valid, count = audit_logger.verify_chain()
    if valid:
        click.echo(f"Audit chain intact ({count} records verified).")
    else:
        click.echo(f"INTEGRITY VIOLATION detected in audit chain ({count} records checked).", err=True)
        sys.exit(1)


@audit.command("export")
@click.option("--output", "-o", required=True, help="Output JSONL file path.")
@click.pass_context
def audit_export(ctx, output):
    """Export audit log as JSON-lines for SIEM ingestion."""
    _, audit_logger = _get_engine(ctx)
    count = audit_logger.export_jsonl(output)
    click.echo(f"Exported {count} records to {output}")


# -- policy ------------------------------------------------------------

@cli.group()
def policy():
    """Manage and evaluate rotation policies."""
    pass


@policy.command("run")
@click.option("--dry-run", is_flag=True, help="Evaluate policies without rotating.")
@click.option("--max-age", type=int, default=90, help="Max key age in days.")
@click.pass_context
def policy_run(ctx, dry_run, max_age):
    """Evaluate rotation policies against active keys."""
    engine, _ = _get_engine(ctx)
    scheduler = RotationScheduler(engine, [RotationPolicy(max_age_days=max_age)])
    actions = scheduler.execute(dry_run=dry_run)

    if not actions:
        click.echo("All keys comply with rotation policies.")
        return

    prefix = "[DRY RUN] " if dry_run else ""
    for a in actions:
        click.echo(f"{prefix}{a.key_id[:12]}…: {a.reason}")


# -- sweep expired keys ------------------------------------------------

@cli.command("sweep")
@click.pass_context
def sweep(ctx):
    """Deactivate all expired keys."""
    engine, _ = _get_engine(ctx)
    expired = engine.sweep_expired()
    if expired:
        for m in expired:
            click.echo(f"Deactivated expired key: {m.key_id[:12]}…")
    else:
        click.echo("No expired keys found.")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
