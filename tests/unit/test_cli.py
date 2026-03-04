"""Tests for the CLI interface via Click test runner."""

import os
import pytest
from click.testing import CliRunner

from keyhaven.cli.main import cli


@pytest.fixture(autouse=True)
def env_setup(tmp_path, monkeypatch):
    monkeypatch.setenv("KEYHAVEN_MASTER_PASSPHRASE", "cli-test-passphrase!!")
    monkeypatch.setenv("KEYHAVEN_VAULT_PATH", str(tmp_path / "cli.vault.db"))
    monkeypatch.setenv("KEYHAVEN_AUDIT_DB_PATH", str(tmp_path / "cli.audit.db"))


@pytest.fixture
def runner():
    return CliRunner()


class TestCLI:
    def test_version(self, runner):
        result = runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert "keyhaven" in result.output.lower()

    def test_generate_default(self, runner):
        result = runner.invoke(cli, ["generate"])
        assert result.exit_code == 0
        assert "Generated key:" in result.output

    def test_generate_with_alias(self, runner):
        result = runner.invoke(cli, ["generate", "--alias", "test-key"])
        assert result.exit_code == 0
        assert "test-key" in result.output

    def test_list_empty(self, runner):
        result = runner.invoke(cli, ["list"])
        assert result.exit_code == 0

    def test_generate_then_list(self, runner):
        runner.invoke(cli, ["generate", "--alias", "listed-key"])
        result = runner.invoke(cli, ["list"])
        assert result.exit_code == 0
        assert "listed-key" in result.output

    def test_inspect(self, runner):
        gen_result = runner.invoke(cli, ["generate"])
        key_id = gen_result.output.split("Generated key: ")[1].split("\n")[0].strip()
        result = runner.invoke(cli, ["inspect", key_id])
        assert result.exit_code == 0
        assert key_id in result.output

    def test_rotate(self, runner):
        gen_result = runner.invoke(cli, ["generate"])
        key_id = gen_result.output.split("Generated key: ")[1].split("\n")[0].strip()
        result = runner.invoke(cli, ["rotate", key_id])
        assert result.exit_code == 0
        assert "Rotated" in result.output

    def test_sweep_no_expired(self, runner):
        result = runner.invoke(cli, ["sweep"])
        assert result.exit_code == 0
        assert "No expired" in result.output

    def test_audit_log(self, runner):
        runner.invoke(cli, ["generate"])
        result = runner.invoke(cli, ["audit", "log"])
        assert result.exit_code == 0

    def test_audit_verify(self, runner):
        runner.invoke(cli, ["generate"])
        result = runner.invoke(cli, ["audit", "verify"])
        assert result.exit_code == 0
        assert "intact" in result.output

    def test_policy_dry_run(self, runner):
        runner.invoke(cli, ["generate"])
        result = runner.invoke(cli, ["policy", "run", "--dry-run"])
        assert result.exit_code == 0
