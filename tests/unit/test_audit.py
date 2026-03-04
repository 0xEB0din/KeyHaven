"""Tests for the audit logging system."""

import pytest
from pathlib import Path

from keyhaven.audit.logger import AuditLogger, AuditRecord


@pytest.fixture
def audit_db(tmp_path):
    return tmp_path / "test_audit.db"


class TestAuditLogger:
    def test_log_creates_record(self, audit_db):
        logger = AuditLogger(db_path=audit_db)
        record = logger.log(action="test_action", key_id="abc123", detail="test detail")
        assert record.action == "test_action"
        assert record.key_id == "abc123"
        assert record.record_hash

    def test_chain_integrity(self, audit_db):
        logger = AuditLogger(db_path=audit_db)
        logger.log(action="first", key_id="k1")
        logger.log(action="second", key_id="k2")
        logger.log(action="third", key_id="k3")

        valid, count = logger.verify_chain()
        assert valid is True
        assert count == 3

    def test_query_by_key(self, audit_db):
        logger = AuditLogger(db_path=audit_db)
        logger.log(action="gen", key_id="key-a")
        logger.log(action="gen", key_id="key-b")
        logger.log(action="rotate", key_id="key-a")

        results = logger.query(key_id="key-a")
        assert len(results) == 2
        assert all(r.key_id == "key-a" for r in results)

    def test_query_by_action(self, audit_db):
        logger = AuditLogger(db_path=audit_db)
        logger.log(action="generate_key", key_id="k1")
        logger.log(action="rotate_key", key_id="k1")

        results = logger.query(action="generate_key")
        assert len(results) == 1

    def test_export_jsonl(self, audit_db, tmp_path):
        logger = AuditLogger(db_path=audit_db)
        logger.log(action="a1", key_id="k1")
        logger.log(action="a2", key_id="k2")

        export_path = tmp_path / "export.jsonl"
        count = logger.export_jsonl(export_path)
        assert count == 2
        lines = export_path.read_text().strip().split("\n")
        assert len(lines) == 2

    def test_noop_logger_does_not_fail(self):
        logger = AuditLogger()  # no db_path
        record = logger.log(action="test")
        assert record.record_hash


class TestAuditRecord:
    def test_hash_deterministic(self):
        r = AuditRecord(
            event_id="e1", timestamp="2025-01-01T00:00:00",
            action="test", key_id="k1", detail="d", prev_hash="genesis",
        )
        h1 = r.compute_hash()
        h2 = r.compute_hash()
        assert h1 == h2
        assert len(h1) == 64  # SHA-256 hex

    def test_different_inputs_different_hash(self):
        r1 = AuditRecord(event_id="e1", action="a", prev_hash="genesis")
        r2 = AuditRecord(event_id="e2", action="a", prev_hash="genesis")
        assert r1.compute_hash() != r2.compute_hash()
