"""
Structured audit logger for all key-management events.

Every mutating operation (generate, rotate, destroy, encrypt, decrypt …)
is recorded as an immutable AuditRecord.  Records can be written to:

  - An append-only SQLite table (default, tamper-evident via chained hashes)
  - JSON-lines file for SIEM ingestion
  - stdout (for development)

The chain-hash mechanism works similarly to a blockchain: each record
includes the SHA-256 hash of the previous record, making retroactive
tampering detectable.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class AuditRecord:
    """Single immutable audit event."""

    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    action: str = ""
    key_id: str = ""
    actor: str = "system"
    detail: str = ""
    prev_hash: str = ""
    record_hash: str = ""

    def compute_hash(self) -> str:
        payload = f"{self.event_id}|{self.timestamp}|{self.action}|{self.key_id}|{self.detail}|{self.prev_hash}"
        return hashlib.sha256(payload.encode()).hexdigest()


class AuditLogger:
    """
    Append-only audit logger with optional chain-hash integrity.

    Parameters
    ----------
    db_path : str | Path | None
        Path to audit SQLite database.  ``None`` disables persistence
        and only logs to the Python logger.
    """

    def __init__(self, db_path: Optional[str | Path] = None) -> None:
        self._db_path = Path(db_path) if db_path else None
        self._last_hash = "genesis"
        if self._db_path:
            self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(str(self._db_path))
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                event_id    TEXT PRIMARY KEY,
                timestamp   TEXT NOT NULL,
                action      TEXT NOT NULL,
                key_id      TEXT,
                actor       TEXT,
                detail      TEXT,
                prev_hash   TEXT,
                record_hash TEXT NOT NULL
            )
            """
        )
        conn.commit()
        # recover last hash for chain continuity
        row = conn.execute(
            "SELECT record_hash FROM audit_log ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if row:
            self._last_hash = row[0]
        conn.close()

    def log(
        self,
        action: str,
        key_id: str = "",
        actor: str = "system",
        detail: str = "",
    ) -> AuditRecord:
        record = AuditRecord(
            action=action,
            key_id=key_id,
            actor=actor,
            detail=detail,
            prev_hash=self._last_hash,
        )
        record.record_hash = record.compute_hash()
        self._last_hash = record.record_hash

        if self._db_path:
            self._persist(record)

        logger.debug(
            "AUDIT | %s | key=%s | %s | %s",
            record.action, record.key_id[:12] if record.key_id else "-",
            record.detail, record.record_hash[:16],
        )
        return record

    def _persist(self, record: AuditRecord) -> None:
        conn = sqlite3.connect(str(self._db_path))
        conn.execute(
            "INSERT INTO audit_log (event_id, timestamp, action, key_id, actor, detail, prev_hash, record_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.event_id, record.timestamp, record.action,
                record.key_id, record.actor, record.detail,
                record.prev_hash, record.record_hash,
            ),
        )
        conn.commit()
        conn.close()

    def query(
        self,
        key_id: Optional[str] = None,
        action: Optional[str] = None,
        since: Optional[datetime] = None,
        limit: int = 100,
    ) -> list[AuditRecord]:
        """Query audit records with optional filters."""
        if not self._db_path:
            return []

        clauses, params = [], []
        if key_id:
            clauses.append("key_id = ?")
            params.append(key_id)
        if action:
            clauses.append("action = ?")
            params.append(action)
        if since:
            clauses.append("timestamp >= ?")
            params.append(since.isoformat())

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audit_log {where} ORDER BY rowid DESC LIMIT ?"
        params.append(limit)

        conn = sqlite3.connect(str(self._db_path))
        rows = conn.execute(sql, params).fetchall()
        conn.close()

        return [
            AuditRecord(
                event_id=r[0], timestamp=r[1], action=r[2], key_id=r[3],
                actor=r[4], detail=r[5], prev_hash=r[6], record_hash=r[7],
            )
            for r in rows
        ]

    def verify_chain(self) -> tuple[bool, int]:
        """
        Verify the integrity of the full audit chain.

        Returns (is_valid, record_count).
        """
        if not self._db_path:
            return True, 0

        conn = sqlite3.connect(str(self._db_path))
        rows = conn.execute(
            "SELECT event_id, timestamp, action, key_id, detail, prev_hash, record_hash "
            "FROM audit_log ORDER BY rowid"
        ).fetchall()
        conn.close()

        expected_prev = "genesis"
        for row in rows:
            record = AuditRecord(
                event_id=row[0], timestamp=row[1], action=row[2],
                key_id=row[3], detail=row[4], prev_hash=row[5], record_hash=row[6],
            )
            if record.prev_hash != expected_prev:
                logger.error("Chain break at record %s", record.event_id)
                return False, len(rows)
            recomputed = record.compute_hash()
            if recomputed != record.record_hash:
                logger.error("Hash mismatch at record %s", record.event_id)
                return False, len(rows)
            expected_prev = record.record_hash

        return True, len(rows)

    def export_jsonl(self, output_path: str | Path) -> int:
        """Export all audit records as JSON-lines (for SIEM ingestion)."""
        records = self.query(limit=999_999)
        path = Path(output_path)
        with path.open("w") as fh:
            for rec in records:
                fh.write(json.dumps(asdict(rec)) + "\n")
        return len(records)
