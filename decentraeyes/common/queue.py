"""Persistent SQLite FIFO event queue for offline agent/sensor resilience."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from decentraeyes.common.schemas import SignedEventEnvelope


class PersistentEventQueue:
    """Ordered SQLite queue holding signed event envelopes when backend is offline."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    envelope_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    attempts INTEGER NOT NULL DEFAULT 0
                )
                """
            )

    def enqueue(self, envelope: SignedEventEnvelope) -> bool:
        """Persist a signed event envelope; ignores duplicates by event_id."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO event_queue (event_id, envelope_json)
                VALUES (?, ?)
                """,
                (envelope.event.event_id, envelope.model_dump_json()),
            )
            return cur.rowcount > 0

    def peek_batch(self, limit: int = 50) -> list[tuple[int, SignedEventEnvelope]]:
        """Return up to `limit` queued envelopes in FIFO order."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, envelope_json
                FROM event_queue
                ORDER BY id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        result: list[tuple[int, SignedEventEnvelope]] = []
        for row_id, raw_json in rows:
            result.append((int(row_id), SignedEventEnvelope.model_validate_json(raw_json)))
        return result

    def mark_delivered(self, queue_ids: list[int]) -> int:
        """Remove successfully delivered items by queue row ID."""
        if not queue_ids:
            return 0
        placeholders = ",".join("?" for _ in queue_ids)
        with self._connect() as conn:
            cur = conn.execute(
                f"DELETE FROM event_queue WHERE id IN ({placeholders})",
                queue_ids,
            )
            return cur.rowcount

    def increment_attempts(self, queue_ids: list[int]) -> None:
        """Record a failed delivery attempt for queued items."""
        if not queue_ids:
            return
        placeholders = ",".join("?" for _ in queue_ids)
        with self._connect() as conn:
            conn.execute(
                f"UPDATE event_queue SET attempts = attempts + 1 WHERE id IN ({placeholders})",
                queue_ids,
            )

    def count(self) -> int:
        """Return number of pending envelopes currently queued."""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()
            return int(row[0]) if row else 0

    def clear(self) -> None:
        """Delete all queued envelopes."""
        with self._connect() as conn:
            conn.execute("DELETE FROM event_queue")
