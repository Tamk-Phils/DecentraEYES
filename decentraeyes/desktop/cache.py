"""SQLite local cache and offline action sync queue for the Desktop Application."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class DesktopLocalCache:
    """Stores recent backend snapshots and pending analyst actions during outages."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache_snapshots (
                    cache_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    method TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    body_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def put(self, key: str, value: Any) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cache_snapshots (cache_key, payload_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (key, json.dumps(value), now),
            )

    def get(self, key: str, default: Any = None) -> Any:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM cache_snapshots WHERE cache_key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return default
        return json.loads(row[0])

    def get_updated_at(self, key: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT updated_at FROM cache_snapshots WHERE cache_key = ?",
                (key,),
            ).fetchone()
        return str(row[0]) if row else None

    def enqueue_action(self, method: str, endpoint: str, body: dict[str, Any]) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO pending_actions (method, endpoint, body_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (method.upper(), endpoint, json.dumps(body), now),
            )
            return int(cur.lastrowid or 0)

    def list_pending_actions(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, method, endpoint, body_json, created_at FROM pending_actions ORDER BY id ASC"
            ).fetchall()
        return [
            {
                "id": int(r[0]),
                "method": r[1],
                "endpoint": r[2],
                "body": json.loads(r[3]),
                "created_at": r[4],
            }
            for r in rows
        ]

    def delete_pending_actions(self, action_ids: list[int]) -> int:
        if not action_ids:
            return 0
        placeholders = ",".join("?" for _ in action_ids)
        with self._connect() as conn:
            cur = conn.execute(
                f"DELETE FROM pending_actions WHERE id IN ({placeholders})",
                action_ids,
            )
            return cur.rowcount

    def pending_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM pending_actions").fetchone()
        return int(row[0]) if row else 0
