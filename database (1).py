"""Async SQLite storage layer for the GAB-X security bot.

Every function used by main.py lives here. No demo stubs: everything
reads or writes the real database.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Optional, Sequence

import aiosqlite

STAFF_ROLES = ("ceo", "superadmin")


def utc_now() -> str:
    """Current UTC time as a sortable string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


SCHEMA = """
CREATE TABLE IF NOT EXISTS chats (
    chat_id    INTEGER PRIMARY KEY,
    title      TEXT    NOT NULL DEFAULT '',
    chat_type  TEXT    NOT NULL DEFAULT 'group',
    language   TEXT    NOT NULL DEFAULT 'uz',
    added_by   INTEGER,
    is_active  INTEGER NOT NULL DEFAULT 1,
    created_at TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS staff (
    user_id    INTEGER PRIMARY KEY,
    role       TEXT    NOT NULL CHECK (role IN ('ceo', 'superadmin')),
    added_by   INTEGER,
    created_at TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id    INTEGER PRIMARY KEY,
    first_name TEXT,
    language   TEXT NOT NULL DEFAULT 'uz',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS warnings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id    INTEGER NOT NULL,
    user_id    INTEGER NOT NULL,
    reason     TEXT,
    warned_by  INTEGER,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_warnings_chat_user
    ON warnings (chat_id, user_id);

CREATE TABLE IF NOT EXISTS logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id    INTEGER,
    actor_id   INTEGER,
    action     TEXT NOT NULL,
    target_id  INTEGER,
    details    TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_id ON logs (id DESC);

CREATE TABLE IF NOT EXISTS settings (
    chat_id INTEGER NOT NULL,
    key     TEXT    NOT NULL,
    value   TEXT    NOT NULL,
    PRIMARY KEY (chat_id, key)
);
"""


class Database:
    """Small async wrapper around aiosqlite with one shared connection."""

    def __init__(self, path: str = "gabx.db") -> None:
        self.path = path
        self._conn: Optional[aiosqlite.Connection] = None
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ core
    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database.connect() was not called")
        return self._conn

    async def connect(self) -> None:
        if self._conn is not None:
            return
        self._conn = await aiosqlite.connect(self.path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL")
        await self._conn.execute("PRAGMA busy_timeout=5000")
        await self._conn.executescript(SCHEMA)
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Run a write statement, return the number of affected rows."""
        async with self._lock:
            cursor = await self.conn.execute(sql, tuple(params))
            await self.conn.commit()
            return cursor.rowcount

    async def fetchone(
        self, sql: str, params: Sequence[Any] = ()
    ) -> Optional[aiosqlite.Row]:
        async with self._lock:
            cursor = await self.conn.execute(sql, tuple(params))
            row = await cursor.fetchone()
            await cursor.close()
            return row

    async def fetchall(
        self, sql: str, params: Sequence[Any] = ()
    ) -> list[aiosqlite.Row]:
        async with self._lock:
            cursor = await self.conn.execute(sql, tuple(params))
            rows = await cursor.fetchall()
            await cursor.close()
            return list(rows)

    # ----------------------------------------------------------------- chats
    async def upsert_chat(
        self,
        chat_id: int,
        title: str,
        chat_type: str,
        added_by: Optional[int] = None,
        language: Optional[str] = None,
    ) -> None:
        await self.execute(
            """
            INSERT INTO chats (chat_id, title, chat_type, language, added_by,
                               is_active, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            ON CONFLICT(chat_id) DO UPDATE SET
                title     = excluded.title,
                chat_type = excluded.chat_type,
                is_active = 1
            """,
            (chat_id, title or "", chat_type or "group",
             language or "uz", added_by, utc_now()),
        )

    async def set_chat_active(self, chat_id: int, active: bool) -> None:
        await self.execute(
            "UPDATE chats SET is_active = ? WHERE chat_id = ?",
            (1 if active else 0, chat_id),
        )

    async def get_chat(self, chat_id: int) -> Optional[aiosqlite.Row]:
        return await self.fetchone(
            "SELECT * FROM chats WHERE chat_id = ?", (chat_id,)
        )

    async def list_chats(self, active_only: bool = False) -> list[aiosqlite.Row]:
        sql = "SELECT * FROM chats"
        if active_only:
            sql += " WHERE is_active = 1"
        sql += " ORDER BY created_at DESC"
        return await self.fetchall(sql)

    async def count_chats(self) -> int:
        row = await self.fetchone("SELECT COUNT(*) AS c FROM chats")
        return int(row["c"]) if row else 0

    async def list_chats_page(
        self, limit: int, offset: int
    ) -> list[aiosqlite.Row]:
        return await self.fetchall(
            "SELECT * FROM chats ORDER BY is_active DESC, created_at DESC"
            " LIMIT ? OFFSET ?",
            (limit, max(0, offset)),
        )

    async def set_chat_language(self, chat_id: int, language: str) -> None:
        await self.execute(
            "UPDATE chats SET language = ? WHERE chat_id = ?",
            (language, chat_id),
        )

    async def get_chat_language(self, chat_id: int) -> str:
        row = await self.fetchone(
            "SELECT language FROM chats WHERE chat_id = ?", (chat_id,)
        )
        return row["language"] if row else "uz"

    # ----------------------------------------------------------------- users
    async def upsert_user(
        self, user_id: int, first_name: Optional[str], language: Optional[str] = None
    ) -> None:
        await self.execute(
            """
            INSERT INTO users (user_id, first_name, language, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                first_name = excluded.first_name,
                updated_at = excluded.updated_at
            """,
            (user_id, first_name or "", language or "uz", utc_now()),
        )

    async def set_user_language(self, user_id: int, language: str) -> None:
        await self.execute(
            """
            INSERT INTO users (user_id, first_name, language, updated_at)
            VALUES (?, '', ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                language   = excluded.language,
                updated_at = excluded.updated_at
            """,
            (user_id, language, utc_now()),
        )

    async def get_user_language(self, user_id: int) -> str:
        row = await self.fetchone(
            "SELECT language FROM users WHERE user_id = ?", (user_id,)
        )
        return row["language"] if row else "uz"

    # ----------------------------------------------------------------- staff
    async def set_staff(
        self, user_id: int, role: str, added_by: Optional[int] = None
    ) -> None:
        if role not in STAFF_ROLES:
            raise ValueError(f"Unknown staff role: {role}")
        await self.execute(
            """
            INSERT INTO staff (user_id, role, added_by, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET role = excluded.role
            """,
            (user_id, role, added_by, utc_now()),
        )

    async def remove_staff(self, user_id: int) -> int:
        return await self.execute(
            "DELETE FROM staff WHERE user_id = ? AND role != 'ceo'", (user_id,)
        )

    async def get_staff_role(self, user_id: int) -> Optional[str]:
        row = await self.fetchone(
            "SELECT role FROM staff WHERE user_id = ?", (user_id,)
        )
        return row["role"] if row else None

    async def list_staff(self) -> list[aiosqlite.Row]:
        return await self.fetchall(
            "SELECT * FROM staff ORDER BY CASE role WHEN 'ceo' THEN 0 ELSE 1 END,"
            " created_at ASC"
        )

    # -------------------------------------------------------------- warnings
    async def add_warning(
        self,
        chat_id: int,
        user_id: int,
        reason: Optional[str],
        warned_by: Optional[int],
    ) -> int:
        await self.execute(
            "INSERT INTO warnings (chat_id, user_id, reason, warned_by, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (chat_id, user_id, (reason or "")[:300], warned_by, utc_now()),
        )
        return await self.count_warnings(chat_id, user_id)

    async def count_warnings(self, chat_id: int, user_id: int) -> int:
        row = await self.fetchone(
            "SELECT COUNT(*) AS c FROM warnings WHERE chat_id = ? AND user_id = ?",
            (chat_id, user_id),
        )
        return int(row["c"]) if row else 0

    async def get_warnings(
        self, chat_id: int, user_id: int, limit: int = 10
    ) -> list[aiosqlite.Row]:
        return await self.fetchall(
            "SELECT * FROM warnings WHERE chat_id = ? AND user_id = ?"
            " ORDER BY id DESC LIMIT ?",
            (chat_id, user_id, limit),
        )

    async def clear_warnings(self, chat_id: int, user_id: int) -> int:
        return await self.execute(
            "DELETE FROM warnings WHERE chat_id = ? AND user_id = ?",
            (chat_id, user_id),
        )

    # ------------------------------------------------------------------- logs
    async def log(
        self,
        chat_id: Optional[int],
        actor_id: Optional[int],
        action: str,
        target_id: Optional[int] = None,
        details: Optional[str] = None,
    ) -> None:
        await self.execute(
            "INSERT INTO logs (chat_id, actor_id, action, target_id, details,"
            " created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (chat_id, actor_id, action, target_id, (details or "")[:500],
             utc_now()),
        )

    async def recent_logs(
        self, limit: int = 15, chat_id: Optional[int] = None
    ) -> list[aiosqlite.Row]:
        if chat_id is None:
            return await self.fetchall(
                "SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,)
            )
        return await self.fetchall(
            "SELECT * FROM logs WHERE chat_id = ? ORDER BY id DESC LIMIT ?",
            (chat_id, limit),
        )

    # --------------------------------------------------------------- settings
    async def get_setting(self, chat_id: int, key: str, default: str = "") -> str:
        row = await self.fetchone(
            "SELECT value FROM settings WHERE chat_id = ? AND key = ?",
            (chat_id, key),
        )
        return row["value"] if row else default

    async def get_setting_int(self, chat_id: int, key: str, default: int) -> int:
        raw = await self.get_setting(chat_id, key, str(default))
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default

    async def set_setting(self, chat_id: int, key: str, value: str) -> None:
        await self.execute(
            """
            INSERT INTO settings (chat_id, key, value) VALUES (?, ?, ?)
            ON CONFLICT(chat_id, key) DO UPDATE SET value = excluded.value
            """,
            (chat_id, key, value),
        )

    # -------------------------------------------------------------- analytics
    async def global_stats(self) -> dict[str, int]:
        row = await self.fetchone(
            """
            SELECT
                (SELECT COUNT(*) FROM chats)                AS chats,
                (SELECT COUNT(*) FROM chats WHERE is_active = 1) AS active_chats,
                (SELECT COUNT(*) FROM users)                AS users,
                (SELECT COUNT(*) FROM staff)                AS staff,
                (SELECT COUNT(*) FROM warnings)             AS warnings,
                (SELECT COUNT(*) FROM logs)                 AS logs,
                (SELECT COUNT(*) FROM logs WHERE action LIKE 'auto\\_%' ESCAPE '\\') AS auto_actions
            """
        )
        return {
            "chats": int(row["chats"]) if row else 0,
            "active_chats": int(row["active_chats"]) if row else 0,
            "users": int(row["users"]) if row else 0,
            "staff": int(row["staff"]) if row else 0,
            "warnings": int(row["warnings"]) if row else 0,
            "logs": int(row["logs"]) if row else 0,
            "auto_actions": int(row["auto_actions"]) if row else 0,
        }

    async def chat_stats(self, chat_id: int) -> dict[str, int]:
        row = await self.fetchone(
            """
            SELECT
                (SELECT COUNT(*) FROM warnings WHERE chat_id = ?) AS warnings,
                (SELECT COUNT(*) FROM logs WHERE chat_id = ?)     AS logs
            """,
            (chat_id, chat_id),
        )
        return {
            "warnings": int(row["warnings"]) if row else 0,
            "logs": int(row["logs"]) if row else 0,
        }
