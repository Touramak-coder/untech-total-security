"""Stockage SQLite des empreintes de logiciels malveillants (plusieurs millions possibles)."""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path


class HashStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("CREATE TABLE IF NOT EXISTS sigs (sha256 TEXT PRIMARY KEY, name TEXT, "
                             "source TEXT) WITHOUT ROWID")
            self._db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            self._db.commit()

    def lookup(self, sha256: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT name FROM sigs WHERE sha256 = ?", (sha256.lower(),)).fetchone()
        return row[0] if row else None

    def __len__(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM sigs").fetchone()[0]

    def add_many(self, rows, batch: int = 50_000) -> int:
        """rows : itérable de (sha256, nom, source). Renvoie le nombre d'ajouts."""
        added, buf = 0, []

        def flush():
            nonlocal added
            with self._lock:
                before = self._db.total_changes
                self._db.executemany("INSERT OR IGNORE INTO sigs VALUES (?, ?, ?)", buf)
                self._db.commit()
                added += self._db.total_changes - before
            buf.clear()

        for sha, name, source in rows:
            buf.append((sha.lower(), name, source))
            if len(buf) >= batch:
                flush()
        if buf:
            flush()
        return added

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()
