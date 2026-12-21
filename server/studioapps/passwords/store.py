"""Each account's own small database (`<account>/passwords/passwords.db`): the people StudioHub
gives Passwords to, and the email each one's vault is under. No passwords: those are only ever in
the vaults, encrypted on people's own devices.

And `read_or_make`, for the app's own secrets (the admin key, the sign-in keys), kept in files
readable only by the app.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

from studioapps.common.db import connect as _connect
from studioapps.common.db import now, transaction

from .config import Settings

__all__ = ["Person", "connect", "now", "read_or_make", "transaction"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS people (
    hub_id      TEXT PRIMARY KEY,
    email       TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL DEFAULT 'user',
    active      INTEGER NOT NULL DEFAULT 1,
    vault_email TEXT NOT NULL,
    added_at    TEXT NOT NULL,
    seen_at     TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS people_vault_email ON people (vault_email);
CREATE TABLE IF NOT EXISTS facts (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

_made: set[str] = set()
_lock = threading.Lock()


def connect(settings: Settings) -> sqlite3.Connection:
    """This account's database (made the first time)."""
    path = settings.database_path
    key = str(path)
    if key not in _made:
        with _lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                path.parent.chmod(0o700)
    conn = _connect(path)
    if key not in _made:
        conn.executescript(SCHEMA)
        _made.add(key)
    return conn


@dataclass
class Person:
    hub_id: str
    email: str
    name: str
    role: str
    active: bool
    vault_email: str

    @classmethod
    def of(cls, row: sqlite3.Row) -> Person:
        return cls(
            row["hub_id"], row["email"], row["name"], row["role"], bool(row["active"]), row["vault_email"]
        )


def person(conn: sqlite3.Connection, hub_id: str) -> Person | None:
    row = conn.execute("SELECT * FROM people WHERE hub_id = ?", (hub_id,)).fetchone()
    return Person.of(row) if row else None


def by_vault_email(conn: sqlite3.Connection, email: str) -> Person | None:
    row = conn.execute("SELECT * FROM people WHERE vault_email = ?", (email.lower(),)).fetchone()
    return Person.of(row) if row else None


def everyone(conn: sqlite3.Connection) -> list[Person]:
    return [Person.of(r) for r in conn.execute("SELECT * FROM people ORDER BY active DESC, name, email")]


def upsert(conn: sqlite3.Connection, hub_id: str, email: str, name: str, role: str, active: bool) -> Person:
    """A person as StudioHub describes them. Their vault stays under the email it was made with:
    Bitwarden makes the vault's key from it, so it can't simply be renamed. A new person's vault
    is under their StudioHub email."""
    email = email.strip().lower()
    with transaction(conn):
        found = person(conn, hub_id)
        if found is None:
            vault_email = email
            taken = by_vault_email(conn, email)
            if taken is not None:  # someone else's vault is already under it (they changed emails)
                vault_email = f"{hub_id.lower()}@people.invalid"
            conn.execute(
                "INSERT INTO people (hub_id, email, name, role, active, vault_email, added_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (hub_id, email, name, role, int(active), vault_email, now()),
            )
        else:
            conn.execute(
                "UPDATE people SET email = ?, name = ?, role = ?, active = ? WHERE hub_id = ?",
                (email, name or found.name, role, int(active), hub_id),
            )
    result = person(conn, hub_id)
    assert result is not None
    return result


def seen(conn: sqlite3.Connection, hub_id: str) -> None:
    conn.execute("UPDATE people SET seen_at = ? WHERE hub_id = ?", (now(), hub_id))


def fact(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM facts WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else None


def put_fact(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO facts (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


# ---------------------------------------------------------------------------- secrets

_secret_lock = threading.Lock()


def _private_file(path: Path, content: bytes) -> None:
    """Write `content` readable by this user only, without a moment where it isn't."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        path.parent.chmod(0o700)
    temp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content)
    finally:
        os.close(fd)
    os.replace(temp, path)


def read_or_make(path: Path, make: bytes | None = None) -> bytes:
    """The file's content, made (once, safely between threads) when it doesn't exist."""
    with _secret_lock:
        if not path.exists():
            _private_file(path, make if make is not None else secrets.token_urlsafe(32).encode())
        return path.read_bytes().strip()
