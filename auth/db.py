"""Database tables and helpers used by the authentication and access-control layer.

Three tables are added next to the existing ``students`` and ``attendance`` tables:

* ``users``         - accounts that can sign in, with a hashed password and a role.
* ``auth_sessions`` - server-side login sessions (only a hash of each session token is stored).
* ``audit_log``     - security events: sign-ins, failures, denied requests, account changes.
"""

import sqlite3
from datetime import datetime, timezone

from flask import current_app, g, has_request_context, request

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    student_id TEXT UNIQUE REFERENCES students(student_id),
    is_active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    password_changed_at TEXT,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    event TEXT NOT NULL,
    actor_id INTEGER,
    actor_username TEXT,
    target TEXT,
    ip_address TEXT,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_target ON audit_log(event, target, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_event_ip ON audit_log(event, ip_address, created_at);
"""


def create_tables(conn):
    """Create the auth tables if they do not exist yet. Safe to call on every start."""
    conn.executescript(SCHEMA)


def utcnow():
    """Current time in UTC, to the second. Tests replace this to simulate time passing."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(moment):
    return moment.isoformat()


def from_iso(text):
    return datetime.fromisoformat(text)


def get_db():
    """One SQLite connection per request (or CLI command), closed automatically afterwards."""
    if "auth_db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.auth_db = conn
    return g.auth_db


def close_db(_exception=None):
    conn = g.pop("auth_db", None)
    if conn is not None:
        conn.close()


def client_ip():
    if not has_request_context():
        return "command-line"
    return request.remote_addr or "unknown"


def audit(event, target=None, detail=None, actor=None):
    """Append a security event to the audit log.

    ``actor`` is who did it (defaults to the signed-in user); ``target`` is what it was done
    to, e.g. a username or a student ID. For sign-in events the target is the username
    that was typed in, which is what the brute-force protection counts.
    """
    if actor is None:
        actor = g.get("user")
    conn = get_db()
    conn.execute(
        """
        INSERT INTO audit_log
            (created_at, event, actor_id, actor_username, target, ip_address, detail)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            to_iso(utcnow()),
            event,
            actor.id if actor else None,
            actor.username if actor else None,
            str(target)[:200] if target is not None else None,
            client_ip(),
            str(detail)[:500] if detail is not None else None,
        ),
    )
    conn.commit()
