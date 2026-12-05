"""Brute-force protection for sign-in, counted from the audit log.

* Per username: after LOGIN_MAX_FAILED_ATTEMPTS wrong passwords within
  LOGIN_LOCKOUT_MINUTES, sign-in for that username is refused (even with the right
  password) until those failures are older than the window, or an administrator unlocks
  the account or resets its password. A successful sign-in before the limit is reached
  starts the count again. Usernames that do not exist are counted the same way, so the
  lockout message cannot be used to discover which usernames are real.
* Per IP address: after LOGIN_MAX_FAILED_ATTEMPTS_PER_IP failures from one address in the
  same window, all sign-ins from that address are refused (slows down password spraying
  across many usernames).
"""

from datetime import timedelta

from flask import current_app

from . import db

# Events after which a username's failure count starts again from zero.
RESET_EVENTS = ("login_success", "password_reset", "account_unlocked")


def _window_start():
    minutes = current_app.config["LOGIN_LOCKOUT_MINUTES"]
    return db.to_iso(db.utcnow() - timedelta(minutes=minutes))


def failed_attempts_for_username(username):
    conn = db.get_db()
    last_reset = conn.execute(
        "SELECT MAX(created_at) FROM audit_log WHERE target = ? AND event IN (?, ?, ?)",
        (username, *RESET_EVENTS),
    ).fetchone()[0]
    since = max(_window_start(), last_reset or "")
    return conn.execute(
        "SELECT COUNT(*) FROM audit_log "
        "WHERE event = 'login_failed' AND target = ? AND created_at > ?",
        (username, since),
    ).fetchone()[0]


def failed_attempts_from_ip(ip_address):
    return db.get_db().execute(
        "SELECT COUNT(*) FROM audit_log "
        "WHERE event = 'login_failed' AND ip_address = ? AND created_at > ?",
        (ip_address, _window_start()),
    ).fetchone()[0]


def is_username_locked(username):
    return failed_attempts_for_username(username) >= current_app.config["LOGIN_MAX_FAILED_ATTEMPTS"]


def is_ip_blocked(ip_address):
    limit = current_app.config["LOGIN_MAX_FAILED_ATTEMPTS_PER_IP"]
    return failed_attempts_from_ip(ip_address) >= limit
