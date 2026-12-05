"""Server-side login sessions and CSRF tokens.

The browser's cookie (signed by Flask) holds only a random session token. The database
keeps a SHA-256 hash of that token, so:

* signing out, changing a password or disabling an account really ends the session on
  the server; a copied cookie stops working;
* sessions end after a period of inactivity (idle timeout) and after a fixed maximum
  lifetime (absolute timeout), enforced by the server rather than the browser;
* someone who obtains a copy of the database cannot use it to hijack live sessions.
"""

import hashlib
import hmac
import secrets
from datetime import timedelta

from flask import current_app, g, request, session

from . import db

# Writing last_seen_at on every request is unnecessary; once a minute is precise enough.
LAST_SEEN_UPDATE_INTERVAL = timedelta(seconds=60)


def _hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def start_session(user_id):
    """Sign the user in on this browser with a brand-new session.

    Everything stored in the pre-login session is discarded first, which prevents
    session fixation, and a new CSRF token is issued.
    """
    session.clear()
    token = secrets.token_urlsafe(32)
    now = db.utcnow()
    lifetime = timedelta(hours=current_app.config["SESSION_ABSOLUTE_TIMEOUT_HOURS"])

    conn = db.get_db()
    conn.execute(
        """
        INSERT INTO auth_sessions
            (token_hash, user_id, created_at, last_seen_at, expires_at, ip_address, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _hash_token(token),
            user_id,
            db.to_iso(now),
            db.to_iso(now),
            db.to_iso(now + lifetime),
            db.client_ip(),
            request.headers.get("User-Agent", "")[:200],
        ),
    )
    # Housekeeping: drop sessions that can no longer be used.
    idle_cutoff = now - timedelta(minutes=current_app.config["SESSION_IDLE_TIMEOUT_MINUTES"])
    conn.execute(
        "DELETE FROM auth_sessions WHERE expires_at <= ? OR last_seen_at <= ?",
        (db.to_iso(now), db.to_iso(idle_cutoff)),
    )
    conn.commit()

    session["sid"] = token
    new_csrf_token()


def load_session_user():
    """Return the ``users`` row behind this request's session, or None.

    Sets ``g.session_expired`` when the browser had a session that has just timed out,
    so the sign-in page can explain why the user has to sign in again.
    """
    token = session.get("sid")
    if not token:
        return None

    conn = db.get_db()
    row = conn.execute(
        """
        SELECT s.id AS session_id, s.last_seen_at, s.expires_at, u.*
        FROM auth_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (_hash_token(token),),
    ).fetchone()

    if row is None:  # signed out elsewhere, revoked by an administrator, or expired earlier
        session.clear()
        return None

    now = db.utcnow()
    last_seen = db.from_iso(row["last_seen_at"])
    idle_limit = timedelta(minutes=current_app.config["SESSION_IDLE_TIMEOUT_MINUTES"])
    timed_out = now >= db.from_iso(row["expires_at"]) or now - last_seen >= idle_limit

    if timed_out or not row["is_active"]:
        conn.execute("DELETE FROM auth_sessions WHERE id = ?", (row["session_id"],))
        conn.commit()
        session.clear()
        g.session_expired = timed_out
        return None

    if now - last_seen >= LAST_SEEN_UPDATE_INTERVAL:
        conn.execute(
            "UPDATE auth_sessions SET last_seen_at = ? WHERE id = ?",
            (db.to_iso(now), row["session_id"]),
        )
        conn.commit()

    return row


def end_session():
    """Sign out on this browser: delete the server-side session and clear the cookie."""
    token = session.get("sid")
    if token:
        conn = db.get_db()
        conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_hash_token(token),))
        conn.commit()
    session.clear()


def revoke_user_sessions(user_id):
    """Sign a user out everywhere, e.g. after a password reset or when an account is disabled."""
    conn = db.get_db()
    conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
    conn.commit()


# --- CSRF protection -------------------------------------------------------------------
# Every form and fetch() request that changes something must send back the random token
# stored in the user's session. A malicious site can make the browser send the session
# cookie, but it cannot read this token, so its forged requests are rejected.

def csrf_token():
    """The CSRF token for this session; templates put it in forms and a <meta> tag."""
    return session.get("csrf_token") or new_csrf_token()


def new_csrf_token():
    session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def csrf_token_is_valid():
    expected = session.get("csrf_token")
    supplied = request.headers.get("X-CSRFToken") or request.form.get("csrf_token")
    if not expected or not supplied:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), supplied.encode("utf-8"))
