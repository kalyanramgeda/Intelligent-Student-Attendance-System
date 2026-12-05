"""Authentication and access control for the Student Attendance System.

Wire it into the Flask app once, then declare on each route who may use it:

    from auth import init_auth, permission_required

    app = Flask(__name__)
    init_auth(app)

    @app.route("/export_attendance")
    @permission_required("attendance.export")
    def export_attendance(): ...

Every route is denied by default. A route must be marked @public, @login_required or
@permission_required(...), otherwise it answers 403 to everyone.

Modules:
    access.py     roles, permissions, route decorators and the deny-by-default gate
    sessions.py   server-side sessions (sign-in/out, timeouts, revocation) and CSRF tokens
    passwords.py  scrypt password hashing and the password policy
    lockout.py    brute-force protection for the sign-in form
    accounts.py   account operations (create, reset password, enable/disable, role)
    views.py      /login, /logout, /account/password
    admin.py      /admin/users and /admin/audit-log
    cli.py        flask create-admin / reset-password
    db.py         the users, auth_sessions and audit_log tables, and audit()
"""

import os
import secrets

from flask import request
from werkzeug.middleware.proxy_fix import ProxyFix

from . import access, admin, cli, db, sessions, views
from .access import (
    PERMISSIONS,
    ROLE_LABELS,
    ROLE_PERMISSIONS,
    get_current_user,
    has_permission,
    login_required,
    permission_required,
    public,
)
from .db import audit, create_tables

__all__ = [
    "PERMISSIONS",
    "ROLE_LABELS",
    "ROLE_PERMISSIONS",
    "audit",
    "create_tables",
    "get_current_user",
    "has_permission",
    "init_auth",
    "login_required",
    "permission_required",
    "public",
]

# Defaults; override them in app.config before calling init_auth() if needed.
DEFAULT_SETTINGS = {
    "SESSION_IDLE_TIMEOUT_MINUTES": 30,     # sign out after 30 minutes without activity
    "SESSION_ABSOLUTE_TIMEOUT_HOURS": 8,    # and after 8 hours in any case
    "LOGIN_MAX_FAILED_ATTEMPTS": 5,         # wrong passwords per username...
    "LOGIN_LOCKOUT_MINUTES": 15,            # ...within this window before it is locked
    "LOGIN_MAX_FAILED_ATTEMPTS_PER_IP": 50,  # failures from one IP address in the window
}


def init_auth(app):
    """Install authentication, session security and access control on a Flask app."""
    for key, value in DEFAULT_SETTINGS.items():
        app.config.setdefault(key, value)

    app.config["SECRET_KEY"] = (
        os.environ.get("SECRET_KEY")
        or app.config.get("SECRET_KEY")
        or _load_or_create_secret_key(app)
    )
    app.config.update(
        SESSION_COOKIE_NAME="attendance_session",
        SESSION_COOKIE_HTTPONLY=True,     # JavaScript cannot read the session cookie
        SESSION_COOKIE_SAMESITE="Lax",    # not sent with cross-site form posts
        # Only send the cookie over HTTPS. Set SESSION_COOKIE_SECURE=1 once deployed with HTTPS.
        SESSION_COOKIE_SECURE=_env_flag("SESSION_COOKIE_SECURE"),
    )

    # Behind a reverse proxy or load balancer, trust its X-Forwarded-For header so the
    # audit log and the per-IP sign-in limit see the real client address.
    proxy_count = int(os.environ.get("TRUSTED_PROXY_COUNT", "0") or 0)
    if proxy_count > 0:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxy_count, x_proto=proxy_count)

    app.teardown_appcontext(db.close_db)
    app.before_request(access.enforce_access_policy)
    app.after_request(_add_security_headers)
    app.context_processor(_template_helpers)
    access.register_error_handlers(app)
    app.register_blueprint(views.bp)
    app.register_blueprint(admin.bp)
    cli.register(app)


def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _load_or_create_secret_key(app):
    """Use instance/secret_key, creating it on first start.

    The secret key signs the session cookie; anyone who knows it can forge sessions, so it
    must never be committed to Git (instance/ is in .gitignore). In production, set the
    SECRET_KEY environment variable instead.
    """
    path = os.path.join(app.instance_path, "secret_key")
    try:
        with open(path, encoding="utf-8") as key_file:
            key = key_file.read().strip()
        if key:
            return key
    except FileNotFoundError:
        pass

    os.makedirs(app.instance_path, exist_ok=True)
    key = secrets.token_hex(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # owner-only
    with os.fdopen(descriptor, "w", encoding="utf-8") as key_file:
        key_file.write(key)
    app.logger.warning(
        "SECRET_KEY is not set: generated a new one in %s. "
        "Set the SECRET_KEY environment variable in production.", path
    )
    return key


def _add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    # Stop other sites from framing our pages (clickjacking of the sign-in and admin forms).
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if request.endpoint != "static":
        # Pages contain personal data: do not keep them in the browser cache, so the Back
        # button cannot show them again after signing out.
        response.headers["Cache-Control"] = "no-store"
    return response


def _template_helpers():
    return {
        "current_user": get_current_user(),
        "has_permission": has_permission,
        "csrf_token": sessions.csrf_token,
    }
