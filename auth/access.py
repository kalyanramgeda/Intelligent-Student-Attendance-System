"""Role-based access control (RBAC) with deny-by-default enforcement.

Each account has one role; each role grants a fixed set of permissions; each route
declares what it needs:

    @app.route("/export_attendance")
    @permission_required("attendance.export")
    def export_attendance(): ...

A single ``before_request`` hook (``enforce_access_policy``) checks every request against
the route's declared rule. A route that declares nothing is refused for everyone, so a
forgotten decorator fails closed instead of leaving a page open. The decorators only
attach a rule to the view function, so their position relative to ``@app.route`` does
not matter.
"""

from dataclasses import dataclass
from typing import Optional

from flask import (
    current_app, flash, g, jsonify, redirect, render_template, request, url_for,
)

from . import db, sessions

# --- Roles and permissions -------------------------------------------------------------

PERMISSIONS = {
    "students.view": "See the list of registered students",
    "students.manage": "Register students and change their name or face photo",
    "attendance.mark": "Operate the face-recognition attendance camera",
    "attendance.view_all": "See attendance records of every student",
    "attendance.view_own": "See your own attendance records",
    "attendance.export": "Download attendance records as an Excel file",
    "users.manage": "Create accounts, reset passwords, change roles, disable accounts",
    "audit.view": "Read the security audit log",
}

ROLE_PERMISSIONS = {
    # Full control, including face enrolment and account management.
    "admin": frozenset({
        "students.view", "students.manage", "attendance.mark", "attendance.view_all",
        "attendance.export", "users.manage", "audit.view",
    }),
    # Runs attendance and reads reports, but cannot change anyone's face data.
    "teacher": frozenset({
        "students.view", "attendance.mark", "attendance.view_all", "attendance.export",
    }),
    # Shared classroom device: can only take attendance, cannot see any records.
    "kiosk": frozenset({"attendance.mark"}),
    # A student sees their own attendance and nothing else.
    "student": frozenset({"attendance.view_own"}),
}

ROLE_LABELS = {
    "admin": "Administrator",
    "teacher": "Teacher",
    "kiosk": "Attendance kiosk",
    "student": "Student",
}

STAFF_ROLES = ("admin", "teacher", "kiosk")

for _role, _granted in ROLE_PERMISSIONS.items():
    _unknown = _granted - PERMISSIONS.keys()
    if _unknown:
        raise RuntimeError(f"Role {_role!r} grants unknown permissions: {sorted(_unknown)}")


@dataclass(frozen=True)
class User:
    """The signed-in user for the current request (rebuilt from the database each request)."""

    id: int
    username: str
    role: str
    student_id: Optional[str]
    must_change_password: bool

    @property
    def permissions(self):
        return ROLE_PERMISSIONS.get(self.role, frozenset())  # unknown role: no access

    @property
    def role_label(self):
        return ROLE_LABELS.get(self.role, self.role)


def user_from_row(row):
    return User(
        id=row["id"],
        username=row["username"],
        role=row["role"],
        student_id=row["student_id"],
        must_change_password=bool(row["must_change_password"]),
    )


def get_current_user():
    """The signed-in User, or None for anonymous requests."""
    return g.get("user")


def _check_known(permissions):
    unknown = set(permissions) - PERMISSIONS.keys()
    if unknown:
        raise ValueError(f"Unknown permission(s): {sorted(unknown)}")


def has_permission(*permissions):
    """True if the signed-in user holds at least one of the given permissions."""
    _check_known(permissions)
    user = get_current_user()
    return user is not None and not user.permissions.isdisjoint(permissions)


# --- Route decorators ------------------------------------------------------------------

PUBLIC = "public"
AUTHENTICATED = "authenticated"


def public(view):
    """Anyone may open this route, signed in or not (e.g. the sign-in page)."""
    view.access_rule = PUBLIC
    return view


def login_required(view):
    """Any signed-in user may open this route, whatever their role."""
    view.access_rule = AUTHENTICATED
    return view


def permission_required(*permissions):
    """The signed-in user must hold at least one of the listed permissions."""
    if not permissions:
        raise ValueError("permission_required() needs at least one permission")
    _check_known(permissions)
    required = frozenset(permissions)

    def decorator(view):
        view.access_rule = required
        return view

    return decorator


# --- Enforcement -----------------------------------------------------------------------

# While an account must replace its temporary password, these are the only pages it can use.
PASSWORD_CHANGE_ENDPOINTS = {"auth.change_password", "auth.logout"}

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def wants_html():
    """Browser navigation and form posts get HTML pages; fetch() calls get JSON errors."""
    return "text/html" in request.headers.get("Accept", "")


def enforce_access_policy():
    """Runs before every request: identify the user, then allow or refuse the request."""
    endpoint = request.endpoint
    if endpoint == "static":
        return None

    row = sessions.load_session_user()
    g.user = user_from_row(row) if row is not None else None

    if endpoint is None:  # no such page (404) or wrong method (405): let Flask answer
        return None

    view = current_app.view_functions.get(endpoint)
    rule = getattr(view, "access_rule", None)

    if rule == PUBLIC:
        if request.method not in SAFE_METHODS and not sessions.csrf_token_is_valid():
            return csrf_failure()
        return None

    if g.user is None:
        return unauthenticated()

    if request.method not in SAFE_METHODS and not sessions.csrf_token_is_valid():
        return csrf_failure()

    if g.user.must_change_password and endpoint not in PASSWORD_CHANGE_ENDPOINTS:
        if wants_html():
            return redirect(url_for("auth.change_password"))
        return jsonify({"error": "You must change your password before continuing."}), 403

    if rule is None:
        current_app.logger.warning(
            "Denied %s %s: endpoint %r has no access rule. Add @public, @login_required "
            "or @permission_required(...) to it.",
            request.method, request.path, endpoint,
        )
        return forbidden("no access rule defined for this page")

    if rule == AUTHENTICATED or not g.user.permissions.isdisjoint(rule):
        return None

    return forbidden("requires " + " or ".join(sorted(rule)))


def unauthenticated():
    if wants_html():
        if g.get("session_expired"):
            flash("Your session expired. Please sign in again.", "info")
        # Come back to this page after signing in (only for page visits: a form post
        # cannot be repeated by a redirect).
        target = None
        if request.method == "GET":
            target = request.full_path if request.query_string else request.path
        return redirect(url_for("auth.login", next=target))
    return jsonify({"error": "Please sign in to continue."}), 401


def forbidden(reason=""):
    db.audit("access_denied", target=f"{request.method} {request.path}", detail=reason)
    message = "You do not have permission to do that."
    if wants_html():
        return render_template(
            "auth/error.html", title="Access denied", message=message
        ), 403
    return jsonify({"error": message}), 403


def csrf_failure():
    current_app.logger.warning("Rejected %s %s: missing or invalid CSRF token",
                               request.method, request.path)
    message = "This form has expired or was not sent from this site. Reload the page and try again."
    if wants_html():
        return render_template(
            "auth/error.html", title="Request blocked", message=message
        ), 403
    return jsonify({"error": message}), 403


def register_error_handlers(app):
    """403s raised inside views with abort(403) get the same page/JSON as the gate's."""

    @app.errorhandler(403)
    def handle_forbidden(_error):
        return forbidden("refused by the page itself")
