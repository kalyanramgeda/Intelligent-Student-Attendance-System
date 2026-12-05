"""Administrator pages: user accounts and the security audit log."""

import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from . import accounts, db, lockout, passwords, sessions
from .access import PERMISSIONS, ROLE_LABELS, ROLE_PERMISSIONS, STAFF_ROLES, permission_required

bp = Blueprint("auth_admin", __name__, url_prefix="/admin")

AUDIT_LOG_PAGE_SIZE = 200


def _users_page(errors=(), issued=None, form=None, status=200):
    conn = db.get_db()
    users = conn.execute(
        """
        SELECT u.id, u.username, u.role, u.student_id, s.name AS student_name,
               u.is_active, u.must_change_password, u.last_login_at
        FROM users u
        LEFT JOIN students s ON s.student_id = u.student_id
        ORDER BY CASE u.role
                     WHEN 'admin' THEN 0 WHEN 'teacher' THEN 1 WHEN 'kiosk' THEN 2 ELSE 3
                 END,
                 u.username
        """
    ).fetchall()
    students_without_account = conn.execute(
        """
        SELECT student_id, name FROM students
        WHERE student_id NOT IN (SELECT student_id FROM users WHERE student_id IS NOT NULL)
        ORDER BY name
        """
    ).fetchall()
    locked = {u["username"] for u in users if lockout.is_username_locked(u["username"])}

    page = render_template(
        "auth/users.html",
        users=users,
        locked=locked,
        students=students_without_account,
        roles=ROLE_LABELS,
        staff_roles=STAFF_ROLES,
        permissions=PERMISSIONS,
        role_permissions=ROLE_PERMISSIONS,
        errors=list(errors),
        issued=issued,
        form=form or {},
    )
    return page, status


def _target_user(user_id):
    user = accounts.get_user(user_id)
    if user is None:
        abort(404)
    return user


def _refuse_own_account(user):
    """Administrators cannot disable, demote or reset themselves, so there is always
    at least one working administrator account."""
    if user["id"] == g.user.id:
        flash("You cannot change your own account here. Use “Change password” "
              "for your password, or ask another administrator.", "error")
        return redirect(url_for(".users"))
    return None


@bp.route("/users", methods=["GET"])
@permission_required("users.manage")
def users():
    return _users_page()


@bp.route("/users", methods=["POST"])
@permission_required("users.manage")
def create_user():
    username = accounts.normalize_username(request.form.get("username"))
    role = request.form.get("role", "")
    student_id = (request.form.get("student_id") or "").strip() or None

    errors = []
    problem = accounts.username_problem(username)
    if problem:
        errors.append(problem)
    elif accounts.find_user(username):
        errors.append("That username is already taken.")

    if role not in ROLE_PERMISSIONS:
        errors.append("Choose a role for the account.")
    elif role == "student":
        if not student_id:
            errors.append("Choose which registered student this account belongs to.")
        elif not accounts.student_exists(student_id):
            errors.append("That student is not registered.")
        elif accounts.student_has_account(student_id):
            errors.append("That student already has an account.")
    else:
        student_id = None  # only student accounts are linked to a student record

    if errors:
        return _users_page(errors=errors, form=request.form, status=400)

    temporary_password = passwords.generate_temporary_password()
    try:
        accounts.create_user(username, temporary_password, role, student_id=student_id,
                             must_change_password=True)
    except sqlite3.IntegrityError:  # created by someone else at the same moment
        return _users_page(errors=["That username or student is already in use."],
                           form=request.form, status=400)

    detail = f"role={role}" + (f", student_id={student_id}" if student_id else "")
    db.audit("user_created", target=username, detail=detail)
    # The password is rendered once in this response; it is never stored or logged.
    return _users_page(issued={"username": username, "password": temporary_password,
                               "action": "created"})


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@permission_required("users.manage")
def reset_password(user_id):
    user = _target_user(user_id)
    refusal = _refuse_own_account(user)
    if refusal:
        return refusal

    temporary_password = passwords.generate_temporary_password()
    accounts.set_password(user["id"], temporary_password, must_change_password=True)
    sessions.revoke_user_sessions(user["id"])
    db.audit("password_reset", target=user["username"])
    return _users_page(issued={"username": user["username"], "password": temporary_password,
                               "action": "reset"})


@bp.route("/users/<int:user_id>/status", methods=["POST"])
@permission_required("users.manage")
def set_status(user_id):
    user = _target_user(user_id)
    refusal = _refuse_own_account(user)
    if refusal:
        return refusal

    active = request.form.get("active") == "1"
    accounts.set_active(user["id"], active)
    if not active:
        sessions.revoke_user_sessions(user["id"])
    db.audit("user_enabled" if active else "user_disabled", target=user["username"])
    state = "enabled" if active else "disabled and signed out"
    flash(f"Account {user['username']} {state}.", "success")
    return redirect(url_for(".users"))


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@permission_required("users.manage")
def change_role(user_id):
    user = _target_user(user_id)
    refusal = _refuse_own_account(user)
    if refusal:
        return refusal

    new_role = request.form.get("role", "")
    if user["role"] not in STAFF_ROLES or new_role not in STAFF_ROLES:
        flash("Only staff accounts (administrator, teacher, kiosk) can change role. "
              "Student accounts stay linked to their student record.", "error")
        return redirect(url_for(".users"))

    if new_role != user["role"]:
        accounts.set_role(user["id"], new_role)
        # Any change of privileges ends the account's sessions; it signs in again.
        sessions.revoke_user_sessions(user["id"])
        db.audit("role_changed", target=user["username"], detail=f"{user['role']} -> {new_role}")
        flash(f"{user['username']} is now: {ROLE_LABELS[new_role]}.", "success")
    return redirect(url_for(".users"))


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@permission_required("users.manage")
def unlock(user_id):
    user = _target_user(user_id)
    db.audit("account_unlocked", target=user["username"])
    flash(f"Account {user['username']} unlocked.", "success")
    return redirect(url_for(".users"))


@bp.route("/audit-log")
@permission_required("audit.view")
def audit_log():
    selected = request.args.get("event", "").strip()
    conn = db.get_db()
    events = [row[0] for row in conn.execute("SELECT DISTINCT event FROM audit_log ORDER BY event")]
    if selected:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE event = ? ORDER BY id DESC LIMIT ?",
            (selected, AUDIT_LOG_PAGE_SIZE),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (AUDIT_LOG_PAGE_SIZE,)
        ).fetchall()
    return render_template("auth/audit_log.html", rows=rows, events=events,
                           selected=selected, limit=AUDIT_LOG_PAGE_SIZE)
