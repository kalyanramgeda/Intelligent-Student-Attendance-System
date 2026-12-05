"""Sign-in, sign-out and password change pages."""

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for

from . import accounts, db, lockout, passwords, sessions
from .access import login_required, public, user_from_row

bp = Blueprint("auth", __name__)

# The same message for an unknown username and a wrong password, so the sign-in form
# cannot be used to find out which usernames exist.
INVALID_CREDENTIALS = "Invalid username or password."


def locked_message():
    minutes = current_app.config["LOGIN_LOCKOUT_MINUTES"]
    return f"Too many failed sign-in attempts. Please wait {minutes} minutes and try again."


def safe_next_url(target):
    """Return ``target`` only if it is a path on this site, otherwise None.

    Without this check, a link such as /login?next=https://evil.example could send a user
    to a look-alike site straight after they sign in (an "open redirect").

    A URL that starts with exactly one "/" is a path on the same site. "//host" points to
    another site, browsers treat "\\" like "/", and they drop tabs and newlines (so
    "/<tab>/host" becomes "//host"), which is why those are refused too.
    """
    if not target or not target.startswith("/") or target.startswith("//"):
        return None
    if "\\" in target or any(ord(character) < 32 for character in target):
        return None
    return target


@bp.route("/login", methods=["GET", "POST"])
@public
def login():
    next_url = safe_next_url(request.values.get("next"))

    if g.user is not None:
        return redirect(next_url or url_for("home"))

    if request.method == "GET":
        return render_template("auth/login.html", next=next_url)

    username = accounts.normalize_username(request.form.get("username"))
    password = request.form.get("password", "")

    def fail(message, status):
        page = render_template("auth/login.html", error=message, username=username, next=next_url)
        return page, status

    if lockout.is_ip_blocked(db.client_ip()):
        db.audit("login_blocked", target=username or None,
                 detail="too many failed sign-ins from this IP address")
        return fail(locked_message(), 429)

    if not username or not password:
        return fail("Enter your username and password.", 400)

    if lockout.is_username_locked(username):
        db.audit("login_blocked", target=username, detail="too many failed sign-ins for this username")
        return fail(locked_message(), 429)

    user = accounts.find_user(username)
    if user is None:
        passwords.verify_dummy_password(password)
        failure = "unknown username"
    elif not passwords.verify_password(user["password_hash"], password):
        failure = "wrong password"
    elif not user["is_active"]:
        failure = "account disabled"
    else:
        failure = None

    if failure:
        db.audit("login_failed", target=username, detail=failure)
        return fail(INVALID_CREDENTIALS, 401)

    sessions.start_session(user["id"])

    conn = db.get_db()
    conn.execute(
        "UPDATE users SET last_login_at = ? WHERE id = ?",
        (db.to_iso(db.utcnow()), user["id"]),
    )
    if passwords.needs_rehash(user["password_hash"]):
        # Upgrade hashes made with older settings while we have the plain password.
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (passwords.hash_password(password), user["id"]),
        )
    conn.commit()

    g.user = user_from_row(user)
    db.audit("login_success", target=username)

    if user["must_change_password"]:
        return redirect(url_for("auth.change_password"))
    return redirect(next_url or url_for("home"))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    db.audit("logout", target=g.user.username)
    sessions.end_session()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    user = g.user

    def show(errors=(), status=200):
        page = render_template(
            "auth/change_password.html", errors=list(errors), min_length=passwords.MIN_LENGTH
        )
        return page, status

    if request.method == "GET":
        return show()

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirmation = request.form.get("confirm_password", "")

    # Asking for the current password stops someone who finds an unattended signed-in
    # browser from taking over the account, so wrong guesses count towards the lockout.
    if lockout.is_username_locked(user.username):
        return show([locked_message()], 429)

    stored_hash = accounts.get_user(user.id)["password_hash"]
    if not passwords.verify_password(stored_hash, current_password):
        db.audit("login_failed", target=user.username,
                 detail="wrong current password while changing password")
        return show(["Your current password is incorrect."], 400)

    errors = passwords.password_problems(new_password, user.username)
    if new_password != confirmation:
        errors.append("The two new passwords do not match.")
    if not errors and passwords.verify_password(stored_hash, new_password):
        errors.append("Choose a password that is different from your current one.")
    if errors:
        return show(errors, 400)

    accounts.set_password(user.id, new_password, must_change_password=False)
    sessions.revoke_user_sessions(user.id)  # sign out every other browser...
    sessions.start_session(user.id)  # ...and give this one a fresh session
    db.audit("password_changed", target=user.username)
    flash("Your password has been changed. Any other devices have been signed out.", "success")
    return redirect(url_for("home"))
