"""Sign-in, sessions, passwords, brute-force protection and CSRF protection."""

import hashlib
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from werkzeug.security import generate_password_hash

from auth import db as auth_db
from auth import passwords
from helpers import HTML, NEW_PASSWORD, PASSWORD, change_password, csrf_token, login, logout


def travel(monkeypatch, delta):
    """Pretend that `delta` time has passed."""
    moment = auth_db.utcnow() + delta
    monkeypatch.setattr(auth_db, "utcnow", lambda: moment)


# --- Signing in and out -------------------------------------------------------------

def test_pages_redirect_to_sign_in(client):
    response = client.get("/", headers=HTML)
    assert response.status_code == 302
    location = urlsplit(response.headers["Location"])
    assert location.path == "/login"
    assert parse_qs(location.query)["next"] == ["/"]


def test_api_calls_without_a_session_get_401(client):
    assert client.get("/records").status_code == 401
    response = client.post("/mark_attendance", json={"image": "data:image/jpeg;base64,"})
    assert response.status_code == 401
    assert response.get_json() == {"error": "Please sign in to continue."}


def test_sign_in_and_sign_out(client, make_user):
    make_user("teacher1", "teacher")

    response = login(client, "teacher1")
    assert response.status_code == 302
    assert response.headers["Location"] == "/"
    assert client.get("/", headers=HTML).status_code == 200

    assert logout(client).headers["Location"] == "/login"
    assert client.get("/", headers=HTML).status_code == 302


def test_username_is_not_case_sensitive(client, make_user):
    make_user("teacher1", "teacher")
    assert login(client, "  Teacher1 ").status_code == 302


def test_wrong_password_and_unknown_user_look_the_same(client, make_user):
    make_user("teacher1", "teacher")
    wrong_password = login(client, "teacher1", "not the right password")
    unknown_user = login(client, "nobody", "not the right password")
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert "Invalid username or password." in wrong_password.get_data(as_text=True)
    assert "Invalid username or password." in unknown_user.get_data(as_text=True)


def test_disabled_account_cannot_sign_in(client, make_user):
    make_user("teacher1", "teacher", active=False)
    response = login(client, "teacher1")
    assert response.status_code == 401
    assert "Invalid username or password." in response.get_data(as_text=True)


@pytest.mark.parametrize("next_url", [
    "https://evil.example/",
    "//evil.example/",
    "/\\evil.example",
    "/\t/evil.example",
    "javascript:alert(1)",
    "http:/evil.example",
])
def test_sign_in_never_redirects_to_another_site(client, make_user, next_url):
    make_user("teacher1", "teacher")
    assert login(client, "teacher1", next_url=next_url).headers["Location"] == "/"


def test_sign_in_returns_to_the_page_that_was_asked_for(client, make_user):
    make_user("admin1", "admin")
    assert login(client, "admin1", next_url="/admin/users").headers["Location"] == "/admin/users"


# --- Brute-force protection ----------------------------------------------------------

def test_account_locks_after_five_failures(client, make_user, monkeypatch):
    make_user("teacher1", "teacher")
    for _ in range(5):
        assert login(client, "teacher1", "wrong password!!").status_code == 401

    response = login(client, "teacher1")  # even the right password is refused now
    assert response.status_code == 429
    assert "Too many failed sign-in attempts" in response.get_data(as_text=True)

    travel(monkeypatch, timedelta(minutes=16))
    assert login(client, "teacher1").status_code == 302


def test_lockout_does_not_reveal_which_usernames_exist(client, make_user):
    make_user("teacher1", "teacher")
    for username in ("teacher1", "ghost"):
        for _ in range(5):
            login(client, username, "wrong password!!")
        response = login(client, username, "wrong password!!")
        assert response.status_code == 429
        assert "Too many failed sign-in attempts" in response.get_data(as_text=True)


def test_successful_sign_in_resets_the_failure_count(client, make_user):
    make_user("teacher1", "teacher")
    for _ in range(4):
        login(client, "teacher1", "wrong password!!")
    assert login(client, "teacher1").status_code == 302
    logout(client)
    for _ in range(4):
        login(client, "teacher1", "wrong password!!")
    assert login(client, "teacher1").status_code == 302


def test_many_failures_from_one_ip_address_block_it(app, client, make_user, monkeypatch):
    monkeypatch.setitem(app.config, "LOGIN_MAX_FAILED_ATTEMPTS_PER_IP", 3)
    make_user("teacher1", "teacher")
    for username in ("anna", "ben", "chris"):  # password spraying across usernames
        login(client, username, "wrong password!!")
    assert login(client, "teacher1").status_code == 429


# --- Sessions ------------------------------------------------------------------------

def test_session_cookie_flags(client, make_user):
    make_user("teacher1", "teacher")
    cookie = login(client, "teacher1").headers["Set-Cookie"]
    assert cookie.startswith("attendance_session=")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_sign_in_starts_a_fresh_session(client, make_user):
    make_user("teacher1", "teacher")
    client.get("/login", headers=HTML)
    pre_login_token = csrf_token(client)
    client.post("/login", headers=HTML, data={
        "username": "teacher1", "password": PASSWORD, "csrf_token": pre_login_token,
    })
    with client.session_transaction() as session:
        assert session["csrf_token"] != pre_login_token
        assert len(session["sid"]) >= 40


def test_database_stores_only_a_hash_of_the_session_token(client, make_user, sql):
    make_user("teacher1", "teacher")
    login(client, "teacher1")
    with client.session_transaction() as session:
        token = session["sid"]
    stored = [row["token_hash"] for row in sql("SELECT token_hash FROM auth_sessions")]
    assert token not in stored
    assert hashlib.sha256(token.encode()).hexdigest() in stored


def test_signing_out_kills_a_copied_cookie(app, client, make_user):
    make_user("teacher1", "teacher")
    login(client, "teacher1")
    copied_cookie = client.get_cookie("attendance_session").value
    logout(client)

    attacker = app.test_client()
    attacker.set_cookie("attendance_session", copied_cookie)
    assert attacker.get("/", headers=HTML).status_code == 302
    assert attacker.get("/records").status_code == 401


def test_idle_session_expires(client, make_user, monkeypatch):
    make_user("teacher1", "teacher")
    login(client, "teacher1")
    assert client.get("/", headers=HTML).status_code == 200

    travel(monkeypatch, timedelta(minutes=31))
    response = client.get("/", headers=HTML)
    assert response.status_code == 302
    sign_in_page = client.get(response.headers["Location"], headers=HTML)
    assert "Your session expired" in sign_in_page.get_data(as_text=True)


def test_form_posted_after_expiry_goes_to_the_sign_in_page(client, make_user, monkeypatch):
    make_user("teacher1", "teacher")
    login(client, "teacher1")
    token = csrf_token(client)

    travel(monkeypatch, timedelta(minutes=31))
    response = client.post("/account/password", data={"csrf_token": token}, headers=HTML)
    assert response.headers["Location"] == "/login"  # no ?next= back to a POST-only URL


def test_active_session_still_ends_after_eight_hours(client, make_user, monkeypatch):
    make_user("teacher1", "teacher")
    login(client, "teacher1")
    start = auth_db.utcnow()
    for minutes in range(20, 8 * 60, 20):  # a request every 20 minutes all day
        monkeypatch.setattr(auth_db, "utcnow", lambda m=minutes: start + timedelta(minutes=m))
        assert client.get("/", headers=HTML).status_code == 200

    monkeypatch.setattr(auth_db, "utcnow", lambda: start + timedelta(hours=8, minutes=1))
    assert client.get("/", headers=HTML).status_code == 302


# --- CSRF ----------------------------------------------------------------------------

def test_changes_need_the_csrf_token(client, make_user):
    make_user("admin1", "admin")
    login(client, "admin1")

    missing = client.post("/register", data={})
    assert missing.status_code == 403
    assert "Reload the page" in missing.get_json()["error"]
    assert client.post("/register", data={}, headers={"X-CSRFToken": "forged"}).status_code == 403

    # With the right token the request reaches the page, which then validates the form.
    valid = client.post("/register", data={}, headers={"X-CSRFToken": csrf_token(client)})
    assert valid.status_code == 400
    assert valid.get_json()["error"] == "Please complete all registration fields."


def test_sign_in_form_needs_the_csrf_token(client, make_user):
    make_user("teacher1", "teacher")
    client.get("/login", headers=HTML)
    response = client.post("/login", headers=HTML,
                           data={"username": "teacher1", "password": PASSWORD})
    assert response.status_code == 403


def test_sign_out_needs_a_post_with_the_token(client, make_user):
    make_user("teacher1", "teacher")
    login(client, "teacher1")
    assert client.get("/logout").status_code == 405  # a link or <img> cannot sign you out
    assert client.post("/logout").status_code == 403
    assert client.get("/", headers=HTML).status_code == 200


# --- Passwords -----------------------------------------------------------------------

def test_passwords_are_stored_as_salted_scrypt_hashes():
    first = passwords.hash_password(PASSWORD)
    second = passwords.hash_password(PASSWORD)
    assert first.startswith("scrypt:32768:8:3$")
    assert first != second  # different random salt each time
    assert PASSWORD not in first
    assert passwords.verify_password(first, PASSWORD)
    assert not passwords.verify_password(first, PASSWORD + "!")


@pytest.mark.parametrize("password", [
    "short",
    "password1234",
    "Password2026!",
    "attendance#123",
    "aaaaaaaaaaaaaaaa",
    "123123123123",
    "teacher1-is-great",
])
def test_weak_passwords_are_rejected(password):
    assert passwords.password_problems(password, username="teacher1")


@pytest.mark.parametrize("password", [PASSWORD, NEW_PASSWORD, "k7pm-x2qd-9wfe-tn4h"])
def test_strong_passwords_are_accepted(password):
    assert passwords.password_problems(password, username="teacher1") == []


def test_temporary_passwords_are_random_and_valid():
    generated = {passwords.generate_temporary_password() for _ in range(50)}
    assert len(generated) == 50
    assert all(passwords.password_problems(p) == [] for p in generated)


def test_old_hashes_are_upgraded_at_sign_in(client, sql):
    sql(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        ("legacy", generate_password_hash(PASSWORD, method="pbkdf2:sha256:1000"), "teacher",
         "2026-01-01T00:00:00+00:00"),
    )
    assert login(client, "legacy").status_code == 302
    stored = sql("SELECT password_hash FROM users WHERE username = 'legacy'")[0][0]
    assert stored.startswith("scrypt:32768:8:3$")


def test_temporary_password_must_be_replaced_first(client, make_user):
    make_user("teacher1", "teacher", must_change_password=True)
    assert login(client, "teacher1").headers["Location"] == "/account/password"

    # Every other page sends the user back to the password form until it is changed.
    assert client.get("/", headers=HTML).headers["Location"] == "/account/password"
    assert client.get("/records").status_code == 403

    assert change_password(client, PASSWORD, NEW_PASSWORD).status_code == 302
    assert client.get("/", headers=HTML).status_code == 200


def test_change_password_checks(client, make_user):
    make_user("teacher1", "teacher")
    login(client, "teacher1")

    def error_for(*args):
        response = change_password(client, *args)
        assert response.status_code == 400
        return response.get_data(as_text=True)

    assert "current password is incorrect" in error_for("not my password", NEW_PASSWORD)
    assert "at least 12 characters" in error_for(PASSWORD, "short")
    assert "do not match" in error_for(PASSWORD, NEW_PASSWORD, NEW_PASSWORD + "x")
    assert "different from your current one" in error_for(PASSWORD, PASSWORD)
    assert change_password(client, PASSWORD, NEW_PASSWORD).status_code == 302


def test_changing_password_signs_out_other_devices(app, make_user):
    make_user("teacher1", "teacher")
    laptop, phone = app.test_client(), app.test_client()
    login(laptop, "teacher1")
    login(phone, "teacher1")

    assert change_password(laptop, PASSWORD, NEW_PASSWORD).status_code == 302
    assert laptop.get("/", headers=HTML).status_code == 200
    assert phone.get("/", headers=HTML).status_code == 302
    assert login(phone, "teacher1").status_code == 401
    assert login(phone, "teacher1", NEW_PASSWORD).status_code == 302


# --- Other protections ---------------------------------------------------------------

def test_security_headers(client):
    response = client.get("/login", headers=HTML)
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"


def test_create_admin_command(app, sql):
    result = app.test_cli_runner().invoke(
        args=["create-admin", "Principal"], input=f"{NEW_PASSWORD}\n{NEW_PASSWORD}\n"
    )
    assert result.exit_code == 0, result.output
    row = sql("SELECT role, must_change_password FROM users WHERE username = 'principal'")[0]
    assert row["role"] == "admin"
    assert row["must_change_password"] == 0


def test_create_admin_command_rejects_weak_passwords(app, sql):
    result = app.test_cli_runner().invoke(
        args=["create-admin", "principal"], input="password1234\npassword1234\n"
    )
    assert result.exit_code != 0
    assert "too common" in result.output
    assert sql("SELECT COUNT(*) FROM users")[0][0] == 0


def test_reset_password_command_unlocks_the_account(app, client, make_user):
    make_user("admin1", "admin")
    for _ in range(5):
        login(client, "admin1", "wrong password!!")
    assert login(client, "admin1").status_code == 429

    result = app.test_cli_runner().invoke(
        args=["reset-password", "admin1"], input=f"{NEW_PASSWORD}\n{NEW_PASSWORD}\n"
    )
    assert result.exit_code == 0, result.output
    assert login(client, "admin1", NEW_PASSWORD).status_code == 302
