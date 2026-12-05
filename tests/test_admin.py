"""Account management by administrators."""

import re

import pytest

from helpers import HTML, PASSWORD, csrf_token, login


@pytest.fixture
def admin(app, make_user):
    make_user("admin1", "admin")
    client = app.test_client()
    login(client, "admin1")
    return client


def post(client, path, **form):
    return client.post(path, data={"csrf_token": csrf_token(client), **form}, headers=HTML)


def issued_password(response):
    match = re.search(r'class="temp-password"><code>([a-z0-9-]+)</code>', response.get_data(as_text=True))
    assert match, "no temporary password on the page"
    return match.group(1)


def test_admin_creates_an_account_with_a_temporary_password(app, admin, sql):
    response = post(admin, "/admin/users", username="Ms.Rao", role="teacher")
    assert response.status_code == 200
    temporary = issued_password(response)

    row = sql("SELECT role, must_change_password, password_hash FROM users WHERE username = 'ms.rao'")[0]
    assert row["role"] == "teacher"
    assert row["must_change_password"] == 1
    assert temporary not in row["password_hash"]

    teacher = app.test_client()
    assert login(teacher, "ms.rao", temporary).headers["Location"] == "/account/password"


def test_new_account_checks(admin, add_student):
    add_student("S1", "Alice Example")

    def errors_for(**form):
        response = post(admin, "/admin/users", **form)
        assert response.status_code == 400
        return response.get_data(as_text=True)

    assert "Usernames are 3 to 32 characters" in errors_for(username="a b", role="teacher")
    assert "already taken" in errors_for(username="admin1", role="teacher")
    assert "Choose a role" in errors_for(username="newuser", role="superuser")
    assert "Choose which registered student" in errors_for(username="alice", role="student")
    assert "not registered" in errors_for(username="alice", role="student", student_id="S404")

    assert post(admin, "/admin/users", username="alice", role="student", student_id="S1").status_code == 200
    assert "already has an account" in errors_for(username="alice2", role="student", student_id="S1")


def test_disabling_an_account_signs_it_out(app, admin, make_user):
    teacher_id = make_user("teacher1", "teacher")
    teacher = app.test_client()
    login(teacher, "teacher1")

    assert post(admin, f"/admin/users/{teacher_id}/status", active="0").status_code == 302
    assert teacher.get("/", headers=HTML).status_code == 302
    assert login(teacher, "teacher1").status_code == 401

    post(admin, f"/admin/users/{teacher_id}/status", active="1")
    assert login(teacher, "teacher1").status_code == 302


def test_admin_cannot_lock_themselves_out(admin, sql):
    own_id = sql("SELECT id FROM users WHERE username = 'admin1'")[0]["id"]
    post(admin, f"/admin/users/{own_id}/status", active="0")
    post(admin, f"/admin/users/{own_id}/role", role="teacher")
    post(admin, f"/admin/users/{own_id}/reset-password")

    row = sql("SELECT is_active, role, must_change_password FROM users WHERE id = ?", (own_id,))[0]
    assert (row["is_active"], row["role"], row["must_change_password"]) == (1, "admin", 0)
    assert admin.get("/admin/users", headers=HTML).status_code == 200


def test_password_reset_signs_out_and_forces_a_new_password(app, admin, make_user):
    teacher_id = make_user("teacher1", "teacher")
    teacher = app.test_client()
    login(teacher, "teacher1")

    temporary = issued_password(post(admin, f"/admin/users/{teacher_id}/reset-password"))
    assert teacher.get("/", headers=HTML).status_code == 302
    assert login(teacher, "teacher1", PASSWORD).status_code == 401
    assert login(teacher, "teacher1", temporary).headers["Location"] == "/account/password"


def test_role_change_applies_after_signing_in_again(app, admin, make_user):
    teacher_id = make_user("teacher1", "teacher")
    teacher = app.test_client()
    login(teacher, "teacher1")
    assert teacher.get("/admin/users").status_code == 403

    post(admin, f"/admin/users/{teacher_id}/role", role="admin")
    assert teacher.get("/", headers=HTML).status_code == 302  # signed out by the change
    login(teacher, "teacher1")
    assert teacher.get("/admin/users").status_code == 200


def test_student_accounts_cannot_be_given_staff_roles(admin, make_user, add_student, sql):
    add_student("S1", "Alice Example")
    student_id = make_user("alice", "student", student_id="S1")
    post(admin, f"/admin/users/{student_id}/role", role="admin")
    assert sql("SELECT role FROM users WHERE id = ?", (student_id,))[0]["role"] == "student"


def test_admin_can_unlock_a_locked_account(app, admin, make_user):
    teacher_id = make_user("teacher1", "teacher")
    teacher = app.test_client()
    for _ in range(5):
        login(teacher, "teacher1", "wrong password!!")
    assert login(teacher, "teacher1").status_code == 429
    assert "Locked" in admin.get("/admin/users", headers=HTML).get_data(as_text=True)

    post(admin, f"/admin/users/{teacher_id}/unlock")
    assert login(teacher, "teacher1").status_code == 302


def test_audit_log_page(admin):
    page = admin.get("/admin/audit-log", headers=HTML).get_data(as_text=True)
    assert "login_success" in page

    filtered = admin.get("/admin/audit-log?event=logout", headers=HTML).get_data(as_text=True)
    assert "login_success</span>" not in filtered
