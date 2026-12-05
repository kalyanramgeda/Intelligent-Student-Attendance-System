"""Role-based access control: which role may do what, and what each role can see."""

import base64
import io

import pytest

from helpers import HTML, csrf_token, login

ROLES = ("admin", "teacher", "kiosk", "student")

# Every protected route and the roles allowed to use it. All other roles must get 403.
POLICY = {
    ("GET", "/"): {"admin", "teacher", "kiosk", "student"},  # students are redirected
    ("POST", "/register"): {"admin"},
    ("POST", "/edit_student"): {"admin"},
    ("POST", "/delete_student"): {"admin"},
    ("POST", "/delete_attendance/1"): {"admin"},
    ("POST", "/mark_attendance"): {"admin", "teacher", "kiosk"},
    ("GET", "/export_attendance"): {"admin", "teacher"},
    ("GET", "/records"): {"admin", "teacher", "student"},
    ("GET", "/my-attendance"): {"student"},
    ("GET", "/admin/users"): {"admin"},
    ("POST", "/admin/users"): {"admin"},
    ("POST", "/admin/users/1/reset-password"): {"admin"},
    ("POST", "/admin/users/1/status"): {"admin"},
    ("POST", "/admin/users/1/role"): {"admin"},
    ("POST", "/admin/users/1/unlock"): {"admin"},
    ("GET", "/admin/audit-log"): {"admin"},
}

CASES = [
    (role, method, path, role in allowed)
    for (method, path), allowed in POLICY.items()
    for role in ROLES
]


@pytest.fixture
def signed_in(app, make_user, add_student):
    """Returns a function that gives a test client signed in with a given role."""
    add_student("S1", "Student One")

    def sign_in(role):
        client = app.test_client()
        make_user(f"{role}1", role, student_id="S1" if role == "student" else None)
        assert login(client, f"{role}1").status_code == 302
        return client

    return sign_in


@pytest.mark.parametrize(
    "role, method, path, allowed", CASES,
    ids=[f"{role}:{method}:{path}" for role, method, path, _ in CASES],
)
def test_role_permissions(signed_in, role, method, path, allowed):
    client = signed_in(role)
    if method == "GET":
        response = client.get(path)
    else:
        response = client.post(path, data={}, headers={"X-CSRFToken": csrf_token(client)})

    if allowed:  # the page may still reject the empty form, but not for access reasons
        assert response.status_code not in (401, 403), response.get_data(as_text=True)
    else:
        assert response.status_code == 403


@pytest.mark.parametrize("method, path", list(POLICY))
def test_every_protected_route_needs_sign_in(client, method, path):
    response = client.get(path) if method == "GET" else client.post(path)
    assert response.status_code == 401


def test_every_route_declares_an_access_rule(app):
    """Fails when someone adds a route and forgets @login_required/@permission_required."""
    missing = [
        rule.rule
        for rule in app.url_map.iter_rules()
        if rule.endpoint not in ("static", "route_without_rule")
        and getattr(app.view_functions[rule.endpoint], "access_rule", None) is None
    ]
    assert missing == []


def test_route_without_a_rule_is_refused_even_for_admins(signed_in):
    admin = signed_in("admin")
    assert admin.get("/test-only/route-without-rule").status_code == 403


def test_student_sees_only_their_own_attendance(app, make_user, add_student, add_attendance):
    add_student("S1", "Alice Example")
    add_student("S2", "Bob Example")
    add_attendance("S1", "2026-12-01")
    add_attendance("S2", "2026-12-01")
    add_attendance("S2", "2026-12-02")
    make_user("alice", "student", student_id="S1")
    client = app.test_client()
    login(client, "alice")

    assert client.get("/", headers=HTML).headers["Location"] == "/my-attendance"

    records = client.get("/records").get_json()
    assert [record["student_id"] for record in records] == ["S1"]
    # Query parameters cannot widen what a student gets.
    assert client.get("/records?student_id=S2").get_json() == records

    page = client.get("/my-attendance", headers=HTML).get_data(as_text=True)
    assert "Alice Example" in page
    assert "Bob Example" not in page


def test_kiosk_dashboard_shows_only_the_camera(app, make_user, add_student, add_attendance):
    add_student("S1", "Alice Example")
    add_attendance("S1", "2026-12-01")
    make_user("kiosk1", "kiosk")
    client = app.test_client()
    login(client, "kiosk1")

    page = client.get("/", headers=HTML).get_data(as_text=True)
    assert "Capture &amp; Verify" in page or "Capture & Verify" in page
    assert "Alice Example" not in page  # no student list, no attendance records
    assert 'id="registerForm"' not in page
    assert "Export Attendance to Excel" not in page


def test_teacher_dashboard_has_no_face_enrolment_controls(app, make_user, add_student):
    add_student("S1", "Alice Example")
    make_user("teacher1", "teacher")
    client = app.test_client()
    login(client, "teacher1")

    page = client.get("/", headers=HTML).get_data(as_text=True)
    assert "Alice Example" in page
    assert "Export Attendance to Excel" in page
    assert 'id="registerForm"' not in page
    assert 'class="edit-student-button"' not in page
    assert 'id="editStudentForm"' not in page
    assert "/admin/users" not in page


def test_admin_dashboard_has_everything(app, make_user, add_student):
    add_student("S1", "Alice Example")
    make_user("admin1", "admin")
    client = app.test_client()
    login(client, "admin1")

    page = client.get("/", headers=HTML).get_data(as_text=True)
    for expected in ('id="registerForm"', 'class="edit-student-button"', 'id="editStudentForm"',
                     "Export Attendance to Excel", "/admin/users", "/admin/audit-log"):
        assert expected in page


def test_security_events_are_audited(app, make_user, sql):
    make_user("teacher1", "teacher")
    client = app.test_client()
    login(client, "teacher1", "wrong password!!")
    login(client, "teacher1")
    client.post("/register", data={}, headers={"X-CSRFToken": csrf_token(client)})
    client.post("/logout", data={"csrf_token": csrf_token(client)})

    events = [(row["event"], row["actor_username"], row["target"])
              for row in sql("SELECT * FROM audit_log ORDER BY id")]
    assert events == [
        ("login_failed", None, "teacher1"),
        ("login_success", "teacher1", "teacher1"),
        ("access_denied", "teacher1", "POST /register"),
        ("logout", "teacher1", "teacher1"),
    ]
    assert [row[0] for row in sql("SELECT DISTINCT ip_address FROM audit_log")] == ["127.0.0.1"]


def test_enrolment_and_attendance_record_who_did_them(app, make_user, sql):
    cv2 = pytest.importorskip("cv2")
    if getattr(cv2, "IS_TEST_STUB", False):
        pytest.skip("needs OpenCV to decode the camera image")
    import numpy as np

    jpeg = cv2.imencode(".jpg", np.zeros((16, 16, 3), dtype=np.uint8))[1].tobytes()
    make_user("admin1", "admin")
    make_user("kiosk1", "kiosk")

    admin = app.test_client()
    login(admin, "admin1")
    response = admin.post(
        "/register",
        data={"student_id": "S9", "name": "Carol Example", "consent": "yes",
              "photo": (io.BytesIO(jpeg), "face.jpg")},
        headers={"X-CSRFToken": csrf_token(admin)},
    )
    assert response.status_code == 200, response.get_json()

    kiosk = app.test_client()
    login(kiosk, "kiosk1")
    image = "data:image/jpeg;base64," + base64.b64encode(jpeg).decode()
    response = kiosk.post("/mark_attendance", json={"image": image},
                          headers={"X-CSRFToken": csrf_token(kiosk)})
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["student_id"] == "S9"

    events = {(row["event"], row["actor_username"], row["target"])
              for row in sql("SELECT * FROM audit_log")}
    assert ("student_registered", "admin1", "S9") in events
    assert ("attendance_marked", "kiosk1", "S9") in events
