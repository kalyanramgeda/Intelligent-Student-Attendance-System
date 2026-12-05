"""Secure database handling and data protection: encrypted face data, no stored photos,
consent, checks on what users send, safe error messages, complete deletion, log retention
and encrypted backups."""

import base64
import io
import json
import os
import sqlite3
from datetime import timedelta

import numpy as np
import pytest
from cryptography.fernet import Fernet
from flask import Flask

import app as attendance_app
from auth import db as auth_db
from data_protection import encryption
from data_protection.validation import NO_FACE_MESSAGE
from helpers import HTML, csrf_token, login

cv2 = pytest.importorskip("cv2")
if getattr(cv2, "IS_TEST_STUB", False):
    pytest.skip("needs OpenCV to make and read test photos", allow_module_level=True)


def jpeg(width=32, height=32, noise=False):
    if noise:
        pixels = np.random.default_rng(1).integers(0, 256, (height, width, 3), dtype=np.uint8)
    else:
        pixels = np.zeros((height, width, 3), dtype=np.uint8)
    return cv2.imencode(".jpg", pixels, [cv2.IMWRITE_JPEG_QUALITY, 95])[1].tobytes()


def data_url(image_bytes):
    return "data:image/jpeg;base64," + base64.b64encode(image_bytes).decode()


@pytest.fixture
def admin(app, make_user):
    make_user("admin1", "admin")
    client = app.test_client()
    assert login(client, "admin1").status_code == 302
    return client


@pytest.fixture
def kiosk(app, make_user):
    make_user("kiosk1", "kiosk")
    client = app.test_client()
    assert login(client, "kiosk1").status_code == 302
    return client


def register(client, student_id="S9", name="Carol Example", consent="yes", photo=None, live=None):
    data = {"student_id": student_id, "name": name}
    if consent is not None:
        data["consent"] = consent
    if live is not None:
        data["photo_data"] = live
    else:
        data["photo"] = (io.BytesIO(jpeg() if photo is None else photo), "face.jpg")
    return client.post("/register", data=data, headers={"X-CSRFToken": csrf_token(client)})


def mark(client, image=None):
    return client.post("/mark_attendance", json={"image": data_url(image or jpeg())},
                       headers={"X-CSRFToken": csrf_token(client)})


def stored_embedding(sql, student_id):
    return sql("SELECT face_embedding FROM students WHERE student_id = ?", (student_id,))[0][0]


def count(sql, statement, params=()):
    return sql(statement, params)[0][0]


# ---------- Face data is encrypted ----------

def test_face_data_is_stored_encrypted(app, admin, sql):
    assert register(admin).status_code == 200

    stored = stored_embedding(sql, "S9")
    assert stored.startswith(encryption.PREFIX)
    assert "0.5" not in stored  # the numbers cannot be read from the database
    with app.app_context():
        assert np.allclose(encryption.decrypt_embedding(stored), [0.5] * 512)


def test_the_same_face_data_encrypts_differently_each_time(app):
    with app.app_context():
        assert encryption.encrypt_embedding([1.0, 2.0]) != encryption.encrypt_embedding([1.0, 2.0])


def test_plain_face_data_from_older_versions_is_encrypted_on_start(app, add_student, sql):
    add_student("S1", "Old Student", embedding=[0.25] * 512, encrypted=False)
    assert stored_embedding(sql, "S1").startswith("[")

    attendance_app.initialize_database()

    stored = stored_embedding(sql, "S1")
    assert encryption.is_encrypted(stored)
    with app.app_context():
        assert np.allclose(encryption.decrypt_embedding(stored), [0.25] * 512)


def test_a_database_from_an_older_version_is_upgraded(app, tmp_path, monkeypatch):
    old = tmp_path / "old.db"
    conn = sqlite3.connect(old)
    conn.execute("CREATE TABLE students (student_id TEXT PRIMARY KEY, name TEXT NOT NULL, "
                 "face_embedding TEXT NOT NULL, photo_path TEXT, created_at TEXT)")
    conn.execute("INSERT INTO students VALUES ('S1', 'Old Student', ?, NULL, '2026-01-01')",
                 (json.dumps([0.5] * 512),))
    conn.commit()
    conn.close()
    monkeypatch.setitem(app.config, "DATABASE", str(old))

    attendance_app.initialize_database()

    conn = sqlite3.connect(old)
    columns = [row[1] for row in conn.execute("PRAGMA table_info(students)")]
    stored = conn.execute("SELECT face_embedding FROM students").fetchone()[0]
    conn.close()
    assert "consent_given_at" in columns
    assert encryption.is_encrypted(stored)


def test_attendance_matches_encrypted_face_data(add_student, kiosk):
    add_student("S1", "Alice Example")

    response = mark(kiosk)

    assert response.status_code == 200, response.get_json()
    assert response.get_json()["student_id"] == "S1"
    assert "distance" not in response.get_json()


def test_an_unrecognised_face_does_not_reveal_the_match_distance(add_student, kiosk):
    add_student("S1", "Alice Example", embedding=[1.0] + [0.0] * 511)  # far from the stub's face

    response = mark(kiosk)

    assert response.status_code == 404
    assert response.get_json() == {"error": "Face not recognized. Attendance not marked."}


def test_face_data_encrypted_with_another_key_gives_a_clear_error(add_student, sql, kiosk):
    add_student("S1", "Alice Example")
    other_key = Fernet(Fernet.generate_key())
    token = other_key.encrypt(json.dumps([0.5] * 512).encode()).decode()
    sql("UPDATE students SET face_embedding = ? WHERE student_id = 'S1'",
        (encryption.PREFIX + token,))

    response = mark(kiosk)

    assert response.status_code == 500
    assert "data encryption key" in response.get_json()["error"]


# ---------- Photos are never stored ----------

def test_an_uploaded_photo_is_not_kept(admin, sql, tmp_path):
    assert register(admin).status_code == 200

    assert os.listdir(tmp_path / "uploads") == []
    assert count(sql, "SELECT COUNT(*) FROM students WHERE photo_path IS NOT NULL") == 0


def test_a_webcam_photo_is_not_kept_even_when_large(admin, tmp_path):
    big = jpeg(1000, 800, noise=True)
    assert len(big) > 500_000  # bigger than Flask's default limit for a text form field

    response = register(admin, live=data_url(big))

    assert response.status_code == 200, response.get_json()
    assert os.listdir(tmp_path / "uploads") == []


def test_replacing_a_photo_keeps_no_file_and_removes_the_old_one(admin, add_student, sql, tmp_path):
    old_photo = tmp_path / "uploads" / "old_face.jpg"
    old_photo.write_bytes(jpeg())
    add_student("S1", "Alice Example", photo_path=os.path.join("uploads", "old_face.jpg"))

    response = admin.post(
        "/edit_student",
        data={"student_id": "S1", "name": "Alice Example", "photo": (io.BytesIO(jpeg()), "new.jpg")},
        headers={"X-CSRFToken": csrf_token(admin)},
    )

    assert response.status_code == 200, response.get_json()
    assert os.listdir(tmp_path / "uploads") == []
    row = sql("SELECT photo_path, face_embedding FROM students WHERE student_id = 'S1'")[0]
    assert row["photo_path"] is None
    assert encryption.is_encrypted(row["face_embedding"])


# ---------- Consent ----------

def test_registration_needs_consent(admin, sql):
    response = register(admin, consent=None)

    assert response.status_code == 400
    assert "agreed" in response.get_json()["error"]
    assert count(sql, "SELECT COUNT(*) FROM students") == 0


def test_consent_is_recorded_and_logged(admin, sql):
    assert register(admin).status_code == 200

    assert sql("SELECT consent_given_at FROM students WHERE student_id = 'S9'")[0][0]
    detail = sql("SELECT detail FROM audit_log WHERE event = 'student_registered'")[0][0]
    assert "consent recorded" in detail


def test_admin_sees_whose_consent_is_recorded(admin, add_student):
    add_student("S1", "Alice Example")
    add_student("S2", "Bob Example", consent=False)

    page = admin.get("/", headers=HTML).get_data(as_text=True)

    assert "Consent recorded" in page
    assert "2026-01-01" in page
    assert "Not recorded" in page


# ---------- Checks on what users send ----------

@pytest.mark.parametrize("student_id", ["a b", "x" * 21, "<b>1</b>", "-1", "S1;DROP"])
def test_bad_student_ids_are_refused(admin, sql, student_id):
    response = register(admin, student_id=student_id)

    assert response.status_code == 400
    assert "student ID" in response.get_json()["error"]
    assert count(sql, "SELECT COUNT(*) FROM students") == 0


@pytest.mark.parametrize("name", [
    "Robert'); DROP TABLE students;--", "<script>alert(1)</script>", "x" * 101, "Name 123",
])
def test_bad_names_are_refused(admin, sql, name):
    response = register(admin, name=name)

    assert response.status_code == 400
    assert count(sql, "SELECT COUNT(*) FROM students") == 0


@pytest.mark.parametrize("name", [
    "Ananya Rao", "O'Brien", "Jean-Luc Picard", "José Álvarez", "రామ్ చరణ్",
])
def test_names_in_any_alphabet_are_accepted(admin, sql, name):
    assert register(admin, name=name).status_code == 200
    assert sql("SELECT name FROM students")[0][0] == name


def test_a_file_that_is_not_a_photo_is_refused_even_if_named_jpg(admin):
    response = register(admin, photo=b"#!/bin/sh\necho this is not a photo\n")

    assert response.status_code == 400
    assert response.get_json()["error"] == "Only JPG and PNG photos are allowed."


def test_a_damaged_photo_is_refused(admin):
    response = register(admin, photo=b"\xff\xd8\xff" + b"\x00" * 100)

    assert response.status_code == 400
    assert "could not be read" in response.get_json()["error"]


def test_photos_over_5_mb_are_refused(admin):
    response = register(admin, photo=b"\xff\xd8\xff" + b"\x00" * (5 * 1024 * 1024))

    assert response.status_code == 400
    assert "too large" in response.get_json()["error"]


def test_requests_over_8_mb_are_refused_before_they_are_read(admin):
    response = register(admin, photo=b"\xff\xd8\xff" + b"\x00" * (9 * 1024 * 1024))

    assert response.status_code == 413
    assert "too large" in response.get_json()["error"]


# ---------- Safe error messages ----------

def test_unexpected_errors_do_not_reveal_internal_details(admin, kiosk, add_student, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError(r"C:\secret\models\facenet512.onnx could not be opened")

    monkeypatch.setattr(attendance_app.DeepFace, "represent", staticmethod(broken))
    add_student("S1", "Alice Example")

    for response in (register(admin), mark(kiosk)):
        assert response.status_code == 500
        text = response.get_data(as_text=True)
        assert "secret" not in text
        assert "onnx" not in text


def test_no_face_in_the_photo_gives_a_friendly_message(admin, kiosk, monkeypatch):
    def no_face(*args, **kwargs):
        raise ValueError("Face could not be detected in numpy array.Please confirm that the "
                         "picture is a face photo or consider to set enforce_detection param to False.")

    monkeypatch.setattr(attendance_app.DeepFace, "represent", staticmethod(no_face))

    assert register(admin).get_json() == {"error": NO_FACE_MESSAGE}
    assert mark(kiosk).get_json() == {"error": NO_FACE_MESSAGE}


# ---------- Database rules ----------

def test_deleting_a_student_removes_everything_about_them(
        app, admin, add_student, add_attendance, make_user, sql, tmp_path):
    photo = tmp_path / "uploads" / "alice.jpg"
    photo.write_bytes(jpeg())
    add_student("S1", "Alice Example", photo_path=os.path.join("uploads", "alice.jpg"))
    add_attendance("S1", "2026-12-01")
    add_attendance("S1", "2026-12-02")
    make_user("alice", "student", student_id="S1")
    alice = app.test_client()
    assert login(alice, "alice").status_code == 302

    response = admin.post("/delete_student", data={"student_id": "S1"},
                          headers={"X-CSRFToken": csrf_token(admin)})

    assert response.status_code == 200, response.get_json()
    assert "login account" in response.get_json()["message"]
    for table in ("students", "attendance", "users"):
        assert count(sql, f"SELECT COUNT(*) FROM {table} WHERE student_id = 'S1'") == 0
    assert count(sql, "SELECT COUNT(*) FROM auth_sessions") == 1  # only the admin is signed in
    assert not photo.exists()
    assert alice.get("/my-attendance").status_code == 401  # signed out
    detail = sql("SELECT detail FROM audit_log WHERE event = 'student_deleted'")[0][0]
    assert "2 attendance record(s) deleted" in detail
    assert "alice" in detail


def test_photo_paths_outside_uploads_are_never_deleted(admin, add_student, tmp_path):
    keep = tmp_path / "important.txt"
    keep.write_text("must not be deleted")
    add_student("S1", "Alice Example", photo_path=str(keep))

    response = admin.post("/delete_student", data={"student_id": "S1"},
                          headers={"X-CSRFToken": csrf_token(admin)})

    assert response.status_code == 200
    assert keep.exists()


def test_attendance_for_unknown_students_is_refused_by_the_database(app):
    conn = attendance_app.connect_db()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO attendance (student_id, attendance_date, attendance_time) "
                         "VALUES ('NOBODY', '2026-12-01', '09:00:00 AM')")
    finally:
        conn.close()


# ---------- Log retention ----------

def add_log_entry(sql, days_ago):
    created = auth_db.to_iso(auth_db.utcnow() - timedelta(days=days_ago))
    sql("INSERT INTO audit_log (created_at, event) VALUES (?, 'login_success')", (created,))


def test_purge_old_logs_deletes_entries_past_the_retention_period(app, sql):
    for days_ago in (400, 181, 10):
        add_log_entry(sql, days_ago)

    result = app.test_cli_runner().invoke(args=["purge-old-logs"])

    assert result.exit_code == 0, result.output
    assert "Deleted 2" in result.output
    assert [row[0] for row in sql("SELECT event FROM audit_log ORDER BY id")] == [
        "login_success", "audit_log_purged",
    ]


def test_old_log_entries_are_also_deleted_when_the_app_starts(app, sql):
    add_log_entry(sql, 400)
    attendance_app.initialize_database()
    assert count(sql, "SELECT COUNT(*) FROM audit_log") == 0


def test_log_retention_can_be_switched_off(app, sql, monkeypatch):
    monkeypatch.setitem(app.config, "AUDIT_LOG_RETENTION_DAYS", 0)
    add_log_entry(sql, 400)
    attendance_app.initialize_database()
    assert count(sql, "SELECT COUNT(*) FROM audit_log") == 1


# ---------- Encrypted backups ----------

def test_backups_are_encrypted_and_can_be_restored(app, add_student, sql, tmp_path):
    add_student("S1", "Alice Example")
    backup = tmp_path / "backup.db.enc"
    runner = app.test_cli_runner()

    result = runner.invoke(args=["backup-db", "--output", str(backup)])
    assert result.exit_code == 0, result.output
    data = backup.read_bytes()
    assert not data.startswith(b"SQLite format 3")
    assert b"Alice Example" not in data

    add_student("S2", "Bob Example")  # a change made after the backup
    result = runner.invoke(args=["restore-db", str(backup), "--yes"])

    assert result.exit_code == 0, result.output
    assert [row[0] for row in sql("SELECT student_id FROM students")] == ["S1"]
    assert len(list((tmp_path / "backups").glob("before-restore-*.db.enc"))) == 1
    assert "database_restored" in [row[0] for row in sql("SELECT event FROM audit_log")]


def test_a_backup_made_with_another_key_cannot_be_restored(app, tmp_path):
    other = tmp_path / "other.db.enc"
    other.write_bytes(Fernet(Fernet.generate_key()).encrypt(b"SQLite format 3\x00" + bytes(100)))

    result = app.test_cli_runner().invoke(args=["restore-db", str(other), "--yes"])

    assert result.exit_code != 0
    assert "different data encryption key" in result.output


def test_delete_stored_photos_only_touches_the_uploads_folder(app, add_student, sql, tmp_path):
    (tmp_path / "uploads" / "alice.jpg").write_bytes(jpeg())
    (tmp_path / "uploads" / "leftover.jpg").write_bytes(jpeg())
    outside = tmp_path / "keep.jpg"
    outside.write_bytes(jpeg())
    add_student("S1", "Alice Example", photo_path=os.path.join("uploads", "alice.jpg"))
    add_student("S2", "Bob Example", photo_path=str(outside))

    result = app.test_cli_runner().invoke(args=["delete-stored-photos", "--yes"])

    assert result.exit_code == 0, result.output
    assert os.listdir(tmp_path / "uploads") == []
    assert outside.exists()
    assert count(sql, "SELECT COUNT(*) FROM students WHERE photo_path IS NOT NULL") == 0


# ---------- The encryption key ----------

def test_the_key_file_is_created_once_and_then_reused(tmp_path, monkeypatch):
    monkeypatch.delenv("DATA_ENCRYPTION_KEY", raising=False)
    flask_app = Flask("key-test", instance_path=str(tmp_path / "instance"))

    first = encryption._load_or_create_key(flask_app)

    assert (tmp_path / "instance" / "data_key").read_text().strip() == first
    assert encryption._load_or_create_key(flask_app) == first
    Fernet(first)  # a valid key


def test_an_invalid_key_is_refused_with_instructions(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "not-a-real-key")

    with pytest.raises(RuntimeError, match="valid data encryption key"):
        encryption._load_or_create_key(Flask("key-test", instance_path=str(tmp_path)))
