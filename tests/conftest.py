"""Shared test setup.

The face-recognition model (DeepFace) is replaced by a stub so the tests run
in seconds without a camera or model download. Everything else is real: the Flask app,
the SQLite database, sign-in, sessions and access control.

Run from the project folder:  python -m pytest tests
"""

import json
import os
import sys
import tempfile
import types
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


class _FakeDeepFace:
    """Returns the same embedding for every face, so a registered student always matches."""

    @staticmethod
    def represent(img_path, **kwargs):
        return [{"embedding": [0.5] * 512}]


_deepface = types.ModuleType("deepface")
_deepface.DeepFace = _FakeDeepFace
sys.modules["deepface"] = _deepface

try:
    import cv2  # noqa: F401
except ImportError:  # the access-control tests do not need OpenCV
    _cv2 = types.ModuleType("cv2")
    _cv2.IMREAD_COLOR = 1
    _cv2.imdecode = lambda *args, **kwargs: None
    _cv2.error = Exception
    _cv2.IS_TEST_STUB = True
    sys.modules["cv2"] = _cv2

from cryptography.fernet import Fernet  # noqa: E402

os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
# A throwaway key, so the tests never create instance/data_key in the project folder.
os.environ["DATA_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
os.environ["DATABASE_PATH"] = os.path.join(tempfile.mkdtemp(prefix="attendance-tests-"), "import.db")

import app as attendance_app  # noqa: E402
from auth import db as auth_db  # noqa: E402
from auth import passwords  # noqa: E402
from data_protection import encrypt_embedding  # noqa: E402
from helpers import PASSWORD  # noqa: E402


# A route that deliberately declares no access rule, to prove such routes are refused.
# (Routes have to be added before the app handles its first request.)
@attendance_app.app.route("/test-only/route-without-rule")
def route_without_rule():
    return "This must never be reachable."


_hash_cache = {}


def _hash(password):
    # scrypt is deliberately slow; hash each test password once per test run.
    if password not in _hash_cache:
        _hash_cache[password] = passwords.hash_password(password)
    return _hash_cache[password]


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # ./database, and ./uploads where older versions kept photos
    (tmp_path / "uploads").mkdir()
    flask_app = attendance_app.app
    monkeypatch.setitem(flask_app.config, "DATABASE", str(tmp_path / "test.db"))
    monkeypatch.setitem(flask_app.config, "TESTING", True)
    attendance_app.initialize_database()
    return flask_app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def sql(app):
    """Run one SQL statement against the test database and return any rows."""

    def run(statement, params=()):
        with app.app_context():
            conn = auth_db.get_db()
            rows = conn.execute(statement, params).fetchall()
            conn.commit()
            return rows

    return run


@pytest.fixture
def make_user(sql):
    def create(username, role, password=PASSWORD, student_id=None,
               must_change_password=False, active=True):
        sql(
            """
            INSERT INTO users (username, password_hash, role, student_id, is_active,
                               must_change_password, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (username, _hash(password), role, student_id, int(active),
             int(must_change_password), "2026-01-01T00:00:00+00:00"),
        )
        return sql("SELECT id FROM users WHERE username = ?", (username,))[0]["id"]

    return create


@pytest.fixture
def add_student(app, sql):
    """Insert a student directly, with encrypted face data like a real registration."""

    def add(student_id, name, embedding=None, consent=True, photo_path=None, encrypted=True):
        values = [0.5] * 512 if embedding is None else list(embedding)
        if encrypted:
            with app.app_context():
                stored = encrypt_embedding(values)
        else:
            stored = json.dumps(values)  # how versions before encryption stored it
        sql(
            "INSERT INTO students (student_id, name, face_embedding, photo_path, created_at, "
            "consent_given_at) VALUES (?, ?, ?, ?, ?, ?)",
            (student_id, name, stored, photo_path, "2026-01-01T00:00:00",
             "2026-01-01T09:00:00+05:30" if consent else None),
        )

    return add


@pytest.fixture
def add_attendance(sql):
    def add(student_id, date, time="09:00:00 AM"):
        sql(
            "INSERT INTO attendance (student_id, attendance_date, attendance_time) VALUES (?, ?, ?)",
            (student_id, date, time),
        )

    return add
