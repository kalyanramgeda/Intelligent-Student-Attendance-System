"""Account operations shared by the admin pages and the command-line tools."""

import re

from . import db, passwords

USERNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
USERNAME_RULES = (
    "Usernames are 3 to 32 characters: lowercase letters, digits, dots, hyphens "
    "or underscores, starting with a letter or digit."
)


def normalize_username(value):
    return (value or "").strip().lower()


def username_problem(username):
    return None if USERNAME_PATTERN.fullmatch(username) else USERNAME_RULES


def find_user(username):
    return db.get_db().execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()


def get_user(user_id):
    return db.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def student_exists(student_id):
    row = db.get_db().execute(
        "SELECT 1 FROM students WHERE student_id = ?", (student_id,)
    ).fetchone()
    return row is not None


def student_has_account(student_id):
    row = db.get_db().execute(
        "SELECT 1 FROM users WHERE student_id = ?", (student_id,)
    ).fetchone()
    return row is not None


def create_user(username, password, role, student_id=None, must_change_password=True):
    now = db.to_iso(db.utcnow())
    conn = db.get_db()
    cursor = conn.execute(
        """
        INSERT INTO users
            (username, password_hash, role, student_id, must_change_password,
             created_at, password_changed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (username, passwords.hash_password(password), role, student_id,
         int(must_change_password), now, now),
    )
    conn.commit()
    return cursor.lastrowid


def set_password(user_id, password, must_change_password):
    conn = db.get_db()
    conn.execute(
        """
        UPDATE users
        SET password_hash = ?, must_change_password = ?, password_changed_at = ?
        WHERE id = ?
        """,
        (passwords.hash_password(password), int(must_change_password),
         db.to_iso(db.utcnow()), user_id),
    )
    conn.commit()


def set_active(user_id, active):
    conn = db.get_db()
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (int(active), user_id))
    conn.commit()


def set_role(user_id, role):
    conn = db.get_db()
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    conn.commit()
