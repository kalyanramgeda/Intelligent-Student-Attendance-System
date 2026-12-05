"""Database rules for personal data.

* upgrade_schema()             adds the consent column to databases made by older versions
* encrypt_plain_embeddings()   encrypts face data that older versions stored as plain text
* delete_student_completely()  removes a student's record, face data, attendance and account
* purge_old_audit_entries()    deletes audit-log entries past the retention period
* delete_stored_photos()       deletes face photos that older versions kept in uploads/
"""

import os
from datetime import timedelta

from flask import current_app

from auth import db as auth_db

from . import encryption

# Older versions saved every registration photo here. New photos are never saved.
UPLOAD_FOLDER = "uploads"


def upgrade_schema(conn):
    """Add the columns data protection needs to a database created by an older version."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(students)")}
    if "consent_given_at" not in columns:
        conn.execute("ALTER TABLE students ADD COLUMN consent_given_at TEXT")


def encrypt_plain_embeddings(conn):
    """Encrypt face data that older versions stored as plain JSON. Returns how many rows."""
    converted = 0
    key_checked = False
    for student_id, stored in conn.execute("SELECT student_id, face_embedding FROM students").fetchall():
        if encryption.is_encrypted(stored):
            if not key_checked:  # catch a lost or replaced key at start-up, not mid-lesson
                key_checked = True
                try:
                    encryption.decrypt_embedding(stored)
                except encryption.DataKeyError:
                    current_app.logger.error(
                        "The data encryption key does not match the stored face data, so "
                        "attendance cannot be marked. Restore the original key "
                        "(DATA_ENCRYPTION_KEY or instance/data_key)."
                    )
            continue
        conn.execute(
            "UPDATE students SET face_embedding = ? WHERE student_id = ?",
            (encryption.encrypt_embedding(encryption.decrypt_embedding(stored)), student_id),
        )
        converted += 1
    return converted


def delete_student_completely(conn, student_id):
    """Delete a student's record, face data, attendance history and login account.

    Runs inside the caller's transaction, so either everything is deleted or nothing is.
    Returns (number of attendance records deleted, username of the deleted account or None).
    """
    account = conn.execute(
        "SELECT id, username FROM users WHERE student_id = ?", (student_id,)
    ).fetchone()
    attendance = conn.execute(
        "DELETE FROM attendance WHERE student_id = ?", (student_id,)
    ).rowcount
    if account is not None:
        # Sign the student out everywhere, then remove the account. Leaving it behind would
        # let it see the attendance of whoever is later registered with the same ID.
        conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (account["id"],))
        conn.execute("DELETE FROM users WHERE id = ?", (account["id"],))
    conn.execute("DELETE FROM students WHERE student_id = ?", (student_id,))
    return attendance, (account["username"] if account is not None else None)


def purge_old_audit_entries(conn, days):
    """Delete audit-log entries older than `days` days. 0 (or less) keeps everything."""
    if not days or days <= 0:
        return 0
    cutoff = auth_db.to_iso(auth_db.utcnow() - timedelta(days=days))
    return conn.execute("DELETE FROM audit_log WHERE created_at < ?", (cutoff,)).rowcount


def remove_photo_file(path):
    """Delete a face photo kept by an older version, but only from inside uploads/.

    Paths come from the database; checking the folder means a tampered path can never be
    used to delete other files on the server.
    """
    if not path:
        return False
    folder = os.path.realpath(UPLOAD_FOLDER)
    target = os.path.realpath(path)
    try:
        inside = os.path.commonpath([folder, target]) == folder and target != folder
    except ValueError:  # different drives on Windows
        inside = False
    if not inside or not os.path.isfile(target):
        return False
    try:
        os.remove(target)
    except OSError:
        return False
    return True


def count_stored_photos(conn):
    referenced = conn.execute(
        "SELECT COUNT(*) FROM students WHERE photo_path IS NOT NULL"
    ).fetchone()[0]
    files = 0
    if os.path.isdir(UPLOAD_FOLDER):
        files = sum(
            1 for name in os.listdir(UPLOAD_FOLDER)
            if os.path.isfile(os.path.join(UPLOAD_FOLDER, name))
        )
    return referenced, files


def delete_stored_photos(conn):
    """Delete the face photos kept by older versions and clear their paths.

    Returns the number of files deleted. Leftover files in uploads/ (for example from
    registrations that failed) are deleted too: the folder only ever held face photos.
    """
    removed = 0
    rows = conn.execute("SELECT photo_path FROM students WHERE photo_path IS NOT NULL").fetchall()
    for (path,) in rows:
        removed += remove_photo_file(path)
    conn.execute("UPDATE students SET photo_path = NULL WHERE photo_path IS NOT NULL")
    if os.path.isdir(UPLOAD_FOLDER):
        for name in os.listdir(UPLOAD_FOLDER):
            removed += remove_photo_file(os.path.join(UPLOAD_FOLDER, name))
    return removed
