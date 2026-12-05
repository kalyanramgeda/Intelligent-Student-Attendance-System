"""Secure database handling and data protection for the Student Attendance System.

Wire it into the Flask app once, right after init_auth(app):

    from data_protection import init_data_protection, prepare_database

    init_auth(app)
    init_data_protection(app)
    ...
    prepare_database(conn)   # when the tables are created, on every start

What it adds:

* Face data (the 512 numbers that identify a face) is encrypted before it is stored, with a
  key kept outside the database. Photos are only used to compute the face data and are
  never saved, so no face photos are kept on disk.
* Checks on what users send: student ID and name formats, and photo type and size.
  Requests over 8 MB are refused before they are read.
* Error messages that do not reveal internal details such as file paths.
* Database rules: deleting a student also deletes their attendance history and login
  account, and audit-log entries are deleted after AUDIT_LOG_RETENTION_DAYS (180 by default).
* Commands for whoever runs the server: encrypted backups and restore, deleting photos kept
  by older versions, and clearing old log entries (see cli.py).

Modules:
    encryption.py  the data encryption key, and encrypting face data and backups
    validation.py  checks on student details and photos, and messages safe to show users
    storage.py     schema upgrades, deleting a student completely, log retention, old photos
    cli.py         flask backup-db / restore-db / delete-stored-photos / purge-old-logs
"""

import os

from flask import current_app, jsonify, render_template

from auth.access import wants_html

from . import cli, encryption, storage
from .encryption import DataKeyError, decrypt_embedding, encrypt_embedding
from .storage import delete_student_completely, remove_photo_file
from .validation import (
    CONSENT_MESSAGE,
    ONE_FACE_MESSAGE,
    UserError,
    clean_name,
    clean_student_id,
    face_error_message,
    read_data_url_photo,
    read_uploaded_photo,
)

__all__ = [
    "CONSENT_MESSAGE",
    "DataKeyError",
    "ONE_FACE_MESSAGE",
    "UserError",
    "clean_name",
    "clean_student_id",
    "decrypt_embedding",
    "delete_student_completely",
    "encrypt_embedding",
    "face_error_message",
    "init_data_protection",
    "prepare_database",
    "read_data_url_photo",
    "read_uploaded_photo",
    "remove_photo_file",
]

MAX_REQUEST_BYTES = 8 * 1024 * 1024  # a 5 MB photo grows by a third when sent as text


def init_data_protection(app):
    """Install encryption, upload limits and the data-protection commands on a Flask app."""
    app.config.setdefault("AUDIT_LOG_RETENTION_DAYS", 180)
    retention = os.environ.get("AUDIT_LOG_RETENTION_DAYS", "").strip()
    if retention:
        app.config["AUDIT_LOG_RETENTION_DAYS"] = int(retention)

    # Refuse oversized requests before they are read, to protect memory and disk.
    if not app.config.get("MAX_CONTENT_LENGTH"):
        app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES
    # A webcam photo arrives as a text form field, and Flask limits those to 500 KB by
    # default, which refuses photos from better cameras.
    if (app.config.get("MAX_FORM_MEMORY_SIZE") or 0) < MAX_REQUEST_BYTES:
        app.config["MAX_FORM_MEMORY_SIZE"] = MAX_REQUEST_BYTES

    encryption.init_app(app)
    app.register_error_handler(413, _request_too_large)
    cli.register(app)


def prepare_database(conn):
    """Bring the stored data up to the data-protection rules. Safe to run on every start.

    Needs an application context. The caller commits.
    """
    storage.upgrade_schema(conn)
    converted = storage.encrypt_plain_embeddings(conn)
    if converted:
        current_app.logger.warning("Encrypted the face data of %d student(s).", converted)
    storage.purge_old_audit_entries(conn, current_app.config["AUDIT_LOG_RETENTION_DAYS"])


def _request_too_large(_error):
    message = "The upload is too large. Please use a photo smaller than 5 MB."
    if wants_html():
        return render_template("auth/error.html", title="Upload too large", message=message), 413
    return jsonify({"error": message}), 413
