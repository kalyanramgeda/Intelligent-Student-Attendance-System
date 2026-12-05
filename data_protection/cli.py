"""Data-protection commands for whoever runs the server.

    flask --app app backup-db              save an encrypted copy of the database in backups/
    flask --app app restore-db FILE        put an encrypted backup back (asks first)
    flask --app app delete-stored-photos   delete face photos kept by older versions
    flask --app app purge-old-logs         delete audit-log entries past the retention period

Backups are encrypted with the data encryption key. A backup can only be restored with the
same key, so keep a copy of the key somewhere safe and separate from the backups.
"""

import os
import sqlite3
from datetime import datetime

import click
from flask import current_app

from auth import db as auth_db

from . import encryption, storage

BACKUP_FOLDER = "backups"
SQLITE_HEADER = b"SQLite format 3\x00"


def register(app):
    @app.cli.command("backup-db")
    @click.option(
        "--output", "-o", type=click.Path(dir_okay=False),
        help="Where to write the backup (default: backups/attendance-<date>-<time>.db.enc).",
    )
    def backup_db(output):
        """Save an encrypted copy of the database."""
        output = output or _default_backup_path("attendance")
        size = _write_backup(output)
        auth_db.audit("database_backup", target=os.path.basename(output),
                      detail=f"encrypted, {size} bytes")
        click.echo(f"Encrypted backup written to {output}")
        click.echo("It can only be restored with this installation's data encryption key. "
                   "Keep a copy of the key somewhere safe, apart from the backups.")

    @app.cli.command("restore-db")
    @click.argument("backup_file", type=click.Path(exists=True, dir_okay=False))
    @click.option("--yes", is_flag=True, help="Do not ask for confirmation.")
    def restore_db(backup_file, yes):
        """Replace the database with an encrypted backup made by backup-db."""
        with open(backup_file, "rb") as source:
            token = source.read()
        try:
            data = encryption.decrypt_bytes(token)
        except encryption.DataKeyError as error:
            raise click.ClickException(str(error)) from None
        if not data.startswith(SQLITE_HEADER):
            raise click.ClickException("The file does not contain an attendance database.")
        if not yes:
            click.confirm(
                "This replaces all students, attendance, accounts and logs with the backup. "
                "Continue?", abort=True,
            )
        safety_copy = _default_backup_path("before-restore")
        _write_backup(safety_copy)
        _restore(data)
        auth_db.audit("database_restored", target=os.path.basename(backup_file),
                      detail=f"previous database saved as {os.path.basename(safety_copy)}")
        click.echo(f"Database restored from {backup_file}")
        click.echo(f"The previous database was saved as {safety_copy}")

    @app.cli.command("delete-stored-photos")
    @click.option("--yes", is_flag=True, help="Do not ask for confirmation.")
    def delete_stored_photos(yes):
        """Delete face photos that older versions kept in uploads/."""
        conn = auth_db.get_db()
        referenced, files = storage.count_stored_photos(conn)
        if not referenced and not files:
            click.echo("No stored face photos found.")
            return
        if not yes:
            click.confirm(
                f"Delete {files} file(s) in {storage.UPLOAD_FOLDER}/ and the photo links of "
                f"{referenced} student(s)? Their encrypted face data is kept, so they are "
                "still recognised.", abort=True,
            )
        removed = storage.delete_stored_photos(conn)
        conn.commit()
        auth_db.audit("stored_photos_deleted", detail=f"{removed} files deleted")
        click.echo(f"Deleted {removed} stored face photo(s).")

    @app.cli.command("purge-old-logs")
    @click.option(
        "--days", type=click.IntRange(min=1), default=None,
        help="Keep this many days of entries (default: AUDIT_LOG_RETENTION_DAYS).",
    )
    def purge_old_logs(days):
        """Delete audit-log entries older than the retention period."""
        days = days or current_app.config["AUDIT_LOG_RETENTION_DAYS"]
        if not days or days <= 0:
            click.echo("AUDIT_LOG_RETENTION_DAYS is 0, so audit-log entries are kept forever.")
            return
        conn = auth_db.get_db()
        removed = storage.purge_old_audit_entries(conn, days)
        conn.commit()
        auth_db.audit("audit_log_purged", detail=f"{removed} entries older than {days} days")
        click.echo(f"Deleted {removed} audit-log entries older than {days} days.")


def _default_backup_path(label):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return os.path.join(BACKUP_FOLDER, f"{label}-{stamp}.db.enc")


def _write_backup(path):
    """Copy the live database, encrypt the copy and write it to `path`. Returns its size.

    The copy is made in memory with SQLite's backup API, so it is consistent even while the
    app is running, and it is never written to disk unencrypted.
    """
    source = sqlite3.connect(current_app.config["DATABASE"])
    snapshot = sqlite3.connect(":memory:")
    try:
        source.backup(snapshot)
        data = snapshot.serialize()
    finally:
        snapshot.close()
        source.close()

    token = encryption.encrypt_bytes(data)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)  # owner-only
    with os.fdopen(descriptor, "wb") as backup_file:
        backup_file.write(token)
    return len(token)


def _restore(data):
    snapshot = sqlite3.connect(":memory:")
    target = sqlite3.connect(current_app.config["DATABASE"])
    try:
        snapshot.deserialize(data)
        snapshot.backup(target)
    finally:
        target.close()
        snapshot.close()
