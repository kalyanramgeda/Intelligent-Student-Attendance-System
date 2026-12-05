# Data Protection and Secure Database Handling

This document explains what personal data the attendance system stores, why, who can see it, how long it is kept and how it is protected. The code is in the `data_protection/` package. Sign-in and roles are covered in [authentication-and-access-control.md](authentication-and-access-control.md).

## What we store and why

| Data | Where | Why it is needed | Who can see it | How long it is kept |
|---|---|---|---|---|
| Student ID and name | `students` table | To know who attended | Administrators and teachers; students see their own | Until an administrator deletes the student |
| Face data (512 numbers computed from a photo) | `students.face_embedding`, **encrypted** | To recognise the student at the camera | Nobody: the app only decrypts it in memory to compare faces | Until the student is deleted or a new photo replaces it |
| Face photos | **Not stored** | Only used for a moment to compute the face data | Nobody | Never saved to disk |
| Date the student agreed to face recognition | `students.consent_given_at` | To show that consent was given | Administrators | As long as the student is registered |
| Attendance records | `attendance` table | The purpose of the system | Administrators and teachers; students see their own | Until an administrator deletes the record or the student |
| Accounts | `users` table (username, scrypt password hash, role, linked student ID) | Sign-in | Administrators | Until the account or its student is deleted |
| Sign-in sessions | `auth_sessions` table (hash of the session token, IP address, browser) | Keeping users signed in, spotting misuse | Nobody in the app | Deleted when they expire, at most 8 hours |
| Audit log | `audit_log` table (who, what, when, IP address) | Accountability and brute-force protection | Administrators | 180 days by default (`AUDIT_LOG_RETENTION_DAYS`) |
| Excel exports | Downloaded by staff | Reports | Whoever has the file | Outside the app: handle them like any document containing student data |

## How the data is protected

### Face data is encrypted

Face data is biometric personal data. Before it is stored, it is encrypted with **Fernet** from the `cryptography` package: AES-128 encryption with a fresh random starting value for every record, plus an HMAC-SHA256 check that detects any change to the stored value. Someone who gets a copy of the database file or a backup cannot read anyone's face data without the key.

The key is kept outside the database (see [The data encryption key](#the-data-encryption-key)). Face data is decrypted only in memory, at the moment faces are compared.

Databases from earlier versions stored face data as plain text. It is encrypted automatically the next time the app starts.

### No face photos are kept

Photos, whether uploaded or captured with the webcam, are checked and decoded in memory, used to compute the face data, and then discarded. Nothing users upload is written to disk.

Earlier versions saved every registration photo in `uploads/`. Delete them with `flask --app app delete-stored-photos`. The face data is kept, so those students are still recognised.

### Consent is recorded

Registering a student requires ticking *"The student has agreed to their face being used to record attendance."* The date is stored with the student, shown to administrators in the **Consent recorded** column, and written to the audit log. Students registered before this feature show *Not recorded*.

### Only the right people can see or change data

Every route requires sign-in and a permission. Only administrators can register, edit or delete students and delete attendance records. Students can only see their own attendance. See [authentication-and-access-control.md](authentication-and-access-control.md).

### What users send is checked

| Check | Limit |
|---|---|
| Student ID | 1 to 20 letters or numbers; dots, dashes and underscores are also allowed |
| Name | Up to 100 characters: letters and accent marks of any alphabet, spaces, dots, apostrophes and dashes |
| Photo type | JPG or PNG, checked by the file's content, not just its name |
| Photo size | At most 5 MB |
| Request size | At most 8 MB; larger requests are refused before they are read |
| Image dimensions | At most 50 megapixels when decoded, so a small, specially made file cannot use up the server's memory |

### Error messages do not reveal internal details

Users see a short, friendly message such as *"No face was found in the photo."* Unexpected errors are written to the server log, and the user only sees *"The photo could not be processed."* The text of an error can contain file paths or database details, so it is never sent to the browser. A failed face match does not reveal how close the face was, which would help someone tune a fake face.

### Database rules

- **Injection-safe queries:** every query passes values separately from the SQL text, so student names or IDs can never change a query.
- **Foreign keys:** they are enforced, so attendance cannot point to a student who does not exist.
- **Complete deletion:** deleting a student removes their record, face data, all their attendance and their login account in one transaction, and signs them out. Either everything is deleted or nothing is. A leftover account would otherwise see the attendance of whoever is later registered with the same ID.
- **Old photos:** they are only ever deleted from inside `uploads/`. A tampered path in the database cannot be used to delete other files on the server.
- **The old `database.py`:** it duplicated the table definitions without these rules and was not used, so it was removed.

### Old log entries are deleted

Audit-log entries older than `AUDIT_LOG_RETENTION_DAYS` (180 by default) are deleted every time the app starts, and on demand with `flask --app app purge-old-logs`. Set the value to `0` to keep entries forever. Sign-in sessions are deleted when they expire.

### Backups are encrypted

`flask --app app backup-db` copies the database with SQLite's backup API, so the copy is consistent even while the app is running. It encrypts the copy with the data encryption key and writes it to `backups/`. The unencrypted copy only ever exists in memory.

`flask --app app restore-db FILE` asks for confirmation and saves the current database as an encrypted `before-restore-…` backup before replacing it.

### Everything important is logged

These events are added to the audit log, next to the sign-in events:

| Event | When |
|---|---|
| `student_registered` | A student is registered (the log notes that consent was recorded) |
| `student_updated` | A student's name or face photo is changed |
| `student_deleted` | A student is deleted (with how many attendance records, and the login account) |
| `attendance_marked`, `attendance_deleted`, `attendance_exported` | Attendance is recorded, deleted or downloaded |
| `database_backup`, `database_restored` | A backup is made or restored |
| `stored_photos_deleted`, `audit_log_purged` | Old photos or old log entries are deleted |

## The data encryption key

The key that encrypts face data and backups comes from:

1. **The `DATA_ENCRYPTION_KEY` environment variable.** Use this on a server.
2. **Otherwise, `instance/data_key`.** This file is created automatically the first time the app starts. `instance/` is in `.gitignore`, so the key is never uploaded to GitHub.

Create a key for a server with:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

**Keep a copy of the key somewhere safe, such as a password manager, and separate from the backups.** Without it, the stored face data and the backups cannot be read, and every student has to be registered again. To move the database to another computer, move the key with it, or set the same `DATA_ENCRYPTION_KEY` there.

If the key does not match the stored face data, the app logs an error when it starts, and marking attendance shows *"Stored face data could not be read. Ask the administrator to check the data encryption key."*

## Commands

Run these in the project folder, with the virtual environment active:

| Command | What it does |
|---|---|
| `flask --app app backup-db` | Saves an encrypted copy of the database in `backups/`. Use `--output FILE` to choose the file |
| `flask --app app restore-db FILE` | Replaces the database with an encrypted backup, after asking and after saving the current database |
| `flask --app app delete-stored-photos` | Deletes face photos kept by earlier versions; the face data stays, so students are still recognised |
| `flask --app app purge-old-logs` | Deletes audit-log entries older than the retention period (`--days N` to choose) |

## Settings

| Environment variable | Default | Purpose |
|---|---|---|
| `DATA_ENCRYPTION_KEY` | `instance/data_key` | The key for face data and backups |
| `AUDIT_LOG_RETENTION_DAYS` | `180` | How long audit-log entries are kept (`0` keeps them forever) |
| `OPENCV_IO_MAX_IMAGE_PIXELS` | `50000000` | The largest image, in pixels, that will be decoded |

## Upgrading an existing installation

1. Run `python -m pip install -r requirements.txt` to add the `cryptography` package.
2. Start the app once. It adds the consent column, encrypts the stored face data and creates `instance/data_key`.
3. Make a copy of `instance/data_key` and keep it somewhere safe.
4. Run `flask --app app delete-stored-photos` to delete the photos earlier versions kept.
5. Students registered earlier show consent as *Not recorded*. Confirm consent with them, or register them again.

## Tests

`tests/test_data_protection.py` checks each protection with the real app and database:

- face data is stored encrypted, and older plain-text data is encrypted on start
- attendance still matches encrypted face data
- no photo files are kept
- consent is required and recorded
- bad student IDs, names and photos are refused
- error messages hide internal details
- deleting a student removes everything about them
- photos outside `uploads/` are never deleted
- foreign keys are enforced
- old log entries are deleted
- backups are encrypted and can be restored
- a key that is wrong or missing gives a clear error

## Limitations

- **Where the key lives:** the key is on the same server as the database, as a file or an environment variable. Encryption protects copies of the database and backups, but not a server that has been fully taken over. A managed key service from the cloud provider would be stronger.
- **What is encrypted:** only face data is encrypted. Names, IDs and attendance are protected by access control and by who can reach the database file. Full-disk encryption on the server is recommended.
- **Key rotation:** changing the key is not automated.
- **Consent:** it is recorded by an administrator ticking a box, not signed by the student.
- **Spoofing:** checking that a real person is in front of the camera (liveness detection) is not part of this work.
