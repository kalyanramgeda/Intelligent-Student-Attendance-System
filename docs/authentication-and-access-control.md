# Authentication and Access Control

This document describes the sign-in and access-control layer of the Student Attendance
System: what it protects, how it works, how to operate it, and what it does not cover.
The code is in the `auth/` package; `app.py` only declares which permission each route needs.
Encryption of face data, checks on uploads and backups are covered in
[data-protection.md](data-protection.md).

## Why it was needed

Before this layer, every page and API was open to anyone who could reach the server:

| Anyone could…                                             | Risk                                                           |
|-----------------------------------------------------------|----------------------------------------------------------------|
| Register a student, or replace a student's face photo     | Enrol their own face as another student and mark proxy attendance |
| Call `/mark_attendance` from any device                   | Submit photos from anywhere, not just the classroom camera     |
| Open `/`, `/records` or `/export_attendance`              | Read and download every student's attendance                   |
| Change data from another website (no CSRF protection)     | A malicious page could make a staff member's browser act for it |

## Roles and permissions

Every account has exactly one role. Roles grant permissions; routes require permissions.
The mapping lives in one place, `ROLE_PERMISSIONS` in `auth/access.py`, and the
**Users** page shows it as a table generated from that code.

| Permission              | What it allows                                         | Administrator | Teacher | Attendance kiosk | Student |
|-------------------------|--------------------------------------------------------|:---:|:---:|:---:|:---:|
| `students.view`         | See the list of registered students                    | ✓ | ✓ |   |   |
| `students.manage`       | Register, edit and delete students; delete attendance records | ✓ |   |   |   |
| `attendance.mark`       | Operate the face-recognition camera                    | ✓ | ✓ | ✓ |   |
| `attendance.view_all`   | See every student's attendance                         | ✓ | ✓ |   |   |
| `attendance.view_own`   | See your own attendance                                |   |   |   | ✓ |
| `attendance.export`     | Download attendance as Excel                           | ✓ | ✓ |   |   |
| `users.manage`          | Create accounts, reset passwords, change roles, disable | ✓ |   |   |   |
| `audit.view`            | Read the security audit log                            | ✓ |   |   |   |

Design choices:

* **Face enrolment is administrator-only.** A face photo works like a credential: whoever
  controls it controls whose face marks that student present. Teachers can run attendance
  and read reports but cannot change faces.
* **Attendance kiosk** is a least-privilege account for a shared classroom computer. It can
  only take attendance; if a student uses the kiosk, they cannot see or download anyone's
  records.
* **Students** see only their own attendance (`/my-attendance`). The student ID comes from
  their account, never from the request, so changing a URL or parameter cannot show another
  student's data.

### Which route needs what

| Route                                    | Requires                                         |
|------------------------------------------|--------------------------------------------------|
| `GET /`                                  | signed in (shows only the sections the role allows; students are sent to `/my-attendance`) |
| `POST /register`, `POST /edit_student`   | `students.manage`                                |
| `POST /delete_student`, `POST /delete_attendance/<id>` | `students.manage`                  |
| `POST /mark_attendance`                  | `attendance.mark`                                |
| `GET /export_attendance`                 | `attendance.export`                              |
| `GET /records`                           | `attendance.view_all` (all rows) or `attendance.view_own` (own rows only) |
| `GET /my-attendance`                     | `attendance.view_own`                            |
| `/admin/users…`                          | `users.manage`                                   |
| `/admin/audit-log`                       | `audit.view`                                     |
| `/login`                                 | public                                           |
| `/logout`, `/account/password`           | signed in                                        |

## How it works

### Deny by default

A single `before_request` hook (`enforce_access_policy` in `auth/access.py`) checks every
request:

1. Identify the user from their session.
2. If the route is not public and nobody is signed in: redirect to the sign-in page
   (browser) or answer `401` (JavaScript `fetch`).
3. For anything that changes data (POST etc.): check the CSRF token.
4. If the account still has a temporary password: only allow the change-password page.
5. Check the route's declared rule. **A route that declares no rule is refused (403) for
   everyone, including administrators.** Forgetting a decorator therefore fails closed, and
   a test (`test_every_route_declares_an_access_rule`) also catches it.

Refusals are recorded in the audit log as `access_denied`.

The dashboard template hides the sections a role cannot use, but that is only for
usability: the server also refuses the requests and does not load the data for roles
that may not see it.

### Passwords

* Stored as salted **scrypt** hashes (N=2^15, r=8, p=3: an OWASP-recommended setting).
  Plain passwords are never stored or logged. Older hashes are upgraded at the next sign-in.
* Policy (in line with NIST SP 800-63B): at least 12 characters, at most 128; common
  passwords and guessable patterns such as `Password2026!` or `attendance#123` are
  refused; the password may not contain the username. No forced symbol/digit rules, so
  passphrases work well.
* Administrators never choose other people's passwords. New accounts and resets get a
  random temporary password (about 79 bits of randomness), shown once, which must be
  replaced at first sign-in.

### Sign-in

* The same message, "Invalid username or password", for an unknown username, a wrong
  password and a disabled account. Unknown usernames take as long to reject as real ones,
  so neither the message nor the timing reveals which usernames exist.
* After a successful sign-in, a user is only redirected to a path on this site (no
  open redirect through `?next=`).

### Brute-force protection

* **Per username:** after 5 wrong passwords within 15 minutes, sign-in for that username is
  refused, even with the right password, until those failures are 15 minutes old or an
  administrator unlocks the account or resets its password. A successful sign-in before the
  limit is reached starts the count again. Usernames that do not exist are counted the same
  way, so the lockout message does not reveal whether an account exists.
* **Per IP address:** 50 failures from one address within 15 minutes block sign-in from
  that address (slows down password spraying across many usernames).
* Wrong "current password" attempts on the change-password page count too.

### Sessions

* The browser holds only a random token (inside Flask's signed cookie). The database keeps a
  SHA-256 hash of it in `auth_sessions`, so a stolen copy of the database does not contain
  usable sessions.
* Signing out deletes the session on the server: a copied cookie stops working.
* Sessions end after **30 minutes without activity** and after **8 hours** regardless.
* Signing in always starts a new session (prevents session fixation).
* Changing your password signs out all your other devices. Resetting a password, changing a
  role or disabling an account signs that user out everywhere.
* Cookie flags: `HttpOnly` (scripts cannot read it), `SameSite=Lax`, and `Secure` when
  `SESSION_COOKIE_SECURE=1` is set (required once the site runs on HTTPS).

### CSRF protection

Every form includes a random per-session token and every JavaScript request sends it in an
`X-CSRFToken` header. Requests that change data without the right token are refused, so
another website cannot make a signed-in user's browser register students, change faces or
manage accounts. Sign-out is a POST with the token, so a link or image cannot sign you out.

### Other headers

All responses carry `X-Frame-Options: DENY` and `frame-ancestors 'none'` (other sites cannot
frame the sign-in or admin pages), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: same-origin`, and pages carry `Cache-Control: no-store`, so attendance data
is not kept in the browser cache after signing out.

### Audit log

`audit_log` records who did what, from which IP address, and when (UTC):

| Event | When |
|---|---|
| `login_success`, `login_failed`, `login_blocked`, `logout` | sign-in activity (failed attempts record the username that was typed and the reason) |
| `access_denied` | a signed-in user requested something their role does not allow |
| `password_changed`, `password_reset`, `account_unlocked` | credential changes |
| `user_created`, `user_disabled`, `user_enabled`, `role_changed` | account management |
| `student_registered`, `student_updated` | face enrolment (records whether the face photo was replaced) |
| `attendance_marked`, `attendance_exported` | which account took attendance or downloaded the data |

Administrators can read and filter it at **Audit log**.

## Running it

### First administrator

There are no default accounts or passwords. Create the first administrator from the
project folder (with the virtual environment active):

```powershell
flask --app app create-admin your-name
```

You are asked for the password twice. Then start the app, sign in, and create the other
accounts on the **Users** page. Student accounts are linked to an already registered
student, so register the student first.

### Lost administrator password or locked-out administrator

```powershell
flask --app app reset-password your-name
```

This sets a new password, clears the lockout and signs the account out everywhere.

### Settings

| Environment variable      | Purpose | Default |
|---------------------------|---------|---------|
| `SECRET_KEY`              | Signs session cookies. **Set a long random value in production** (for example the output of `python -c "import secrets; print(secrets.token_hex(32))"`) and keep it out of Git. | Generated once and stored in `instance/secret_key` (ignored by Git) |
| `SESSION_COOKIE_SECURE`   | Set to `1` when the site is served over HTTPS, so the cookie is never sent over plain HTTP. | off (for local `http://127.0.0.1`) |
| `TRUSTED_PROXY_COUNT`     | Number of reverse proxies / load balancers in front of the app, so the real client IP is used for the audit log and the per-IP limit. Leave unset without a proxy: otherwise clients could fake their IP. | `0` |
| `DATABASE_PATH`           | Location of the SQLite database. | `database/attendance.db` |
| `FLASK_DEBUG`             | `1` enables the Werkzeug debugger and auto-reload for local development only. The debugger lets anyone who can open the site run code on the server, bypassing all access control; never enable it on a shared network or in production. | off |

Timeouts and lockout limits can be changed in `DEFAULT_SETTINGS` in `auth/__init__.py`.

**Note for deployment:** with a proxy and without `TRUSTED_PROXY_COUNT`, every request
appears to come from the proxy's address, so 50 failed sign-ins by different users would
block sign-in for everyone for 15 minutes.

## For developers: protecting a new route

Every route needs exactly one of these decorators (the order relative to `@app.route` does
not matter):

```python
from auth import login_required, permission_required, public, get_current_user, has_permission, audit

@app.route("/reports/weekly")
@permission_required("attendance.view_all")          # needs this permission
def weekly_report(): ...

@app.route("/attendance/summary")
@permission_required("attendance.view_all", "attendance.view_own")   # needs either one
def summary():
    if has_permission("attendance.view_all"):
        ...                                           # everyone's data
    else:
        student_id = get_current_user().student_id    # only the signed-in student's data
    ...

@app.route("/help")
@login_required                                       # any signed-in user
def help_page(): ...

@app.route("/health")
@public                                               # no sign-in needed: use sparingly
def health(): ...
```

To add a permission, add it to `PERMISSIONS` and grant it in `ROLE_PERMISSIONS`
(`auth/access.py`). Misspelled permission names raise an error at start-up instead of
silently denying or allowing access.

* In templates: `{% if has_permission('attendance.export') %}…{% endif %}`, and
  `{{ current_user.username }}`.
* In JavaScript, send requests that change data through `apiFetch()` (in the dashboard page),
  which adds the CSRF header and redirects to sign-in when the session has expired. HTML
  forms need `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`.
* Record security-relevant actions with `audit("event_name", target=..., detail=...)`.

## Tests

The tests in `tests/` run against the real app and database, with the face-recognition model
replaced by a stub so they need no camera and no model download. Password hashing is
deliberately slow, so they take from about a minute to a few minutes, depending on the
computer and the Python build:

```powershell
python -m pip install pytest
python -m pytest tests
```

They cover the permission matrix for every role and route, students seeing only their own
records, deny-by-default, sign-in and lockout, session expiry and revocation, CSRF,
redirect safety, the password policy and hashing, account management, the audit trail, and
the command-line tools.

## Threats and controls

| Threat (OWASP Top 10, 2021 edition)                             | Control |
|-----------------------------------------------------------------|---------|
| Broken access control: using a function the role should not have | Role-permission checks on every route, enforced on the server; deny by default |
| Broken access control: reading another student's records (IDOR) | Student ID taken from the account, never from the request |
| Broken access control: cross-site request forgery              | Per-session CSRF tokens, `SameSite=Lax` cookies, POST-only sign-out |
| Authentication failures: password guessing and spraying         | Per-username lockout, per-IP limit, password policy |
| Authentication failures: username enumeration                   | Identical messages and timing for unknown users; uniform lockout |
| Authentication failures: session hijacking or fixation          | Random tokens stored hashed, new session at sign-in, server-side sign-out, idle and absolute timeouts, `HttpOnly` cookie |
| Cryptographic failures: password database leak                  | Salted scrypt hashes |
| Security misconfiguration: default credentials, debug mode, hard-coded secret key | No default accounts; debugger off by default; secret key from the environment or a generated file outside Git |
| Logging and monitoring failures                                  | Audit log of sign-ins, denials, account changes, face enrolment and exports |
| Clickjacking of sign-in and admin forms                         | `X-Frame-Options: DENY`, `frame-ancestors 'none'` |
| Phishing through redirects after sign-in                         | `next` limited to paths on this site |

## Limitations and future work

* **No multi-factor authentication.** Adding TOTP (authenticator app) for administrator
  accounts would be the next step.
* **No self-service password reset.** Users ask an administrator; there is no e-mail flow.
* **Lockout can be abused** to keep a known username locked (denial of service).
  Administrators can unlock accounts, and `flask reset-password` always works.
* **Face spoofing is not addressed here.** A printed photo held up to the kiosk camera is a
  liveness-detection problem (see the README's future enhancements), not an authentication one.
* **Content Security Policy** currently only prevents framing. The dashboard uses inline
  scripts and styles; moving them into `static/` files would allow a strict CSP.
* **HTTPS** must be provided by the deployment (reverse proxy or hosting platform), with
  `SESSION_COOKIE_SECURE=1`.
* **Audit log retention:** entries are never deleted and are stored in the same database
  as the application; a deployment should back it up and decide how long to keep it.
* Passwords are checked against a built-in list of common passwords, not against a
  breached-password service such as Have I Been Pwned.
