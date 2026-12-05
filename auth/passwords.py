"""Password hashing and password policy.

Passwords are never stored. Only a salted scrypt hash is kept, using one of the parameter
sets recommended by the OWASP Password Storage Cheat Sheet (N=2^15, r=8, p=3, 32 MiB).
The policy follows current NIST/OWASP advice: require length, block common and
easily guessed passwords, and do not force arbitrary symbol/digit rules.
"""

import re
import secrets
import unicodedata

from werkzeug.security import check_password_hash, generate_password_hash

HASH_METHOD = "scrypt:32768:8:3"
MIN_LENGTH = 12
MAX_LENGTH = 128

# Common passwords that are long enough to pass the length rule.
COMMON_PASSWORDS = frozenset({
    "000000000000", "111111111111", "112233445566", "121212121212", "123123123123",
    "123456123456", "123456654321", "123456789012", "1234567890123", "12345678901234",
    "1q2w3e4r5t6y", "1qaz2wsx3edc", "abc123abc123", "abcd12345678", "abcdefghijkl",
    "admin1234567", "administrator", "asdfghjkl123", "baseball1234", "changeme1234",
    "computer1234", "default12345", "dragon123456", "football1234", "iloveyou1234",
    "internet1234", "letmein12345", "master123456", "michael12345", "monkey123456",
    "p@ssw0rd1234", "passw0rd1234", "password1234", "password12345", "password123!",
    "password@123", "passwordpassword", "pokemon12345", "princess1234", "qazwsxedcrfv",
    "qwerty123456", "qwertyqwerty", "qwertyuiop12", "shadow123456", "starwars1234",
    "sunshine1234", "superman1234", "trustno11234", "welcome12345", "welcome@1234",
    "whatever1234", "zxcvbnm12345",
})

# Words that make a password guessable when padded with digits or symbols,
# e.g. "Password2026!" or "attendance#123". Includes words specific to this system.
BLOCKED_WORDS = frozenset({
    "abc", "abcdef", "admin", "administrator", "attendance", "attendancesystem",
    "changeme", "college", "default", "face", "facerecognition", "iloveyou", "letmein",
    "passwrd", "password", "passwordpassword", "pssword", "psswrd", "pwd", "qwerty",
    "qwertyuiop", "school", "student", "teacher", "university", "welcome",
})

TEMPORARY_PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no look-alikes such as l/1, o/0

_dummy_hash = None


def _normalize(password):
    # The same password typed on different devices can be encoded differently; normalize
    # it so it always hashes the same way (NIST SP 800-63B).
    return unicodedata.normalize("NFKC", password)


def hash_password(password):
    return generate_password_hash(_normalize(password), method=HASH_METHOD)


def verify_password(stored_hash, password):
    return check_password_hash(stored_hash, _normalize(password))


def needs_rehash(stored_hash):
    """True when a hash was made with older settings and should be upgraded at next sign-in."""
    return not stored_hash.startswith(HASH_METHOD + "$")


def verify_dummy_password(password):
    """Spend the same time as a real check when the username does not exist.

    Without this, an attacker could tell real usernames from fake ones because a wrong
    password for a real account takes noticeably longer to reject.
    """
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password(secrets.token_urlsafe(16))
    check_password_hash(_dummy_hash, _normalize(password))
    return False


def password_problems(password, username=""):
    """Return a list of reasons the password is not acceptable (empty when it is fine)."""
    password = _normalize(password)
    problems = []

    if len(password) < MIN_LENGTH:
        problems.append(f"Use at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Use at most {MAX_LENGTH} characters.")

    lowered = password.lower()
    letters_only = re.sub(r"[^a-z]", "", lowered)
    if lowered in COMMON_PASSWORDS or letters_only in BLOCKED_WORDS:
        problems.append(
            "This password is too common or easy to guess. "
            "Try a passphrase of three or four unrelated words."
        )

    username = (username or "").strip().lower()
    if len(username) >= 3 and username in lowered:
        problems.append("Do not include your username in your password.")

    if len(set(password)) < 5:
        problems.append("Use more variety: the password repeats too few different characters.")

    return problems


def generate_temporary_password():
    """A random one-time password for new or reset accounts, e.g. 'k7pm-x2qd-9wfe-tn4h'."""
    groups = [
        "".join(secrets.choice(TEMPORARY_PASSWORD_ALPHABET) for _ in range(4))
        for _ in range(4)
    ]
    return "-".join(groups)
