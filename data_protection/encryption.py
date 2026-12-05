"""The data encryption key, and encrypting face data and database backups.

Face embeddings (the 512 numbers that identify a face) are biometric personal data, so they
are stored encrypted with Fernet from the `cryptography` package: AES encryption plus a
check that detects any change to the stored value. A copy of the database file on its own
does not reveal anyone's face data.

The key is kept outside the database:

* the DATA_ENCRYPTION_KEY environment variable (use this on a server), or
* instance/data_key, created automatically on first start (instance/ is not in Git).

Keep a safe copy of the key, away from the database backups. Without it the stored face
data and the backups cannot be read, and every student has to be registered again. When
the database is moved to another computer, the key has to be moved with it.
"""

import json
import os

import numpy as np
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

# Marks an encrypted value. Values without it are face data saved as plain JSON by versions
# from before encryption was added; storage.encrypt_plain_embeddings() converts them.
PREFIX = "enc1:"

KEY_HELP = (
    'Create a new key with: python -c "from cryptography.fernet import Fernet; '
    'print(Fernet.generate_key().decode())"'
)


class DataKeyError(RuntimeError):
    """Stored data could not be decrypted: the key is a different one, or the data was changed."""


def init_app(app):
    app.extensions["data_protection_fernet"] = Fernet(_load_or_create_key(app))


def _load_or_create_key(app):
    key = os.environ.get("DATA_ENCRYPTION_KEY", "").strip()
    if key:
        return _checked(key, "The DATA_ENCRYPTION_KEY environment variable")

    path = os.path.join(app.instance_path, "data_key")
    try:
        with open(path, encoding="utf-8") as key_file:
            key = key_file.read().strip()
        if key:
            return _checked(key, path)
    except FileNotFoundError:
        pass

    os.makedirs(app.instance_path, exist_ok=True)
    key = Fernet.generate_key().decode("ascii")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # owner-only
    with os.fdopen(descriptor, "w", encoding="utf-8") as key_file:
        key_file.write(key)
    app.logger.warning(
        "DATA_ENCRYPTION_KEY is not set: generated a new data encryption key in %s. "
        "Keep a copy somewhere safe; without it the stored face data cannot be read.", path
    )
    return key


def _checked(key, source):
    try:
        Fernet(key)
    except (ValueError, TypeError):
        raise RuntimeError(f"{source} does not hold a valid data encryption key. {KEY_HELP}") from None
    return key


def _fernet():
    return current_app.extensions["data_protection_fernet"]


def encrypt_embedding(embedding):
    """Encrypt a face embedding (a list or numpy array of numbers) for storing."""
    values = [float(value) for value in np.asarray(embedding, dtype=np.float64).ravel()]
    token = _fernet().encrypt(json.dumps(values).encode("utf-8"))
    return PREFIX + token.decode("ascii")


def decrypt_embedding(stored):
    """Turn a stored face embedding back into a numpy array."""
    if is_encrypted(stored):
        try:
            text = _fernet().decrypt(stored[len(PREFIX):].encode("ascii"))
        except (InvalidToken, UnicodeEncodeError):
            raise DataKeyError(
                "Stored face data could not be decrypted with the current data encryption key."
            ) from None
    else:
        text = stored  # plain JSON, saved by an older version
    return np.array(json.loads(text), dtype=np.float64)


def is_encrypted(stored):
    return isinstance(stored, str) and stored.startswith(PREFIX)


def encrypt_bytes(data):
    return _fernet().encrypt(data)


def decrypt_bytes(token):
    try:
        return _fernet().decrypt(token)
    except InvalidToken:
        raise DataKeyError(
            "The file could not be decrypted: it was made with a different data encryption "
            "key, or it is damaged."
        ) from None
