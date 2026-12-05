"""Checks on what users send in, and error messages that are safe to show them.

Photos are checked by their content, not only their file name, and are decoded in memory:
nothing a user uploads is written to disk.
"""

import base64
import binascii
import re
import unicodedata

import cv2
import numpy as np

STUDENT_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,19}")
NAME_MAX_LENGTH = 100
NAME_PUNCTUATION = frozenset(" .'-")

MAX_PHOTO_BYTES = 5 * 1024 * 1024
PHOTO_EXTENSIONS = (".jpg", ".jpeg", ".png")
_JPEG_START = b"\xff\xd8\xff"
_PNG_START = b"\x89PNG\r\n\x1a\n"

NO_FACE_MESSAGE = "No face was found in the photo. Use a clear, front-facing photo of one person."
ONE_FACE_MESSAGE = "The photo must show exactly one face."
CONSENT_MESSAGE = (
    "Please confirm that the student has agreed to their face being used to record attendance."
)


class UserError(ValueError):
    """A problem with what the user sent. Its message is safe to show them."""


def clean_student_id(value):
    student_id = (value or "").strip()
    if not STUDENT_ID_PATTERN.fullmatch(student_id):
        raise UserError(
            "The student ID must be 1 to 20 letters or numbers "
            "(dots, dashes and underscores are also allowed)."
        )
    return student_id


def clean_name(value):
    name = " ".join((value or "").split())  # trims, and turns runs of spaces into one
    if not name:
        raise UserError("Please enter the student's name.")
    if len(name) > NAME_MAX_LENGTH:
        raise UserError(f"The name can be at most {NAME_MAX_LENGTH} characters long.")
    for character in name:
        # Letters and accent marks of any alphabet, plus a few name punctuation marks.
        if character not in NAME_PUNCTUATION and unicodedata.category(character)[0] not in "LM":
            raise UserError(
                "The name can only contain letters, spaces, dots, apostrophes and dashes."
            )
    return name


def read_uploaded_photo(file_storage):
    """Check an uploaded photo file and return it as an image (a numpy array)."""
    filename = (file_storage.filename or "").lower()
    if not filename.endswith(PHOTO_EXTENSIONS):
        raise UserError("Only JPG and PNG photos are allowed.")
    return decode_photo(file_storage.read(MAX_PHOTO_BYTES + 1))


def read_data_url_photo(data_url, missing_message="Please capture a photo using the camera."):
    """Check a webcam photo sent as a data URL ("data:image/jpeg;base64,...") and decode it."""
    if not isinstance(data_url, str) or not data_url.startswith("data:image/") or "," not in data_url:
        raise UserError(missing_message)
    try:
        data = base64.b64decode(data_url.split(",", 1)[1], validate=True)
    except (binascii.Error, ValueError):
        raise UserError("The captured photo is not valid. Please capture it again.") from None
    return decode_photo(data)


def decode_photo(data):
    """Check that the bytes are a JPEG or PNG photo of a sensible size, and decode them."""
    if not data:
        raise UserError("The photo is empty.")
    if len(data) > MAX_PHOTO_BYTES:
        raise UserError("The photo is too large. Please use a photo smaller than 5 MB.")
    # Look at the content, not just the name: a renamed file of another type is refused.
    if not (data.startswith(_JPEG_START) or data.startswith(_PNG_START)):
        raise UserError("Only JPG and PNG photos are allowed.")
    try:
        image = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
    except cv2.error:  # e.g. more pixels than OPENCV_IO_MAX_IMAGE_PIXELS (set in app.py)
        image = None
    if image is None:
        raise UserError("The photo could not be read. Please use a different JPG or PNG photo.")
    return image


def face_error_message(error):
    """The message to show for an error while reading a photo, or None if it was unexpected.

    Unexpected errors are logged on the server instead: their text can contain file paths
    or other internal details that users should not see.
    """
    if isinstance(error, UserError):
        return str(error)
    if isinstance(error, ValueError) and "Face could not be detected" in str(error):
        return NO_FACE_MESSAGE  # raised by DeepFace
    return None
