"""
Upload validation.

Principle: never trust anything the client sends: filename, extension,
size, or content. We validate all of it and fail with a clear message.
"""
import re
from pathlib import Path

from config.settings import (
    ALLOWED_EXTENSIONS,
    MAX_LINES_PER_FILE,
    MAX_UPLOAD_SIZE_BYTES,
    MAX_UPLOAD_SIZE_MB,
)


class UploadValidationError(ValueError):
    """Raised when an uploaded file fails a safety check."""


def sanitize_filename(filename: str) -> str:
    """
    Reduce a user-supplied name to a safe display label.

    Defends against path traversal (e.g. '../../etc/passwd'): we keep only the
    final path component and replace any unusual characters. We never use the
    uploaded name to build a filesystem path; it's a label only.
    """
    name = Path((filename or "").replace("\\", "/")).name
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")
    return name[:100] or "upload.log"


def validate_upload(filename: str, content: bytes) -> str:
    """
    Validate an uploaded file and return its decoded text.

    Raises UploadValidationError if any check fails.
    """
    # 1. Extension allow-list
    extension = Path(filename or "").suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise UploadValidationError(
            f"File type '{extension or 'none'}' is not allowed. Allowed types: {allowed}."
        )

    # 2. Size limits (empty files are useless; huge ones are a denial-of-service risk)
    if len(content) == 0:
        raise UploadValidationError("The file is empty.")
    if len(content) > MAX_UPLOAD_SIZE_BYTES:
        raise UploadValidationError(f"File exceeds the {MAX_UPLOAD_SIZE_MB} MB limit.")

    # 3. Content check: text logs never contain NUL bytes; binaries usually do.
    #    This catches an .exe renamed to .log.
    if b"\x00" in content:
        raise UploadValidationError("File appears to be binary, not a text log.")

    # 4. Strict UTF-8 decoding ('utf-8-sig' also tolerates a leading BOM)
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UploadValidationError("File is not valid UTF-8 text.") from exc

    # 5. Line count cap
    if text.count("\n") + 1 > MAX_LINES_PER_FILE:
        raise UploadValidationError(
            f"File exceeds the {MAX_LINES_PER_FILE:,} line limit."
        )

    return text
