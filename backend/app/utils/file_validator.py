"""File upload validation utilities."""
from pathlib import Path
from typing import Optional

from config import get_settings


class ValidationError(Exception):
    """Raised when file validation fails."""
    pass


def validate_upload(filename: str, file_size: int) -> None:
    """Validate file type and size.

    Args:
        filename: Original filename.
        file_size: Size in bytes.

    Raises:
        ValidationError: If validation fails.
    """
    settings = get_settings()

    # Check extension
    ext = Path(filename).suffix.lower()
    if ext not in settings.ALLOWED_EXTENSIONS:
        raise ValidationError(f"File type .{ext} is not allowed.")

    # Check size
    max_bytes = settings.MAX_FILE_SIZE_MB * 1024 * 1024
    if file_size > max_bytes:
        raise ValidationError(
            f"File too large: {file_size} bytes exceeds max {max_bytes} bytes."
        )
