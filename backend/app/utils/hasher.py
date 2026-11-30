"""Hash generation utilities."""
import hashlib
import secrets
from typing import Tuple


def compute_hashes(file_stream) -> Tuple[str, str]:
    """Compute SHA256 and MD5 hashes from a file-like object.

    Returns:
        Tuple of (sha256, md5) hex digests.
    """
    sha256_hasher = hashlib.sha256()
    md5_hasher = hashlib.md5()

    for chunk in iter(lambda: file_stream.read(8192), b""):
        if not chunk:
            break
        sha256_hasher.update(chunk)
        md5_hasher.update(chunk)

    return sha256_hasher.hexdigest(), md5_hasher.hexdigest()


def generate_file_id() -> str:
    """Generate a random 8-char hex file ID."""
    return secrets.token_hex(4)
