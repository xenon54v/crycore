"""Detached HMAC-SHA256 tags for files and binary streams."""

from pathlib import Path
from typing import BinaryIO

from cryptocore.mac.hmac import HMACSHA256


CHUNK_SIZE = 8192


def hmac_stream(
    stream: BinaryIO,
    key: bytes
) -> str:
    """Consume a binary stream in chunks and return an HMAC-SHA256 hex tag."""
    mac = HMACSHA256(key)

    while True:
        chunk = stream.read(CHUNK_SIZE)

        if not chunk:
            break

        mac.update(chunk)

    return mac.hexdigest()


def hmac_file(
    file_path: str,
    key: bytes
) -> str:
    """Open a binary file and return its HMAC-SHA256 hex tag."""
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Input file not found: {file_path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Input path is not a file: {file_path}"
        )

    try:
        with path.open("rb") as file:
            return hmac_stream(
                file,
                key
            )

    except OSError as error:
        raise OSError(
            f"Could not read input file: {file_path}"
        ) from error
