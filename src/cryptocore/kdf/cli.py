"""Command-line entry point for password-based key derivation."""

import argparse
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptocore.csprng import generate_random_bytes
from cryptocore.file_io import read_file
from cryptocore.kdf.pbkdf2 import (
    DEFAULT_ITERATIONS,
    DEFAULT_KEY_LENGTH,
    SALT_SIZE,
    pbkdf2_hmac_sha256,
)


def handle_derive(args: list[str]) -> None:
    """Parse derive options, calculate a key and emit the requested output."""
    parser = argparse.ArgumentParser(
        prog="cryptocore derive",
        description="Derive a key with PBKDF2-HMAC-SHA256",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--password", help="Password as UTF-8 text")
    source.add_argument("--password-file", metavar="FILE", help="Read exact password bytes")
    source.add_argument("--password-env", metavar="NAME", help="Read a password from NAME")
    parser.add_argument("--salt", help="Hexadecimal salt (default: 16 random bytes)")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                        help="Iteration count (default: %(default)s)")
    parser.add_argument("--length", type=int, default=DEFAULT_KEY_LENGTH,
                        help="Key length in bytes (default: %(default)s)")
    parser.add_argument("--algorithm", choices=["pbkdf2"], default="pbkdf2",
                        help="Key derivation algorithm (default: %(default)s)")
    parser.add_argument("--output", type=Path, help="Write raw key bytes to a file")
    parsed = parser.parse_args(args)
    if parsed.iterations < 1:
        parser.error("--iterations must be greater than zero")
    if parsed.length < 1:
        parser.error("--length must be greater than zero")

    if parsed.salt is None:
        salt = generate_random_bytes(SALT_SIZE)
    else:
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", parsed.salt):
            parser.error("--salt must contain an even number of hexadecimal digits")
        salt = bytes.fromhex(parsed.salt)

    if parsed.password is not None:
        password = parsed.password
    elif parsed.password_file is not None:
        password = read_file(parsed.password_file)
    else:
        password = os.environ.get(parsed.password_env)
        if password is None:
            parser.error("--password-env variable is missing")
    del parsed.password
    try:
        key = pbkdf2_hmac_sha256(password, salt, parsed.iterations, parsed.length)
    finally:
        del password

    if parsed.output is not None:
        _write_key(parsed.output, key)
    print(f"{key.hex()} {salt.hex()}")


def _write_key(path: Path, key: bytes) -> None:
    # Close the temporary file before replacing the destination for Windows.
    temporary = NamedTemporaryFile(dir=path.parent, delete=False)
    temporary_path = Path(temporary.name)
    try:
        with temporary:
            temporary.write(key)
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)
