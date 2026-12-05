"""AES initialization-vector generation and validation."""

from cryptocore.csprng import generate_random_bytes


IV_SIZE = 16


def generate_iv() -> bytes:
    """Return 16 random bytes for a classic AES mode."""
    return generate_random_bytes(IV_SIZE)


def validate_iv(iv: bytes) -> None:
    """Reject an IV whose length differs from 16 bytes."""
    if len(iv) != IV_SIZE:
        raise ValueError("IV must be exactly 16 bytes")


def parse_iv(iv_hex: str) -> bytes:
    """Decode a hexadecimal IV and validate its byte length."""
    try:
        iv = bytes.fromhex(iv_hex)
    except ValueError as error:
        raise ValueError("IV must be a valid hexadecimal string") from error

    validate_iv(iv)

    return iv
