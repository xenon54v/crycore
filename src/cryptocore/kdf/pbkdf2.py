"""PBKDF2 with the project's Sprint 5 HMAC-SHA256 implementation."""

from cryptocore.mac.hmac import HMACSHA256

DEFAULT_ITERATIONS = 100_000
DEFAULT_KEY_LENGTH = 32
SALT_SIZE = 16
_BLOCK_SIZE = HMACSHA256.DIGEST_SIZE
_MAX_KEY_LENGTH = ((1 << 32) - 1) * _BLOCK_SIZE


def pbkdf2_hmac_sha256(
    password: bytes | str,
    salt: bytes,
    iterations: int = DEFAULT_ITERATIONS,
    dklen: int = DEFAULT_KEY_LENGTH,
) -> bytes:
    """Derive dklen bytes, encoding a text password as UTF-8."""
    if type(iterations) is not int or iterations < 1:
        raise ValueError("Iteration count must be a positive integer")
    if type(dklen) is not int or not 1 <= dklen <= _MAX_KEY_LENGTH:
        raise ValueError("Key length is outside the PBKDF2 range")
    if not isinstance(salt, bytes):
        raise TypeError("PBKDF2 salt must be bytes")

    if isinstance(password, str):
        password = password.encode("utf-8")
    digest = HMACSHA256(password).prepare_digest()
    derived = bytearray()

    for index in range(1, (dklen + _BLOCK_SIZE - 1) // _BLOCK_SIZE + 1):
        previous = digest(salt + index.to_bytes(4, "big"))
        block = int.from_bytes(previous, "big")
        for _ in range(1, iterations):
            previous = digest(previous)
            block ^= int.from_bytes(previous, "big")
        derived.extend(block.to_bytes(_BLOCK_SIZE, "big"))

    return bytes(derived[:dklen])
