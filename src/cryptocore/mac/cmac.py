"""One-shot AES-128-CMAC via PyCryptodome."""

from secrets import compare_digest

from Crypto.Cipher import AES
from Crypto.Hash import CMAC

from cryptocore.crypto.aes import BLOCK_SIZE, validate_key


def cmac_aes128(key: bytes, data: bytes) -> bytes:
    """Return a full 16-byte AES-128-CMAC tag for data."""
    validate_key(key)
    return CMAC.new(key, msg=data, ciphermod=AES).digest()


def verify_cmac_aes128(key: bytes, data: bytes, tag: bytes) -> bool:
    """Check a full-length AES-128-CMAC tag in constant-time comparison."""
    expected = cmac_aes128(key, data)
    return len(tag) == BLOCK_SIZE and compare_digest(expected, tag)
