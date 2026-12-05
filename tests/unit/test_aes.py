"""Validation at the raw AES and mode entry points."""

import pytest

from cryptocore.crypto.aes import decrypt_block, encrypt_block, validate_key
from cryptocore.modes import cfb, ctr, ofb


@pytest.mark.parametrize("operation", [encrypt_block, decrypt_block])
def test_block_length(operation):
    with pytest.raises(ValueError, match="block must be exactly"):
        operation(b"short", bytes(16))


def test_validate_key():
    assert validate_key(bytes(16)) is None
    with pytest.raises(ValueError, match="key must be exactly"):
        validate_key(bytes(32))


@pytest.mark.parametrize("mode", [cfb, ctr, ofb])
@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_empty_stream_checks_key(mode, operation):
    with pytest.raises(ValueError, match="key must be exactly"):
        getattr(mode, operation)(b"", b"bad", bytes(16))
