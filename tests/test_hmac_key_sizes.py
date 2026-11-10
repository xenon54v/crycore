import hashlib
import hmac

from cryptocore.mac.hmac import HMACSHA256


def test_hmac_short_key():
    key = b"A" * 16
    message = b"CryptoCore HMAC short key test"

    result = HMACSHA256(key).compute(message)

    expected = hmac.new(
        key,
        message,
        hashlib.sha256
    ).hexdigest()

    assert result == expected


def test_hmac_block_size_key():
    key = b"B" * 64
    message = b"CryptoCore HMAC block size key test"

    result = HMACSHA256(key).compute(message)

    expected = hmac.new(
        key,
        message,
        hashlib.sha256
    ).hexdigest()

    assert result == expected


def test_hmac_long_key():
    key = b"C" * 100
    message = b"CryptoCore HMAC long key test"

    result = HMACSHA256(key).compute(message)

    expected = hmac.new(
        key,
        message,
        hashlib.sha256
    ).hexdigest()

    assert result == expected


def test_hmac_empty_key():
    key = b""
    message = b"CryptoCore empty key test"

    result = HMACSHA256(key).compute(message)

    expected = hmac.new(
        key,
        message,
        hashlib.sha256
    ).hexdigest()

    assert result == expected