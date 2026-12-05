import hashlib
import hmac

from cryptocore.mac.hmac import HMACSHA256


def test_hmac_streaming_multiple_updates():
    key = b"streaming-key"

    chunks = [
        b"CryptoCore ",
        b"HMAC ",
        b"streaming ",
        b"test"
    ]

    custom_hmac = HMACSHA256(key)

    for chunk in chunks:
        custom_hmac.update(chunk)

    result = custom_hmac.hexdigest()

    expected = hmac.new(
        key,
        b"".join(chunks),
        hashlib.sha256
    ).hexdigest()

    assert result == expected


def test_hmac_streaming_many_chunks():
    key = b"A" * 32

    custom_hmac = HMACSHA256(key)

    reference = hmac.new(
        key,
        digestmod=hashlib.sha256
    )

    for index in range(1000):
        chunk = (
            index.to_bytes(4, "big")
            + b"CryptoCore"
        )

        custom_hmac.update(chunk)
        reference.update(chunk)

    assert custom_hmac.hexdigest() == reference.hexdigest()


def test_hmac_streaming_empty_updates():
    key = b"empty-update-key"

    custom_hmac = HMACSHA256(key)

    custom_hmac.update(b"")
    custom_hmac.update(b"")

    result = custom_hmac.hexdigest()

    expected = hmac.new(
        key,
        b"",
        hashlib.sha256
    ).hexdigest()

    assert result == expected


def test_hmac_digest_does_not_destroy_state():
    key = b"state-test"

    custom_hmac = HMACSHA256(key)

    custom_hmac.update(b"abc")

    first = custom_hmac.hexdigest()
    second = custom_hmac.hexdigest()

    assert first == second