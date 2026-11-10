import hashlib
import hmac

from cryptocore.mac.file_mac import hmac_file


def test_hmac_file(tmp_path):
    key = b"CryptoCore secret key"
    data = b"HMAC file test"

    file_path = tmp_path / "test.bin"
    file_path.write_bytes(data)

    result = hmac_file(
        str(file_path),
        key
    )

    expected = hmac.new(
        key,
        data,
        hashlib.sha256
    ).hexdigest()

    assert result == expected


def test_hmac_file_multiple_chunks(tmp_path):
    key = b"streaming-file-key"

    data = bytes(range(256)) * 1000

    file_path = tmp_path / "large.bin"
    file_path.write_bytes(data)

    result = hmac_file(
        str(file_path),
        key
    )

    expected = hmac.new(
        key,
        data,
        hashlib.sha256
    ).hexdigest()

    assert result == expected


def test_hmac_empty_file(tmp_path):
    key = b"empty-file-key"

    file_path = tmp_path / "empty.bin"
    file_path.write_bytes(b"")

    result = hmac_file(
        str(file_path),
        key
    )

    expected = hmac.new(
        key,
        b"",
        hashlib.sha256
    ).hexdigest()

    assert result == expected