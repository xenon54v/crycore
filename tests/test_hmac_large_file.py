import hashlib
import hmac
import os

import pytest

from cryptocore.mac.file_mac import hmac_file


LARGE_FILE_SIZE = 100 * 1024 * 1024


@pytest.mark.skipif(
    os.environ.get("RUN_LARGE_HMAC_TEST") != "1",
    reason="Large HMAC test is disabled by default"
)
def test_hmac_large_file(tmp_path):
    key = b"CryptoCore large file HMAC key"

    file_path = tmp_path / "large_hmac.bin"

    chunk = bytes(range(256)) * 32

    with open(file_path, "wb") as file:
        remaining = LARGE_FILE_SIZE

        while remaining > 0:
            part = chunk[:min(len(chunk), remaining)]
            file.write(part)
            remaining -= len(part)

    result = hmac_file(
        str(file_path),
        key
    )

    reference = hmac.new(
        key,
        digestmod=hashlib.sha256
    )

    with open(file_path, "rb") as file:
        while True:
            data = file.read(8192)

            if not data:
                break

            reference.update(data)

    assert result == reference.hexdigest()