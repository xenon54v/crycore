import shutil
import subprocess

import pytest

from cryptocore.kdf import pbkdf2_hmac_sha256


@pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL is unavailable")
def test_openssl_interoperability():
    version = subprocess.check_output(["openssl", "version"], text=True).split()
    if version[0] != "OpenSSL" or int(version[1].split(".")[0]) < 3:
        pytest.skip("OpenSSL 3 or newer is required for openssl kdf")

    result = subprocess.check_output([
        "openssl", "kdf", "-keylen", "42",
        "-kdfopt", "digest:SHA256", "-kdfopt", "pass:test",
        "-kdfopt", "hexsalt:1234567890abcdef", "-kdfopt", "iter:1000", "PBKDF2",
    ], text=True)
    expected = bytes.fromhex(result.strip().replace(":", ""))
    assert pbkdf2_hmac_sha256(b"test", bytes.fromhex("1234567890abcdef"), 1000, 42) == expected
