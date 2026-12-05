import hashlib
import hmac
import shutil
import subprocess

import pytest

from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256
from cryptocore.mac.hmac import HMACSHA256


@pytest.mark.parametrize(
    ("password", "salt", "iterations", "expected"),
    [
        (
            b"passwd", b"salt", 1,
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
        ),
        (
            b"Password", b"NaCl", 80_000,
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
            "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
        ),
    ],
)
def test_rfc_7914_vectors(password, salt, iterations, expected):
    assert pbkdf2_hmac_sha256(password, salt, iterations, 64).hex() == expected


@pytest.mark.parametrize(
    ("password", "salt"),
    [(b"", b""), (b"\x00" * 100, b"\x00\xff" * 70), ("пароль🔑", b"salt")],
)
def test_lengths_and_binary_inputs(password, salt):
    password_bytes = password.encode() if isinstance(password, str) else password
    reference = hashlib.pbkdf2_hmac("sha256", password_bytes, salt, 3, 100)
    for length in range(1, 101):
        assert pbkdf2_hmac_sha256(password, salt, 3, length) == reference[:length]


def test_one_million_iterations_repeatable():
    params = (b"repeatable", b"salt", 1_000_000, 32)
    expected = hashlib.pbkdf2_hmac("sha256", *params)
    assert pbkdf2_hmac_sha256(*params) == pbkdf2_hmac_sha256(*params) == expected


@pytest.mark.parametrize(("iterations", "length"), [(0, 32), (-1, 32), (1, 0), (1, 2**37)])
def test_pbkdf2_rejects_invalid_parameters(iterations, length):
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"password", b"salt", iterations, length)


def test_hierarchy():
    master_key = bytes(range(32))
    context = "шифрование"
    expected = b"".join(
        hmac.digest(master_key, context.encode() + index.to_bytes(4, "big"), "sha256")
        for index in range(1, 5)
    )
    assert derive_key(master_key, context, 100) == expected[:100]
    assert derive_key(master_key, context, 100) == derive_key(master_key, context, 100)
    assert derive_key(master_key, context) != derive_key(master_key, "authentication")


@pytest.mark.parametrize(("master", "context", "length"), [
    (b"", "encryption", 32), (b"key", "", 32), (b"key", "encryption", 0),
    (b"key", "encryption", 2**37),
])
def test_hierarchy_rejects_invalid_parameters(master, context, length):
    with pytest.raises(ValueError):
        derive_key(master, context, length)


def test_prepared_hmac_is_independent_of_streaming_state():
    mac = HMACSHA256(bytes(range(100)))
    mac.update(b"streamed message")
    digest = mac.prepare_digest()
    for message in (b"", b"salt", b"\x00" * 130):
        assert digest(message).hex() == mac.compute(message)
    assert mac.hexdigest() == mac.compute(b"streamed message")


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
