"""Contract checks for type errors, limits, and operating-system failures."""

import hmac

import pytest

from cryptocore import csprng
from cryptocore.aead.common import AuthenticationError, aad_chunks
from cryptocore.hash.file_hash import create_hasher
from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256
from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256
from cryptocore.mac.hmac import HMACSHA256
from cryptocore.modes import gcm


def test_rng_failure_has_context(monkeypatch):
    def unavailable(size):
        raise OSError("test RNG failure")

    monkeypatch.setattr(csprng.os, "urandom", unavailable)
    with pytest.raises(RuntimeError, match="cryptographically secure") as error:
        csprng.generate_random_bytes(16)
    assert isinstance(error.value.__cause__, OSError)


@pytest.mark.parametrize("hasher", [SHA256, SHA3_256])
def test_hash_rejects_text(hasher):
    with pytest.raises(TypeError):
        hasher().update("text")


def test_hmac_library_contract():
    expected = hmac.digest(b"key", b"data", "sha256").hex()
    assert HMACSHA256.hash(b"key", b"data") == expected
    for operation in (HMACSHA256, HMACSHA256(b"key").update, HMACSHA256(b"key").compute):
        with pytest.raises(TypeError):
            operation("text")
    with pytest.raises(ValueError, match="requires SHA-256"):
        create_hasher("sha3-256", key=b"key")


def test_kdf_types():
    with pytest.raises(TypeError, match="salt"):
        pbkdf2_hmac_sha256(b"password", "salt")
    with pytest.raises(TypeError, match="context"):
        derive_key(b"master", b"label")
    with pytest.raises(TypeError, match="Master key must be bytes"):
        derive_key("master", "label")


def test_gcm_limits_and_invalid_chunks(monkeypatch):
    key, nonce = bytes(16), bytes(12)
    with pytest.raises(ValueError, match="nonce length"):
        gcm.encrypt_detached(b"x", key, b"")
    with pytest.raises(TypeError, match="AAD chunks"):
        list(aad_chunks([b"header", "text"]))
    with pytest.raises(AuthenticationError, match="tag length"):
        gcm.decrypt_detached(b"", b"short tag", key, nonce)
    monkeypatch.setattr(gcm, "_MAX_AAD_BYTES", 12)
    with pytest.raises(ValueError, match="64-bit"):
        gcm.encrypt_detached(b"x", key, nonce, aad=[b"a" * 12, b"b"])
    monkeypatch.setattr(gcm, "_MAX_DATA_BYTES", 0)
    with pytest.raises(ValueError, match="counter limit"):
        gcm.encrypt_detached(b"x", key, nonce)
