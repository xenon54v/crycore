import hmac

import pytest
from Crypto.Cipher import AES

from cryptocore.aead import etm
from cryptocore.aead.common import AuthenticationError
from cryptocore.modes import ctr, gcm


KEY = bytes(range(16))
PLAINTEXT = b"Secret data\x00\xff"
AAD = b"metadata"


@pytest.mark.parametrize("mode", [gcm, etm], ids=["gcm", "etm"])
@pytest.mark.parametrize("change", ["aad", "ciphertext", "tag", "iv", "key", "truncate"])
def test_verify_before_decryption(monkeypatch, mode, change):
    sealed = bytearray(mode.encrypt(PLAINTEXT, KEY, AAD))
    aad = AAD
    key = KEY
    if change == "aad":
        aad = AAD + b"!"
    elif change == "ciphertext":
        sealed[gcm.NONCE_SIZE if mode is gcm else etm.IV_SIZE] ^= 1
    elif change == "tag":
        sealed[-1] ^= 1
    elif change == "iv":
        sealed[0] ^= 1
    elif change == "key":
        key = bytes(16)
    else:
        del sealed[10:]

    def called_too_early(*args):
        pytest.fail("Decryption started before the tag was verified")

    if mode is gcm:
        monkeypatch.setattr(gcm, "_gctr", called_too_early)
    else:
        monkeypatch.setattr(ctr, "decrypt", called_too_early)

    with pytest.raises(AuthenticationError):
        mode.decrypt(bytes(sealed), key, aad)


@pytest.mark.parametrize(
    ("plaintext", "aad"),
    [(b"", b""), (PLAINTEXT, b""), (b"", AAD), (PLAINTEXT, AAD)],
)
def test_etm_ciphertext_and_mac_match_independent_primitives(plaintext, aad):
    sealed = etm.encrypt(plaintext, KEY, (aad[:3], aad[3:]))
    iv, ciphertext, tag = sealed[:16], sealed[16:-32], sealed[-32:]
    key_e = hmac.digest(KEY, b"CryptoCore EtM v1/AES-128-CTR", "sha256")[:16]
    key_m = hmac.digest(KEY, b"CryptoCore EtM v1/HMAC-SHA-256", "sha256")

    reference = AES.new(key_e, AES.MODE_CTR, nonce=b"", initial_value=iv)
    assert ciphertext == reference.encrypt(plaintext)
    assert tag == hmac.digest(
        key_m, iv + ciphertext + aad + len(aad).to_bytes(8, "big"), "sha256"
    )
    assert etm.decrypt(sealed, KEY, aad) == plaintext


def test_etm_authenticates_the_boundary_between_ciphertext_and_aad():
    sealed = etm.encrypt(PLAINTEXT, KEY, AAD)
    ciphertext_without_last_byte = sealed[:-33] + sealed[-32:]
    altered_aad = sealed[-33:-32] + AAD

    with pytest.raises(AuthenticationError):
        etm.decrypt(ciphertext_without_last_byte, KEY, altered_aad)
