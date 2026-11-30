"""Encrypt-then-MAC using AES-128-CTR and CryptoCore HMAC-SHA-256."""

from secrets import compare_digest

from cryptocore.aead.common import AAD, AuthenticationError, aad_chunks
from cryptocore.crypto.aes import KEY_SIZE, validate_key
from cryptocore.hash.file_hash import CHUNK_SIZE
from cryptocore.iv import IV_SIZE, generate_iv
from cryptocore.mac.hmac import HMAC
from cryptocore.modes import ctr

TAG_SIZE = HMAC.DIGEST_SIZE


def _derive_key(master_key: bytes, purpose: bytes) -> bytes:
    mac = HMAC(master_key)
    mac.update(b"CryptoCore EtM v1/" + purpose)
    return mac.digest()


def _tag(key: bytes, iv: bytes, ciphertext: bytes, aad: AAD) -> bytes:
    mac = HMAC(key)
    mac.update(iv)
    # SHA-256's update method expects small chunks, as in file_hash.
    for offset in range(0, len(ciphertext), CHUNK_SIZE):
        mac.update(ciphertext[offset:offset + CHUNK_SIZE])

    aad_size = 0
    for chunk in aad_chunks(aad):
        mac.update(chunk)
        aad_size += len(chunk)

    # Authenticate the boundary between ciphertext and variable-length AAD.
    mac.update(aad_size.to_bytes(8, "big"))
    return mac.digest()


def encrypt(plaintext: bytes, master_key: bytes, aad: AAD = b"") -> bytes:
    """Return a fresh IV, ciphertext, and the full HMAC tag."""
    validate_key(master_key)
    iv = generate_iv()
    encryption_key = _derive_key(master_key, b"AES-128-CTR")[:KEY_SIZE]
    mac_key = _derive_key(master_key, b"HMAC-SHA-256")
    ciphertext = ctr.encrypt(plaintext, encryption_key, iv)
    return iv + ciphertext + _tag(mac_key, iv, ciphertext, aad)


def decrypt(data: bytes, master_key: bytes, aad: AAD = b"") -> bytes:
    """Authenticate the envelope before calling the CTR decryption routine."""
    validate_key(master_key)
    if len(data) < IV_SIZE + TAG_SIZE:
        raise AuthenticationError("Truncated Encrypt-then-MAC ciphertext")

    iv = data[:IV_SIZE]
    ciphertext = data[IV_SIZE:-TAG_SIZE]
    tag = data[-TAG_SIZE:]
    mac_key = _derive_key(master_key, b"HMAC-SHA-256")
    if not compare_digest(_tag(mac_key, iv, ciphertext, aad), tag):
        raise AuthenticationError("Encrypt-then-MAC tag mismatch")

    encryption_key = _derive_key(master_key, b"AES-128-CTR")[:KEY_SIZE]
    return ctr.decrypt(ciphertext, encryption_key, iv)
