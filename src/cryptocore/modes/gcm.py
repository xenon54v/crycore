"""AES-128 GCM per NIST SP 800-38D, using CryptoCore's AES block primitive."""

from secrets import compare_digest

from cryptocore.aead.common import AAD, AuthenticationError, aad_chunks
from cryptocore.crypto.aes import BLOCK_SIZE, encrypt_block
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.ctr import xor_bytes

NONCE_SIZE = 12
TAG_SIZE = 16
_COUNTER_MASK = (1 << 32) - 1
_MAX_DATA_BYTES = ((1 << 32) - 2) * BLOCK_SIZE
_MAX_AAD_BYTES = (1 << 61) - 1
_REDUCTION = 0xE1000000000000000000000000000000


class _GHASH:
    def __init__(self, hash_key: bytes) -> None:
        self.value = 0
        self._tables = []
        factor = int.from_bytes(hash_key, "big")
        # Each table maps one byte position to its contribution to x * H.
        for _ in range(BLOCK_SIZE):
            table = [0] * 256
            for bit in (128, 64, 32, 16, 8, 4, 2, 1):
                for lower in range(0, 256, bit * 2):
                    table[lower + bit] = table[lower] ^ factor
                factor = (factor >> 1) ^ (_REDUCTION if factor & 1 else 0)
            self._tables.append(table)

    def update_block(self, block: bytes) -> None:
        mixed = self.value ^ int.from_bytes(block, "big")
        product = 0
        for table, byte in zip(self._tables, mixed.to_bytes(BLOCK_SIZE, "big")):
            product ^= table[byte]
        self.value = product

    def update_padded(self, chunks: AAD) -> int:
        """Hash one field and zero-pad only its last, incomplete block."""
        remainder = b""
        length = 0
        for chunk in aad_chunks(chunks):
            length += len(chunk)
            if length > _MAX_AAD_BYTES:
                raise ValueError("GCM field exceeds its 64-bit bit-length limit")
            start = 0
            if remainder:
                needed = BLOCK_SIZE - len(remainder)
                remainder += chunk[:needed]
                if len(remainder) < BLOCK_SIZE:
                    continue
                self.update_block(remainder)
                start = needed

            end = len(chunk) - (len(chunk) - start) % BLOCK_SIZE
            for offset in range(start, end, BLOCK_SIZE):
                self.update_block(chunk[offset:offset + BLOCK_SIZE])
            remainder = chunk[end:]

        if remainder:
            self.update_block(remainder.ljust(BLOCK_SIZE, b"\x00"))
        return length


def _bit_length(size: int) -> bytes:
    return (size * 8).to_bytes(8, "big")


def _initial_counter(nonce: bytes, hash_key: bytes) -> bytes:
    if not nonce or len(nonce) > _MAX_AAD_BYTES:
        raise ValueError("Invalid GCM nonce length")

    if len(nonce) == NONCE_SIZE:
        return nonce + b"\x00\x00\x00\x01"

    ghash = _GHASH(hash_key)
    ghash.update_padded(nonce)
    ghash.update_block(bytes(8) + _bit_length(len(nonce)))
    return ghash.value.to_bytes(BLOCK_SIZE, "big")


def _gctr(data: bytes, key: bytes, initial: bytes) -> bytes:
    prefix = initial[:12]
    counter = int.from_bytes(initial[12:], "big")
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        counter = (counter + 1) & _COUNTER_MASK
        keystream = encrypt_block(prefix + counter.to_bytes(4, "big"), key)
        result.extend(xor_bytes(data[offset:offset + BLOCK_SIZE], keystream))

    return bytes(result)


def _tag(key: bytes, initial: bytes, hash_key: bytes, ciphertext: bytes, aad: AAD) -> bytes:
    ghash = _GHASH(hash_key)
    aad_size = ghash.update_padded(aad)
    cipher_size = ghash.update_padded(ciphertext)
    ghash.update_block(_bit_length(aad_size) + _bit_length(cipher_size))
    mask = encrypt_block(initial, key)
    return xor_bytes(mask, ghash.value.to_bytes(BLOCK_SIZE, "big"))


def encrypt_detached(
    plaintext: bytes, key: bytes, nonce: bytes, aad: AAD = b""
) -> tuple[bytes, bytes]:
    """Return ciphertext and tag for an explicit, unique nonce."""
    if len(plaintext) > _MAX_DATA_BYTES:
        raise ValueError("Plaintext exceeds the GCM counter limit")

    hash_key = encrypt_block(bytes(BLOCK_SIZE), key)
    initial = _initial_counter(nonce, hash_key)
    ciphertext = _gctr(plaintext, key, initial)
    return ciphertext, _tag(key, initial, hash_key, ciphertext, aad)


def decrypt_detached(
    ciphertext: bytes, tag: bytes, key: bytes, nonce: bytes, aad: AAD = b""
) -> bytes:
    """Verify the tag before performing counter-mode decryption."""
    if len(tag) != TAG_SIZE or len(ciphertext) > _MAX_DATA_BYTES:
        raise AuthenticationError("Invalid GCM ciphertext or tag length")

    hash_key = encrypt_block(bytes(BLOCK_SIZE), key)
    initial = _initial_counter(nonce, hash_key)
    expected = _tag(key, initial, hash_key, ciphertext, aad)

    if not compare_digest(expected, tag):
        raise AuthenticationError("GCM tag mismatch")

    return _gctr(ciphertext, key, initial)


def encrypt(plaintext: bytes, key: bytes, aad: AAD = b"") -> bytes:
    """Return a fresh 12-byte nonce followed by ciphertext and tag."""
    nonce = generate_random_bytes(NONCE_SIZE)
    ciphertext, tag = encrypt_detached(plaintext, key, nonce, aad)
    return nonce + ciphertext + tag


def decrypt(data: bytes, key: bytes, aad: AAD = b"", *, nonce: bytes | None = None) -> bytes:
    """Open the standard envelope, or ciphertext and tag with an external nonce."""
    prefix_size = NONCE_SIZE if nonce is None else 0
    if len(data) < prefix_size + TAG_SIZE:
        raise AuthenticationError("Truncated GCM ciphertext")

    if nonce is None:
        nonce = data[:NONCE_SIZE]

    return decrypt_detached(data[prefix_size:-TAG_SIZE], data[-TAG_SIZE:], key, nonce, aad)
