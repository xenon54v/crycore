"""CTR mode with a 128-bit big-endian counter."""

from cryptocore.crypto.aes import BLOCK_SIZE, encrypt_block, validate_key
from cryptocore.iv import validate_iv

def xor_bytes(first: bytes, second: bytes) -> bytes:
    """XOR matching bytes up to the length of the shorter operand."""
    return bytes(a ^ b for a, b in zip(first, second))

def increment_counter(counter: bytes) -> bytes:
    """Advance a big-endian counter modulo 2**128."""
    value = int.from_bytes(counter, byteorder="big")
    value = (value + 1) % (1 << (BLOCK_SIZE * 8))
    return value.to_bytes(BLOCK_SIZE, byteorder="big")

def encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Apply the AES counter keystream starting at iv."""
    validate_iv(iv)
    validate_key(key)

    result = bytearray()
    counter = iv

    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset:offset + BLOCK_SIZE]

        keystream = encrypt_block(counter, key)
        encrypted_block = xor_bytes(block, keystream[:len(block)])

        result.extend(encrypted_block)
        counter = increment_counter(counter)

    return bytes(result)

def decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Apply the same counter keystream to ciphertext."""
    return encrypt(data, key, iv)
