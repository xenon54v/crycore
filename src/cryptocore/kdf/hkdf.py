"""Sprint 7 HMAC counter-based key hierarchy."""

from cryptocore.mac.hmac import HMACSHA256

_BLOCK_SIZE = HMACSHA256.DIGEST_SIZE
_MAX_KEY_LENGTH = ((1 << 32) - 1) * _BLOCK_SIZE


def derive_key(master_key: bytes, context: str, length: int = 32) -> bytes:
    """Expand a master key with HMAC(master_key, UTF-8(context) || BE32(i))."""
    if not isinstance(context, str):
        raise TypeError("Key context must be a string")
    if not context:
        raise ValueError("Key context must identify the key's purpose")
    if type(length) is not int or not 1 <= length <= _MAX_KEY_LENGTH:
        raise ValueError("Key length is outside the counter range")
    if not isinstance(master_key, bytes):
        raise TypeError("Master key must be bytes")
    if not master_key:
        raise ValueError("Master key must be nonempty")

    label = context.encode("utf-8")
    digest = HMACSHA256(master_key).prepare_digest()
    derived = bytearray()
    for counter in range(1, (length + _BLOCK_SIZE - 1) // _BLOCK_SIZE + 1):
        derived.extend(digest(label + counter.to_bytes(4, "big")))
    return bytes(derived[:length])
