"""Educational HMAC-SHA256 with incremental and prepared modes."""

from collections.abc import Callable
from hashlib import sha256

from cryptocore.hash.sha256 import SHA256


class HMACSHA256:
    """Compute an incremental HMAC-SHA256 tag with a fixed key."""
    BLOCK_SIZE = 64
    IPAD = 0x36
    OPAD = 0x5C
    DIGEST_SIZE = 32

    def __init__(self, key: bytes) -> None:
        """Normalize the HMAC key and initialize the inner digest."""
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("HMAC key must be bytes")

        self._original_key = bytes(key)
        self._key = self._process_key(self._original_key)

        self._inner_key = self._xor_with_byte(
            self._key,
            self.IPAD
        )

        self._outer_key = self._xor_with_byte(
            self._key,
            self.OPAD
        )

        self._inner = SHA256()
        self._inner.update(self._inner_key)

    @classmethod
    def _process_key(cls, key: bytes) -> bytes:
        if len(key) > cls.BLOCK_SIZE:
            hasher = SHA256()
            hasher.update(key)
            key = hasher.digest()

        if len(key) < cls.BLOCK_SIZE:
            key = key + b"\x00" * (
                cls.BLOCK_SIZE - len(key)
            )

        return key

    @staticmethod
    def _xor_with_byte(
        data: bytes,
        value: int
    ) -> bytes:
        return bytes(
            byte ^ value
            for byte in data
        )

    def prepare_digest(self) -> Callable[[bytes], bytes]:
        """Prepare a binary HMAC for repeated independent messages."""
        # Reuse the Sprint 5 key pads. Native SHA-256 keeps long KDF runs practical.
        inner_prefix = sha256(self._inner_key)
        outer_prefix = sha256(self._outer_key)

        def digest_message(message: bytes) -> bytes:
            inner = inner_prefix.copy()
            inner.update(message)
            outer = outer_prefix.copy()
            outer.update(inner.digest())
            return outer.digest()

        return digest_message

    def update(self, data: bytes) -> None:
        """Add bytes to the current digest without finalizing it."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(
                "HMAC update data must be bytes"
            )

        self._inner.update(bytes(data))

    def digest(self) -> bytes:
        """Return a 32-byte snapshot without consuming the current state."""
        inner_digest = self._inner.digest()

        outer = SHA256()
        outer.update(self._outer_key)
        outer.update(inner_digest)

        return outer.digest()

    def hexdigest(self) -> str:
        """Return the current digest as 64 lowercase hexadecimal digits."""
        return self.digest().hex()

    def compute(self, message: bytes) -> str:
        """Compute the tag for an independent message with this instance's key."""
        if not isinstance(message, (bytes, bytearray)):
            raise TypeError(
                "HMAC message must be bytes"
            )

        hmac = HMACSHA256(
            self._original_key
        )

        hmac.update(bytes(message))

        return hmac.hexdigest()

    @classmethod
    def hash(
        cls,
        key: bytes,
        message: bytes
    ) -> str:
        """Compute an independent hexadecimal HMAC for key and message."""
        hmac = cls(key)
        hmac.update(message)

        return hmac.hexdigest()

# Compatibility with the updated HMAC interface
HMAC = HMACSHA256
