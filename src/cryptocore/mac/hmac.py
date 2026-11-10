from cryptocore.hash.sha256 import SHA256


class HMACSHA256:
    BLOCK_SIZE = 64
    IPAD = 0x36
    OPAD = 0x5C

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("HMAC key must be bytes")

        self._key = self._process_key(bytes(key))

    def _process_key(self, key: bytes) -> bytes:
        if len(key) > self.BLOCK_SIZE:
            hasher = SHA256()
            hasher.update(key)
            key = hasher.digest()

        if len(key) < self.BLOCK_SIZE:
            key = key + b"\x00" * (
                self.BLOCK_SIZE - len(key)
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

    def compute(self, message: bytes) -> str:
        if not isinstance(
            message,
            (bytes, bytearray)
        ):
            raise TypeError(
                "HMAC message must be bytes"
            )

        inner_key = self._xor_with_byte(
            self._key,
            self.IPAD
        )

        outer_key = self._xor_with_byte(
            self._key,
            self.OPAD
        )

        inner = SHA256()
        inner.update(inner_key)
        inner.update(bytes(message))
        inner_digest = inner.digest()

        outer = SHA256()
        outer.update(outer_key)
        outer.update(inner_digest)

        return outer.hexdigest()