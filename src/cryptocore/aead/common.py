"""Input conventions and authentication errors shared by the AEAD modes."""

from collections.abc import Iterable, Iterator

AAD = bytes | Iterable[bytes]


class AuthenticationError(ValueError):
    """Raised when an authenticated envelope cannot be verified."""


def aad_chunks(aad: AAD) -> Iterator[bytes]:
    """Accept an in-memory AAD value or a byte stream supplied in chunks."""
    if isinstance(aad, bytes):
        yield aad
        return

    for chunk in aad:
        if not isinstance(chunk, bytes):
            raise TypeError("AAD chunks must be bytes")
        yield chunk
