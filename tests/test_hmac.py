import hmac
import os
import subprocess
import sys

import pytest

from cryptocore.hash.file_hash import CHUNK_SIZE, hash_file
from cryptocore.mac.hmac import HMAC


@pytest.mark.parametrize(
    ("key", "message", "expected"),
    [
        (
            b"\x0b" * 20,
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            b"\xaa" * 20,
            b"\xdd" * 50,
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            bytes(range(1, 26)),
            b"\xcd" * 50,
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        ),
    ],
    ids=["rfc4231-case-1", "rfc4231-case-2", "rfc4231-case-3", "rfc4231-case-4"],
)
def test_rfc_4231_vectors(key, message, expected):
    mac = HMAC(key)
    split = len(message) // 2
    mac.update(message[:split])
    mac.update(message[split:])

    assert mac.hexdigest() == expected


@pytest.mark.parametrize("key_size", [16, 64, 100])
def test_key_lengths_and_multiple_file_chunks(tmp_path, key_size):
    key = bytes(range(key_size))
    data = bytes(range(256)) * (3 * CHUNK_SIZE // 256) + b"\xff"
    path = tmp_path / "payload.bin"
    path.write_bytes(data)

    assert hash_file(str(path), "sha256", key=key) == hmac.digest(key, data, "sha256").hex()


def test_empty_file(tmp_path):
    path = tmp_path / "empty.bin"
    path.touch()
    key = b"secret"

    assert hash_file(str(path), "sha256", key=key) == hmac.digest(key, b"", "sha256").hex()


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux RLIMIT_AS and /proc")
@pytest.mark.skipif(os.environ.get("RUN_LARGE_HMAC_TEST") != "1", reason="Slow opt-in test")
def test_file_larger_than_process_memory_headroom(tmp_path):
    path = tmp_path / "large.bin"
    chunk = bytes(range(256)) * (CHUNK_SIZE // 256)
    key = bytes(range(16))
    reference = hmac.new(key, digestmod="sha256")
    with path.open("wb") as file:
        for _ in range(512):
            file.write(chunk)
            reference.update(chunk)

    script = """
import os
import resource
import sys

from cryptocore.hash.file_hash import hash_file

with open("/proc/self/statm", encoding="ascii") as status:
    mapped_bytes = int(status.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
headroom = 2 * 1024 * 1024
assert os.path.getsize(sys.argv[1]) > headroom
limit = mapped_bytes + headroom
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
print(hash_file(sys.argv[1], "sha256", key=bytes.fromhex(sys.argv[2])))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(path), key.hex()],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    assert result.stdout.strip() == reference.hexdigest()
