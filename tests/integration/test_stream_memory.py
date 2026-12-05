"""Measure the memory bound of reading a real sparse file above 1 GiB."""

import subprocess
import sys

import pytest


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux RLIMIT_AS and /proc")
def test_hash_io_above_one_gib_under_memory_limit(tmp_path):
    path = tmp_path / "large.bin"
    size = 1024**3 + 1
    with path.open("wb") as stream:
        stream.truncate(size)
    script = """
import hashlib
import os
import resource
import sys
from cryptocore.hash import file_hash

# Isolate the file/stream layer. Native SHA-256 makes this I/O test quick.
file_hash.create_hasher = lambda algorithm, key=None: hashlib.sha256()
with open("/proc/self/statm", encoding="ascii") as status:
    mapped = int(status.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
limit = mapped + 16 * 1024 * 1024
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
print(file_hash.hash_file(sys.argv[1], "sha256"))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(path)],
        capture_output=True, text=True, timeout=60, check=True,
    )
    import hashlib

    digest = hashlib.sha256()
    chunk = bytes(1024 * 1024)
    for _ in range(1024):
        digest.update(chunk)
    digest.update(b"\0")
    assert result.stdout.strip() == digest.hexdigest()
