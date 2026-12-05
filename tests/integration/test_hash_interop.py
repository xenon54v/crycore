"""Cross-check file digests with native tools when available."""

import shutil
import subprocess

import pytest

from cryptocore.hash.file_hash import hash_file


@pytest.mark.parametrize(("algorithm", "tool", "flags"), [
    ("sha256", "sha256sum", []),
    ("sha256", "shasum", ["-a", "256"]),
    ("sha256", "openssl", ["dgst", "-sha256"]),
    ("sha3-256", "openssl", ["dgst", "-sha3-256"]),
])
def test_hash_with_native_tool(tmp_path, algorithm, tool, flags):
    executable = shutil.which(tool)
    if executable is None:
        pytest.skip(f"{tool} is unavailable")
    path = tmp_path / "interop.bin"
    path.write_bytes(b"CryptoCore native tool interoperability\x00\xff")
    result = subprocess.check_output([executable, *flags, str(path)], text=True)
    expected = result.split()[-1] if tool == "openssl" else result.split()[0]
    assert hash_file(str(path), algorithm) == expected
