"""End-to-end round trips through the executable module for every CLI mode."""

import subprocess
import sys

import pytest

KEY = "00112233445566778899aabbccddeeff"
MODES = ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "etm")


@pytest.mark.parametrize("mode", MODES)
def test_cli_roundtrip(tmp_path, mode):
    source, encrypted, restored = (tmp_path / name for name in ("in", "cipher", "out"))
    data = b"CryptoCore round trip\x00\xff" * 3
    source.write_bytes(data)
    command = [sys.executable, "-m", "cryptocore.cli", "--algorithm", "aes",
               "--mode", mode, "--key", KEY]
    if mode in ("gcm", "etm"):
        command += ["--aad", "64656d6f"]
    for flag, in_path, out_path in [
        ("--encrypt", source, encrypted), ("--decrypt", encrypted, restored),
    ]:
        result = subprocess.run(
            [*command, flag, "--input", str(in_path), "--output", str(out_path)],
            capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 0, result.stderr
    assert restored.read_bytes() == data


def test_cli_output_directory_error(tmp_path):
    source = tmp_path / "input"
    source.write_bytes(b"test")
    result = subprocess.run([
        sys.executable, "-m", "cryptocore.cli", "--algorithm", "aes",
        "--mode", "gcm", "--key", KEY, "--encrypt", "--input", str(source),
        "--output", str(tmp_path),
    ], capture_output=True, text=True, timeout=15)
    assert result.returncode == 1
    assert "Could not write output file" in result.stderr
