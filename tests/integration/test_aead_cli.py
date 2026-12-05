import subprocess
import sys

import pytest

from cryptocore.modes import gcm


KEY = "00112233445566778899aabbccddeeff"
TEXT = b"Secret file\x00\xff"
AAD = b"header"


def run_cli(mode, operation, source, output, *options):
    return subprocess.run(
        [
            sys.executable, "-m", "cryptocore.cli", "--algorithm", "aes", "--mode", mode,
            operation, "--key", KEY, "--input", str(source), "--output", str(output),
            *map(str, options),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("mode", ["gcm", "etm"])
@pytest.mark.parametrize("aad_input", ["file", "hex", "implicit-empty"])
def test_cli_round_trip(tmp_path, mode, aad_input):
    source = tmp_path / "plain.bin"
    encrypted = tmp_path / "sealed.bin"
    restored = tmp_path / "restored.bin"
    source.write_bytes(TEXT)
    options = []
    if aad_input == "file":
        aad_file = tmp_path / "header.bin"
        aad_file.write_bytes(AAD + b"\x00" * 20000)
        options = ["--aad-file", aad_file]
    elif aad_input == "hex":
        options = ["--aad", AAD.hex()]

    encrypt = run_cli(mode, "--encrypt", source, encrypted, *options)
    assert encrypt.returncode == 0, encrypt.stderr
    overhead = 28 if mode == "gcm" else 48
    assert len(encrypted.read_bytes()) == len(TEXT) + overhead
    decrypt = run_cli(mode, "--decrypt", encrypted, restored, *options)
    assert decrypt.returncode == 0, decrypt.stderr
    assert "[SUCCESS]" in decrypt.stdout
    assert restored.read_bytes() == TEXT


@pytest.mark.parametrize("mode", ["gcm", "etm"])
@pytest.mark.parametrize("change", ["aad", "ciphertext", "tag"])
def test_cli_rejects_tampering_without_writing(tmp_path, mode, change):
    source = tmp_path / "plain.bin"
    encrypted = tmp_path / "sealed.bin"
    restored = tmp_path / "restored.bin"
    source.write_bytes(TEXT)
    aad = AAD.hex()
    encrypt = run_cli(mode, "--encrypt", source, encrypted, "--aad", aad)
    assert encrypt.returncode == 0, encrypt.stderr
    if change == "aad":
        aad = b"wrong header".hex()
    else:
        damaged = bytearray(encrypted.read_bytes())
        damaged[-1 if change == "tag" else 17] ^= 1
        encrypted.write_bytes(damaged)

    for output_exists in (False, True):
        if output_exists:
            restored.write_bytes(b"keep existing contents")
        decrypt = run_cli(mode, "--decrypt", encrypted, restored, "--aad", aad)
        assert decrypt.returncode == 1
        assert "Authentication failed" in decrypt.stderr
        assert not decrypt.stdout
        if output_exists:
            assert restored.read_bytes() == b"keep existing contents"
        else:
            assert not restored.exists()


@pytest.mark.parametrize("option", ["--nonce", "--iv"])
def test_cli_opens_detached_envelope_with_nonstandard_nonce(tmp_path, option):
    ciphertext_path = tmp_path / "external.bin"
    restored = tmp_path / "restored.bin"
    nonce = bytes(range(8))
    ciphertext, tag = gcm.encrypt_detached(TEXT, bytes.fromhex(KEY), nonce, AAD)
    ciphertext_path.write_bytes(ciphertext + tag)

    result = run_cli(
        "gcm", "--decrypt", ciphertext_path, restored, option, nonce.hex(), "--aad", AAD.hex()
    )
    assert result.returncode == 0, result.stderr
    assert restored.read_bytes() == TEXT


@pytest.mark.parametrize(
    ("mode", "options", "error"),
    [
        ("gcm", ["--nonce", "00" * 12], "only for GCM decryption"),
        ("gcm", ["--aad", "wrongaad123"], "hexadecimal"),
        ("gcm", ["--aad", "0"], "hexadecimal"),
        ("gcm", ["--aad", "00", "--aad-file", "aad.bin"], "not allowed"),
        ("cbc", ["--aad", "00"], "require an authenticated mode"),
    ],
)
def test_cli_rejects_invalid_options_without_output(tmp_path, mode, options, error):
    source = tmp_path / "plain.bin"
    output = tmp_path / "out.bin"
    source.write_bytes(TEXT)
    result = run_cli(mode, "--encrypt", source, output, *options)

    assert result.returncode != 0
    assert error in result.stderr
    assert not output.exists()
