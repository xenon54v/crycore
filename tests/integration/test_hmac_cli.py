import hmac
import subprocess
import sys

import pytest


KEY = "00112233445566778899aabbccddeeff"
WRONG_KEY = "01112233445566778899aabbccddeeff"
DATA = b"original\x00\xff"


def run_dgst(*args, input_data=None):
    return subprocess.run(
        [sys.executable, "-m", "cryptocore.cli", "dgst", *map(str, args)],
        input=input_data,
        capture_output=True,
        check=False,
    )


@pytest.fixture
def signed_file(tmp_path):
    source = tmp_path / "data file.bin"
    source.write_bytes(DATA)
    tag_file = tmp_path / "tag.txt"
    result = run_dgst(
        "--algorithm", "sha256", "--hmac", "--key", KEY,
        "--input", source, "--output", tag_file,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == b""
    tag = hmac.digest(bytes.fromhex(KEY), DATA, "sha256").hex()
    assert tag_file.read_text(encoding="utf-8") == f"{tag}  {source}\n"
    return source, tag_file


def test_verify_generated_hmac(signed_file):
    source, tag_file = signed_file
    result = run_dgst("--hmac", "--key", KEY, "--input", source, "--verify", tag_file)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == b"[OK] HMAC verification successful"


@pytest.mark.parametrize("tamper", ["file", "key"])
def test_verify_rejects_tampering(signed_file, tmp_path, tamper):
    source, tag_file = signed_file
    key = KEY
    if tamper == "file":
        source.write_bytes(b"O" + DATA[1:])
    else:
        key = WRONG_KEY
    output = tmp_path / "result.txt"
    output.write_bytes(b"keep this")
    result = run_dgst(
        "--hmac", "--key", key, "--input", source, "--verify", tag_file, "--output", output,
    )

    assert result.returncode == 1
    assert b"[ERROR] HMAC verification failed" in result.stderr
    assert output.read_bytes() == b"keep this"


def test_verify_ignores_whitespace_and_filename(signed_file, tmp_path):
    source, tag_file = signed_file
    original = tag_file.read_text(encoding="utf-8")
    tag_file.write_text(
        "\n\t" + original.split()[0].upper() + "\t ignored name.bin\n",
        encoding="utf-8-sig",
    )
    output = tmp_path / "verified.txt"
    result = run_dgst(
        "--hmac", "--key", KEY, "--input", source, "--verify", tag_file, "--output", output,
    )

    assert result.returncode == 0, result.stderr
    assert output.read_text(encoding="utf-8") == original
    assert b"[OK]" in result.stdout


@pytest.mark.parametrize("invalid", [b"", b"aa  file.txt", b"g" * 64, b"\xff"])
def test_verify_rejects_invalid_tag_file(signed_file, invalid):
    source, tag_file = signed_file
    tag_file.write_bytes(invalid)
    result = run_dgst("--hmac", "--key", KEY, "--input", source, "--verify", tag_file)

    assert result.returncode == 1
    assert b"Error:" in result.stderr


def test_hmac_stdin():
    result = run_dgst("--hmac", "--key", KEY, "--input", "-", input_data=DATA)
    expected = hmac.digest(bytes.fromhex(KEY), DATA, "sha256").hex()

    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().splitlines() == [f"{expected}  -"]


@pytest.mark.parametrize(
    ("options", "error"),
    [
        (["--hmac"], b"--key is required"),
        (["--hmac", "--key", ""], b"hexadecimal"),
        (["--hmac", "--key", "a"], b"hexadecimal"),
        (["--hmac", "--key", "zz"], b"hexadecimal"),
        (["--hmac", "--key", "aa bb"], b"hexadecimal"),
        (["--hmac", "--key", KEY, "--algorithm", "sha3-256"], b"requires --algorithm sha256"),
        (["--algorithm", "sha256", "--key", KEY], b"require --hmac"),
        (["--algorithm", "sha256", "--verify", "tag.txt"], b"require --hmac"),
        ([], b"--algorithm is required"),
    ],
)
def test_invalid_cli_options(options, error):
    result = run_dgst("--input", "-", *options)

    assert result.returncode == 2
    assert error in result.stderr
