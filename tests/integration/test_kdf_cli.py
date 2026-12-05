import hashlib
import subprocess
import sys

import pytest

from cryptocore.kdf.cli import handle_derive


def run_derive(*args):
    return subprocess.run(
        [sys.executable, "-m", "cryptocore.cli", "derive", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_defaults():
    result = run_derive("--password", "учебный пароль")
    assert result.returncode == 0, result.stderr
    key_hex, salt_hex = result.stdout.split()
    salt = bytes.fromhex(salt_hex)
    assert len(salt) == 16
    assert bytes.fromhex(key_hex) == hashlib.pbkdf2_hmac(
        "sha256", "учебный пароль".encode(), salt, 100_000, 32
    )


def test_file_contains_only_raw_key(tmp_path):
    target = tmp_path / "key.bin"
    target.write_bytes(b"old contents")
    result = run_derive(
        "--password", "test", "--salt", "00FF", "--iterations", "2",
        "--length", "16", "--algorithm", "pbkdf2", "--output", str(target),
    )
    expected = hashlib.pbkdf2_hmac("sha256", b"test", b"\x00\xff", 2, 16)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == [expected.hex(), "00ff"]
    assert target.read_bytes() == expected
    assert list(tmp_path.iterdir()) == [target]


def test_password_sources(tmp_path, monkeypatch):
    password_file = tmp_path / "password.txt"
    password_file.write_bytes("пароль\n".encode())
    monkeypatch.setenv("CRYPTOCORE_TEST_PASSWORD", "пароль\n")
    options = ["--salt", "abcd", "--iterations", "2"]
    from_file = run_derive("--password-file", str(password_file), *options)
    from_env = run_derive("--password-env", "CRYPTOCORE_TEST_PASSWORD", *options)
    expected = hashlib.pbkdf2_hmac("sha256", "пароль\n".encode(), b"\xab\xcd", 2, 32)
    assert from_file.returncode == from_env.returncode == 0
    assert from_file.stdout == from_env.stdout == f"{expected.hex()} abcd\n"


def test_1000_auto_salts(capsys):
    for _ in range(1000):
        handle_derive(["--password", "test", "--iterations", "1", "--length", "1"])
    salts = [bytes.fromhex(line.split()[1]) for line in capsys.readouterr().out.splitlines()]
    assert len(set(salts)) == 1000
    assert all(len(salt) == 16 for salt in salts)


@pytest.mark.parametrize("args", [
    (), ("--password", "test", "--password-file", "pass.txt"),
    ("--password", "test", "--salt", "abc"),
    ("--password", "test", "--salt", "zz"),
    ("--password", "test", "--salt", ""),
    ("--password", "test", "--iterations", "0"),
    ("--password", "test", "--length", "-1"),
    ("--password", "test", "--algorithm", "other"),
    ("--password-env", "CRYPTOCORE_TEST_MISSING_PASSWORD"),
])
def test_cli_parameter_errors(args, monkeypatch):
    monkeypatch.delenv("CRYPTOCORE_TEST_MISSING_PASSWORD", raising=False)
    result = run_derive(*args)
    assert result.returncode == 2
    assert "error:" in result.stderr
    assert result.stdout == ""


def test_output_error_does_not_emit_key(tmp_path):
    directory = tmp_path / "existing-directory"
    directory.mkdir()
    result = run_derive("--password", "test", "--iterations", "1", "--output", str(directory))
    assert result.returncode == 1
    assert "Error:" in result.stderr
    assert result.stdout == ""
    assert list(tmp_path.iterdir()) == [directory]
