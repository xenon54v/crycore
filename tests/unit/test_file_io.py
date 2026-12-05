"""Check I/O results and portable error reporting."""

import errno
from pathlib import Path

import pytest

from cryptocore.file_io import read_file, write_file
from cryptocore.hash.file_hash import hash_file
from cryptocore.mac.file_mac import hmac_file


def test_binary_file_roundtrip(tmp_path):
    path = tmp_path / "data.bin"
    write_file(str(path), b"\0\xff")
    assert read_file(str(path)) == b"\0\xff"


@pytest.mark.parametrize(("call", "args"), [
    (read_file, ()), (hash_file, ("sha256",)), (hmac_file, (b"key",)),
])
def test_missing_directory_and_permission_error(tmp_path, monkeypatch, call, args):
    with pytest.raises(FileNotFoundError):
        call(str(tmp_path / "missing"), *args)
    with pytest.raises(ValueError, match="not a file"):
        call(str(tmp_path), *args)
    source = tmp_path / "source"
    source.touch()

    def deny(*args, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(Path, "open", deny)
    with pytest.raises(OSError, match="Could not read") as error:
        call(str(source), *args)
    assert isinstance(error.value.__cause__, PermissionError)


def test_write_permission_error(tmp_path, monkeypatch):
    def deny(*args, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(Path, "open", deny)
    with pytest.raises(OSError, match="Could not write") as error:
        write_file(str(tmp_path / "target"), b"secret")
    assert isinstance(error.value.__cause__, PermissionError)
