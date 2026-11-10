import sys

import pytest

from cryptocore.cli import main


RFC_KEY = "0b" * 20
RFC_EXPECTED = (
    "b0344c61d8db38535ca8afceaf0bf12b"
    "881dc200c9833da726e9376c2e32cff7"
)


def test_hmac_cli_stdout(tmp_path, monkeypatch, capsys):
    input_file = tmp_path / "message.txt"
    input_file.write_bytes(b"Hi There")

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    main()

    captured = capsys.readouterr()

    assert RFC_EXPECTED in captured.out
    assert str(input_file) in captured.out


def test_hmac_cli_output_file(tmp_path, monkeypatch, capsys):
    input_file = tmp_path / "message.txt"
    output_file = tmp_path / "message.hmac"

    input_file.write_bytes(b"Hi There")

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
        "--output", str(output_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    main()

    captured = capsys.readouterr()

    assert captured.out == ""

    content = output_file.read_text(
        encoding="utf-8"
    )

    assert content.startswith(RFC_EXPECTED)
    assert str(input_file) in content


def test_hmac_cli_requires_key(tmp_path, monkeypatch):
    input_file = tmp_path / "message.txt"
    input_file.write_bytes(b"Hi There")

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--input", str(input_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2


def test_hmac_cli_invalid_hex_key(tmp_path, monkeypatch, capsys):
    input_file = tmp_path / "message.txt"
    input_file.write_bytes(b"Hi There")

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", "not-hex",
        "--input", str(input_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    with pytest.raises(SystemExit) as error:
        main()

    captured = capsys.readouterr()

    assert error.value.code == 1
    assert "HMAC key must be a valid hexadecimal string" in captured.err


def test_hmac_cli_rejects_sha3(tmp_path, monkeypatch, capsys):
    input_file = tmp_path / "message.txt"
    input_file.write_bytes(b"Hi There")

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha3-256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    with pytest.raises(SystemExit) as error:
        main()

    captured = capsys.readouterr()

    assert error.value.code == 1
    assert "HMAC currently supports only sha256" in captured.err

def test_hmac_verify_success(tmp_path, monkeypatch, capsys):
    input_file = tmp_path / "message.txt"
    hmac_file = tmp_path / "message.hmac"

    input_file.write_bytes(b"Hi There")

    hmac_file.write_text(
        f"{RFC_EXPECTED}  {input_file}\n",
        encoding="utf-8"
    )

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
        "--verify", str(hmac_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    main()

    captured = capsys.readouterr()

    assert (
        "[OK] HMAC verification successful"
        in captured.out
    )


def test_hmac_verify_failure(tmp_path, monkeypatch, capsys):
    input_file = tmp_path / "message.txt"
    hmac_file = tmp_path / "message.hmac"

    input_file.write_bytes(b"modified data")

    hmac_file.write_text(
        f"{RFC_EXPECTED}  message.txt\n",
        encoding="utf-8"
    )

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
        "--verify", str(hmac_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    with pytest.raises(SystemExit) as error:
        main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert (
        "[ERROR] HMAC verification failed"
        in captured.err
    )


def test_hmac_verify_ignores_filename(
    tmp_path,
    monkeypatch,
    capsys
):
    input_file = tmp_path / "message.txt"
    hmac_file = tmp_path / "message.hmac"

    input_file.write_bytes(b"Hi There")

    hmac_file.write_text(
        f"   {RFC_EXPECTED}    totally-different-name.txt   \n",
        encoding="utf-8"
    )

    args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
        "--verify", str(hmac_file),
    ]

    monkeypatch.setattr(sys, "argv", args)

    main()

    captured = capsys.readouterr()

    assert (
        "[OK] HMAC verification successful"
        in captured.out
    )

def test_hmac_detects_modified_file(
    tmp_path,
    monkeypatch,
    capsys
):
    input_file = tmp_path / "message.txt"
    hmac_file = tmp_path / "message.hmac"

    original_data = b"original content"
    modified_data = b"original contenU"

    input_file.write_bytes(original_data)

    generate_args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
        "--output", str(hmac_file),
    ]

    monkeypatch.setattr(
        sys,
        "argv",
        generate_args
    )

    main()

    capsys.readouterr()

    input_file.write_bytes(modified_data)

    verify_args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", RFC_KEY,
        "--input", str(input_file),
        "--verify", str(hmac_file),
    ]

    monkeypatch.setattr(
        sys,
        "argv",
        verify_args
    )

    with pytest.raises(SystemExit) as error:
        main()

    captured = capsys.readouterr()

    assert error.value.code == 1
    assert (
        "[ERROR] HMAC verification failed"
        in captured.err
    )


def test_hmac_detects_wrong_key(
    tmp_path,
    monkeypatch,
    capsys
):
    input_file = tmp_path / "message.txt"
    hmac_file = tmp_path / "message.hmac"

    input_file.write_bytes(
        b"authenticated content"
    )

    correct_key = (
        "00112233445566778899aabbccddeeff"
    )

    wrong_key = (
        "ffeeddccbbaa99887766554433221100"
    )

    generate_args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", correct_key,
        "--input", str(input_file),
        "--output", str(hmac_file),
    ]

    monkeypatch.setattr(
        sys,
        "argv",
        generate_args
    )

    main()

    capsys.readouterr()

    verify_args = [
        "cryptocore",
        "dgst",
        "--algorithm", "sha256",
        "--hmac",
        "--key", wrong_key,
        "--input", str(input_file),
        "--verify", str(hmac_file),
    ]

    monkeypatch.setattr(
        sys,
        "argv",
        verify_args
    )

    with pytest.raises(SystemExit) as error:
        main()

    captured = capsys.readouterr()

    assert error.value.code == 1
    assert (
        "[ERROR] HMAC verification failed"
        in captured.err
    )