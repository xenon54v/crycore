import shutil
import subprocess

import pytest

from cryptocore.cli import encrypt_data, decrypt_data
from cryptocore.modes import ecb

KEY_HEX = "000102030405060708090a0b0c0d0e0f"
KEY = bytes.fromhex(KEY_HEX)

IV_HEX = "AABBCCDDEEFF00112233445566778899"

MODES = ["cbc", "cfb", "ofb", "ctr"]

def get_openssl():
    openssl = shutil.which("openssl")

    if openssl is None:
        pytest.skip("OpenSSL is not available in PATH")

    return openssl

@pytest.mark.parametrize("mode", MODES)
def test_cryptocore_to_openssl(tmp_path, mode):
    openssl = get_openssl()

    original_data = b"CryptoCore to OpenSSL interoperability test\x00\x01\xff"

    encrypted = encrypt_data(
        mode,
        original_data,
        KEY,
        None
    )

    # CryptoCore хранит IV в первых 16 байтах файла.
    iv = encrypted[:16]
    ciphertext = encrypted[16:]

    cipher_file = tmp_path / "cipher.bin"
    decrypted_file = tmp_path / "decrypted.bin"

    cipher_file.write_bytes(ciphertext)

    iv_hex = iv.hex()

    command = [
        openssl,
        "enc",
        f"-aes-128-{mode}",
        "-d",
        "-K", KEY_HEX,
        "-iv", iv_hex,
        "-in", str(cipher_file),
        "-out", str(decrypted_file),
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    assert result.returncode == 0, result.stderr
    assert decrypted_file.read_bytes() == original_data

@pytest.mark.parametrize("mode", MODES)
def test_openssl_to_cryptocore(tmp_path, mode):
    openssl = get_openssl()

    original_data = b"OpenSSL to CryptoCore interoperability test\x00\x01\xff"

    plain_file = tmp_path / "plain.bin"
    cipher_file = tmp_path / "cipher.bin"

    plain_file.write_bytes(original_data)

    command = [
        openssl,
        "enc",
        f"-aes-128-{mode}",
        "-K", KEY_HEX,
        "-iv", IV_HEX,
        "-in", str(plain_file),
        "-out", str(cipher_file),
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    assert result.returncode == 0, result.stderr

    ciphertext = cipher_file.read_bytes()

    decrypted = decrypt_data(
        mode,
        ciphertext,
        KEY,
        IV_HEX
    )

    assert decrypted == original_data

def test_ecb_cryptocore_to_openssl(tmp_path):
    openssl = get_openssl()

    original_data = b"CryptoCore ECB OpenSSL test"

    cryptocore_encrypted = ecb.encrypt(
        original_data,
        KEY
    )

    plain_file = tmp_path / "plain.bin"
    openssl_encrypted_file = tmp_path / "openssl_ecb.bin"

    plain_file.write_bytes(original_data)

    command = [
        openssl,
        "enc",
        "-aes-128-ecb",
        "-K", KEY_HEX,
        "-nosalt",
        "-in", str(plain_file),
        "-out", str(openssl_encrypted_file),
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    assert result.returncode == 0, result.stderr
    assert openssl_encrypted_file.read_bytes() == cryptocore_encrypted

def test_etm_primitives_match_openssl():
    from cryptocore.aead import etm

    openssl = get_openssl()
    aad = b"demo aad"
    message = b"Encrypt-then-MAC interoperability"
    sealed = etm.encrypt(message, KEY, aad)
    iv, ciphertext, tag = sealed[:16], sealed[16:-32], sealed[-32:]

    def hmac_openssl(key, data):
        return subprocess.check_output(
            [openssl, "dgst", "-sha256", "-mac", "HMAC",
             "-macopt", f"hexkey:{key.hex()}", "-binary"],
            input=data, timeout=10,
        )

    enc_key = hmac_openssl(KEY, b"CryptoCore EtM v1/AES-128-CTR")[:16]
    mac_key = hmac_openssl(KEY, b"CryptoCore EtM v1/HMAC-SHA-256")
    expected = subprocess.check_output(
        [openssl, "enc", "-aes-128-ctr", "-K", enc_key.hex(), "-iv", iv.hex()],
        input=message, timeout=10,
    )
    assert ciphertext == expected
    assert tag == hmac_openssl(mac_key, iv + expected + aad + len(aad).to_bytes(8, "big"))
    assert etm.decrypt(iv + expected + tag, KEY, aad) == message
