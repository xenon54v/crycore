import os
import subprocess
import sys

import pytest
from Crypto.Cipher import AES

from cryptocore.modes import gcm


KEY = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
NONCE = bytes.fromhex("cafebabefacedbaddecaf888")
MESSAGE = (
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
)
CIPHERTEXT = (
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
)
AAD = (
    "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
    "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"
)


@pytest.mark.parametrize(
    ("message", "aad", "ciphertext", "tag"),
    [
        ("", "", "", "3247184b3c4f69a44dbcd22887bbb418"),
        (MESSAGE, "", CIPHERTEXT, "4d5c2af327cd64a62cf35abd2ba6fab4"),
        ("", AAD, "", "5f91d77123ef5eb9997913849b8dc1e9"),
        (MESSAGE, AAD, CIPHERTEXT, "64c0232904af398a5b67c10b53a5024d"),
        (MESSAGE[:120], AAD[:40], CIPHERTEXT[:120], "f07c2528eea2fca1211f905e1b6a881b"),
    ],
    ids=[f"nist-example-{number}" for number in range(1, 6)],
)
def test_nist_gcm_aes128_vectors(message, aad, ciphertext, tag):
    plaintext, associated, expected_ciphertext, expected_tag = map(
        bytes.fromhex, (message, aad, ciphertext, tag)
    )
    chunks = (associated[i:i + 7] for i in range(0, len(associated), 7))

    assert gcm.encrypt_detached(plaintext, KEY, NONCE, chunks) == (
        expected_ciphertext, expected_tag,
    )
    assert gcm.decrypt_detached(
        expected_ciphertext, expected_tag, KEY, NONCE, associated
    ) == plaintext


@pytest.mark.parametrize("nonce_size", [8, 12, 16, 29])
def test_openssl_interoperability(nonce_size):
    aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")
    openssl = aead.AESGCM(KEY)
    nonce = bytes(range(nonce_size))
    plaintext = b"OpenSSL interop\x00\xff" * 3
    aad = bytes(range(31))

    sealed = openssl.encrypt(nonce, plaintext, aad)
    ciphertext, tag = gcm.encrypt_detached(plaintext, KEY, nonce, aad)
    assert ciphertext + tag == sealed
    assert openssl.decrypt(nonce, ciphertext + tag, aad) == plaintext
    assert gcm.decrypt(sealed, KEY, aad, nonce=nonce) == plaintext


def test_generated_nonces_are_distinct():
    nonces = {gcm.encrypt(b"", KEY)[:gcm.NONCE_SIZE] for _ in range(1000)}
    assert len(nonces) == 1000
    assert all(len(nonce) == 12 for nonce in nonces)


def test_counter_wrap_does_not_change_prefix(monkeypatch):
    counters = []

    def record(counter, key):
        counters.append(counter)
        return bytes(16)

    monkeypatch.setattr(gcm, "encrypt_block", record)
    prefix = b"\x7f" * 12
    data = bytes(range(32))

    assert gcm._gctr(data, KEY, prefix + b"\xff\xff\xff\xfe") == data
    assert counters == [prefix + b"\xff" * 4, prefix + bytes(4)]


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux RLIMIT_AS and /proc")
@pytest.mark.skipif(os.environ.get("RUN_LARGE_AAD_TEST") != "1", reason="Opt-in memory test")
def test_cli_streams_aad_larger_than_process_memory_headroom(tmp_path):
    aad_file = tmp_path / "aad.bin"
    message = tmp_path / "plain.bin"
    encrypted = tmp_path / "encrypted.bin"
    restored = tmp_path / "restored.bin"
    chunk = bytes(range(256)) * 32
    message.write_bytes(b"small payload\x00")

    with aad_file.open("wb") as stream:
        for _ in range(512):
            stream.write(chunk)
        stream.write(b"tail")

    script = """
import os
import resource
import sys

from cryptocore.cli import main

key, aad, message, encrypted, restored = sys.argv[1:]
with open("/proc/self/statm", encoding="ascii") as status:
    mapped = int(status.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
headroom = 2 * 1024 * 1024
assert os.path.getsize(aad) > headroom
resource.setrlimit(resource.RLIMIT_AS, (mapped + headroom, mapped + headroom))
base = ["cryptocore", "--algorithm", "aes", "--mode", "gcm", "--key", key, "--aad-file", aad]
sys.argv = base + ["--encrypt", "--input", message, "--output", encrypted]
main()
sys.argv = base + ["--decrypt", "--input", encrypted, "--output", restored]
main()
"""
    subprocess.run(
        [sys.executable, "-c", script, KEY.hex(), str(aad_file), str(message),
         str(encrypted), str(restored)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    sealed = encrypted.read_bytes()
    reference = AES.new(KEY, AES.MODE_GCM, nonce=sealed[:12])
    with aad_file.open("rb") as stream:
        for block in iter(lambda: stream.read(8192), b""):
            reference.update(block)

    assert reference.decrypt_and_verify(sealed[12:-16], sealed[-16:]) == message.read_bytes()
    assert restored.read_bytes() == message.read_bytes()
