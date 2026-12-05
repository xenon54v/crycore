"""AES-128 GCM examples published by NIST."""

import pytest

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
