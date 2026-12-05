"""NIST FIPS 197 AES-128 and SP 800-38A appendix F examples."""

import pytest

from cryptocore.crypto.aes import decrypt_block, encrypt_block
from cryptocore.modes import cbc, cfb, ctr, ecb, ofb

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
IV = bytes(range(16))
COUNTER = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")


def test_aes128_block_vector():
    key = bytes(range(16))
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    encrypted = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert encrypt_block(plain, key) == encrypted
    assert decrypt_block(encrypted, key) == plain


@pytest.mark.parametrize(("mode", "args", "cipher_hex"), [
    (ecb, (), "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
              "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"),
    (cbc, (IV,), "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
                 "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"),
    (cfb, (IV,), "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"
                 "26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6"),
    (ofb, (IV,), "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"
                 "9740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e"),
    (ctr, (COUNTER,), "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
                      "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee"),
], ids=("ecb", "cbc", "cfb128", "ofb", "ctr"))
def test_sp800_38a(mode, args, cipher_hex):
    expected = bytes.fromhex(cipher_hex)
    encrypted = mode.encrypt(PLAINTEXT, KEY, *args)
    if mode in (ecb, cbc):
        # The NIST blocks are unpadded. Include the project's PKCS#7 tail.
        assert len(encrypted) == len(expected) + 16
        expected += encrypted[-16:]
    assert encrypted == expected
    assert mode.decrypt(expected, KEY, *args) == PLAINTEXT
