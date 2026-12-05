"""NIST AES-128-CMAC examples, with full-length tags."""

import pytest

from cryptocore.mac import cmac_aes128, verify_cmac_aes128

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
DATA = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)


@pytest.mark.parametrize(("size", "tag_hex"), [
    (0, "bb1d6929e95937287fa37d129b756746"),
    (16, "070a16b46b4d4144f79bdd9dd04a287c"),
    (40, "dfa66747de9ae63030ca32611497c827"),
    (64, "51f0bebf7e3b9d92fc49741779363cfe"),
])
def test_cmac_nist(size, tag_hex):
    tag = bytes.fromhex(tag_hex)
    assert cmac_aes128(KEY, DATA[:size]) == tag
    assert verify_cmac_aes128(KEY, DATA[:size], tag)
    assert not verify_cmac_aes128(KEY, DATA[:size] + b"\0", tag)
    assert not verify_cmac_aes128(KEY, DATA[:size], tag[:-1])
