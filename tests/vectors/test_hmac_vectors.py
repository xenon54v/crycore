from cryptocore.mac.hmac import HMACSHA256


def test_rfc_4231_case_1():
    key = bytes.fromhex(
        "0b" * 20
    )

    data = b"Hi There"

    expected = (
        "b0344c61d8db38535ca8afceaf0bf12b"
        "881dc200c9833da726e9376c2e32cff7"
    )

    result = HMACSHA256(key).compute(data)

    assert result == expected


def test_rfc_4231_case_2():
    key = b"Jefe"

    data = (
        b"what do ya want for nothing?"
    )

    expected = (
        "5bdcc146bf60754e6a042426089575c75"
        "a003f089d2739839dec58b964ec3843"
    )

    result = HMACSHA256(key).compute(data)

    assert result == expected


def test_rfc_4231_case_3():
    key = bytes.fromhex(
        "aa" * 20
    )

    data = bytes.fromhex(
        "dd" * 50
    )

    expected = (
        "773ea91e36800e46854db8ebd09181a7"
        "2959098b3ef8c122d9635514ced565fe"
    )

    result = HMACSHA256(key).compute(data)

    assert result == expected


def test_rfc_4231_case_4():
    key = bytes.fromhex(
        "0102030405060708090a0b0c0d0e0f"
        "10111213141516171819"
    )

    data = bytes.fromhex(
        "cd" * 50
    )

    expected = (
        "82558a389a443c0ea4cc819899f2083a"
        "85f0faa3e578f8077a2e3ff46729665b"
    )

    result = HMACSHA256(key).compute(data)

    assert result == expected