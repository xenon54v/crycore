"""Measure AES mode throughput for encryption and authenticated/ordinary decryption."""

import argparse
from statistics import median
from time import perf_counter

from cryptocore.aead import etm
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes import cbc, cfb, ctr, ecb, gcm, ofb


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kib", type=int, default=64)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.kib <= 0 or args.runs <= 0:
        parser.error("--kib and --runs must be positive")

    plaintext = bytes(range(256)) * (args.kib * 4)
    key = generate_random_bytes(16)
    mib = len(plaintext) / 1024**2
    print(f"{len(plaintext)} bytes. Median of {args.runs} runs.")
    print("Mode   Encrypt MiB/s   Decrypt MiB/s")
    for mode in (ecb, cbc, cfb, ofb, ctr, gcm, etm):
        name = mode.__name__.rsplit(".", 1)[-1]
        encrypt_times, decrypt_times = [], []
        for _ in range(args.runs):
            iv_args = (generate_random_bytes(16),) if mode in (cbc, cfb, ofb, ctr) else ()
            start = perf_counter()
            ciphertext = mode.encrypt(plaintext, key, *iv_args)
            middle = perf_counter()
            result = mode.decrypt(ciphertext, key, *iv_args)
            end = perf_counter()
            if result != plaintext:
                raise RuntimeError(f"{name} round trip failed")
            encrypt_times.append(middle - start)
            decrypt_times.append(end - middle)
        print(f"{name:4}   {mib / median(encrypt_times):13.3f}   {mib / median(decrypt_times):13.3f}")


if __name__ == "__main__":
    main()
