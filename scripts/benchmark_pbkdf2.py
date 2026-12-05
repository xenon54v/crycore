"""Measure the median time of three 32-byte PBKDF2 derivations per setting."""

from statistics import median
from time import perf_counter

from cryptocore.kdf import pbkdf2_hmac_sha256


def main() -> None:
    print("Iterations | Median, seconds")
    for iterations in (10_000, 100_000, 1_000_000):
        timings = []
        for _ in range(3):
            start = perf_counter()
            pbkdf2_hmac_sha256(b"benchmark", bytes(range(16)), iterations, 32)
            timings.append(perf_counter() - start)
        print(f"{iterations:>10} | {median(timings):.6f}")


if __name__ == "__main__":
    main()
