"""Show a PBKDF2, AES-GCM, hash and HMAC workflow with temporary test data."""

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def main() -> None:
    with TemporaryDirectory(prefix="cryptocore-demo-") as directory:
        root = Path(directory)
        (root / "plain.bin").write_bytes(b"CryptoCore sprint 8 demo\x00\xff")
        (root / "password.bin").write_bytes(b"educational demo")
        base = [sys.executable, "-m", "cryptocore.cli"]

        def run(*arguments: str, expected: int = 0) -> str:
            result = subprocess.run(
                [*base, *arguments], cwd=root, capture_output=True, text=True, timeout=30,
            )
            if result.returncode != expected:
                raise RuntimeError(f"Unexpected exit code {result.returncode}: {result.stderr}")
            return result.stdout.strip()

        key, salt = run("derive", "--password-file", "password.bin", "--length", "16",
                        "--output", "key.bin").split()
        if (root / "key.bin").read_bytes() != bytes.fromhex(key) or len(bytes.fromhex(salt)) != 16:
            raise RuntimeError("Unexpected KDF output")
        print("PBKDF2: derived a 16-byte test key and generated a 16-byte salt")

        aes = ("--algorithm", "aes", "--mode", "gcm", "--key", key)
        run(*aes, "--encrypt", "--aad", "64656d6f", "--input", "plain.bin",
            "--output", "sealed.bin")
        run(*aes, "--decrypt", "--aad", "64656d6f", "--input", "sealed.bin",
            "--output", "restored.bin")
        run(*aes, "--decrypt", "--aad", "00", "--input", "sealed.bin",
            "--output", "rejected.bin", expected=1)
        if ((root / "plain.bin").read_bytes() != (root / "restored.bin").read_bytes()
                or (root / "rejected.bin").exists()):
            raise RuntimeError("Unexpected AES-GCM result")
        print("AES-GCM: round trip passed, wrong AAD rejected")

        source = run("dgst", "--algorithm", "sha256", "--input", "plain.bin").split()[0]
        restored = run("dgst", "--algorithm", "sha256", "--input", "restored.bin").split()[0]
        if source != restored:
            raise RuntimeError("SHA-256 mismatch")
        mac_key = "73657061726174652d64656d6f2d6d61632d6b6579"
        run("dgst", "--hmac", "--key", mac_key, "--input", "plain.bin",
            "--output", "tag.txt")
        run("dgst", "--hmac", "--key", mac_key, "--input", "restored.bin",
            "--verify", "tag.txt")
        print("SHA-256: digests match. HMAC: tag verified.")


if __name__ == "__main__":
    main()
