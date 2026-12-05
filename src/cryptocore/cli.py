"""Console entry point for file encryption, digests and key derivation."""

import argparse
import re
import secrets
import sys
from contextlib import nullcontext

from cryptocore.aead import etm
from cryptocore.aead.common import AuthenticationError
from cryptocore.file_io import read_file, write_file
from cryptocore.iv import generate_iv, parse_iv

from cryptocore.modes import ecb
from cryptocore.modes import cbc
from cryptocore.modes import cfb
from cryptocore.modes import ofb
from cryptocore.modes import ctr
from cryptocore.modes import gcm
from cryptocore.csprng import generate_random_bytes
from cryptocore.hash.file_hash import CHUNK_SIZE, hash_file, hash_stream
from cryptocore.mac.hmac import HMAC
from cryptocore.kdf.cli import handle_derive

IV_SIZE = 16
AEAD_MODES = {"gcm": gcm, "etm": etm}

def build_parser() -> argparse.ArgumentParser:
    """Build the parser for the main file-encryption command."""
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="CryptoCore cryptographic command-line tool",
        epilog="Subcommands: cryptocore dgst --help, cryptocore derive --help"
    )

    parser.add_argument(
        "--algorithm",
        required=True,
        choices=["aes"],
        help="Encryption algorithm"
    )

    parser.add_argument(
        "--mode",
        required=True,
        choices=["ecb", "cbc", "cfb", "ofb", "ctr", *AEAD_MODES],
        help="Cipher mode"
    )

    operation = parser.add_mutually_exclusive_group(required=True)

    operation.add_argument(
        "--encrypt",
        action="store_true",
        help="Encrypt input file"
    )

    operation.add_argument(
        "--decrypt",
        action="store_true",
        help="Decrypt input file"
    )

    parser.add_argument(
        "--key",
        help="AES-128 key as a hexadecimal string"
    )

    nonce = parser.add_mutually_exclusive_group()
    nonce.add_argument("--iv", help="Initialization vector as a hexadecimal string")
    nonce.add_argument("--nonce", help="External nonce for GCM decryption (hexadecimal)")

    aad = parser.add_mutually_exclusive_group()
    aad.add_argument("--aad", help="Associated data as a hexadecimal string")
    aad.add_argument("--aad-file", help="Read binary associated data from a file in chunks")

    parser.add_argument(
        "--input",
        dest="input_file",
        required=True,
        help="Input file path"
    )

    parser.add_argument(
        "--output",
        dest="output_file",
        help="Output file path"
    )

    return parser

def parse_key(key_hex: str) -> bytes:
    """Decode a 16-byte AES key supplied as hexadecimal."""
    try:
        key = bytes.fromhex(key_hex)
    except ValueError as error:
        raise ValueError("Key must be a valid hexadecimal string") from error

    if len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")

    return key

def encrypt_data(
    mode: str,
    data: bytes,
    key: bytes,
    iv_hex: str | None
) -> bytes:
    """Encrypt using a classic mode and prepend its IV when required."""
    if iv_hex is not None:
        raise ValueError("--iv must not be provided during encryption")

    if mode == "ecb":
        return ecb.encrypt(data, key)

    iv = generate_iv()

    if mode == "cbc":
        ciphertext = cbc.encrypt(data, key, iv)
    elif mode == "cfb":
        ciphertext = cfb.encrypt(data, key, iv)
    elif mode == "ofb":
        ciphertext = ofb.encrypt(data, key, iv)
    elif mode == "ctr":
        ciphertext = ctr.encrypt(data, key, iv)
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    # для новых режимов формат файла:
    # 16-byte IV ciphertext
    return iv + ciphertext

def decrypt_data(
    mode: str,
    data: bytes,
    key: bytes,
    iv_hex: str | None
) -> bytes:
    """Decrypt a classic-mode payload using its embedded or explicit IV."""
    if mode == "ecb":
        if iv_hex is not None:
            raise ValueError("ECB mode does not use an IV")

        return ecb.decrypt(data, key)

    if iv_hex is not None:
        iv = parse_iv(iv_hex)
        ciphertext = data
    else:
        if len(data) < IV_SIZE:
            raise ValueError(
                "Input file is too short to contain a 16-byte IV"
            )

        iv = data[:IV_SIZE]
        ciphertext = data[IV_SIZE:]

    if mode == "cbc":
        return cbc.decrypt(ciphertext, key, iv)
    elif mode == "cfb":
        return cfb.decrypt(ciphertext, key, iv)
    elif mode == "ofb":
        return ofb.decrypt(ciphertext, key, iv)
    elif mode == "ctr":
        return ctr.decrypt(ciphertext, key, iv)

    raise ValueError(f"Unsupported mode: {mode}")

def get_key(key_hex: str | None, encrypting: bool) -> bytes:
    """Get a supplied AES key or generate and print one for encryption."""
    if key_hex is not None:
        key = parse_key(key_hex)

        if is_weak_key(key):
            print(
                "[WARNING] The provided key appears to be weak",
                file=sys.stderr
            )

        return key

    if not encrypting:
        raise ValueError("--key is required for decryption")

    key = generate_random_bytes(16)

    print(f"[INFO] Generated random key: {key.hex()}")

    return key

def is_weak_key(key: bytes) -> bool:
    """Recognize a small set of obvious example and repeated-byte keys."""
    if key == bytes(16):
        return True

    if key == bytes(range(16)):
        return True

    if key == bytes(range(1, 17)):
        return True

    if len(set(key)) == 1:
        return True

    return False

def read_expected_hmac(file_path: str) -> bytes:
    """Read the first tag from a UTF-8 HMAC verification file."""
    try:
        with open(file_path, encoding="utf-8-sig") as file:
            for line in file:
                fields = line.split(maxsplit=1)
                if fields:
                    tag = fields[0]
                    if (
                        len(tag) == HMAC.DIGEST_SIZE * 2
                        and re.fullmatch(r"[0-9a-fA-F]+", tag)
                    ):
                        return bytes.fromhex(tag)
                    break
    except UnicodeError as error:
        raise ValueError(f"Invalid text in HMAC file: {file_path}") from error
    except OSError as error:
        raise OSError(f"Could not read HMAC file: {file_path}") from error

    raise ValueError(f"Expected a 64-digit hexadecimal HMAC in: {file_path}")


def handle_dgst(args: list[str]) -> None:
    """Run the digest/HMAC command for the given argument tokens."""
    parser = argparse.ArgumentParser(
        prog="cryptocore dgst",
        description="Compute a file digest or compute and verify an HMAC"
    )

    parser.add_argument(
        "--algorithm",
        choices=["sha256", "sha3-256"],
        help="Hash algorithm (defaults to sha256 in HMAC mode)"
    )

    parser.add_argument(
        "--input",
        dest="input_file",
        required=True,
        help="Input file path"
    )

    parser.add_argument(
        "--output",
        dest="output_file",
        help="Write digest result to a file"
    )

    parser.add_argument("--hmac", action="store_true", help="Compute an HMAC-SHA-256 tag")
    parser.add_argument("--key", help="HMAC key as a hexadecimal string")
    parser.add_argument("--verify", metavar="FILE", help="Verify against an HMAC stored in FILE")

    parsed = parser.parse_args(args)
    key = None
    expected_tag = None

    if parsed.hmac:
        if parsed.algorithm not in (None, "sha256"):
            parser.error("--hmac requires --algorithm sha256")
        parsed.algorithm = "sha256"

        if parsed.key is None:
            parser.error("--key is required with --hmac")
        if len(parsed.key) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", parsed.key):
            parser.error("--key must contain an even number of hexadecimal digits")
        key = bytes.fromhex(parsed.key)

        if parsed.verify is not None:
            expected_tag = read_expected_hmac(parsed.verify)
    else:
        if parsed.key is not None or parsed.verify is not None:
            parser.error("--key and --verify require --hmac")
        if parsed.algorithm is None:
            parser.error("--algorithm is required for a plain digest")

    if parsed.input_file == "-":
        digest = hash_stream(
            sys.stdin.buffer,
            parsed.algorithm,
            key=key
        )
    else:
        digest = hash_file(
            parsed.input_file,
            parsed.algorithm,
            key=key
        )

    if expected_tag is not None and not secrets.compare_digest(
        bytes.fromhex(digest), expected_tag
    ):
        print("[ERROR] HMAC verification failed", file=sys.stderr)
        sys.exit(1)

    result = f"{digest}  {parsed.input_file}"

    if parsed.output_file:
        try:
            with open(
                parsed.output_file,
                "w",
                encoding="utf-8"
            ) as file:
                file.write(result + "\n")
        except OSError as error:
            raise OSError(
                f"Could not write output file: {parsed.output_file}"
            ) from error
    elif expected_tag is None:
        print(result)

    if expected_tag is not None:
        print("[OK] HMAC verification successful")

def parse_aead_hex(value: str, option: str) -> bytes:
    """Decode strict even-length hexadecimal text for an AEAD option."""
    if len(value) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", value):
        raise ValueError(f"{option} must contain an even number of hexadecimal digits")

    return bytes.fromhex(value)


def process_aead(args: argparse.Namespace, data: bytes, key: bytes) -> bytes:
    """Apply the selected authenticated mode and stream file-based AAD."""
    mode = AEAD_MODES[args.mode]
    nonce_hex = args.nonce if args.nonce is not None else args.iv
    nonce = None
    if nonce_hex is not None:
        if args.encrypt or args.mode != "gcm":
            raise ValueError("An external nonce is accepted only for GCM decryption")
        nonce = parse_aead_hex(nonce_hex, "--nonce")
        if not nonce:
            raise ValueError("--nonce must not be empty")

    inline_aad = parse_aead_hex(args.aad or "", "--aad")
    aad_file = open(args.aad_file, "rb") if args.aad_file is not None else nullcontext()
    with aad_file as stream:
        aad = inline_aad if stream is None else iter(lambda: stream.read(CHUNK_SIZE), b"")
        if args.encrypt:
            return mode.encrypt(data, key, aad)
        if nonce is not None:
            return gcm.decrypt(data, key, aad, nonce=nonce)
        return mode.decrypt(data, key, aad)


def main() -> None:
    """Dispatch the command line and report failures with nonzero exit status."""
    subcommands = {"dgst": handle_dgst, "derive": handle_derive}
    if len(sys.argv) > 1 and sys.argv[1] in subcommands:
        command = sys.argv[1]
        try:
            subcommands[command](sys.argv[2:])
        except (ValueError, OSError, RuntimeError) as error:
            print(f"Error: {error}", file=sys.stderr)
            sys.exit(1)
        return

    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.mode not in AEAD_MODES and (
            args.aad is not None or args.aad_file is not None or args.nonce is not None
        ):
            raise ValueError("--aad, --aad-file and --nonce require an authenticated mode")

        key = get_key(args.key, args.encrypt)
        data = read_file(args.input_file)

        if args.mode in AEAD_MODES:
            result = process_aead(args, data, key)
        elif args.encrypt:
            result = encrypt_data(
                args.mode,
                data,
                key,
                args.iv
            )
        else:
            result = decrypt_data(
                args.mode,
                data,
                key,
                args.iv
            )
        output_file = args.output_file

        if output_file is None:
            if args.encrypt:
                output_file = "encrypted.bin"
            else:
                output_file = "decrypted.bin"
        write_file(output_file, result)
        if args.mode in AEAD_MODES and args.decrypt:
            print("[SUCCESS] Decryption completed successfully")

    except AuthenticationError as error:
        print(f"[ERROR] Authentication failed: {error}", file=sys.stderr)
        sys.exit(1)
    except (ValueError, OSError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
