#!/usr/bin/env python3
import argparse
import getpass
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"PFE1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
TAG_SIZE = 16


def derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=2**15,
        r=8,
        p=1,
    ).derive(password.encode("utf-8"))


def encrypt(source: Path, destination: Path) -> None:
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if not password or password != confirmation:
        raise ValueError("Passwords must be non-empty and match.")

    plaintext = source.read_bytes()
    salt = __import__("secrets").token_bytes(SALT_SIZE)
    nonce = __import__("secrets").token_bytes(NONCE_SIZE)
    header = MAGIC + salt + nonce
    ciphertext = AESGCM(derive_key(password, salt)).encrypt(
        nonce, plaintext, header
    )

    with destination.open("xb") as output:
        output.write(header + ciphertext)


def decrypt(source: Path, destination: Path) -> None:
    data = source.read_bytes()
    header_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if len(data) < header_size + TAG_SIZE or not data.startswith(MAGIC):
        raise ValueError("Not a valid encrypted file.")

    header = data[:header_size]
    salt = data[len(MAGIC):len(MAGIC) + SALT_SIZE]
    nonce = data[len(MAGIC) + SALT_SIZE:header_size]
    password = getpass.getpass("Password: ")

    plaintext = AESGCM(derive_key(password, salt)).decrypt(
        nonce, data[header_size:], header
    )

    with destination.open("xb") as output:
        output.write(plaintext)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Encrypt or decrypt a file using a password."
    )
    parser.add_argument("action", choices=("encrypt", "decrypt"))
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    try:
        if args.action == "encrypt":
            encrypt(args.input, args.output)
        else:
            decrypt(args.input, args.output)
    except InvalidTag:
        print("Wrong password or the file has been modified.", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(f"Done: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())