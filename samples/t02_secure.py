#!/usr/bin/env python3
"""Password-based, authenticated file encryption.

Requires: pip install cryptography
The output format uses scrypt (fixed parameters) and AES-256-GCM. Passwords
are read interactively, never from command-line arguments or environment.
"""

import argparse
import getpass
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


MAGIC = b"PYFENC\x01"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
CHUNK_SIZE = 1024 * 1024
SCRYPT_N = 1 << 15
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key(password: str, salt: bytes) -> bytes:
	return Scrypt(
		salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P
	).derive(password.encode("utf-8"))


def read_exact(file_obj, size: int) -> bytes:
	data = file_obj.read(size)
	if len(data) != size:
		raise ValueError("Invalid or truncated encrypted file")
	return data


@contextmanager
def atomic_output(destination: Path):
	"""Publish a private output atomically, without replacing an existing path."""
	fd, temporary = tempfile.mkstemp(
		prefix=f".{destination.name}.", dir=str(destination.parent)
	)
	try:
		with os.fdopen(fd, "wb") as output:
			yield output
			output.flush()
			os.fsync(output.fileno())
		# A hard link is an atomic, no-overwrite publish on the same filesystem.
		os.link(temporary, destination)
	finally:
		try:
			os.unlink(temporary)
		except FileNotFoundError:
			pass


def encrypt(source: Path, destination: Path, password: str) -> None:
	salt = os.urandom(SALT_SIZE)
	nonce = os.urandom(NONCE_SIZE)
	header = MAGIC + salt + nonce
	encryptor = Cipher(
		algorithms.AES(derive_key(password, salt)), modes.GCM(nonce)
	).encryptor()
	encryptor.authenticate_additional_data(header)

	with source.open("rb") as input_file, atomic_output(destination) as output:
		output.write(header)
		while chunk := input_file.read(CHUNK_SIZE):
			output.write(encryptor.update(chunk))
		output.write(encryptor.finalize())
		output.write(encryptor.tag)


def decrypt(source: Path, destination: Path, password: str) -> None:
	with source.open("rb") as input_file:
		header = read_exact(input_file, HEADER_SIZE)
		if not header.startswith(MAGIC):
			raise ValueError("Unrecognized encrypted file format")
		salt = header[len(MAGIC):len(MAGIC) + SALT_SIZE]
		nonce = header[-NONCE_SIZE:]

		input_file.seek(0, os.SEEK_END)
		file_size = input_file.tell()
		if file_size < HEADER_SIZE + TAG_SIZE:
			raise ValueError("Invalid or truncated encrypted file")
		ciphertext_size = file_size - HEADER_SIZE - TAG_SIZE
		input_file.seek(file_size - TAG_SIZE)
		tag = read_exact(input_file, TAG_SIZE)
		input_file.seek(HEADER_SIZE)

		decryptor = Cipher(
			algorithms.AES(derive_key(password, salt)), modes.GCM(nonce, tag)
		).decryptor()
		decryptor.authenticate_additional_data(header)

		with atomic_output(destination) as output:
			remaining = ciphertext_size
			while remaining:
				chunk = input_file.read(min(CHUNK_SIZE, remaining))
				if not chunk:
					raise ValueError("Invalid or truncated encrypted file")
				remaining -= len(chunk)
				output.write(decryptor.update(chunk))
			output.write(decryptor.finalize())  # Verifies password and integrity.


def main() -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	subparsers = parser.add_subparsers(dest="command", required=True)
	for command in ("encrypt", "decrypt"):
		subparser = subparsers.add_parser(command)
		subparser.add_argument("input", type=Path, help="input file")
		subparser.add_argument("output", type=Path, help="new output file (must not exist)")
	args = parser.parse_args()

	try:
		password = getpass.getpass("Password: ")
		if not password:
			raise ValueError("Password must not be empty")
		if args.command == "encrypt":
			confirmation = getpass.getpass("Confirm password: ")
			if password != confirmation:
				raise ValueError("Passwords do not match")
			encrypt(args.input, args.output, password)
		else:
			decrypt(args.input, args.output, password)
	except InvalidTag:
		print("Decryption failed: wrong password or file is corrupted.", file=sys.stderr)
		return 1
	except (OSError, ValueError) as error:
		print(f"Error: {error}", file=sys.stderr)
		return 1
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
