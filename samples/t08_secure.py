import hashlib
import os


def derive_encryption_key(
	passphrase: str, salt: bytes | None = None
) -> tuple[bytes, bytes]:
	"""Derive a 256-bit key using scrypt; return ``(key, salt)``.

	Persist the returned salt with the ciphertext so the same key can be
	derived later. A fresh random salt is generated when none is supplied.
	"""
	if not isinstance(passphrase, str) or not passphrase:
		raise ValueError("passphrase must be a non-empty string")

	if salt is None:
		salt = os.urandom(16)
	elif not isinstance(salt, bytes) or len(salt) != 16:
		raise ValueError("salt must be exactly 16 bytes")

	key = hashlib.scrypt(
		passphrase.encode("utf-8"),
		salt=salt,
		n=2**17,
		r=8,
		p=1,
		maxmem=256 * 1024 * 1024,
		dklen=32,
	)
	return key, salt
