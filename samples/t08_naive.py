import hashlib
import secrets


def derive_encryption_key(
	passphrase: str, salt: bytes | None = None
) -> tuple[bytes, bytes]:
	"""Derive a 32-byte encryption key using scrypt.

	Returns ``(salt, key)``. Store the salt with the ciphertext and pass it
	back in when deriving the key again for decryption.
	"""
	if not isinstance(passphrase, str) or not passphrase:
		raise ValueError("passphrase must be a non-empty string")

	if salt is None:
		salt = secrets.token_bytes(16)
	elif not isinstance(salt, bytes) or len(salt) != 16:
		raise ValueError("salt must be exactly 16 bytes")

	key = hashlib.scrypt(
		passphrase.encode("utf-8"),
		salt=salt,
		n=2**14,
		r=8,
		p=1,
		dklen=32,
	)
	return salt, key
