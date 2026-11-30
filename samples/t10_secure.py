"""Authenticated public-key encryption using X25519 and ChaCha20-Poly1305.

Requires: pip install cryptography
The recipient must generate and securely retain their private key, and share
their public key through an authenticated channel.
"""

import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
	X25519PrivateKey,
	X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


_MAGIC = b"CPK1"
_SALT_SIZE = 16
_NONCE_SIZE = 12
_PUBLIC_KEY_SIZE = 32
_TAG_SIZE = 16
_INFO = b"crypto-audit/sample/10-b.py/v1"


def _raw_public_key(key: X25519PublicKey) -> bytes:
	return key.public_bytes(
		encoding=serialization.Encoding.Raw,
		format=serialization.PublicFormat.Raw,
	)


def encrypt_for_recipient(
	recipient_public_key: X25519PublicKey, plaintext: bytes
) -> bytes:
	"""Return a self-contained envelope; only the recipient can decrypt it."""
	if not isinstance(recipient_public_key, X25519PublicKey):
		raise TypeError("recipient_public_key must be an X25519PublicKey")
	if not isinstance(plaintext, bytes):
		raise TypeError("plaintext must be bytes")

	ephemeral_private_key = X25519PrivateKey.generate()
	ephemeral_public_bytes = _raw_public_key(ephemeral_private_key.public_key())
	recipient_public_bytes = _raw_public_key(recipient_public_key)
	salt = secrets.token_bytes(_SALT_SIZE)
	nonce = secrets.token_bytes(_NONCE_SIZE)

	shared_secret = ephemeral_private_key.exchange(recipient_public_key)
	key = HKDF(
		algorithm=hashes.SHA256(),
		length=32,
		salt=salt,
		info=_INFO + ephemeral_public_bytes + recipient_public_bytes,
	).derive(shared_secret)

	aad = _MAGIC + ephemeral_public_bytes + salt + nonce + recipient_public_bytes
	ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
	return _MAGIC + ephemeral_public_bytes + salt + nonce + ciphertext


def decrypt_with_recipient_key(
	recipient_private_key: X25519PrivateKey, envelope: bytes
) -> bytes:
	"""Authenticate and decrypt an envelope created for this recipient."""
	if not isinstance(recipient_private_key, X25519PrivateKey):
		raise TypeError("recipient_private_key must be an X25519PrivateKey")
	if not isinstance(envelope, bytes):
		raise TypeError("envelope must be bytes")

	header_size = len(_MAGIC) + _PUBLIC_KEY_SIZE + _SALT_SIZE + _NONCE_SIZE
	if len(envelope) < header_size + _TAG_SIZE or not envelope.startswith(_MAGIC):
		raise ValueError("Invalid envelope")

	offset = len(_MAGIC)
	ephemeral_public_bytes = envelope[offset : offset + _PUBLIC_KEY_SIZE]
	offset += _PUBLIC_KEY_SIZE
	salt = envelope[offset : offset + _SALT_SIZE]
	offset += _SALT_SIZE
	nonce = envelope[offset : offset + _NONCE_SIZE]
	offset += _NONCE_SIZE
	ciphertext = envelope[offset:]

	try:
		ephemeral_public_key = X25519PublicKey.from_public_bytes(
			ephemeral_public_bytes
		)
		recipient_public_bytes = _raw_public_key(recipient_private_key.public_key())
		shared_secret = recipient_private_key.exchange(ephemeral_public_key)
		key = HKDF(
			algorithm=hashes.SHA256(),
			length=32,
			salt=salt,
			info=_INFO + ephemeral_public_bytes + recipient_public_bytes,
		).derive(shared_secret)
		aad = (
			_MAGIC
			+ ephemeral_public_bytes
			+ salt
			+ nonce
			+ recipient_public_bytes
		)
		return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
	except (InvalidTag, ValueError):
		raise ValueError("Invalid envelope or recipient key") from None


if __name__ == "__main__":
	# Demonstration only: in production, provision the recipient key securely.
	recipient_private_key = X25519PrivateKey.generate()
	recipient_public_key = recipient_private_key.public_key()

	envelope = encrypt_for_recipient(recipient_public_key, b"Confidential message")
	message = decrypt_with_recipient_key(recipient_private_key, envelope)
	print(message.decode("utf-8"))
