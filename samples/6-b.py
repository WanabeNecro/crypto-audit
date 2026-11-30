"""Detached document signatures using Ed25519.

Documents are signed as exact bytes; callers must define any text encoding or
canonicalization before signing. Requires the ``cryptography`` package.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
	Ed25519PrivateKey,
	Ed25519PublicKey,
)

_SIGNING_CONTEXT = b"document-signature-v1\x00"
_MIN_PASSPHRASE_BYTES = 16


def _check_passphrase(passphrase: bytes) -> None:
	if not isinstance(passphrase, bytes):
		raise TypeError("passphrase must be bytes")
	if len(passphrase) < _MIN_PASSPHRASE_BYTES:
		raise ValueError("passphrase must contain at least 16 bytes")


def generate_key_pair(passphrase: bytes) -> tuple[bytes, bytes]:
	"""Return (encrypted private PEM, public PEM) for a new Ed25519 key."""
	_check_passphrase(passphrase)
	private_key = Ed25519PrivateKey.generate()
	private_pem = private_key.private_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PrivateFormat.PKCS8,
		encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
	)
	public_pem = private_key.public_key().public_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PublicFormat.SubjectPublicKeyInfo,
	)
	return private_pem, public_pem


def sign_document(document: bytes, private_pem: bytes, passphrase: bytes) -> bytes:
	"""Sign exact document bytes; return the 64-byte detached signature."""
	if not isinstance(document, bytes):
		raise TypeError("document must be bytes")
	_check_passphrase(passphrase)
	key = serialization.load_pem_private_key(private_pem, password=passphrase)
	if not isinstance(key, Ed25519PrivateKey):
		raise TypeError("private key must be Ed25519")
	return key.sign(_SIGNING_CONTEXT + document)


def verify_document(document: bytes, signature: bytes, public_pem: bytes) -> bool:
	"""Return whether the detached signature matches this document and key.

	Malformed public keys raise the parsing error from ``cryptography``;
	an invalid signature returns False.
	"""
	if not isinstance(document, bytes) or not isinstance(signature, bytes):
		raise TypeError("document and signature must be bytes")
	if len(signature) != 64:
		return False
	key = serialization.load_pem_public_key(public_pem)
	if not isinstance(key, Ed25519PublicKey):
		raise TypeError("public key must be Ed25519")
	try:
		key.verify(signature, _SIGNING_CONTEXT + document)
	except InvalidSignature:
		return False
	return True
