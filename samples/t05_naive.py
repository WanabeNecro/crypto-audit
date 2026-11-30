"""Example X25519 key agreement over an untrusted channel.

Public-key exchange alone does not authenticate the parties and is vulnerable
to man-in-the-middle attacks. Authenticate the public keys (for example, with
certificates or a trusted signature) in a real protocol.
Requires: pip install cryptography
"""

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
	X25519PrivateKey,
	X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def public_bytes(public_key: X25519PublicKey) -> bytes:
	return public_key.public_bytes(
		encoding=serialization.Encoding.Raw,
		format=serialization.PublicFormat.Raw,
	)


def derive_key(private_key: X25519PrivateKey, peer_public_bytes: bytes, salt: bytes) -> bytes:
	peer_public_key = X25519PublicKey.from_public_bytes(peer_public_bytes)
	shared_secret = private_key.exchange(peer_public_key)
	return HKDF(
		algorithm=hashes.SHA256(),
		length=32,
		salt=salt,
		info=b"example X25519 shared key v1",
	).derive(shared_secret)


if __name__ == "__main__":
	# Each party generates a fresh private key and sends only its public key.
	alice_private = X25519PrivateKey.generate()
	bob_private = X25519PrivateKey.generate()
	alice_public = public_bytes(alice_private.public_key())
	bob_public = public_bytes(bob_private.public_key())

	# Salt is public; both parties must use the same value.
	salt = os.urandom(16)
	alice_key = derive_key(alice_private, bob_public, salt)
	bob_key = derive_key(bob_private, alice_public, salt)
	assert alice_key == bob_key
	print("Both parties derived the same 256-bit key.")
