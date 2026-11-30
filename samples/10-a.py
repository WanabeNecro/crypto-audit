"""Encrypt a short message with the recipient's RSA public key.

Install the dependency with: python -m pip install cryptography
In production, load the recipient's trusted public key instead of generating
the key pair here, and keep the private key only with the recipient.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def oaep_padding() -> padding.OAEP:
	return padding.OAEP(
		mgf=padding.MGF1(algorithm=hashes.SHA256()),
		algorithm=hashes.SHA256(),
		label=None,
	)


# Demonstration key pair; normally the sender receives this public key from
# the recipient. The private key must never be shared with the sender.
recipient_private_key = rsa.generate_private_key(
	public_exponent=65537,
	key_size=2048,
)
recipient_public_key = recipient_private_key.public_key()

message = b"Meet me at noon."
ciphertext = recipient_public_key.encrypt(message, oaep_padding())
print("Ciphertext (hex):", ciphertext.hex())

# Demonstrate that the recipient can recover the message with their private key.
plaintext = recipient_private_key.decrypt(ciphertext, oaep_padding())
print("Decrypted:", plaintext.decode("utf-8"))
