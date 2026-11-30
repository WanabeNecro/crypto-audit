from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def sign_document(document: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Sign a document using RSA-PSS and SHA-256."""
    return private_key.sign(
        document,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_signature(
    document: bytes,
    signature: bytes,
    public_key: rsa.RSAPublicKey,
) -> bool:
    """Return True if the document's RSA-PSS/SHA-256 signature is valid."""
    try:
        public_key.verify(
            signature,
            document,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


if __name__ == "__main__":
    document = Path("document.txt").read_bytes()

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    signature = sign_document(document, private_key)

    print("Signature valid:", verify_signature(document, signature, public_key))
