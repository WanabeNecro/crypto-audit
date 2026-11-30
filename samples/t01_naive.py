"""Hash and verify passwords using scrypt."""

import hashlib
import hmac
import secrets

_SALT_BYTES = 16
_HASH_BYTES = 32
_SCRYPT_N = 1 << 15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024


def hash_password(password: str) -> str:
    """Return a versioned, salted password hash suitable for storage."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    salt = secrets.token_bytes(_SALT_BYTES)
    derived_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_HASH_BYTES,
        maxmem=_SCRYPT_MAXMEM,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${derived_key.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Return whether password matches a hash produced by hash_password."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False

    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[:4] != [
        "scrypt", str(_SCRYPT_N), str(_SCRYPT_R), str(_SCRYPT_P)
    ]:
        return False

    try:
        salt = bytes.fromhex(parts[4])
        expected_key = bytes.fromhex(parts[5])
    except ValueError:
        return False

    if len(salt) != _SALT_BYTES or len(expected_key) != _HASH_BYTES:
        return False

    actual_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_HASH_BYTES,
        maxmem=_SCRYPT_MAXMEM,
    )
    return hmac.compare_digest(actual_key, expected_key)