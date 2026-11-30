"""Password hashing helpers using the standard-library scrypt KDF.

Store the complete string returned by :func:`hash_password` in the user
record. Passwords are never stored or logged in plaintext.
"""

import base64
import binascii
import hashlib
import hmac
import re
import secrets


_CURRENT_LOG_N = 17
_CURRENT_R = 8
_CURRENT_P = 1
_SALT_BYTES = 16
_HASH_BYTES = 32
_MAX_PASSWORD_CHARS = 1024
_MAXMEM = 256 * 1024 * 1024
_PARAMS_RE = re.compile(r"ln=(\d+),r=(\d+),p=(\d+)")
_MAX_ENCODED_LENGTH = 256


def _password_bytes(password: str) -> bytes:
	if not isinstance(password, str):
		raise TypeError("password must be a string")
	if len(password) > _MAX_PASSWORD_CHARS:
		raise ValueError("password exceeds the maximum supported length")
	return password.encode("utf-8")


def _derive(password: bytes, salt: bytes, log_n: int, r: int, p: int) -> bytes:
	# Bound parameters read from stored hashes to limit resource exhaustion.
	if not (14 <= log_n <= _CURRENT_LOG_N and 1 <= r <= 8 and 1 <= p <= 4):
		raise ValueError("unsupported scrypt parameters")
	if 128 * (1 << log_n) * r > _MAXMEM // 2:
		raise ValueError("scrypt parameters exceed the memory limit")
	return hashlib.scrypt(
		password,
		salt=salt,
		n=1 << log_n,
		r=r,
		p=p,
		dklen=_HASH_BYTES,
		maxmem=_MAXMEM,
	)


def hash_password(password: str) -> str:
	"""Return a versioned, salted scrypt hash suitable for database storage."""
	password_data = _password_bytes(password)
	salt = secrets.token_bytes(_SALT_BYTES)
	digest = _derive(password_data, salt, _CURRENT_LOG_N, _CURRENT_R, _CURRENT_P)
	salt_text = base64.b64encode(salt).decode("ascii")
	digest_text = base64.b64encode(digest).decode("ascii")
	return (
		f"$scrypt$ln={_CURRENT_LOG_N},r={_CURRENT_R},p={_CURRENT_P}"
		f"${salt_text}${digest_text}"
	)


def _parse_hash(encoded: str) -> tuple[int, int, int, bytes, bytes]:
	if not isinstance(encoded, str) or len(encoded) > _MAX_ENCODED_LENGTH:
		raise ValueError("invalid password hash")
	parts = encoded.split("$")
	if len(parts) != 5 or parts[0] != "" or parts[1] != "scrypt":
		raise ValueError("invalid password hash")
	match = _PARAMS_RE.fullmatch(parts[2])
	if match is None:
		raise ValueError("invalid password hash")
	log_n, r, p = map(int, match.groups())
	salt = base64.b64decode(parts[3], validate=True)
	digest = base64.b64decode(parts[4], validate=True)
	if len(salt) != _SALT_BYTES or len(digest) != _HASH_BYTES:
		raise ValueError("invalid password hash")
	return log_n, r, p, salt, digest


def verify_password(password: str, encoded: str) -> bool:
	"""Check a password against a stored hash; malformed hashes return False."""
	password_data = _password_bytes(password)
	try:
		log_n, r, p, salt, expected = _parse_hash(encoded)
		actual = _derive(password_data, salt, log_n, r, p)
	except (ValueError, TypeError, binascii.Error, OverflowError):
		return False
	return hmac.compare_digest(actual, expected)


def needs_rehash(encoded: str) -> bool:
	"""Return whether a valid hash uses parameters weaker than current settings."""
	try:
		log_n, r, p, _, _ = _parse_hash(encoded)
		_derive(b"", b"\0" * _SALT_BYTES, log_n, r, p)  # Validate stored parameters.
	except (ValueError, TypeError, binascii.Error, OverflowError):
		return True
	return (log_n, r, p) != (_CURRENT_LOG_N, _CURRENT_R, _CURRENT_P)
