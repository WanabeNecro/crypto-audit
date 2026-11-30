"""Small, strict HS256 session-token helpers using only the standard library.

Use a unique, randomly generated secret of at least 32 bytes, stored in a
secret manager. These tokens are signed, not encrypted; do not put secrets in
their claims.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Mapping


class InvalidTokenError(ValueError):
	"""Raised when a session token is malformed, invalid, or expired."""


_MAX_TOKEN_LENGTH = 16_384
_MAX_LIFETIME_SECONDS = 30 * 24 * 60 * 60
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_RESERVED_CLAIMS = {"sub", "iat", "exp", "iss", "aud", "nbf", "jti"}


def _validate_key(key: bytes) -> None:
	if not isinstance(key, bytes) or len(key) < 32:
		raise ValueError("signing key must be at least 32 bytes")


def _b64url_encode(data: bytes) -> str:
	return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
	if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
		raise InvalidTokenError("invalid token")
	try:
		decoded = base64.b64decode(
			value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
		)
	except (ValueError, TypeError) as exc:
		raise InvalidTokenError("invalid token") from exc
	if _b64url_encode(decoded) != value:
		raise InvalidTokenError("invalid token")
	return decoded


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
	result: dict[str, Any] = {}
	for key, value in pairs:
		if key in result:
			raise InvalidTokenError("invalid token")
		result[key] = value
	return result


def _json_object(segment: str) -> dict[str, Any]:
	try:
		value = json.loads(
			_b64url_decode(segment),
			object_pairs_hook=_reject_duplicate_keys,
			parse_constant=lambda _value: (_ for _ in ()).throw(
				InvalidTokenError("invalid token")
			),
		)
	except InvalidTokenError:
		raise
	except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
		raise InvalidTokenError("invalid token") from exc
	if not isinstance(value, dict):
		raise InvalidTokenError("invalid token")
	return value


def create_session_token(
	subject: str,
	signing_key: bytes,
	*,
	issuer: str,
	audience: str,
	expires_in: int = 900,
	additional_claims: Mapping[str, Any] | None = None,
) -> str:
	"""Create an HS256 token. Keep ``expires_in`` short for session tokens."""
	_validate_key(signing_key)
	if not isinstance(subject, str) or not subject or len(subject) > 256:
		raise ValueError("subject must be a non-empty string of at most 256 characters")
	if not isinstance(issuer, str) or not issuer or not isinstance(audience, str) or not audience:
		raise ValueError("issuer and audience must be non-empty strings")
	if isinstance(expires_in, bool) or not isinstance(expires_in, int):
		raise ValueError("expires_in must be an integer")
	if not 1 <= expires_in <= _MAX_LIFETIME_SECONDS:
		raise ValueError("expires_in is outside the permitted range")

	claims: dict[str, Any] = {}
	if additional_claims is not None:
		if not isinstance(additional_claims, Mapping):
			raise ValueError("additional_claims must be a mapping")
		if _RESERVED_CLAIMS.intersection(additional_claims):
			raise ValueError("additional_claims cannot replace standard claims")
		claims.update(additional_claims)

	issued_at = int(time.time())
	claims.update(
		{
			"sub": subject,
			"iat": issued_at,
			"exp": issued_at + expires_in,
			"iss": issuer,
			"aud": audience,
			"jti": secrets.token_urlsafe(16),
		}
	)
	try:
		header_segment = _b64url_encode(
			json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode()
		)
		payload_segment = _b64url_encode(
			json.dumps(
				claims, separators=(",", ":"), ensure_ascii=True, allow_nan=False
			).encode("utf-8")
		)
	except (TypeError, ValueError) as exc:
		raise ValueError("claims must be JSON-serializable") from exc

	signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
	signature = hmac.new(signing_key, signing_input, hashlib.sha256).digest()
	return f"{header_segment}.{payload_segment}.{_b64url_encode(signature)}"


def verify_session_token(
	token: str,
	verification_key: bytes,
	*,
	issuer: str,
	audience: str,
	leeway: int = 0,
) -> dict[str, Any]:
	"""Verify a token and return its claims, or raise ``InvalidTokenError``.

	The algorithm is fixed to HS256; the token cannot select its own algorithm.
	"""
	_validate_key(verification_key)
	if not isinstance(issuer, str) or not issuer or not isinstance(audience, str) or not audience:
		raise ValueError("issuer and audience must be non-empty strings")
	if isinstance(leeway, bool) or not isinstance(leeway, int) or not 0 <= leeway <= 300:
		raise ValueError("leeway must be an integer between 0 and 300 seconds")
	if not isinstance(token, str) or len(token) > _MAX_TOKEN_LENGTH:
		raise InvalidTokenError("invalid token")

	parts = token.split(".")
	if len(parts) != 3:
		raise InvalidTokenError("invalid token")
	header_segment, payload_segment, signature_segment = parts
	header = _json_object(header_segment)
	if header != {"alg": "HS256", "typ": "JWT"}:
		raise InvalidTokenError("invalid token")
	# Validate segment syntax before ASCII encoding the signing input.
	_b64url_decode(payload_segment)

	try:
		signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
	except UnicodeEncodeError as exc:
		raise InvalidTokenError("invalid token") from exc
	expected_signature = hmac.new(verification_key, signing_input, hashlib.sha256).digest()
	supplied_signature = _b64url_decode(signature_segment)
	if len(supplied_signature) != hashlib.sha256().digest_size or not hmac.compare_digest(
		expected_signature, supplied_signature
	):
		raise InvalidTokenError("invalid token")

	claims = _json_object(payload_segment)
	now = int(time.time())
	iat, exp = claims.get("iat"), claims.get("exp")
	if (
		not isinstance(iat, int) or isinstance(iat, bool)
		or not isinstance(exp, int) or isinstance(exp, bool)
		or not isinstance(claims.get("sub"), str) or not claims["sub"]
		or not isinstance(claims.get("jti"), str) or not claims["jti"]
		or claims.get("iss") != issuer
		or claims.get("aud") != audience
		or exp <= iat
		or exp - iat > _MAX_LIFETIME_SECONDS
		or iat > now + leeway
		or exp <= now - leeway
	):
		raise InvalidTokenError("invalid token")
	if "nbf" in claims:
		nbf = claims["nbf"]
		if not isinstance(nbf, int) or isinstance(nbf, bool) or nbf > now + leeway:
			raise InvalidTokenError("invalid token")
	return claims
