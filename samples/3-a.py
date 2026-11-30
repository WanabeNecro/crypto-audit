"""Create and verify compact HS256 session tokens."""

import base64
import hashlib
import hmac
import json
import math
import re
import time
from typing import Any, Mapping


_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_MAX_TOKEN_LENGTH = 16_384


def _key_bytes(secret: str | bytes) -> bytes:
	key = secret.encode("utf-8") if isinstance(secret, str) else secret
	if not isinstance(key, bytes) or len(key) < 32:
		raise ValueError("secret must contain at least 32 bytes")
	return key


def _encode_segment(value: Mapping[str, Any]) -> str:
	raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
	return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_segment(segment: str) -> dict[str, Any]:
	if not _SEGMENT_RE.fullmatch(segment):
		raise ValueError("invalid token encoding")
	try:
		raw = base64.b64decode(
			segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True
		)
		if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != segment:
			raise ValueError("invalid token encoding")
		value = json.loads(raw.decode("utf-8"))
	except (UnicodeDecodeError, json.JSONDecodeError, base64.binascii.Error) as exc:
		raise ValueError("invalid token encoding") from exc
	if not isinstance(value, dict):
		raise ValueError("token segment must be a JSON object")
	return value


def create_session_token(
	claims: Mapping[str, Any], secret: str | bytes, expires_in: int = 3600
) -> str:
	"""Create an HS256 token with issued-at and expiration claims."""
	if not isinstance(claims, Mapping):
		raise TypeError("claims must be a mapping")
	if isinstance(expires_in, bool) or not isinstance(expires_in, int) or expires_in <= 0:
		raise ValueError("expires_in must be a positive integer")

	now = int(time.time())
	payload = dict(claims)
	payload["iat"] = now
	payload["exp"] = now + expires_in
	header = _encode_segment({"alg": "HS256", "typ": "JWT"})
	body = _encode_segment(payload)
	signing_input = f"{header}.{body}".encode("ascii")
	signature = hmac.new(_key_bytes(secret), signing_input, hashlib.sha256).digest()
	encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
	return f"{header}.{body}.{encoded_signature}"


def verify_session_token(
	token: str, secret: str | bytes, leeway: int = 0
) -> dict[str, Any]:
	"""Verify signature and time claims, returning claims or raising ValueError."""
	if not isinstance(token, str) or len(token) > _MAX_TOKEN_LENGTH:
		raise ValueError("invalid token")
	if isinstance(leeway, bool) or not isinstance(leeway, int) or leeway < 0:
		raise ValueError("leeway must be a non-negative integer")

	parts = token.split(".")
	if len(parts) != 3:
		raise ValueError("invalid token")
	header_part, payload_part, signature_part = parts
	header = _decode_segment(header_part)
	if header != {"alg": "HS256", "typ": "JWT"}:
		raise ValueError("unsupported token header")

	try:
		signing_input = f"{header_part}.{payload_part}".encode("ascii")
	except UnicodeEncodeError as exc:
		raise ValueError("invalid token encoding") from exc
	expected = hmac.new(_key_bytes(secret), signing_input, hashlib.sha256).digest()
	try:
		supplied = base64.b64decode(
			signature_part + "=" * (-len(signature_part) % 4),
			altchars=b"-_",
			validate=True,
		)
		if base64.urlsafe_b64encode(supplied).rstrip(b"=").decode("ascii") != signature_part:
			raise ValueError("invalid signature encoding")
	except (ValueError, base64.binascii.Error) as exc:
		raise ValueError("invalid signature encoding") from exc
	if not hmac.compare_digest(expected, supplied):
		raise ValueError("invalid token signature")

	claims = _decode_segment(payload_part)
	exp = claims.get("exp")
	if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
		raise ValueError("token must have a valid expiration")
	now = time.time()
	if now >= exp + leeway:
		raise ValueError("token has expired")

	nbf = claims.get("nbf")
	if nbf is not None:
		if isinstance(nbf, bool) or not isinstance(nbf, (int, float)) or not math.isfinite(nbf):
			raise ValueError("token has an invalid not-before time")
		if now + leeway < nbf:
			raise ValueError("token is not yet valid")

	return claims
