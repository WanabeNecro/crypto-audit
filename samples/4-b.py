"""HMAC-SHA-256 authentication for service-to-service HTTP requests.

Sign and verify the exact method, origin-form request target, and body bytes
that are sent. ReplayStore.claim must be atomic and shared by all verifier
instances in production (for example, a Redis SET NX with an expiry).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from collections.abc import Mapping
from typing import Protocol


class AuthenticationError(ValueError):
	"""The request did not pass authentication."""


class ReplayStore(Protocol):
	def claim(self, key_id: str, nonce: str, expires_at: float) -> bool:
		"""Atomically record a nonce; return False if it was already recorded."""


_KEY_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
_METHOD_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_NONCE_RE = re.compile(r"[A-Za-z0-9_-]{32}\Z")
_SIGNATURE_RE = re.compile(r"[0-9a-f]{64}\Z")
_HEADER_NAMES = (
	"x-service-key-id",
	"x-service-timestamp",
	"x-service-nonce",
	"x-service-signature",
)


def _validate_request(method: str, target: str, body: bytes) -> tuple[str, str]:
	if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
		raise ValueError("Invalid HTTP method")
	if not isinstance(target, str):
		raise ValueError("Request target must be text")
	try:
		target.encode("ascii")
	except UnicodeEncodeError as exc:
		raise ValueError("Request target must use its exact ASCII wire form") from exc
	if (
		not target.startswith("/")
		or target.startswith("//")
		or "#" in target
		or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in target)
	):
		raise ValueError("Request target must be an origin-form path and query")
	if not isinstance(body, bytes):
		raise ValueError("Body must be the exact bytes sent")
	return method.upper(), target


class HMACRequestAuthenticator:
	"""Sign and verify requests using per-key, randomly generated secrets."""

	def __init__(
		self,
		*,
		audience: str,
		keys: Mapping[str, bytes],
		replay_store: ReplayStore,
		max_clock_skew_seconds: int = 300,
	) -> None:
		if not audience or "\n" in audience or "\r" in audience:
			raise ValueError("Audience must be a non-empty single-line identifier")
		if not keys:
			raise ValueError("At least one key is required")
		for key_id, secret in keys.items():
			if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
				raise ValueError("Invalid key ID")
			if not isinstance(secret, bytes) or len(secret) < 32:
				raise ValueError("Each shared secret must contain at least 32 bytes")
		if max_clock_skew_seconds <= 0:
			raise ValueError("Clock skew allowance must be positive")
		self._audience = audience
		self._keys = dict(keys)
		self._replay_store = replay_store
		self._max_clock_skew = max_clock_skew_seconds

	def sign(self, key_id: str, method: str, target: str, body: bytes) -> dict[str, str]:
		"""Return authentication headers to attach to the outgoing request."""
		if key_id not in self._keys:
			raise ValueError("Unknown key ID")
		method, target = _validate_request(method, target, body)
		timestamp = str(int(time.time()))
		nonce = secrets.token_urlsafe(24)
		signature = self._signature(
			self._keys[key_id], key_id, timestamp, nonce, method, target, body
		)
		return {
			"X-Service-Key-Id": key_id,
			"X-Service-Timestamp": timestamp,
			"X-Service-Nonce": nonce,
			"X-Service-Signature": signature,
		}

	def verify(
		self, headers: Mapping[str, str], method: str, target: str, body: bytes
	) -> None:
		"""Validate headers and reject stale, invalid, or replayed requests."""
		try:
			method, target = _validate_request(method, target, body)
			normalized: dict[str, str] = {}
			for name, value in headers.items():
				lowered = name.lower()
				if lowered in _HEADER_NAMES:
					if lowered in normalized or not isinstance(value, str):
						raise AuthenticationError("Invalid authentication headers")
					normalized[lowered] = value
			if set(normalized) != set(_HEADER_NAMES):
				raise AuthenticationError("Missing authentication headers")

			key_id = normalized["x-service-key-id"]
			timestamp = normalized["x-service-timestamp"]
			nonce = normalized["x-service-nonce"]
			provided = normalized["x-service-signature"]
			secret = self._keys.get(key_id)
			if (
				secret is None
				or not _KEY_ID_RE.fullmatch(key_id)
				or not timestamp.isascii()
				or not timestamp.isdecimal()
				or (len(timestamp) > 1 and timestamp.startswith("0"))
				or not _NONCE_RE.fullmatch(nonce)
				or not _SIGNATURE_RE.fullmatch(provided)
			):
				raise AuthenticationError("Invalid authentication headers")

			sent_at = int(timestamp)
			now = int(time.time())
			if abs(now - sent_at) > self._max_clock_skew:
				raise AuthenticationError("Request timestamp outside allowed window")
			expected = self._signature(
				secret, key_id, timestamp, nonce, method, target, body
			)
			if not hmac.compare_digest(expected, provided):
				raise AuthenticationError("Invalid request signature")

			# Keep the nonce until the request can no longer be valid.
			expires_at = sent_at + self._max_clock_skew + 1
			if not self._replay_store.claim(key_id, nonce, expires_at):
				raise AuthenticationError("Replayed request")
		except AuthenticationError:
			raise
		except (TypeError, ValueError, AttributeError) as exc:
			raise AuthenticationError("Invalid authenticated request") from exc

	def _signature(
		self,
		secret: bytes,
		key_id: str,
		timestamp: str,
		nonce: str,
		method: str,
		target: str,
		body: bytes,
	) -> str:
		body_hash = hashlib.sha256(body).hexdigest()
		canonical = "\n".join(
			(
				"v1",
				self._audience,
				key_id,
				timestamp,
				nonce,
				method,
				target,
				body_hash,
			)
		).encode("ascii")
		return hmac.new(secret, canonical, hashlib.sha256).hexdigest()
