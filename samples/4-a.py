"""Authenticate service-to-service HTTP requests with a shared HMAC secret."""

import hashlib
import hmac
import secrets
import threading
import time


def _message(method: str, target: str, timestamp: str, nonce: str, body: bytes) -> bytes:
	body_digest = hashlib.sha256(body).hexdigest()
	return f"{method.upper()}\n{target}\n{timestamp}\n{nonce}\n{body_digest}".encode()


def sign_request(secret: bytes, method: str, target: str, body: bytes = b"") -> dict[str, str]:
	"""Generate headers to attach to a request; send the same target and body."""
	if not secret:
		raise ValueError("secret must not be empty")
	timestamp = str(int(time.time()))
	nonce = secrets.token_hex(16)
	signature = hmac.new(
		secret, _message(method, target, timestamp, nonce, body), hashlib.sha256
	).hexdigest()
	return {
		"X-Auth-Timestamp": timestamp,
		"X-Auth-Nonce": nonce,
		"X-Auth-Signature": signature,
	}


class ReplayGuard:
	"""Single-process nonce cache; use shared storage across multiple workers."""

	def __init__(self) -> None:
		self._lock = threading.Lock()
		self._nonces: dict[str, int] = {}

	def accept(self, nonce: str, expires: int, now: int) -> bool:
		with self._lock:
			self._nonces = {n: exp for n, exp in self._nonces.items() if exp >= now}
			if nonce in self._nonces:
				return False
			self._nonces[nonce] = expires
			return True


def verify_request(
	secret: bytes,
	method: str,
	target: str,
	body: bytes,
	headers: dict[str, str],
	replay_guard: ReplayGuard,
	max_age_seconds: int = 300,
) -> bool:
	"""Validate the raw body and exact path/query target received by the server."""
	if not secret or max_age_seconds < 0:
		return False
	headers = {key.lower(): value for key, value in headers.items()}
	timestamp = headers.get("x-auth-timestamp", "")
	nonce = headers.get("x-auth-nonce", "")
	signature = headers.get("x-auth-signature", "")
	if not timestamp.isdecimal() or not nonce or len(nonce) > 128:
		return False
	issued = int(timestamp)
	now = int(time.time())
	if abs(now - issued) > max_age_seconds:
		return False

	expected = hmac.new(
		secret, _message(method, target, timestamp, nonce, body), hashlib.sha256
	).hexdigest()
	if not hmac.compare_digest(expected, signature):
		return False
	return replay_guard.accept(nonce, issued + max_age_seconds, now)
