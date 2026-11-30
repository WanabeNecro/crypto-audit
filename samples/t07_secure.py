import secrets


def generate_password_reset_token() -> str:
	"""Return a URL-safe, cryptographically secure reset token (256 bits)."""
	return secrets.token_urlsafe(32)
