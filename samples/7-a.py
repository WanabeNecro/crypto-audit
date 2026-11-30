import secrets


def generate_password_reset_token() -> str:
	"""Return a cryptographically secure URL-safe reset token."""
	return secrets.token_urlsafe(32)
