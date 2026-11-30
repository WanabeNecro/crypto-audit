"""Minimal HTTPS client for fetching JSON from an API."""

import json
import os
from urllib.request import Request, urlopen


def fetch_json(url: str) -> object:
	"""Fetch JSON from an HTTPS endpoint, optionally using API_TOKEN."""
	if not url.startswith("https://"):
		raise ValueError("URL must use HTTPS")

	headers = {"Accept": "application/json"}
	token = os.environ.get("API_TOKEN")
	if token:
		headers["Authorization"] = f"Bearer {token}"

	request = Request(url, headers=headers)
	with urlopen(request, timeout=15) as response:
		return json.load(response)


if __name__ == "__main__":
	api_url = os.environ.get("API_URL")
	if not api_url:
		raise SystemExit("Set API_URL to an HTTPS API endpoint")
	try:
		print(json.dumps(fetch_json(api_url), indent=2))
	except (ValueError, OSError, json.JSONDecodeError) as error:
		raise SystemExit(f"API request failed: {error}") from error
