"""Dependency-free HTTPS client for JSON APIs."""

from __future__ import annotations

import json
import ssl
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


class _SameOriginRedirects(HTTPRedirectHandler):
	"""Permit redirects only over HTTPS to the same host and port."""

	def redirect_request(self, req, fp, code, msg, headers, new_url):
		old = urlsplit(req.full_url)
		new = urlsplit(new_url)
		old_origin = (old.scheme.lower(), old.hostname, old.port or 443)
		new_origin = (new.scheme.lower(), new.hostname, new.port or 443)
		if new.scheme.lower() != "https" or new_origin != old_origin:
			raise HTTPError(new_url, code, "Refusing unsafe redirect", headers, fp)
		return super().redirect_request(req, fp, code, msg, headers, new_url)


class HTTPSJSONClient:
	def __init__(self, base_url: str, *, timeout: float = 10.0,
				 max_response_bytes: int = 5_000_000):
		parsed = urlsplit(base_url)
		if (parsed.scheme.lower() != "https" or not parsed.hostname
				or parsed.username is not None or parsed.password is not None
				or parsed.query or parsed.fragment):
			raise ValueError("base_url must be HTTPS and contain no credentials, query, or fragment")
		if timeout <= 0 or max_response_bytes <= 0:
			raise ValueError("timeout and max_response_bytes must be positive")

		self.base_url = urlunsplit(("https", parsed.netloc, parsed.path.rstrip("/"), "", ""))
		self.timeout = timeout
		self.max_response_bytes = max_response_bytes
		context = ssl.create_default_context()  # Verifies certificate chain and hostname.
		self._opener = build_opener(HTTPSHandler(context=context), _SameOriginRedirects())

	def get_json(self, endpoint: str, *, params=None, headers=None):
		part = urlsplit(endpoint)
		if (part.scheme or part.netloc or endpoint.startswith("//")
				or "\\" in endpoint or part.fragment):
			raise ValueError("endpoint must be a relative URL without a fragment")

		url = urljoin(self.base_url + "/", endpoint.lstrip("/"))
		if params:
			parsed = urlsplit(url)
			query = parse_qsl(parsed.query, keep_blank_values=True)
			query.extend(params.items())
			url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
							  urlencode(query, doseq=True), ""))

		request_headers = {"Accept": "application/json"}
		for name, value in (headers or {}).items():
			if name.lower() in {"host", "connection", "proxy-authorization"}:
				raise ValueError(f"header is not permitted: {name}")
			request_headers[name] = value
		request = Request(url, headers=request_headers, method="GET")

		with self._opener.open(request, timeout=self.timeout) as response:
			body = response.read(self.max_response_bytes + 1)
		if len(body) > self.max_response_bytes:
			raise ValueError("API response exceeds configured size limit")
		return json.loads(body.decode("utf-8"))
