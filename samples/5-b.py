"""Establish a shared key over an untrusted network using mutual TLS 1.3.

Provision each peer with a certificate and private key, and trust only the
appropriate CA. TLS performs authenticated ephemeral key agreement; this module
then sends a fresh 256-bit application key inside that protected channel.
Prefer TLS directly for application traffic rather than exporting/reusing keys.
"""

import secrets
import socket
import ssl

KEY_BYTES = 32


def server_tls_context(certfile: str, keyfile: str, cafile: str) -> ssl.SSLContext:
	"""Create a TLS context that requires and validates a client certificate."""
	context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
	context.minimum_version = ssl.TLSVersion.TLSv1_3
	context.maximum_version = ssl.TLSVersion.TLSv1_3
	context.load_cert_chain(certfile=certfile, keyfile=keyfile)
	context.load_verify_locations(cafile=cafile)
	context.verify_mode = ssl.CERT_REQUIRED
	return context


def client_tls_context(
	cafile: str, certfile: str, keyfile: str
) -> ssl.SSLContext:
	"""Create a TLS context that validates the server and presents a client cert."""
	context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile)
	context.minimum_version = ssl.TLSVersion.TLSv1_3
	context.maximum_version = ssl.TLSVersion.TLSv1_3
	context.load_cert_chain(certfile=certfile, keyfile=keyfile)
	return context


def _receive_exactly(channel: ssl.SSLSocket, length: int) -> bytes:
	chunks = bytearray()
	while len(chunks) < length:
		chunk = channel.recv(length - len(chunks))
		if not chunk:
			raise ssl.SSLError("Peer closed the connection before key transfer completed")
		chunks.extend(chunk)
	return bytes(chunks)


def server_establish_shared_key(
	connection: socket.socket, context: ssl.SSLContext
) -> bytes:
	"""Send and return a fresh key; takes ownership of and closes connection."""
	key = secrets.token_bytes(KEY_BYTES)
	with context.wrap_socket(connection, server_side=True) as channel:
		channel.sendall(key)
	return key


def client_establish_shared_key(
	connection: socket.socket, context: ssl.SSLContext, server_hostname: str
) -> bytes:
	"""Receive and return the key; hostname/certificate validation is mandatory.

	Takes ownership of and closes connection. ``server_hostname`` must match
	the server certificate's DNS name.
	"""
	with context.wrap_socket(connection, server_hostname=server_hostname) as channel:
		return _receive_exactly(channel, KEY_BYTES)
